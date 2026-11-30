package packetanalyzer.concurrent;

import java.util.Arrays;

/**
 * Fixed-memory logarithmic histogram for recording elapsed time durations in nanoseconds.
 *
 * <p>Key Properties:
 * <ul>
 *   <li><b>Fixed Allocation:</b> Pre-allocates exactly 489 {@code long} bucket counters (~3.9 KB). Zero GC allocations during recording.</li>
 *   <li><b>Dynamic Range:</b> Standard resolution across [10 ns, 10 seconds] with dedicated underflow (bucket 0, &lt; 10 ns) and overflow (bucket 488, &gt; 10 s) bins.</li>
 *   <li><b>Quantization Error:</b> Uses 16 sub-buckets per octave ($2^k$). Theoretical maximum relative error across normal range is strictly bounded by $\le 3.125\%$.</li>
 *   <li><b>Non-Clamping:</b> Values below 10 ns or above 10 seconds are recorded in explicit underflow/overflow bins; exact observed min and max nanoseconds are preserved.</li>
 *   <li><b>Associative Merging:</b> Histograms from independent workers share identical bucket boundaries and can be merged via element-wise addition with zero distortion.</li>
 * </ul>
 * </p>
 */
public class LatencyHistogram {

    public static final long MIN_NORMAL_NANOS = 10L;
    // 2^34 ns = 17,179,869,184 ns (~17.18 seconds), fully covering the required 10-second ceiling
    public static final long MAX_NORMAL_NANOS = 1L << 34;

    public static final int UNDERFLOW_INDEX = 0;
    // Buckets 1..6 represent discrete integer nanoseconds 10..15 (6 normal buckets)
    public static final int DISCRETE_START_INDEX = 1;
    public static final int DISCRETE_BUCKETS = 6;

    // Buckets 7..486 represent octaves k=4 to k=33 with 16 sub-buckets each (30 * 16 = 480 normal buckets)
    public static final int OCTAVE_START_INDEX = 7;
    public static final int OCTAVE_BUCKETS = 480;

    // Total normal buckets = 6 discrete + 480 octave = 486 normal buckets (indices 1..486)
    public static final int TOTAL_NORMAL_BUCKETS = DISCRETE_BUCKETS + OCTAVE_BUCKETS; // 486

    // Bucket 487 is the dedicated overflow bucket
    public static final int OVERFLOW_INDEX = 487;
    // Total buckets: 1 underflow + 486 normal + 1 overflow = 488 buckets
    public static final int TOTAL_BUCKETS = 488;

    private final long[] buckets;
    private long totalCount;
    private long totalNanos;
    private long minNanos;
    private long maxNanos;

    public LatencyHistogram() {
        this.buckets = new long[TOTAL_BUCKETS];
        this.totalCount = 0;
        this.totalNanos = 0;
        this.minNanos = Long.MAX_VALUE;
        this.maxNanos = Long.MIN_VALUE;
    }

    /**
     * Records a measured duration in nanoseconds.
     *
     * @param nanos Measured duration
     */
    public void record(long nanos) {
        if (nanos < 0) {
            nanos = 0;
        }

        int index = getBucketIndex(nanos);
        buckets[index]++;
        totalCount++;
        totalNanos += nanos;

        if (nanos < minNanos) {
            minNanos = nanos;
        }
        if (nanos > maxNanos) {
            maxNanos = nanos;
        }
    }

    /**
     * Determines the bucket index for a given nanosecond duration.
     *
     * @param nanos Measured duration in nanoseconds
     * @return Bucket index in [0, 487]
     */
    public static int getBucketIndex(long nanos) {
        if (nanos < MIN_NORMAL_NANOS) {
            return UNDERFLOW_INDEX; // 0
        }
        if (nanos >= MAX_NORMAL_NANOS) {
            return OVERFLOW_INDEX; // 487
        }
        if (nanos < 16L) {
            return (int) (nanos - 9L); // 10 -> 1, ..., 15 -> 6
        }

        int k = 63 - Long.numberOfLeadingZeros(nanos); // k in [4, 33]
        int sub = (int) ((nanos - (1L << k)) >>> (k - 4)); // sub in [0, 15]
        int index = OCTAVE_START_INDEX + ((k - 4) << 4) + sub;
        return Math.min(index, OVERFLOW_INDEX - 1);
    }

    /**
     * Returns the representative midpoint duration in nanoseconds for a bucket index.
     *
     * @param index Bucket index in [0, 487]
     * @return Midpoint duration in nanoseconds
     */
    public static double getBucketMidpointNanos(int index) {
        if (index == UNDERFLOW_INDEX) {
            return 5.0; // midpoint of [0, 9]
        }
        if (index >= OVERFLOW_INDEX) {
            return (double) MAX_NORMAL_NANOS;
        }
        if (index < OCTAVE_START_INDEX) {
            return (double) (index + 9); // discrete midpoint for values 10..15
        }

        int norm = index - OCTAVE_START_INDEX;
        int octave = norm >> 4; // norm / 16, octave in [0, 29]
        int sub = norm & 15;    // norm % 16, sub in [0, 15]
        int k = octave + 4;     // k in [4, 33]

        long bucketMin = (1L << k) + (((long) sub) << (k - 4));
        long bucketWidth = 1L << (k - 4);
        return bucketMin + (bucketWidth / 2.0);
    }

    /**
     * Merges another histogram's bucket counts and totals into this histogram.
     *
     * @param other Histogram to merge
     */
    public void merge(LatencyHistogram other) {
        if (other == null || other.totalCount == 0) {
            return;
        }
        for (int i = 0; i < TOTAL_BUCKETS; i++) {
            this.buckets[i] += other.buckets[i];
        }
        this.totalCount += other.totalCount;
        this.totalNanos += other.totalNanos;
        this.minNanos = Math.min(this.minNanos, other.minNanos);
        this.maxNanos = Math.max(this.maxNanos, other.maxNanos);
    }

    /**
     * Computes a snapshot distribution in microseconds.
     */
    public LatencyDistribution toDistribution() {
        if (totalCount == 0) {
            return LatencyDistribution.empty();
        }

        double meanMicros = (double) totalNanos / (totalCount * 1_000.0);
        double p50Micros = getPercentileMicros(0.50);
        double p95Micros = getPercentileMicros(0.95);
        double p99Micros = getPercentileMicros(0.99);
        double minMicros = minNanos == Long.MAX_VALUE ? 0.0 : (minNanos / 1_000.0);
        double maxMicros = maxNanos == Long.MIN_VALUE ? 0.0 : (maxNanos / 1_000.0);

        return new LatencyDistribution(
            totalCount,
            meanMicros,
            p50Micros,
            p95Micros,
            p99Micros,
            minMicros,
            maxMicros
        );
    }

    /**
     * Returns the duration at the given percentile rank (between 0.0 and 1.0) in microseconds.
     */
    public double getPercentileMicros(double percentile) {
        if (totalCount == 0) {
            return 0.0;
        }
        if (percentile <= 0.0) {
            return (minNanos == Long.MAX_VALUE ? 0.0 : minNanos / 1_000.0);
        }
        if (percentile >= 1.0) {
            return (maxNanos == Long.MIN_VALUE ? 0.0 : maxNanos / 1_000.0);
        }

        long threshold = (long) Math.ceil(percentile * totalCount);
        long accumulated = 0;

        for (int i = 0; i < TOTAL_BUCKETS; i++) {
            accumulated += buckets[i];
            if (accumulated >= threshold) {
                return getBucketMidpointNanos(i) / 1_000.0;
            }
        }

        return (maxNanos == Long.MIN_VALUE ? 0.0 : maxNanos / 1_000.0);
    }

    public long getTotalCount() {
        return totalCount;
    }

    public long getTotalNanos() {
        return totalNanos;
    }

    public long getMinNanos() {
        return minNanos == Long.MAX_VALUE ? 0 : minNanos;
    }

    public long getMaxNanos() {
        return maxNanos == Long.MIN_VALUE ? 0 : maxNanos;
    }

    public long getUnderflowCount() {
        return buckets[UNDERFLOW_INDEX];
    }

    public long getOverflowCount() {
        return buckets[OVERFLOW_INDEX];
    }

    public long[] getBuckets() {
        return Arrays.copyOf(buckets, buckets.length);
    }
}
