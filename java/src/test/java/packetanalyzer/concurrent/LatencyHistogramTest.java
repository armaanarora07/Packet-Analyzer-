package packetanalyzer.concurrent;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.withinPercentage;

class LatencyHistogramTest {

    @Test
    void testEmptyHistogram() {
        LatencyHistogram h = new LatencyHistogram();
        assertThat(h.getTotalCount()).isEqualTo(0);
        assertThat(h.getTotalNanos()).isEqualTo(0);
        assertThat(h.getMinNanos()).isEqualTo(0);
        assertThat(h.getMaxNanos()).isEqualTo(0);
        assertThat(h.getUnderflowCount()).isEqualTo(0);
        assertThat(h.getOverflowCount()).isEqualTo(0);

        LatencyDistribution dist = h.toDistribution();
        assertThat(dist.count()).isEqualTo(0);
        assertThat(dist.meanMicros()).isEqualTo(0.0);
        assertThat(dist.p50Micros()).isEqualTo(0.0);
        assertThat(dist.p95Micros()).isEqualTo(0.0);
        assertThat(dist.p99Micros()).isEqualTo(0.0);
        assertThat(dist.minMicros()).isEqualTo(0.0);
        assertThat(dist.maxMicros()).isEqualTo(0.0);
    }

    @Test
    void testSingleValueRecording() {
        LatencyHistogram h = new LatencyHistogram();
        h.record(50_000L); // 50 microseconds

        assertThat(h.getTotalCount()).isEqualTo(1);
        assertThat(h.getTotalNanos()).isEqualTo(50_000L);
        assertThat(h.getMinNanos()).isEqualTo(50_000L);
        assertThat(h.getMaxNanos()).isEqualTo(50_000L);

        LatencyDistribution dist = h.toDistribution();
        assertThat(dist.count()).isEqualTo(1);
        assertThat(dist.meanMicros()).isEqualTo(50.0);
        // Midpoint should be within 3.125% of 50.0 micros
        assertThat(dist.p50Micros()).isCloseTo(50.0, withinPercentage(3.2));
        assertThat(dist.p95Micros()).isCloseTo(50.0, withinPercentage(3.2));
        assertThat(dist.p99Micros()).isCloseTo(50.0, withinPercentage(3.2));
    }

    @Test
    void testUnderflowAndOverflowHandling() {
        LatencyHistogram h = new LatencyHistogram();

        // Underflow: values < 10 ns
        h.record(5L);
        h.record(0L);
        h.record(-100L); // Negative delta clamped to 0 -> underflow
        assertThat(h.getUnderflowCount()).isEqualTo(3);

        // Overflow: values >= MAX_NORMAL_NANOS (2^34 ns = 17,179,869,184 ns)
        h.record(20_000_000_000L);
        assertThat(h.getOverflowCount()).isEqualTo(1);
        assertThat(h.getMaxNanos()).isEqualTo(20_000_000_000L);

        // Normal value
        h.record(1_000_000L); // 1 ms

        assertThat(h.getTotalCount()).isEqualTo(5);
    }

    @Test
    void test10NsBoundaryAndDiscreteBuckets() {
        // Underflow: < 10 ns
        assertThat(LatencyHistogram.getBucketIndex(0L)).isEqualTo(LatencyHistogram.UNDERFLOW_INDEX);
        assertThat(LatencyHistogram.getBucketIndex(5L)).isEqualTo(LatencyHistogram.UNDERFLOW_INDEX);
        assertThat(LatencyHistogram.getBucketIndex(9L)).isEqualTo(LatencyHistogram.UNDERFLOW_INDEX);

        // Discrete normal buckets 1..6 for values 10..15 ns (quantization error = 0%)
        for (long v = 10L; v <= 15L; v++) {
            int expectedIndex = (int) (v - 9L);
            assertThat(LatencyHistogram.getBucketIndex(v)).isEqualTo(expectedIndex);
            assertThat(LatencyHistogram.getBucketMidpointNanos(expectedIndex)).isEqualTo((double) v);
        }
    }

    @Test
    void testPowersOfTwoAndSubBucketBoundaries() {
        // 16 ns (2^4): first octave bucket (index 7)
        assertThat(LatencyHistogram.getBucketIndex(16L)).isEqualTo(7);
        assertThat(LatencyHistogram.getBucketIndex(31L)).isEqualTo(22); // last sub-bucket of octave 4 (7 + 15)

        // 32 ns (2^5): octave 5, sub-bucket 0 (index 23)
        // Octave 5 has width 32, sub-bucket width = 32 / 16 = 2 ns
        // sub 0: [32, 34) -> 32, 33
        // sub 1: [34, 36) -> 34, 35
        assertThat(LatencyHistogram.getBucketIndex(32L)).isEqualTo(23);
        assertThat(LatencyHistogram.getBucketIndex(33L)).isEqualTo(23);
        assertThat(LatencyHistogram.getBucketIndex(34L)).isEqualTo(24);
        assertThat(LatencyHistogram.getBucketIndex(35L)).isEqualTo(24);
        assertThat(LatencyHistogram.getBucketIndex(63L)).isEqualTo(38); // 23 + 15 = 38

        // 64 ns (2^6): octave 6, sub 0 (index 39)
        assertThat(LatencyHistogram.getBucketIndex(64L)).isEqualTo(39);

        // 1,000,000 ns (1 ms, 2^19 <= 10^6 < 2^20)
        int msIndex = LatencyHistogram.getBucketIndex(1_000_000L);
        assertThat(msIndex).isBetween(7, 486);
        double msMid = LatencyHistogram.getBucketMidpointNanos(msIndex);
        double msRelativeError = Math.abs(1_000_000.0 - msMid) / 1_000_000.0;
        assertThat(msRelativeError).isLessThanOrEqualTo(0.03125);
    }

    @Test
    void testTenSecondsAndOverflowBoundaries() {
        // 10,000,000,000 ns (10 seconds)
        long tenSecondsNanos = 10_000_000_000L;
        int tenSecIndex = LatencyHistogram.getBucketIndex(tenSecondsNanos);
        assertThat(tenSecIndex).isEqualTo(473); // Valid normal bucket
        assertThat(tenSecIndex).isLessThan(LatencyHistogram.OVERFLOW_INDEX);

        double tenSecMid = LatencyHistogram.getBucketMidpointNanos(tenSecIndex);
        double relativeError = Math.abs((double) tenSecondsNanos - tenSecMid) / (double) tenSecondsNanos;
        assertThat(relativeError).isLessThanOrEqualTo(0.03125); // <= 3.125%

        // Last normal value: 2^34 - 1 = 17,179,869,183 ns (~17.18s)
        long lastNormal = LatencyHistogram.MAX_NORMAL_NANOS - 1L;
        assertThat(LatencyHistogram.getBucketIndex(lastNormal)).isEqualTo(LatencyHistogram.OVERFLOW_INDEX - 1); // 486

        // Exact overflow threshold: 2^34 ns
        assertThat(LatencyHistogram.getBucketIndex(LatencyHistogram.MAX_NORMAL_NANOS)).isEqualTo(LatencyHistogram.OVERFLOW_INDEX); // 487
        assertThat(LatencyHistogram.getBucketIndex(20_000_000_000L)).isEqualTo(LatencyHistogram.OVERFLOW_INDEX); // 487
    }

    @Test
    void testEveryNormalBucketCoverageAndQuantizationErrorBound() {
        // Verify all 486 normal buckets (1..486) are contiguous with no gaps and satisfy <= 3.125% relative error
        long previousMax = 9L; // Before bucket 1

        for (int i = 1; i <= LatencyHistogram.OVERFLOW_INDEX - 1; i++) {
            long bucketMin;
            long bucketMax;
            double midpoint = LatencyHistogram.getBucketMidpointNanos(i);

            if (i < LatencyHistogram.OCTAVE_START_INDEX) {
                // Discrete buckets 1..6: values 10..15 ns
                bucketMin = i + 9L;
                bucketMax = i + 9L;
            } else {
                int norm = i - LatencyHistogram.OCTAVE_START_INDEX;
                int octave = norm >> 4;
                int sub = norm & 15;
                int k = octave + 4;
                bucketMin = (1L << k) + (((long) sub) << (k - 4));
                long width = 1L << (k - 4);
                bucketMax = bucketMin + width - 1L;
            }

            // Verify strict contiguity with preceding bucket (no gaps!)
            assertThat(bucketMin).isEqualTo(previousMax + 1L);
            previousMax = bucketMax;

            // Verify both ends of the bucket map back to this exact bucket index
            assertThat(LatencyHistogram.getBucketIndex(bucketMin)).isEqualTo(i);
            assertThat(LatencyHistogram.getBucketIndex(bucketMax)).isEqualTo(i);

            // Verify maximum relative quantization error within this bucket <= 3.125%
            double errorMin = Math.abs((double) bucketMin - midpoint) / (double) bucketMin;
            double errorMax = Math.abs((double) bucketMax - midpoint) / (double) bucketMax;

            assertThat(errorMin).isLessThanOrEqualTo(0.03125);
            assertThat(errorMax).isLessThanOrEqualTo(0.03125);
        }

        // Verify the entire normal range terminates exactly at MAX_NORMAL_NANOS - 1
        assertThat(previousMax).isEqualTo(LatencyHistogram.MAX_NORMAL_NANOS - 1L);
    }

    @Test
    void testUniformDistributionPercentilesWithinTolerance() {
        LatencyHistogram h = new LatencyHistogram();

        // Populate uniform distribution from 10,000 ns (10 us) to 1,000,000 ns (1000 us) with step 1000 ns (1 us)
        // 991 values: 10, 11, 12, ..., 1000 us
        for (long val = 10_000L; val <= 1_000_000L; val += 1000L) {
            h.record(val);
        }

        LatencyDistribution dist = h.toDistribution();
        assertThat(dist.count()).isEqualTo(991);

        // Mean should be close to 505 us
        assertThat(dist.meanMicros()).isCloseTo(505.0, withinPercentage(1.0));

        // P50 should be around 505 us (assert within 5% tolerance)
        assertThat(dist.p50Micros()).isCloseTo(505.0, withinPercentage(5.0));

        // P95 should be around 950.5 us (assert within 5% tolerance)
        assertThat(dist.p95Micros()).isCloseTo(950.5, withinPercentage(5.0));

        // P99 should be around 990.1 us (assert within 5% tolerance)
        assertThat(dist.p99Micros()).isCloseTo(990.1, withinPercentage(5.0));
    }

    @Test
    void testAssociativeHistogramMerging() {
        LatencyHistogram h1 = new LatencyHistogram();
        LatencyHistogram h2 = new LatencyHistogram();
        LatencyHistogram combined = new LatencyHistogram();

        for (int i = 1; i <= 500; i++) {
            long val = i * 2000L;
            h1.record(val);
            combined.record(val);
        }

        for (int i = 501; i <= 1000; i++) {
            long val = i * 2000L;
            h2.record(val);
            combined.record(val);
        }

        // Merge h2 into h1
        h1.merge(h2);

        LatencyDistribution distMerged = h1.toDistribution();
        LatencyDistribution distCombined = combined.toDistribution();

        assertThat(distMerged.count()).isEqualTo(distCombined.count());
        assertThat(distMerged.meanMicros()).isEqualTo(distCombined.meanMicros());
        assertThat(distMerged.p50Micros()).isEqualTo(distCombined.p50Micros());
        assertThat(distMerged.p95Micros()).isEqualTo(distCombined.p95Micros());
        assertThat(distMerged.p99Micros()).isEqualTo(distCombined.p99Micros());
        assertThat(distMerged.minMicros()).isEqualTo(distCombined.minMicros());
        assertThat(distMerged.maxMicros()).isEqualTo(distCombined.maxMicros());
    }
}
