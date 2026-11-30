package packetanalyzer.concurrent;

/**
 * Immutable summary of latency distribution metrics (reported in microseconds).
 *
 * @param count       Total number of measured events
 * @param meanMicros  Arithmetic mean in microseconds
 * @param p50Micros   50th percentile (median) in microseconds
 * @param p95Micros   95th percentile in microseconds
 * @param p99Micros   99th percentile in microseconds
 * @param minMicros   Minimum observed duration in microseconds
 * @param maxMicros   Maximum observed duration in microseconds
 */
public record LatencyDistribution(
    long count,
    double meanMicros,
    double p50Micros,
    double p95Micros,
    double p99Micros,
    double minMicros,
    double maxMicros
) {

    public static LatencyDistribution empty() {
        return new LatencyDistribution(0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    }
}
