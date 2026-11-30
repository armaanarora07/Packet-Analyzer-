package packetanalyzer.concurrent;

/**
 * Immutable per-worker latency telemetry snapshot.
 *
 * @param workerId               Worker index identifier
 * @param jobsProcessed          Number of jobs successfully processed by this worker
 * @param queueWaitDistribution  Queue dwell time distribution (T2 - T1)
 * @param processingDistribution Worker DPI processing time distribution (T3 - T2)
 * @param pipelineDistribution   Total pipeline latency distribution (T3 - T0)
 */
public record WorkerLatencySnapshot(
    int workerId,
    long jobsProcessed,
    LatencyDistribution queueWaitDistribution,
    LatencyDistribution processingDistribution,
    LatencyDistribution pipelineDistribution
) {}
