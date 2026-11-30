package packetanalyzer.concurrent;

import java.util.Collections;
import java.util.List;

/**
 * Consolidated latency report for a ConcurrentDpiEngine run,
 * combining global aggregate distributions and per-worker snapshots.
 *
 * @param queueWaitDistribution  Global queue dwell time distribution (T2 - T1) across all workers
 * @param processingDistribution Global worker processing time distribution (T3 - T2) across all workers
 * @param pipelineDistribution   Global pipeline processing latency distribution (T3 - T0)
 * @param workerSnapshots        Per-worker latency telemetry snapshots
 */
public record EngineLatencyReport(
    LatencyDistribution queueWaitDistribution,
    LatencyDistribution processingDistribution,
    LatencyDistribution pipelineDistribution,
    List<WorkerLatencySnapshot> workerSnapshots
) {

    public EngineLatencyReport {
        workerSnapshots = workerSnapshots != null
            ? Collections.unmodifiableList(workerSnapshots)
            : Collections.emptyList();
    }
}
