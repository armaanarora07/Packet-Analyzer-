package packetanalyzer.concurrent;

import java.util.Collections;
import java.util.List;

/**
 * Encapsulates pipeline working memory telemetry, buffer occupancy high-water marks,
 * flow table state, and thread allocation counters captured during a concurrent DPI execution.
 */
public record EngineMemoryReport(
    int peakResequencerBufferSize,
    List<Integer> peakQueueOccupancyPerWorker,
    List<Integer> workerActiveConnections,
    List<Integer> workerCapacity,
    List<Long> workerTotalSeen,
    List<Long> workerEvictedCounts,
    int totalActiveConnections,
    long totalEvictedConnections,
    List<Long> workerThreadAllocatedBytes,
    long ingestionThreadAllocatedBytes,
    long drainerThreadAllocatedBytes,
    long totalEngineThreadAllocatedBytes,
    boolean allocationTrackingSupported,
    String samplerTerminationStatus,
    long peakSampledHeapBytes
) {

    public EngineMemoryReport {
        peakQueueOccupancyPerWorker = peakQueueOccupancyPerWorker != null
            ? Collections.unmodifiableList(peakQueueOccupancyPerWorker) : Collections.emptyList();
        workerActiveConnections = workerActiveConnections != null
            ? Collections.unmodifiableList(workerActiveConnections) : Collections.emptyList();
        workerCapacity = workerCapacity != null
            ? Collections.unmodifiableList(workerCapacity) : Collections.emptyList();
        workerTotalSeen = workerTotalSeen != null
            ? Collections.unmodifiableList(workerTotalSeen) : Collections.emptyList();
        workerEvictedCounts = workerEvictedCounts != null
            ? Collections.unmodifiableList(workerEvictedCounts) : Collections.emptyList();
        workerThreadAllocatedBytes = workerThreadAllocatedBytes != null
            ? Collections.unmodifiableList(workerThreadAllocatedBytes) : Collections.emptyList();
        samplerTerminationStatus = samplerTerminationStatus != null
            ? samplerTerminationStatus : "DISABLED";
    }

    public static EngineMemoryReport disabled() {
        return new EngineMemoryReport(
            0,
            Collections.emptyList(),
            Collections.emptyList(),
            Collections.emptyList(),
            Collections.emptyList(),
            Collections.emptyList(),
            0,
            0L,
            Collections.emptyList(),
            -1L,
            -1L,
            -1L,
            false,
            "DISABLED",
            -1L
        );
    }
}
