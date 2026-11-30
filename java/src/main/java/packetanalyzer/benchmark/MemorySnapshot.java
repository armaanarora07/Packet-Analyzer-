package packetanalyzer.benchmark;

import java.util.Collections;
import java.util.Map;
import java.util.OptionalLong;

/**
 * Immutable record capturing detailed JVM memory telemetry, peak usage approximations,
 * garbage collection dynamics, and thread allocation counters for an execution window.
 */
public record MemorySnapshot(
    long heapUsedBeforeBytes,
    long heapUsedAfterBytes,
    long heapCommittedBytes,
    long heapMaxBytes,
    long peakSampledHeapBytes,
    Map<String, Long> individualPoolPeaksBytes,
    long poolPeaksSumBytes,
    boolean poolPeaksResetSupported,
    long youngGcCollections,
    long youngGcTimeMillis,
    long oldGcCollections,
    long oldGcTimeMillis,
    long threadAllocatedBytes,
    boolean threadAllocationSupported,
    String samplerTerminationStatus
) {

    public MemorySnapshot {
        individualPoolPeaksBytes = individualPoolPeaksBytes != null
            ? Collections.unmodifiableMap(individualPoolPeaksBytes)
            : Collections.emptyMap();
        samplerTerminationStatus = samplerTerminationStatus != null ? samplerTerminationStatus : "DISABLED";
    }

    /**
     * Creates an empty/disabled MemorySnapshot when memory telemetry is deactivated.
     */
    public static MemorySnapshot disabled(long heapUsedBeforeBytes, long heapUsedAfterBytes) {
        return new MemorySnapshot(
            heapUsedBeforeBytes,
            heapUsedAfterBytes,
            Runtime.getRuntime().totalMemory(),
            Runtime.getRuntime().maxMemory(),
            -1L,
            Collections.emptyMap(),
            -1L,
            false,
            0L,
            0L,
            0L,
            0L,
            -1L,
            false,
            "DISABLED"
        );
    }

    public double getHeapUsedBeforeMb() {
        return heapUsedBeforeBytes / (1024.0 * 1024.0);
    }

    public double getHeapUsedAfterMb() {
        return heapUsedAfterBytes / (1024.0 * 1024.0);
    }

    public double getNetHeapDeltaKb() {
        return (heapUsedAfterBytes - heapUsedBeforeBytes) / 1024.0;
    }

    public double getPeakSampledHeapMb() {
        if (peakSampledHeapBytes < 0) return -1.0;
        return peakSampledHeapBytes / (1024.0 * 1024.0);
    }

    public double getPoolPeaksSumMb() {
        if (poolPeaksSumBytes < 0) return -1.0;
        return poolPeaksSumBytes / (1024.0 * 1024.0);
    }

    public double getTotalAllocatedMb() {
        if (!threadAllocationSupported || threadAllocatedBytes < 0) return -1.0;
        return threadAllocatedBytes / (1024.0 * 1024.0);
    }

    public long getTotalGcCollections() {
        return youngGcCollections + oldGcCollections;
    }

    public long getTotalGcTimeMillis() {
        return youngGcTimeMillis + oldGcTimeMillis;
    }
}
