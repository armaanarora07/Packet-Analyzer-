package packetanalyzer.benchmark;

import packetanalyzer.concurrent.EngineLatencyReport;
import packetanalyzer.model.AppType;

import java.util.Collections;
import java.util.Map;

/**
 * Raw measurement record captured during a single benchmark iteration.
 */
public record IterationRecord(
    int iterationIndex,
    long elapsedNanos,
    long cpuNanos,
    long memoryBytesAllocated,
    long totalPackets,
    long totalBytes,
    long forwardedPackets,
    long droppedPackets,
    long tcpPackets,
    long udpPackets,
    long otherPackets,
    int activeFlows,
    Map<AppType, Integer> appDistribution,
    EngineLatencyReport latencyReport,
    MemorySnapshot memorySnapshot,
    packetanalyzer.concurrent.EngineDiagnosticsReport diagnosticsReport
) {

    /**
     * Backward-compatible 15-parameter constructor without diagnostics report.
     */
    public IterationRecord(int iterationIndex,
                           long elapsedNanos,
                           long cpuNanos,
                           long memoryBytesAllocated,
                           long totalPackets,
                           long totalBytes,
                           long forwardedPackets,
                           long droppedPackets,
                           long tcpPackets,
                           long udpPackets,
                           long otherPackets,
                           int activeFlows,
                           Map<AppType, Integer> appDistribution,
                           EngineLatencyReport latencyReport,
                           MemorySnapshot memorySnapshot) {
        this(iterationIndex, elapsedNanos, cpuNanos, memoryBytesAllocated, totalPackets,
             totalBytes, forwardedPackets, droppedPackets, tcpPackets, udpPackets, otherPackets,
             activeFlows, appDistribution, latencyReport, memorySnapshot, null);
    }

    /**
     * Backward-compatible 14-parameter constructor without memory snapshot.
     */
    public IterationRecord(int iterationIndex,
                           long elapsedNanos,
                           long cpuNanos,
                           long memoryBytesAllocated,
                           long totalPackets,
                           long totalBytes,
                           long forwardedPackets,
                           long droppedPackets,
                           long tcpPackets,
                           long udpPackets,
                           long otherPackets,
                           int activeFlows,
                           Map<AppType, Integer> appDistribution,
                           EngineLatencyReport latencyReport) {
        this(iterationIndex, elapsedNanos, cpuNanos, memoryBytesAllocated, totalPackets,
             totalBytes, forwardedPackets, droppedPackets, tcpPackets, udpPackets, otherPackets,
             activeFlows, appDistribution, latencyReport, null);
    }

    /**
     * Backward-compatible 13-parameter constructor without latency report or memory snapshot.
     */
    public IterationRecord(int iterationIndex,
                           long elapsedNanos,
                           long cpuNanos,
                           long memoryBytesAllocated,
                           long totalPackets,
                           long totalBytes,
                           long forwardedPackets,
                           long droppedPackets,
                           long tcpPackets,
                           long udpPackets,
                           long otherPackets,
                           int activeFlows,
                           Map<AppType, Integer> appDistribution) {
        this(iterationIndex, elapsedNanos, cpuNanos, memoryBytesAllocated, totalPackets,
             totalBytes, forwardedPackets, droppedPackets, tcpPackets, udpPackets, otherPackets,
             activeFlows, appDistribution, null, null);
    }

    public IterationRecord {
        appDistribution = appDistribution != null ? Map.copyOf(appDistribution) : Collections.emptyMap();
    }

    public double getElapsedMillis() {
        return elapsedNanos / 1_000_000.0;
    }

    public double getCpuMillis() {
        return cpuNanos / 1_000_000.0;
    }

    public double getNetHeapDeltaKb() {
        return memoryBytesAllocated / 1024.0;
    }

    public double getThroughputPps() {
        if (elapsedNanos <= 0) return 0.0;
        return (totalPackets * 1_000_000_000.0) / elapsedNanos;
    }

    public double getThroughputMBps() {
        if (elapsedNanos <= 0) return 0.0;
        double megabytes = totalBytes / (1024.0 * 1024.0);
        double seconds = elapsedNanos / 1_000_000_000.0;
        return megabytes / seconds;
    }

    public boolean hasMemorySnapshot() {
        return memorySnapshot != null;
    }
}
