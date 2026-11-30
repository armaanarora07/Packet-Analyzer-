package packetanalyzer.concurrent;

import packetanalyzer.dpi.CompositeFlowRegistry;
import packetanalyzer.model.PacketJob;
import packetanalyzer.stats.DpiStatistics;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * Comprehensive, immutable result and reconciliation report from {@link ConcurrentDpiEngine}.
 */
public record EngineResult(
    long totalInputPackets,
    long routedPackets,
    long nonFlowPackets,
    long corruptPackets,
    long processedPackets,
    long forwardedPackets,
    long droppedPackets,
    long writtenPackets,
    long elapsedMillis,
    DpiStatistics statistics,
    CompositeFlowRegistry flowRegistry,
    List<WorkerResult> results,
    List<PacketJob> unprocessedJobs,
    String outputPath,
    EngineLatencyReport latencyReport,
    EngineMemoryReport memoryReport,
    EngineDiagnosticsReport diagnosticsReport
) {

    /**
     * Backward-compatible 16-parameter constructor without diagnostics report.
     */
    public EngineResult(long totalInputPackets,
                        long routedPackets,
                        long nonFlowPackets,
                        long corruptPackets,
                        long processedPackets,
                        long forwardedPackets,
                        long droppedPackets,
                        long writtenPackets,
                        long elapsedMillis,
                        DpiStatistics statistics,
                        CompositeFlowRegistry flowRegistry,
                        List<WorkerResult> results,
                        List<PacketJob> unprocessedJobs,
                        String outputPath,
                        EngineLatencyReport latencyReport,
                        EngineMemoryReport memoryReport) {
        this(totalInputPackets, routedPackets, nonFlowPackets, corruptPackets, processedPackets,
             forwardedPackets, droppedPackets, writtenPackets, elapsedMillis, statistics, flowRegistry,
             results, unprocessedJobs, outputPath, latencyReport, memoryReport, null);
    }

    /**
     * Backward-compatible 15-parameter constructor without memory report.
     */
    public EngineResult(long totalInputPackets,
                        long routedPackets,
                        long nonFlowPackets,
                        long corruptPackets,
                        long processedPackets,
                        long forwardedPackets,
                        long droppedPackets,
                        long writtenPackets,
                        long elapsedMillis,
                        DpiStatistics statistics,
                        CompositeFlowRegistry flowRegistry,
                        List<WorkerResult> results,
                        List<PacketJob> unprocessedJobs,
                        String outputPath,
                        EngineLatencyReport latencyReport) {
        this(totalInputPackets, routedPackets, nonFlowPackets, corruptPackets, processedPackets,
             forwardedPackets, droppedPackets, writtenPackets, elapsedMillis, statistics, flowRegistry,
             results, unprocessedJobs, outputPath, latencyReport, null);
    }

    /**
     * Backward-compatible 14-parameter constructor without latency or memory report.
     */
    public EngineResult(long totalInputPackets,
                        long routedPackets,
                        long nonFlowPackets,
                        long corruptPackets,
                        long processedPackets,
                        long forwardedPackets,
                        long droppedPackets,
                        long writtenPackets,
                        long elapsedMillis,
                        DpiStatistics statistics,
                        CompositeFlowRegistry flowRegistry,
                        List<WorkerResult> results,
                        List<PacketJob> unprocessedJobs,
                        String outputPath) {
        this(totalInputPackets, routedPackets, nonFlowPackets, corruptPackets, processedPackets,
             forwardedPackets, droppedPackets, writtenPackets, elapsedMillis, statistics, flowRegistry,
             results, unprocessedJobs, outputPath, null, null);
    }

    /**
     * Backward-compatible 12-parameter constructor.
     */
    public EngineResult(long totalInputPackets,
                        long routedPackets,
                        long nonFlowPackets,
                        long corruptPackets,
                        long processedPackets,
                        long forwardedPackets,
                        long droppedPackets,
                        long elapsedMillis,
                        DpiStatistics statistics,
                        CompositeFlowRegistry flowRegistry,
                        List<WorkerResult> results,
                        List<PacketJob> unprocessedJobs) {
        this(totalInputPackets, routedPackets, nonFlowPackets, corruptPackets, processedPackets,
             forwardedPackets, droppedPackets, 0, elapsedMillis, statistics, flowRegistry,
             results, unprocessedJobs, null, null, null);
    }

    public EngineResult {
        results = results != null ? Collections.unmodifiableList(results) : Collections.emptyList();
        unprocessedJobs = unprocessedJobs != null ? Collections.unmodifiableList(unprocessedJobs) : Collections.emptyList();
    }

    public boolean hasLatencyReport() {
        return latencyReport != null;
    }

    public Optional<EngineLatencyReport> getLatencyReport() {
        return Optional.ofNullable(latencyReport);
    }

    public boolean hasMemoryReport() {
        return memoryReport != null;
    }

    public Optional<EngineMemoryReport> getMemoryReport() {
        return Optional.ofNullable(memoryReport);
    }

    public boolean hasDiagnosticsReport() {
        return diagnosticsReport != null;
    }

    public Optional<EngineDiagnosticsReport> getDiagnosticsReport() {
        return Optional.ofNullable(diagnosticsReport);
    }

    /**
     * Returns true if all input packets are fully reconciled across outcomes and worker processing,
     * and output PCAP written packets match forwarded count if an output file was generated.
     */
    public boolean isFullyReconciled() {
        boolean countsMatch = totalInputPackets == (routedPackets + nonFlowPackets + corruptPackets)
            && routedPackets == processedPackets;
        if (outputPath != null && !outputPath.trim().isEmpty()) {
            return countsMatch && writtenPackets == forwardedPackets;
        }
        return countsMatch;
    }
}
