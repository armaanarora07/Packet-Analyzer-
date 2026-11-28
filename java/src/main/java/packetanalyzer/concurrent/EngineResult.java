package packetanalyzer.concurrent;

import packetanalyzer.dpi.CompositeFlowRegistry;
import packetanalyzer.model.PacketJob;
import packetanalyzer.stats.DpiStatistics;

import java.util.Collections;
import java.util.List;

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
    String outputPath
) {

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
             forwardedPackets, droppedPackets, 0, elapsedMillis, statistics, flowRegistry, results, unprocessedJobs, null);
    }

    public EngineResult {
        results = results != null ? Collections.unmodifiableList(results) : Collections.emptyList();
        unprocessedJobs = unprocessedJobs != null ? Collections.unmodifiableList(unprocessedJobs) : Collections.emptyList();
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
