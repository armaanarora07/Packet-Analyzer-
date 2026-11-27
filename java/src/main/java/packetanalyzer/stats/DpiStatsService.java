package packetanalyzer.stats;

import packetanalyzer.dpi.ConnectionTracker;
import packetanalyzer.dpi.FlowRegistry;
import packetanalyzer.model.AppType;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionSnapshot;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Service exposing statistics, application breakdown, and reporting.
 *
 * <p>Architectural preparation for future REST API and HTML/JS Dashboard:
 * Exposes clean POJO getters and data structures so a lightweight REST controller
 * can serialize this service's outputs directly to JSON without modifying the core DPI engine.</p>
 */
public class DpiStatsService {

    private final DpiStatistics statistics;
    private final FlowRegistry flowRegistry;

    public DpiStatsService(DpiStatistics statistics, ConnectionTracker connectionTracker) {
        this(statistics, (FlowRegistry) connectionTracker);
    }

    public DpiStatsService(DpiStatistics statistics, FlowRegistry flowRegistry) {
        this.statistics = statistics;
        this.flowRegistry = flowRegistry;
    }

    public DpiStatistics getStatistics() {
        return statistics.snapshot();
    }

    public FlowRegistry getFlowRegistry() {
        return flowRegistry;
    }

    public ConnectionTracker getConnectionTracker() {
        return (flowRegistry instanceof ConnectionTracker ct) ? ct : null;
    }

    public Map<AppType, Long> getApplicationDistribution() {
        Map<AppType, Long> distribution = new EnumMap<>(AppType.class);
        if (flowRegistry != null) {
            flowRegistry.forEachSnapshot(conn -> {
                distribution.merge(conn.appType(), 1L, Long::sum);
            });
        }
        return distribution;
    }

    public Map<String, Long> getDomainDistribution() {
        Map<String, Long> domains = new HashMap<>();
        if (flowRegistry != null) {
            flowRegistry.forEachSnapshot(conn -> {
                String sni = conn.sni();
                if (sni != null && !sni.trim().isEmpty()) {
                    domains.merge(sni.trim(), 1L, Long::sum);
                }
            });
        }
        return domains;
    }

    /**
     * Returns a list of active connection instances.
     *
     * <p><b>Warning:</b> This method exposes mutable {@link Connection} objects and is retained
     * strictly for backward compatibility with single-threaded execution. Concurrent or multi-worker
     * reporting layers must call {@link #getActiveConnectionSnapshots()} instead.</p>
     */
    public List<Connection> getActiveConnections() {
        return flowRegistry != null ? flowRegistry.getAllConnections() : Collections.emptyList();
    }

    /**
     * Returns an unmodifiable list of immutable snapshots of all active connections.
     * Safe for concurrent callers and cross-thread reporting.
     */
    public List<ConnectionSnapshot> getActiveConnectionSnapshots() {
        return flowRegistry != null ? flowRegistry.getAllSnapshots() : Collections.emptyList();
    }

    /**
     * Generates a formatted ASCII processing report matching the C++ DPI engine output.
     */
    public String generateSummaryReport() {
        DpiStatistics stats = getStatistics();
        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                    DPI ENGINE STATISTICS                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ PACKET STATISTICS                                             ║\n"));
        sb.append(String.format("║   Total Packets:      %12d                        ║\n", stats.getTotalPackets()));
        sb.append(String.format("║   Total Bytes:        %12d                        ║\n", stats.getTotalBytes()));
        sb.append(String.format("║   TCP Packets:        %12d                        ║\n", stats.getTcpPackets()));
        sb.append(String.format("║   UDP Packets:        %12d                        ║\n", stats.getUdpPackets()));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ FILTERING STATISTICS                                          ║\n"));
        sb.append(String.format("║   Forwarded:          %12d                        ║\n", stats.getForwardedPackets()));
        sb.append(String.format("║   Dropped/Blocked:    %12d                        ║\n", stats.getDroppedPackets()));
        sb.append(String.format("║   Drop Rate:          %11.2f%%                        ║\n", stats.getDropRate()));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ FLOW STATISTICS                                               ║\n"));
        sb.append(String.format("║   Active Flows:       %12d                        ║\n",
            flowRegistry != null ? flowRegistry.getActiveCount() : 0));
        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    /**
     * Generates a formatted ASCII application classification breakdown.
     */
    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = getApplicationDistribution();
        long totalFlows = appCounts.values().stream().mapToLong(Long::longValue).sum();

        long totalClassified = 0;
        long totalUnknown = 0;

        for (Map.Entry<AppType, Long> e : appCounts.entrySet()) {
            if (e.getKey() == AppType.UNKNOWN) {
                totalUnknown += e.getValue();
            } else {
                totalClassified += e.getValue();
            }
        }

        double classifiedPct = totalFlows > 0 ? (100.0 * totalClassified / totalFlows) : 0;
        double unknownPct = totalFlows > 0 ? (100.0 * totalUnknown / totalFlows) : 0;

        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                 APPLICATION CLASSIFICATION REPORT             ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Total Flows:          %10d                             ║\n", totalFlows));
        sb.append(String.format("║ Classified:           %10d (%5.1f%%)                   ║\n", totalClassified, classifiedPct));
        sb.append(String.format("║ Unidentified:         %10d (%5.1f%%)                   ║\n", totalUnknown, unknownPct));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION DISTRIBUTION                   ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appCounts.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = totalFlows > 0 ? (100.0 * entry.getValue() / totalFlows) : 0;
            int barLen = (int) (pct / 5.0);
            String bar = "#".repeat(Math.max(0, Math.min(20, barLen)));
            sb.append(String.format("║ %-16s %8d %5.1f%%  %-20s ║\n",
                entry.getKey().getDisplayName(), entry.getValue(), pct, bar));
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }
}
