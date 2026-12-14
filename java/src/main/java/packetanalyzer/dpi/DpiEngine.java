package packetanalyzer.dpi;

import packetanalyzer.model.AppType;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionState;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.PacketAction;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;
import packetanalyzer.model.TcpHeader;
import packetanalyzer.parser.PacketParser;
import packetanalyzer.pcap.DefaultPcapReader;
import packetanalyzer.pcap.PcapReader;
import packetanalyzer.pcap.PcapWriter;
import packetanalyzer.rules.BlockReason;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.stats.DpiStatistics;
import packetanalyzer.stats.DpiStatsService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.util.Optional;

/**
 * Main DPI Engine orchestrating packet reading, layer parsing, flow tracking,
 * payload inspection (TLS SNI / HTTP Host / DNS), rule evaluation, and output generation.
 *
 * <p>Direct equivalent of the C++ {@code DPIEngine} class.</p>
 */
public class DpiEngine {

    private static final Logger logger = LoggerFactory.getLogger(DpiEngine.class);

    private final RuleManager ruleManager;
    private final ConnectionTracker connectionTracker;
    private final DpiStatistics statistics;
    private final DpiStatsService statsService;

    private int packetLimit = -1;
    private boolean verbose = false;
    private boolean trackDiagnostics = false;
    private packetanalyzer.concurrent.EngineDiagnosticsReport diagnosticsReport;

    public DpiEngine() {
        this.ruleManager = new RuleManager();
        this.connectionTracker = new ConnectionTracker();
        this.statistics = new DpiStatistics();
        this.statsService = new DpiStatsService(statistics, connectionTracker);
    }

    public DpiEngine(RuleManager ruleManager) {
        this.ruleManager = ruleManager != null ? ruleManager : new RuleManager();
        this.connectionTracker = new ConnectionTracker();
        this.statistics = new DpiStatistics();
        this.statsService = new DpiStatsService(statistics, connectionTracker);
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public ConnectionTracker getConnectionTracker() {
        return connectionTracker;
    }

    public DpiStatistics getStatistics() {
        return statistics;
    }

    public DpiStatsService getStatsService() {
        return statsService;
    }

    public void setPacketLimit(int packetLimit) {
        this.packetLimit = packetLimit;
    }

    public void setVerbose(boolean verbose) {
        this.verbose = verbose;
    }

    public void setTrackDiagnostics(boolean trackDiagnostics) {
        this.trackDiagnostics = trackDiagnostics;
    }

    public boolean isTrackDiagnostics() {
        return trackDiagnostics;
    }

    public Optional<packetanalyzer.concurrent.EngineDiagnosticsReport> getDiagnosticsReport() {
        return Optional.ofNullable(diagnosticsReport);
    }

    /**
     * Processes an input PCAP file, filtering packets and writing forwarded packets to output.
     *
     * @param inputPath  Path to input .pcap file
     * @param outputPath Path to output .pcap file (or null if no output file requested)
     * @return {@code true} if completed successfully
     * @throws IOException On file I/O errors
     */
    public boolean processFile(String inputPath, String outputPath) throws IOException {
        File inputFile = new File(inputPath);
        if (!inputFile.exists()) {
            logger.warn("Input PCAP file does not exist: {}", inputPath);
            System.err.println("Error: Input PCAP file does not exist: " + inputPath);
            return false;
        }

        logger.info(
            "Starting sequential DPI processing: input={}, output={}, packetLimit={}",
            inputPath,
            outputPath != null && !outputPath.trim().isEmpty() ? outputPath : "none",
            packetLimit
        );

        try (PcapReader reader = new DefaultPcapReader()) {
            reader.open(inputFile);

            PcapWriter writer = null;
            if (outputPath != null && !outputPath.trim().isEmpty()) {
                writer = new PcapWriter(new File(outputPath), null);
                if (reader.getGlobalHeader() != null) {
                    writer.writeGlobalHeader(reader.getGlobalHeader());
                }
            }

            try {
                process(reader, writer);
            } finally {
                if (writer != null) {
                    writer.close();
                }
                logger.debug("Sequential PCAP reader/writer resources closed for {}", inputPath);
            }
        }

        logger.info(
            "Completed sequential DPI processing: totalPackets={}, forwarded={}, dropped={}, activeFlows={}",
            statistics.getTotalPackets(),
            statistics.getForwardedPackets(),
            statistics.getDroppedPackets(),
            statistics.getActiveConnections()
        );

        return true;
    }

    /**
     * Core processing loop consuming packets from a {@link PcapReader}.
     */
    public void process(PcapReader reader, PcapWriter writer) throws IOException {
        RawPacket raw;
        int packetIndex = 0;
        long corruptCount = 0;
        long nonFlowCount = 0;

        long corruptL2HeaderPackets = 0;
        long unsupportedEtherTypePackets = 0;
        long invalidIpv4HeaderPackets = 0;
        long unsupportedL4ProtocolPackets = 0;
        long truncatedL4HeaderPackets = 0;
        long[] ruleDrops = new long[packetanalyzer.rules.BlockReason.Type.values().length];

        while ((raw = reader.readNextPacket()) != null) {
            packetIndex++;

            Optional<ParsedPacket> optParsed = PacketParser.parse(raw);
            if (optParsed.isEmpty()) {
                statistics.recordPacket(raw.getLength(), false, false);
                corruptCount++;
                if (trackDiagnostics) {
                    corruptL2HeaderPackets++;
                }
                if (packetLimit > 0 && packetIndex >= packetLimit) {
                    if (verbose) {
                        System.out.println("\n(Stopped after reaching packet limit of " + packetLimit + ")");
                    }
                    break;
                }
                continue;
            }

            ParsedPacket parsed = optParsed.get();
            boolean isTcp = parsed.hasTcp();
            boolean isUdp = parsed.hasUdp();
            statistics.recordPacket(raw.getLength(), isTcp, isUdp);

            // DPI flow inspection requires IP and Transport headers
            if (!parsed.hasIp() || (!isTcp && !isUdp)) {
                // Forward non-IP or non-TCP/UDP packets (e.g. ARP, ICMP)
                statistics.recordForwarded(raw.getLength());
                nonFlowCount++;
                if (trackDiagnostics) {
                    packetanalyzer.model.PacketDiagnosticCategory cat = packetanalyzer.model.PacketDiagnosticCategory.categorize(raw, parsed);
                    switch (cat) {
                        case UNSUPPORTED_ETHERTYPE -> unsupportedEtherTypePackets++;
                        case INVALID_IPV4 -> invalidIpv4HeaderPackets++;
                        case UNSUPPORTED_L4 -> unsupportedL4ProtocolPackets++;
                        case TRUNCATED_L4 -> truncatedL4HeaderPackets++;
                        default -> {}
                    }
                }
                if (writer != null) {
                    writer.writePacket(raw);
                }
                if (packetLimit > 0 && packetIndex >= packetLimit) {
                    break;
                }
                continue;
            }

            FiveTuple tuple = parsed.getFiveTuple().orElse(null);
            if (tuple == null) {
                continue;
            }

            // 1. Connection / Flow Tracking
            Connection conn = connectionTracker.getOrCreateConnection(tuple);
            connectionTracker.updateConnection(conn, raw.getLength(), true);

            // Update TCP state flags if applicable
            if (isTcp && parsed.getTcpHeader().isPresent()) {
                updateTcpState(conn, parsed.getTcpHeader().get());
            }

            // 2. Deep Packet Inspection & Payload Extraction (skip blocked or closed connections)
            // If flow is not classified yet (or classified only as generic HTTPS/HTTP without SNI)
            if (parsed.getPayloadLength() > 0 &&
                conn.getState() != ConnectionState.BLOCKED &&
                conn.getState() != ConnectionState.CLOSED &&
                (conn.getAppType() == AppType.UNKNOWN || conn.getAppType() == AppType.HTTPS || conn.getAppType() == AppType.HTTP) &&
                conn.getSni().isEmpty()) {
                inspectPayload(parsed, conn);
            }

            // Fallback port-based classification if payload didn't yield specific app
            if (conn.getAppType() == AppType.UNKNOWN &&
                conn.getState() != ConnectionState.BLOCKED &&
                conn.getState() != ConnectionState.CLOSED) {
                if (parsed.getDestPort() == 443 || parsed.getSrcPort() == 443) {
                    conn.setAppType(AppType.HTTPS);
                } else if (parsed.getDestPort() == 80 || parsed.getSrcPort() == 80) {
                    conn.setAppType(AppType.HTTP);
                } else if (parsed.getDestPort() == 53 || parsed.getSrcPort() == 53) {
                    conn.setAppType(AppType.DNS);
                }
            }

            // 3. Rule Evaluation & Decision
            PacketAction action = PacketAction.FORWARD;
            BlockReason reason = null;

            if (conn.getState() == ConnectionState.BLOCKED) {
                action = PacketAction.DROP;
                reason = conn.getBlockReason();
            } else {
                Optional<BlockReason> blockReason = ruleManager.shouldBlock(
                    parsed.getSrcIp(),
                    parsed.getDestPort(),
                    conn.getAppType(),
                    conn.getSni()
                );

                if (blockReason.isPresent()) {
                    reason = blockReason.get();
                    conn.block(reason);
                    action = PacketAction.DROP;
                    if (verbose) {
                        System.out.println(String.format(
                            "[BLOCKED] Packet #%d: %s -> %s (%s) Reason: %s",
                            packetIndex, parsed.getSrcIp(), parsed.getDestIp(),
                            conn.getAppType().getDisplayName(), reason
                        ));
                    }
                }
            }

            // 4. Packet Disposition & Accounting
            if (action == PacketAction.DROP) {
                statistics.recordDropped(raw.getLength());
                if (reason != null && reason.type() != null) {
                    ruleDrops[reason.type().ordinal()]++;
                }
            } else {
                statistics.recordForwarded(raw.getLength());
                if (writer != null) {
                    writer.writePacket(raw);
                }
            }

            if (packetLimit > 0 && packetIndex >= packetLimit) {
                if (verbose) {
                    System.out.println("\n(Stopped after reaching packet limit of " + packetLimit + ")");
                }
                break;
            }
        }

        statistics.setActiveConnections(connectionTracker.getActiveCount());

        if (trackDiagnostics) {
            long routedCount = packetIndex - corruptCount - nonFlowCount;
            long processedCount = routedCount;
            boolean isConservationSatisfied = (packetIndex == corruptCount + nonFlowCount + routedCount)
                && (processedCount == (statistics.getForwardedPackets() - nonFlowCount) + statistics.getDroppedPackets());

            java.util.Map<packetanalyzer.rules.BlockReason.Type, Long> ruleDropMap = new java.util.EnumMap<>(packetanalyzer.rules.BlockReason.Type.class);
            for (packetanalyzer.rules.BlockReason.Type t : packetanalyzer.rules.BlockReason.Type.values()) {
                ruleDropMap.put(t, ruleDrops[t.ordinal()]);
            }

            ConnectionTracker.TrackerStats st = connectionTracker.getStats();
            int activeCount = connectionTracker.getActiveCount();
            int activeTcp = connectionTracker.getActiveTcpCount();
            int activeUdp = connectionTracker.getActiveUdpCount();
            int activeClassified = connectionTracker.getActiveClassifiedCount();
            int activeUnclassified = connectionTracker.getActiveUnclassifiedCount();
            double classRatio = activeCount > 0 ? ((double) activeClassified / activeCount) : 0.0;

            java.util.Map<String, Integer> appDistribution = new java.util.LinkedHashMap<>();
            for (packetanalyzer.model.ConnectionSnapshot snap : connectionTracker.getAllSnapshots()) {
                String app = snap.appType().getDisplayName();
                appDistribution.put(app, appDistribution.getOrDefault(app, 0) + 1);
            }

            diagnosticsReport = new packetanalyzer.concurrent.EngineDiagnosticsReport(
                isConservationSatisfied,
                packetIndex,
                corruptCount,
                nonFlowCount,
                routedCount,
                processedCount,
                statistics.getForwardedPackets(),
                statistics.getDroppedPackets(),
                corruptL2HeaderPackets,
                unsupportedEtherTypePackets,
                invalidIpv4HeaderPackets,
                unsupportedL4ProtocolPackets,
                truncatedL4HeaderPackets,
                java.util.Collections.emptyList(),
                java.util.Collections.emptyList(),
                java.util.OptionalDouble.empty(),
                java.util.Collections.emptyList(),
                java.util.Collections.emptyList(),
                java.util.Collections.emptyList(),
                java.util.Collections.emptyList(),
                java.util.Optional.empty(),
                java.util.Optional.empty(),
                activeCount,
                activeTcp,
                activeUdp,
                activeClassified,
                activeUnclassified,
                classRatio,
                st.totalSeen(),
                st.admittedTcpFlows(),
                st.admittedUdpFlows(),
                st.evictedCount(),
                st.stalePurgedCount(),
                appDistribution,
                ruleDropMap
            );
        }
    }

    /**
     * Inspects packet payload for TLS Client Hello SNI, HTTP Host, or DNS queries.
     */
    private void inspectPayload(ParsedPacket packet, Connection conn) {
        DpiProcessor.inspectPayload(packet, conn, connectionTracker);
    }

    /**
     * Updates TCP connection lifecycle state from header flags.
     */
    private void updateTcpState(Connection conn, TcpHeader tcp) {
        DpiProcessor.updateTcpState(conn, tcp);
    }
}
