package packetanalyzer.dpi;

import packetanalyzer.concurrent.WorkerContext;
import packetanalyzer.concurrent.WorkerResult;
import packetanalyzer.model.AppType;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionState;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.PacketAction;
import packetanalyzer.model.PacketJob;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.TcpHeader;
import packetanalyzer.rules.BlockReason;

import java.util.Objects;
import java.util.Optional;

/**
 * Reusable core Deep Packet Inspection and flow processing logic.
 *
 * <p>Encapsulates state transitions, L7 payload inspection, and rule evaluation
 * so that both the single-threaded {@link DpiEngine} and concurrent {@link packetanalyzer.concurrent.Worker}
 * share the exact same inspection semantics with zero logic duplication.</p>
 */
public final class DpiProcessor {

    private DpiProcessor() {
        // Utility class
    }

    /**
     * Processes a single {@link PacketJob} within a worker's thread-confined {@link WorkerContext}.
     *
     * @param job     Packet work item
     * @param context Worker's isolated context
     * @return Deterministic {@link WorkerResult} preserving the sequence number
     */
    public static WorkerResult processPacket(PacketJob job, WorkerContext context) {
        Objects.requireNonNull(job, "job cannot be null");
        Objects.requireNonNull(context, "context cannot be null");

        ParsedPacket parsed = job.parsedPacket();
        long seq = job.sequenceNumber();
        int rawLen = job.rawPacket().getLength();
        boolean isTcp = parsed.hasTcp();
        boolean isUdp = parsed.hasUdp();

        // 1. Record raw packet metrics in worker-local statistics
        context.getStatistics().recordPacket(rawLen, isTcp, isUdp);

        // If packet has no 5-tuple (non-flow), default to FORWARD
        Optional<FiveTuple> optTuple = parsed.getFiveTuple();
        if (optTuple.isEmpty()) {
            context.getStatistics().recordForwarded(rawLen);
            return new WorkerResult(seq, job, PacketAction.FORWARD, null);
        }

        FiveTuple tuple = optTuple.get();

        // 2. Connection Tracking
        Connection conn = context.getConnectionTracker().getOrCreateConnection(tuple);
        context.getConnectionTracker().updateConnection(conn, rawLen, true);

        // 3. TCP State Machine
        if (isTcp && parsed.getTcpHeader().isPresent()) {
            updateTcpState(conn, parsed.getTcpHeader().get());
        }

        // 4. L7 Payload Inspection (skip blocked or closed connections)
        if (parsed.getPayloadLength() > 0 &&
            conn.getState() != ConnectionState.BLOCKED &&
            conn.getState() != ConnectionState.CLOSED &&
            (conn.getAppType() == AppType.UNKNOWN || conn.getAppType() == AppType.HTTPS || conn.getAppType() == AppType.HTTP) &&
            conn.getSni().isEmpty()) {
            inspectPayload(parsed, conn, context.getConnectionTracker());
        }

        // 5. Fallback port classification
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

        // 6. Security Rule Evaluation
        PacketAction action = PacketAction.FORWARD;
        BlockReason reason = null;

        if (conn.getState() == ConnectionState.BLOCKED) {
            action = PacketAction.DROP;
            reason = conn.getBlockReason();
        } else {
            Optional<BlockReason> blockReason = context.getRuleManager().shouldBlock(
                parsed.getSrcIp(),
                parsed.getDestPort(),
                conn.getAppType(),
                conn.getSni()
            );

            if (blockReason.isPresent()) {
                reason = blockReason.get();
                conn.block(reason);
                action = PacketAction.DROP;
            }
        }

        // 7. Statistics Disposition
        if (action == PacketAction.DROP) {
            context.getStatistics().recordDropped(rawLen);
            if (reason != null && reason.type() != null) {
                context.recordRuleDrop(reason.type());
            }
        } else {
            context.getStatistics().recordForwarded(rawLen);
        }

        return new WorkerResult(seq, job, action, reason);
    }

    /**
     * Inspects packet payload for TLS Client Hello SNI, HTTP Host, or DNS queries.
     */
    public static void inspectPayload(ParsedPacket packet, Connection conn, ConnectionTracker connectionTracker) {
        byte[] rawData = packet.getRawData();
        int offset = packet.getPayloadOffset();
        int length = packet.getPayloadLength();

        if (rawData == null || length <= 0 || offset >= rawData.length) {
            return;
        }

        // 1. Try TLS SNI extraction (Port 443 or matching TLS Client Hello record)
        if (packet.getDestPort() == 443 || SniExtractor.isTlsClientHello(rawData, offset, length)) {
            Optional<String> sniOpt = SniExtractor.extract(rawData, offset, length);
            if (sniOpt.isPresent()) {
                String sni = sniOpt.get();
                AppType app = ApplicationClassifier.classifyFromDomain(sni, AppType.HTTPS);
                connectionTracker.classifyConnection(conn, app, sni);
                return;
            }
        }

        // 2. Try HTTP Host header extraction (Port 80 or matching HTTP request)
        if (packet.getDestPort() == 80 || HttpHostExtractor.isHttpRequest(rawData, offset, length)) {
            Optional<String> hostOpt = HttpHostExtractor.extract(rawData, offset, length);
            if (hostOpt.isPresent()) {
                String host = hostOpt.get();
                AppType app = ApplicationClassifier.classifyFromDomain(host, AppType.HTTP);
                connectionTracker.classifyConnection(conn, app, host);
                return;
            }
        }

        // 3. Try DNS Query domain extraction (Port 53)
        if (packet.getDestPort() == 53 || packet.getSrcPort() == 53) {
            Optional<String> dnsOpt = DnsExtractor.extractQuery(rawData, offset, length);
            if (dnsOpt.isPresent()) {
                connectionTracker.classifyConnection(conn, AppType.DNS, dnsOpt.get());
            }
        }
    }

    /**
     * Updates TCP connection lifecycle state from header flags.
     * Preserves {@link ConnectionState#BLOCKED} so FIN/RST packets cannot bypass policy enforcement.
     */
    public static void updateTcpState(Connection conn, TcpHeader tcp) {
        if (tcp.isSyn()) {
            if (tcp.isAck()) {
                conn.setSynAckSeen(true);
            } else {
                conn.setSynSeen(true);
            }
        }

        if (tcp.isFin()) {
            conn.setFinSeen(true);
        }

        if (conn.getState() == ConnectionState.BLOCKED) {
            return;
        }

        if (conn.isSynSeen() && conn.isSynAckSeen() && tcp.isAck() && !tcp.isSyn()) {
            if (conn.getState() == ConnectionState.NEW) {
                conn.setState(ConnectionState.ESTABLISHED);
            }
        }

        if (tcp.isRst() || (conn.isFinSeen() && tcp.isAck())) {
            conn.setState(ConnectionState.CLOSED);
        }
    }
}
