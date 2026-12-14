package packetanalyzer;

import org.junit.jupiter.api.Test;
import packetanalyzer.concurrent.ConcurrentDpiEngine;
import packetanalyzer.concurrent.EngineConfig;
import packetanalyzer.concurrent.EngineResult;
import packetanalyzer.concurrent.WorkerContext;
import packetanalyzer.concurrent.WorkerResult;
import packetanalyzer.dpi.ApplicationClassifier;
import packetanalyzer.dpi.ConnectionTracker;
import packetanalyzer.dpi.DpiEngine;
import packetanalyzer.dpi.DpiProcessor;
import packetanalyzer.model.AppType;
import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionState;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.PacketAction;
import packetanalyzer.model.PacketJob;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.model.PcapPacketHeader;
import packetanalyzer.model.RawPacket;
import packetanalyzer.parser.PacketParser;
import packetanalyzer.pcap.PcapReader;
import packetanalyzer.rules.BlockReason;
import packetanalyzer.rules.RuleManager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DpiProcessorTest {

    @Test
    void testHttpClassificationFallbackDoesNotMisclassifyAsHttps() {
        // Unrecognized host over HTTP defaults to HTTP
        assertThat(ApplicationClassifier.classifyFromDomain("custom-intranet.local", AppType.HTTP))
            .isEqualTo(AppType.HTTP);
        // Recognized vendor host over HTTP retains vendor classification
        assertThat(ApplicationClassifier.classifyFromDomain("www.youtube.com", AppType.HTTP))
            .isEqualTo(AppType.YOUTUBE);
        // Unrecognized host over TLS defaults to HTTPS
        assertThat(ApplicationClassifier.classifyFromDomain("custom-intranet.local", AppType.HTTPS))
            .isEqualTo(AppType.HTTPS);
        // Backward-compatible 1-arg default remains HTTPS
        assertThat(ApplicationClassifier.classifyFromDomain("custom-intranet.local"))
            .isEqualTo(AppType.HTTPS);
    }

    @Test
    void testHttpPayloadFlowClassifiedAsHttpAndMatchedByHttpRule() throws IOException {
        byte[] httpPayload = ("GET /hello HTTP/1.1\r\nHost: unrecognized-site.example\r\n\r\n")
            .getBytes(StandardCharsets.US_ASCII);
        RawPacket raw = createTcpRawPacket("10.0.0.1", "93.184.216.34", 51000, 80, 0x18, httpPayload);

        // 1. Without rules: unrecognized HTTP host classifies as HTTP (not HTTPS)
        RuleManager permissive = new RuleManager();
        WorkerContext ctx1 = new WorkerContext(0, 100, permissive);
        WorkerResult res1 = DpiProcessor.processPacket(toJob(0, raw), ctx1);

        assertThat(res1.isForwarded()).isTrue();
        Connection conn = ctx1.getConnectionTracker().getConnection(res1.job().parsedPacket().getFiveTuple().orElseThrow());
        assertThat(conn).isNotNull();
        assertThat(conn.getAppType()).isEqualTo(AppType.HTTP);
        assertThat(conn.getSni()).isEqualTo("unrecognized-site.example");
        assertThat(conn.getState()).isEqualTo(ConnectionState.CLASSIFIED);

        // 2. With --block-app HTTPS: cleartext HTTP flow must NOT be blocked
        RuleManager blockHttps = new RuleManager();
        blockHttps.blockApp(AppType.HTTPS);
        WorkerContext ctx2 = new WorkerContext(0, 100, blockHttps);
        WorkerResult res2 = DpiProcessor.processPacket(toJob(0, raw), ctx2);
        assertThat(res2.isForwarded()).isTrue();

        // 3. With --block-app HTTP: cleartext HTTP flow MUST be blocked
        RuleManager blockHttp = new RuleManager();
        blockHttp.blockApp(AppType.HTTP);
        WorkerContext ctx3 = new WorkerContext(0, 100, blockHttp);
        WorkerResult res3 = DpiProcessor.processPacket(toJob(0, raw), ctx3);
        assertThat(res3.isDropped()).isTrue();
        assertThat(res3.getBlockReason()).contains(new BlockReason(BlockReason.Type.APP, "HTTP"));
    }

    @Test
    void testTcpLifecycleTransitionsPreserveFlagsAndClosedDoesNotReclassify() throws IOException {
        RuleManager rules = new RuleManager();
        WorkerContext ctx = new WorkerContext(0, 100, rules);

        // 1. SYN (NEW)
        RawPacket syn = createTcpRawPacket("10.0.0.1", "10.0.0.2", 40000, 80, 0x02, new byte[0]);
        DpiProcessor.processPacket(toJob(0, syn), ctx);
        FiveTuple tuple = PacketParser.parse(syn).orElseThrow().getFiveTuple().orElseThrow();
        Connection conn = ctx.getConnectionTracker().getConnection(tuple);
        assertThat(conn.getState()).isEqualTo(ConnectionState.NEW);
        assertThat(conn.isSynSeen()).isTrue();

        // 2. SYN-ACK (NEW)
        RawPacket synAck = createTcpRawPacket("10.0.0.2", "10.0.0.1", 80, 40000, 0x12, new byte[0]);
        DpiProcessor.processPacket(toJob(1, synAck), ctx);
        assertThat(conn.getState()).isEqualTo(ConnectionState.NEW);
        assertThat(conn.isSynAckSeen()).isTrue();

        // 3. ACK (ESTABLISHED)
        RawPacket ack = createTcpRawPacket("10.0.0.1", "10.0.0.2", 40000, 80, 0x10, new byte[0]);
        DpiProcessor.processPacket(toJob(2, ack), ctx);
        assertThat(conn.getState()).isEqualTo(ConnectionState.ESTABLISHED);

        // 4. HTTP GET payload (CLASSIFIED while preserving synSeen & synAckSeen)
        byte[] httpGet = "GET / HTTP/1.1\r\nHost: github.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        RawPacket pshAck = createTcpRawPacket("10.0.0.1", "10.0.0.2", 40000, 80, 0x18, httpGet);
        DpiProcessor.processPacket(toJob(3, pshAck), ctx);
        assertThat(conn.getState()).isEqualTo(ConnectionState.CLASSIFIED);
        assertThat(conn.getAppType()).isEqualTo(AppType.GITHUB);
        assertThat(conn.isSynSeen()).isTrue();
        assertThat(conn.isSynAckSeen()).isTrue();

        // 5. FIN+ACK closes connection
        RawPacket finAck = createTcpRawPacket("10.0.0.1", "10.0.0.2", 40000, 80, 0x11, new byte[0]);
        DpiProcessor.processPacket(toJob(4, finAck), ctx);
        assertThat(conn.getState()).isEqualTo(ConnectionState.CLOSED);
        assertThat(conn.isFinSeen()).isTrue();

        // 6. Calling classify directly or receiving payload after CLOSED cannot flip CLOSED back to CLASSIFIED
        conn.classify(AppType.GOOGLE, "google.com");
        assertThat(conn.getState()).isEqualTo(ConnectionState.CLOSED);
        assertThat(conn.getAppType()).isEqualTo(AppType.GITHUB);

        // 7. Closed classified connection decrements activeClassifiedFlows cleanly when purged
        int purged = ctx.getConnectionTracker().cleanupStale(Duration.ofMinutes(5));
        assertThat(purged).isEqualTo(1);
        assertThat(ctx.getConnectionTracker().getActiveClassifiedCount()).isEqualTo(0);
    }

    @Test
    void testClosedConnectionWithSubsequentPayloadDoesNotBecomeClassified() throws IOException {
        RuleManager rules = new RuleManager();
        WorkerContext ctx = new WorkerContext(0, 100, rules);

        // RST immediately closes connection
        RawPacket rst = createTcpRawPacket("10.0.0.1", "10.0.0.2", 41000, 8080, 0x04, new byte[0]);
        DpiProcessor.processPacket(toJob(0, rst), ctx);
        FiveTuple tuple = PacketParser.parse(rst).orElseThrow().getFiveTuple().orElseThrow();
        Connection conn = ctx.getConnectionTracker().getConnection(tuple);
        assertThat(conn.getState()).isEqualTo(ConnectionState.CLOSED);

        // Stray HTTP packet on same closed 5-tuple must NOT change state to CLASSIFIED
        byte[] httpGet = "GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        RawPacket postCloseData = createTcpRawPacket("10.0.0.1", "10.0.0.2", 41000, 8080, 0x18, httpGet);
        DpiProcessor.processPacket(toJob(1, postCloseData), ctx);

        assertThat(conn.getState()).isEqualTo(ConnectionState.CLOSED);
        assertThat(conn.isClassified()).isFalse();
    }

    @Test
    void testFinAndRstDoNotOverwriteBlockedStateInConcurrentAndSequentialEngines() throws Exception {
        byte[] httpGet = "GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        RawPacket p1Data = createTcpRawPacket("10.0.0.5", "10.0.0.6", 55000, 80, 0x18, httpGet);
        RawPacket p2FinAck = createTcpRawPacket("10.0.0.5", "10.0.0.6", 55000, 80, 0x11, new byte[0]);
        RawPacket p3Rst = createTcpRawPacket("10.0.0.6", "10.0.0.5", 80, 55000, 0x04, new byte[0]);
        RawPacket p4Ack = createTcpRawPacket("10.0.0.5", "10.0.0.6", 55000, 80, 0x10, new byte[0]);

        // 1. Concurrent / DpiProcessor path
        RuleManager rules = new RuleManager();
        rules.blockApp(AppType.YOUTUBE);
        WorkerContext ctx = new WorkerContext(0, 100, rules);

        WorkerResult r1 = DpiProcessor.processPacket(toJob(0, p1Data), ctx);
        WorkerResult r2 = DpiProcessor.processPacket(toJob(1, p2FinAck), ctx);
        WorkerResult r3 = DpiProcessor.processPacket(toJob(2, p3Rst), ctx);
        WorkerResult r4 = DpiProcessor.processPacket(toJob(3, p4Ack), ctx);

        Connection conn = ctx.getConnectionTracker().getConnection(r1.job().parsedPacket().getFiveTuple().orElseThrow());
        assertThat(conn.getState()).isEqualTo(ConnectionState.BLOCKED);
        assertThat(conn.isFinSeen()).isTrue();
        assertThat(r1.isDropped()).isTrue();
        assertThat(r2.isDropped()).isTrue();
        assertThat(r3.isDropped()).isTrue();
        assertThat(r4.isDropped()).isTrue();
        assertThat(r3.getBlockReason()).contains(new BlockReason(BlockReason.Type.APP, "YouTube"));

        // 2. Sequential DpiEngine path parity
        RuleManager seqRules = new RuleManager();
        seqRules.blockApp(AppType.YOUTUBE);
        DpiEngine seqEngine = new DpiEngine(seqRules);
        List<RawPacket> stream = List.of(p1Data, p2FinAck, p3Rst, p4Ack);
        seqEngine.process(new ListPcapReader(stream), null);

        assertThat(seqEngine.getStatistics().getTotalPackets()).isEqualTo(4);
        assertThat(seqEngine.getStatistics().getDroppedPackets()).isEqualTo(4);
        assertThat(seqEngine.getStatistics().getForwardedPackets()).isEqualTo(0);
        assertThat(seqEngine.getStatistics().getForwardedBytes()).isEqualTo(0);
        assertThat(seqEngine.getStatistics().getDroppedBytes()).isEqualTo(
            p1Data.getLength() + p2FinAck.getLength() + p3Rst.getLength() + p4Ack.getLength()
        );
    }

    @Test
    void testSequentialAndConcurrentPacketLimitParityWithCorruptPackets() throws Exception {
        RawPacket valid1 = createTcpRawPacket("10.0.0.1", "10.0.0.2", 44000, 443, 0x02, new byte[0]);
        byte[] corruptBytes = new byte[]{0x01, 0x02, 0x03};
        RawPacket corrupt2 = new RawPacket(new PcapPacketHeader(1700000001L, 0L, corruptBytes.length, corruptBytes.length), corruptBytes);
        RawPacket valid3 = createTcpRawPacket("10.0.0.1", "10.0.0.2", 44001, 80, 0x02, new byte[0]);

        List<RawPacket> packets = List.of(valid1, corrupt2, valid3);

        // Sequential with packetLimit = 2 (should stop immediately after packet #2 even though it is corrupt)
        DpiEngine seqEngine = new DpiEngine();
        seqEngine.setPacketLimit(2);
        seqEngine.process(new ListPcapReader(packets), null);

        // Concurrent with packetLimit = 2
        EngineConfig concConfig = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withPacketLimit(2);
        EngineResult concResult;
        try (ConcurrentDpiEngine concEngine = new ConcurrentDpiEngine(concConfig)) {
            concResult = concEngine.process(new ListPcapReader(packets), null, null);
        }

        assertThat(seqEngine.getStatistics().getTotalPackets()).isEqualTo(2);
        assertThat(seqEngine.getStatistics().getForwardedPackets()).isEqualTo(1);
        assertThat(seqEngine.getStatistics().getDroppedPackets()).isEqualTo(0);

        assertThat(concResult.isFullyReconciled()).isTrue();
        assertThat(concResult.totalInputPackets()).isEqualTo(2);
        assertThat(concResult.routedPackets()).isEqualTo(1);
        assertThat(concResult.corruptPackets()).isEqualTo(1);
        assertThat(concResult.statistics().getTotalPackets()).isEqualTo(seqEngine.getStatistics().getTotalPackets());
        assertThat(concResult.statistics().getForwardedPackets()).isEqualTo(seqEngine.getStatistics().getForwardedPackets());
        assertThat(concResult.statistics().getForwardedBytes()).isEqualTo(seqEngine.getStatistics().getForwardedBytes());
        assertThat(concResult.statistics().getDroppedPackets()).isEqualTo(seqEngine.getStatistics().getDroppedPackets());
    }

    private static PacketJob toJob(long seq, RawPacket raw) {
        ParsedPacket parsed = PacketParser.parse(raw).orElseThrow();
        CanonicalFlowKey key = parsed.getFiveTuple().map(FiveTuple::toCanonical).orElse(null);
        return new PacketJob(seq, raw, parsed, key);
    }

    private static RawPacket createTcpRawPacket(String srcIp, String dstIp, int srcPort, int dstPort, int flags, byte[] payload)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[]{0, 0, 0, 0, 0, 1});
        out.write(new byte[]{0, 0, 0, 0, 0, 2});
        out.write(0x08);
        out.write(0x00);

        int totalLen = 20 + 20 + payload.length;
        out.write(0x45);
        out.write(0x00);
        out.write((totalLen >> 8) & 0xFF);
        out.write(totalLen & 0xFF);
        out.write(0x12);
        out.write(0x34);
        out.write(0x40);
        out.write(0x00);
        out.write(64);
        out.write(6);
        out.write(0);
        out.write(0);
        for (String p : srcIp.split("\\.")) out.write(Integer.parseInt(p));
        for (String p : dstIp.split("\\.")) out.write(Integer.parseInt(p));

        out.write((srcPort >> 8) & 0xFF);
        out.write(srcPort & 0xFF);
        out.write((dstPort >> 8) & 0xFF);
        out.write(dstPort & 0xFF);
        out.write(ByteBuffer.allocate(4).putInt(1000).array());
        out.write(ByteBuffer.allocate(4).putInt(2000).array());
        out.write(0x50);
        out.write(flags);
        out.write(0xFF);
        out.write(0xFF);
        out.write(0);
        out.write(0);
        out.write(0);
        out.write(0);
        out.write(payload);

        byte[] frame = out.toByteArray();
        return new RawPacket(new PcapPacketHeader(1700000000L, 0L, frame.length, frame.length), frame);
    }

    private static class ListPcapReader implements PcapReader {
        private final List<RawPacket> packets;
        private int idx = 0;

        ListPcapReader(List<RawPacket> packets) {
            this.packets = packets;
        }

        @Override public void open(File file) {}
        @Override public RawPacket readNextPacket() {
            return idx < packets.size() ? packets.get(idx++) : null;
        }
        @Override public PcapGlobalHeader getGlobalHeader() { return null; }
        @Override public boolean isOpen() { return true; }
        @Override public void close() {}
    }
}
