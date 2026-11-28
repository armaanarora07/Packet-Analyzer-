package packetanalyzer.concurrent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import packetanalyzer.model.AppType;
import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.PacketAction;
import packetanalyzer.model.PacketJob;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.PcapPacketHeader;
import packetanalyzer.model.RawPacket;
import packetanalyzer.parser.PacketParser;
import packetanalyzer.rules.RuleManager;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WorkerTest {

    private PacketJob createSyntheticTcpJob(long seq, String srcIp, String dstIp, int srcPort, int dstPort, byte[] payload) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        // 1. Ethernet (14 bytes)
        out.write(new byte[]{0, 0, 0, 0, 0, 1});
        out.write(new byte[]{0, 0, 0, 0, 0, 2});
        out.write(0x08);
        out.write(0x00);

        // 2. IPv4 (20 bytes)
        int totalLen = 20 + 20 + payload.length;
        out.write(0x45);
        out.write(0);
        out.write((totalLen >> 8) & 0xFF);
        out.write(totalLen & 0xFF);
        out.write(0);
        out.write(1);
        out.write(0);
        out.write(0);
        out.write(64);
        out.write(6); // TCP
        out.write(0);
        out.write(0);
        for (String part : srcIp.split("\\.")) {
            out.write(Integer.parseInt(part));
        }
        for (String part : dstIp.split("\\.")) {
            out.write(Integer.parseInt(part));
        }

        // 3. TCP (20 bytes)
        out.write((srcPort >> 8) & 0xFF);
        out.write(srcPort & 0xFF);
        out.write((dstPort >> 8) & 0xFF);
        out.write(dstPort & 0xFF);
        out.write(ByteBuffer.allocate(4).putInt(1001).array()); // Seq
        out.write(ByteBuffer.allocate(4).putInt(0).array());    // Ack
        out.write((5 << 4));                                   // Data offset = 20 bytes
        out.write(0x02);                                       // SYN
        out.write(0xFF);
        out.write(0xFF);
        out.write(0);
        out.write(0);
        out.write(0);
        out.write(0);

        // 4. Payload
        out.write(payload);

        byte[] frame = out.toByteArray();
        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 0L, frame.length, frame.length);
        RawPacket raw = new RawPacket(header, frame);
        ParsedPacket parsed = PacketParser.parse(raw).orElseThrow();
        CanonicalFlowKey flowKey = parsed.getFiveTuple().orElseThrow().toCanonical();

        return new PacketJob(seq, raw, parsed, flowKey);
    }

    private byte[] createTlsClientHelloPayload(String sni) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] sniBytes = sni.getBytes();

        // TLS Record Header (5 bytes)
        out.write(0x16); // Handshake
        out.write(0x03); // TLS 1.2
        out.write(0x03);

        // Handshake length placeholder
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        handshake.write(0x01); // Client Hello
        // 3 bytes handshake len placeholder
        ByteArrayOutputStream helloBody = new ByteArrayOutputStream();
        helloBody.write(0x03); // Version 1.2
        helloBody.write(0x03);
        helloBody.write(new byte[32]); // Random
        helloBody.write(0x00); // Session ID len 0
        helloBody.write(0x00); // Cipher suites len 2
        helloBody.write(0x02);
        helloBody.write(0x13); // TLS_AES_128_GCM_SHA256
        helloBody.write(0x01);
        helloBody.write(0x01); // Compression len 1
        helloBody.write(0x00);

        // Extensions
        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        // SNI extension (type 0x0000)
        extensions.write(0x00);
        extensions.write(0x00);
        int sniExtLen = 2 + 1 + 2 + sniBytes.length;
        extensions.write((sniExtLen >> 8) & 0xFF);
        extensions.write(sniExtLen & 0xFF);
        int sniListLen = 1 + 2 + sniBytes.length;
        extensions.write((sniListLen >> 8) & 0xFF);
        extensions.write(sniListLen & 0xFF);
        extensions.write(0x00); // Hostname type
        extensions.write((sniBytes.length >> 8) & 0xFF);
        extensions.write(sniBytes.length & 0xFF);
        extensions.write(sniBytes);

        byte[] extBytes = extensions.toByteArray();
        helloBody.write((extBytes.length >> 8) & 0xFF);
        helloBody.write(extBytes.length & 0xFF);
        helloBody.write(extBytes);

        byte[] bodyBytes = helloBody.toByteArray();
        handshake.write((bodyBytes.length >> 16) & 0xFF);
        handshake.write((bodyBytes.length >> 8) & 0xFF);
        handshake.write(bodyBytes.length & 0xFF);
        handshake.write(bodyBytes);

        byte[] handshakeBytes = handshake.toByteArray();
        out.write((handshakeBytes.length >> 8) & 0xFF);
        out.write(handshakeBytes.length & 0xFF);
        out.write(handshakeBytes);

        return out.toByteArray();
    }

    @Test
    void testSequentialProcessingPreservesSequenceNumbers() throws IOException, InterruptedException {
        RuleManager ruleManager = new RuleManager();
        WorkerContext context = new WorkerContext(0, 1000, ruleManager);
        BoundedQueue<PacketJob> queue = new BoundedQueue<>(10);
        List<WorkerResult> results = new ArrayList<>();

        Worker worker = new Worker(context, queue, results::add);

        for (int i = 0; i < 5; i++) {
            PacketJob job = createSyntheticTcpJob(i, "192.168.1.100", "10.0.0.1", 5000 + i, 80, new byte[]{1, 2, 3});
            queue.put(job);
        }
        queue.close(); // Signal end of input

        worker.run(); // Process synchronously on current thread

        assertThat(worker.getProcessedCount()).isEqualTo(5);
        assertThat(worker.isCompleted()).isTrue();
        assertThat(results).hasSize(5);

        for (int i = 0; i < 5; i++) {
            assertThat(results.get(i).sequenceNumber()).isEqualTo(i);
            assertThat(results.get(i).isForwarded()).isTrue();
        }

        // Verify worker-local statistics were updated
        assertThat(context.getStatistics().getTotalPackets()).isEqualTo(5);
        assertThat(context.getStatistics().getForwardedPackets()).isEqualTo(5);
        assertThat(context.getConnectionTracker().getActiveCount()).isEqualTo(5);
    }

    @Test
    void testWorkerContextOwnershipIsolation() throws IOException {
        RuleManager rules = new RuleManager();
        WorkerContext context0 = new WorkerContext(0, 1000, rules);
        WorkerContext context1 = new WorkerContext(1, 1000, rules);

        Worker worker0 = new Worker(context0, new BoundedQueue<>(10));
        Worker worker1 = new Worker(context1, new BoundedQueue<>(10));

        PacketJob job = createSyntheticTcpJob(0, "192.168.1.1", "10.0.0.1", 12345, 80, new byte[]{1});

        worker0.processPacket(job);

        // Worker 0 must own this flow
        assertThat(context0.getConnectionTracker().getActiveCount()).isEqualTo(1);
        assertThat(context0.getStatistics().getTotalPackets()).isEqualTo(1);

        // Worker 1 must remain completely untouched
        assertThat(context1.getConnectionTracker().getActiveCount()).isEqualTo(0);
        assertThat(context1.getStatistics().getTotalPackets()).isEqualTo(0);
    }

    @Test
    @Timeout(5)
    void testQueueDrainingOnClosureInThread() throws IOException, InterruptedException {
        WorkerContext context = new WorkerContext(0, 1000, new RuleManager());
        BoundedQueue<PacketJob> queue = new BoundedQueue<>(10);
        List<WorkerResult> results = new ArrayList<>();

        Worker worker = new Worker(context, queue, results::add);

        // Enqueue 4 items, then close
        for (int i = 0; i < 4; i++) {
            queue.put(createSyntheticTcpJob(i, "192.168.1.50", "10.0.0.1", 10000, 80, new byte[]{1}));
        }
        queue.close();

        // Run worker on background thread
        Thread workerThread = new Thread(worker);
        workerThread.start();
        workerThread.join();

        assertThat(worker.isCompleted()).isTrue();
        assertThat(worker.getProcessedCount()).isEqualTo(4);
        assertThat(results).hasSize(4);
        assertThat(queue.isEmpty()).isTrue();
    }

    @Test
    void testDeepPacketInspectionInWorker() throws IOException {
        WorkerContext context = new WorkerContext(0, 1000, new RuleManager());
        Worker worker = new Worker(context, new BoundedQueue<>(10));

        byte[] tlsPayload = createTlsClientHelloPayload("www.youtube.com");
        PacketJob job = createSyntheticTcpJob(10, "192.168.1.100", "142.250.190.46", 54321, 443, tlsPayload);

        WorkerResult result = worker.processPacket(job);

        assertThat(result.isForwarded()).isTrue();
        assertThat(context.getConnectionTracker().getActiveCount()).isEqualTo(1);

        var conn = context.getConnectionTracker().getConnection(job.parsedPacket().getFiveTuple().orElseThrow());
        assertThat(conn).isNotNull();
        assertThat(conn.getAppType()).isEqualTo(AppType.YOUTUBE);
        assertThat(conn.getSni()).isEqualTo("www.youtube.com");
    }

    @Test
    void testRuleBlockingInWorker() throws IOException {
        RuleManager rules = new RuleManager();
        rules.blockIp("192.168.1.99");
        WorkerContext context = new WorkerContext(0, 1000, rules);
        Worker worker = new Worker(context, new BoundedQueue<>(10));

        PacketJob blockedJob = createSyntheticTcpJob(0, "192.168.1.99", "10.0.0.1", 1234, 80, new byte[]{1});
        WorkerResult result = worker.processPacket(blockedJob);

        assertThat(result.isDropped()).isTrue();
        assertThat(result.getBlockReason()).isPresent();
        assertThat(result.getBlockReason().get().type().name()).isEqualTo("IP");

        assertThat(context.getStatistics().getDroppedPackets()).isEqualTo(1);
        assertThat(context.getStatistics().getForwardedPackets()).isEqualTo(0);
    }

    @Test
    @Timeout(5)
    void testFailurePropagationRecordsFailedJob() throws IOException, InterruptedException {
        WorkerContext context = new WorkerContext(0, 1000, new RuleManager());
        BoundedQueue<PacketJob> queue = new BoundedQueue<>(10);

        // Result handler intentionally throws on packet sequence #2
        Worker worker = new Worker(context, queue, res -> {
            if (res.sequenceNumber() == 2) {
                throw new RuntimeException("Simulated processing fault on seq 2");
            }
        });

        for (int i = 0; i < 4; i++) {
            queue.put(createSyntheticTcpJob(i, "192.168.1.1", "10.0.0.1", 1000 + i, 80, new byte[]{1}));
        }

        Thread workerThread = new Thread(worker);
        workerThread.start();
        workerThread.join();

        assertThat(worker.hasFailed()).isTrue();
        assertThat(worker.getFailure()).isPresent();
        assertThat(worker.getFailure().get().getMessage()).contains("Simulated processing fault on seq 2");

        // Failing job and sequence number are explicitly observable
        assertThat(worker.getFailedSequenceNumber()).isEqualTo(2);
        assertThat(worker.getLastFailedJob()).isPresent();
        assertThat(worker.getLastFailedJob().get().sequenceNumber()).isEqualTo(2);

        // Remaining unconsumed packets in queue are observable and drainable
        assertThat(worker.getUnprocessedJobCount()).isEqualTo(1); // Packet #3 is still in queue
        List<PacketJob> remaining = worker.drainRemainingJobs();
        assertThat(remaining).hasSize(1);
        assertThat(remaining.get(0).sequenceNumber()).isEqualTo(3);
    }

    @Test
    @Timeout(5)
    void testInterruptionHandlingPreservesUnprocessedWork() throws IOException, InterruptedException {
        WorkerContext context = new WorkerContext(0, 1000, new RuleManager());
        BoundedQueue<PacketJob> queue = new BoundedQueue<>(10);

        Worker worker = new Worker(context, queue);

        CountDownLatch threadRunning = new CountDownLatch(1);
        Thread workerThread = new Thread(() -> {
            threadRunning.countDown();
            worker.run(); // Will block on empty queue
        });

        workerThread.start();
        threadRunning.await();
        Thread.sleep(50);

        // Interrupt worker while waiting
        workerThread.interrupt();
        workerThread.join();

        assertThat(worker.wasInterrupted()).isTrue();
        assertThat(worker.isRunning()).isFalse();

        // Enqueue work and verify it is drainable
        queue.put(createSyntheticTcpJob(0, "192.168.1.1", "10.0.0.1", 1234, 80, new byte[]{1}));
        assertThat(worker.getUnprocessedJobCount()).isEqualTo(1);
        List<PacketJob> drained = worker.drainRemainingJobs();
        assertThat(drained).hasSize(1);
        assertThat(drained.get(0).sequenceNumber()).isEqualTo(0);
    }
}
