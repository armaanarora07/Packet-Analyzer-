package packetanalyzer.concurrent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.PacketJob;
import packetanalyzer.model.PcapPacketHeader;
import packetanalyzer.model.RawPacket;
import packetanalyzer.routing.WorkerRouter;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PacketDispatcherTest {

    private RawPacket createTcpPacket(String srcIp, String dstIp, int srcPort, int dstPort) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        // 1. Ethernet Header (14 bytes)
        out.write(new byte[]{0, 0, 0, 0, 0, 1}); // Dest MAC
        out.write(new byte[]{0, 0, 0, 0, 0, 2}); // Src MAC
        out.write(0x08);                         // EtherType IPv4
        out.write(0x00);

        // 2. IPv4 Header (20 bytes)
        int totalLen = 20 + 20 + 4;
        out.write(0x45);                         // Version 4, IHL 5
        out.write(0);                            // TOS
        out.write((totalLen >> 8) & 0xFF);
        out.write(totalLen & 0xFF);
        out.write(0);                            // Ident
        out.write(1);
        out.write(0);                            // Flags/Fragment
        out.write(0);
        out.write(64);                           // TTL
        out.write(6);                            // Protocol: TCP (6)
        out.write(0);                            // Checksum
        out.write(0);
        for (String part : srcIp.split("\\.")) {
            out.write(Integer.parseInt(part));
        }
        for (String part : dstIp.split("\\.")) {
            out.write(Integer.parseInt(part));
        }

        // 3. TCP Header (20 bytes)
        out.write((srcPort >> 8) & 0xFF);
        out.write(srcPort & 0xFF);
        out.write((dstPort >> 8) & 0xFF);
        out.write(dstPort & 0xFF);
        out.write(ByteBuffer.allocate(4).putInt(1001).array()); // Seq
        out.write(ByteBuffer.allocate(4).putInt(0).array());    // Ack
        out.write((5 << 4));                                   // Data offset = 5 words (20 bytes)
        out.write(0x02);                                       // Flags (SYN)
        out.write(0xFF);                                       // Window
        out.write(0xFF);
        out.write(0);                                          // Checksum
        out.write(0);
        out.write(0);                                          // Urgent
        out.write(0);

        // 4. Payload (4 bytes)
        out.write(new byte[]{1, 2, 3, 4});

        byte[] frame = out.toByteArray();
        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 0L, frame.length, frame.length);
        return new RawPacket(header, frame);
    }

    private RawPacket createArpPacket() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Ethernet Header
        out.write(new byte[]{0, 0, 0, 0, 0, 1});
        out.write(new byte[]{0, 0, 0, 0, 0, 2});
        out.write(0x08); // EtherType ARP (0x0806)
        out.write(0x06);
        // ARP payload (28 bytes)
        out.write(new byte[28]);

        byte[] frame = out.toByteArray();
        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 0L, frame.length, frame.length);
        return new RawPacket(header, frame);
    }

    private RawPacket createCorruptPacket() {
        byte[] frame = new byte[]{0x01, 0x02, 0x03}; // Truncated, invalid frame (< 14 bytes)
        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 0L, frame.length, frame.length);
        return new RawPacket(header, frame);
    }

    @Test
    void testSymmetricFlowRoutingBothDirectionsToSameWorker() throws IOException, InterruptedException {
        int workerCount = 4;
        WorkerRouter router = new WorkerRouter(workerCount);
        List<BoundedQueue<PacketJob>> queues = new ArrayList<>();
        for (int i = 0; i < workerCount; i++) {
            queues.add(new BoundedQueue<>(100));
        }

        PacketDispatcher dispatcher = new PacketDispatcher(router, queues);

        RawPacket fwdPacket = createTcpPacket("192.168.1.50", "142.250.190.46", 54321, 443);
        RawPacket revPacket = createTcpPacket("142.250.190.46", "192.168.1.50", 443, 54321);

        DispatchResult fwdResult = dispatcher.dispatch(fwdPacket);
        DispatchResult revResult = dispatcher.dispatch(revPacket);

        assertThat(fwdResult.status()).isEqualTo(DispatchResult.DispatchStatus.ROUTED);
        assertThat(revResult.status()).isEqualTo(DispatchResult.DispatchStatus.ROUTED);

        // Core architectural invariant: forward and reverse directions MUST route to identical worker ID
        assertThat(fwdResult.targetWorkerId()).isEqualTo(revResult.targetWorkerId());

        int targetWorker = fwdResult.targetWorkerId();
        BoundedQueue<PacketJob> targetQueue = queues.get(targetWorker);
        assertThat(targetQueue.size()).isEqualTo(2);

        PacketJob job1 = targetQueue.take();
        PacketJob job2 = targetQueue.take();

        assertThat(job1.sequenceNumber()).isEqualTo(0);
        assertThat(job2.sequenceNumber()).isEqualTo(1);
        assertThat(job1.flowKey()).isEqualTo(job2.flowKey());
    }

    @Test
    void testSequenceNumberContinuityAcrossMixedOutcomes() throws IOException, InterruptedException {
        WorkerRouter router = new WorkerRouter(2);
        List<BoundedQueue<PacketJob>> queues = List.of(new BoundedQueue<>(10), new BoundedQueue<>(10));
        PacketDispatcher dispatcher = new PacketDispatcher(router, queues);

        RawPacket validPacket1 = createTcpPacket("10.0.0.1", "10.0.0.2", 1000, 80);
        RawPacket corruptPacket = createCorruptPacket();
        RawPacket nonFlowPacket = createArpPacket();
        RawPacket validPacket2 = createTcpPacket("10.0.0.1", "10.0.0.2", 1000, 80);

        DispatchResult r0 = dispatcher.dispatch(validPacket1);
        DispatchResult r1 = dispatcher.dispatch(corruptPacket);
        DispatchResult r2 = dispatcher.dispatch(nonFlowPacket);
        DispatchResult r3 = dispatcher.dispatch(validPacket2);

        // Verify strictly monotonic sequence numbers without gaps
        assertThat(r0.sequenceNumber()).isEqualTo(0);
        assertThat(r0.status()).isEqualTo(DispatchResult.DispatchStatus.ROUTED);

        assertThat(r1.sequenceNumber()).isEqualTo(1);
        assertThat(r1.status()).isEqualTo(DispatchResult.DispatchStatus.DROPPED_CORRUPT);
        assertThat(r1.targetWorkerId()).isEqualTo(-1);
        assertThat(r1.job()).isNull();

        assertThat(r2.sequenceNumber()).isEqualTo(2);
        assertThat(r2.status()).isEqualTo(DispatchResult.DispatchStatus.SKIPPED_NON_FLOW);
        assertThat(r2.targetWorkerId()).isEqualTo(-1);
        assertThat(r2.job()).isNotNull();
        assertThat(r2.job().hasFlowKey()).isFalse();

        assertThat(r3.sequenceNumber()).isEqualTo(3);
        assertThat(r3.status()).isEqualTo(DispatchResult.DispatchStatus.ROUTED);
    }

    @Test
    void testPerWorkerFifoSequenceOrdering() throws IOException, InterruptedException {
        WorkerRouter router = new WorkerRouter(2);
        List<BoundedQueue<PacketJob>> queues = List.of(new BoundedQueue<>(100), new BoundedQueue<>(100));
        PacketDispatcher dispatcher = new PacketDispatcher(router, queues);

        // Send 10 packets on the same flow
        for (int i = 0; i < 10; i++) {
            RawPacket pkt = createTcpPacket("192.168.1.1", "10.0.0.1", 1234, 80);
            DispatchResult res = dispatcher.dispatch(pkt);
            assertThat(res.sequenceNumber()).isEqualTo(i);
        }

        int targetWorker = router.getWorkerIndex(
            CanonicalFlowKey.of("192.168.1.1", 1234, "10.0.0.1", 80, 6)
        );
        BoundedQueue<PacketJob> targetQueue = queues.get(targetWorker);
        assertThat(targetQueue.size()).isEqualTo(10);

        for (int i = 0; i < 10; i++) {
            PacketJob job = targetQueue.take();
            assertThat(job.sequenceNumber()).isEqualTo(i);
        }
    }

    @Test
    @Timeout(5)
    void testDispatcherBackpressureBlocksWhenWorkerQueueFull() throws IOException, InterruptedException {
        WorkerRouter router = new WorkerRouter(1);
        BoundedQueue<PacketJob> smallQueue = new BoundedQueue<>(2);
        PacketDispatcher dispatcher = new PacketDispatcher(router, List.of(smallQueue));

        RawPacket p0 = createTcpPacket("192.168.1.1", "10.0.0.1", 1000, 80);
        RawPacket p1 = createTcpPacket("192.168.1.1", "10.0.0.1", 1000, 80);
        RawPacket p2 = createTcpPacket("192.168.1.1", "10.0.0.1", 1000, 80);

        dispatcher.dispatch(p0);
        dispatcher.dispatch(p1);
        assertThat(smallQueue.size()).isEqualTo(2);

        CountDownLatch dispatchStarted = new CountDownLatch(1);
        AtomicBoolean dispatchCompleted = new AtomicBoolean(false);

        Thread dispatchThread = new Thread(() -> {
            try {
                dispatchStarted.countDown();
                dispatcher.dispatch(p2); // Should block on full queue
                dispatchCompleted.set(true);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });

        dispatchThread.start();
        dispatchStarted.await();
        Thread.sleep(100);

        // Verify caller is blocked
        assertThat(dispatchCompleted.get()).isFalse();

        // Drain one item from worker queue
        PacketJob drained = smallQueue.take();
        assertThat(drained.sequenceNumber()).isEqualTo(0);

        dispatchThread.join();
        assertThat(dispatchCompleted.get()).isTrue();
        assertThat(smallQueue.size()).isEqualTo(2); // p1 and p2 are now present
    }

    @Test
    void testTimedDispatchOutcomes() throws IOException, InterruptedException {
        WorkerRouter router = new WorkerRouter(1);
        BoundedQueue<PacketJob> queue = new BoundedQueue<>(1);
        PacketDispatcher dispatcher = new PacketDispatcher(router, List.of(queue));

        RawPacket p0 = createTcpPacket("10.0.0.1", "10.0.0.2", 1000, 80);
        RawPacket p1 = createTcpPacket("10.0.0.1", "10.0.0.2", 1000, 80);

        DispatchResult r0 = dispatcher.dispatch(p0, 10, TimeUnit.MILLISECONDS);
        assertThat(r0.status()).isEqualTo(DispatchResult.DispatchStatus.ROUTED);

        // Queue is now full; timed dispatch should time out
        DispatchResult r1 = dispatcher.dispatch(p1, 50, TimeUnit.MILLISECONDS);
        assertThat(r1.status()).isEqualTo(DispatchResult.DispatchStatus.TIMED_OUT);
        assertThat(r1.sequenceNumber()).isEqualTo(1);
    }

    @Test
    void testDispatcherClosure() throws IOException, InterruptedException {
        WorkerRouter router = new WorkerRouter(2);
        BoundedQueue<PacketJob> q0 = new BoundedQueue<>(10);
        BoundedQueue<PacketJob> q1 = new BoundedQueue<>(10);
        PacketDispatcher dispatcher = new PacketDispatcher(router, List.of(q0, q1));

        dispatcher.close();
        assertThat(dispatcher.isClosed()).isTrue();
        assertThat(q0.isClosed()).isTrue();
        assertThat(q1.isClosed()).isTrue();

        RawPacket p = createTcpPacket("10.0.0.1", "10.0.0.2", 1000, 80);
        DispatchResult res = dispatcher.dispatch(p);
        assertThat(res.status()).isEqualTo(DispatchResult.DispatchStatus.REJECTED_CLOSED);
    }

    @Test
    void testNoDuplicateParsingGuarantee() throws IOException, InterruptedException {
        WorkerRouter router = new WorkerRouter(1);
        BoundedQueue<PacketJob> queue = new BoundedQueue<>(10);
        PacketDispatcher dispatcher = new PacketDispatcher(router, List.of(queue));

        RawPacket raw = createTcpPacket("192.168.1.10", "142.250.190.46", 50000, 443);
        DispatchResult result = dispatcher.dispatch(raw);

        assertThat(result.isRouted()).isTrue();
        PacketJob job = queue.take();

        // Worker directly accesses pre-parsed headers without needing PacketParser.parse()
        assertThat(job.parsedPacket()).isNotNull();
        assertThat(job.parsedPacket().getSrcIp()).isEqualTo("192.168.1.10");
        assertThat(job.parsedPacket().getDestIp()).isEqualTo("142.250.190.46");
        assertThat(job.parsedPacket().getSrcPort()).isEqualTo(50000);
        assertThat(job.parsedPacket().getDestPort()).isEqualTo(443);
        assertThat(job.parsedPacket().hasTcp()).isTrue();
    }

    @Test
    void testPacketDataImmutability() throws IOException, InterruptedException {
        RawPacket raw = createTcpPacket("192.168.1.1", "10.0.0.1", 1000, 80);
        PacketDispatcher dispatcher = new PacketDispatcher(new WorkerRouter(1), List.of(new BoundedQueue<>(5)));

        DispatchResult result = dispatcher.dispatch(raw);
        PacketJob job = result.job();

        byte[] copy = job.getRawDataCopy();
        byte originalFirstByte = copy[0];
        copy[0] = (byte) (originalFirstByte ^ 0xFF);

        // Mutating the defensive copy must not alter original packet data
        assertThat(job.rawPacket().getData()[0]).isEqualTo(originalFirstByte);
    }

    @Test
    void testDispatcherConstructorValidation() {
        WorkerRouter router = new WorkerRouter(2);

        assertThatThrownBy(() -> new PacketDispatcher(null, List.of(new BoundedQueue<>(10), new BoundedQueue<>(10))))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("router cannot be null");

        assertThatThrownBy(() -> new PacketDispatcher(router, null))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("workerQueues cannot be null");

        assertThatThrownBy(() -> new PacketDispatcher(router, List.of()))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("workerQueues cannot be empty");

        // Queue count mismatch: 1 queue for 2 workers
        assertThatThrownBy(() -> new PacketDispatcher(router, List.of(new BoundedQueue<>(10))))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("workerQueues count (1) must match router.getWorkerCount() (2)");

        List<BoundedQueue<PacketJob>> queuesWithNull = new ArrayList<>();
        queuesWithNull.add(new BoundedQueue<>(10));
        queuesWithNull.add(null);
        assertThatThrownBy(() -> new PacketDispatcher(router, queuesWithNull))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("workerQueue at index 1 cannot be null");
    }
}
