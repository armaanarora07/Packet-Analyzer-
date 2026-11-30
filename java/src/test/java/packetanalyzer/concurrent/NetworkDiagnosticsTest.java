package packetanalyzer.concurrent;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import packetanalyzer.dpi.ConnectionTracker;
import packetanalyzer.dpi.DpiEngine;
import packetanalyzer.model.AppType;
import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionState;
import packetanalyzer.model.EthernetHeader;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.IPv4Header;
import packetanalyzer.model.PacketAction;
import packetanalyzer.model.PacketDiagnosticCategory;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.PcapPacketHeader;
import packetanalyzer.model.RawPacket;
import packetanalyzer.model.TcpHeader;
import packetanalyzer.parser.PacketParser;
import packetanalyzer.pcap.PcapReader;
import packetanalyzer.routing.WorkerRouter;
import packetanalyzer.rules.BlockReason;
import packetanalyzer.rules.RuleManager;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteOrder;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

class NetworkDiagnosticsTest {

    // =========================================================================
    // 1. Layer-by-Layer Packet Parser Diagnostic Categorization
    // =========================================================================

    @Test
    @DisplayName("Parser Diagnostics: Categorizes corrupt L2, unsupported EtherType, invalid IP, unsupported L4, truncated L4, and valid flow")
    void testParserDiagnosticCategorization() throws Exception {
        // 1. Corrupt L2 (less than 14 bytes)
        RawPacket corruptL2 = createRawPacket(new byte[]{0x01, 0x02, 0x03});
        Optional<ParsedPacket> parsedCorrupt = PacketParser.parse(corruptL2);
        assertThat(parsedCorrupt).isEmpty();
        assertThat(PacketDiagnosticCategory.categorize(corruptL2, null)).isEqualTo(PacketDiagnosticCategory.CORRUPT_L2);

        // 2. Unsupported EtherType (ARP: 0x0806)
        byte[] arpFrame = createEthernetFrame(0x0806, new byte[28]);
        RawPacket arpRaw = createRawPacket(arpFrame);
        ParsedPacket parsedArp = PacketParser.parse(arpRaw).orElseThrow();
        assertThat(PacketDiagnosticCategory.categorize(arpRaw, parsedArp)).isEqualTo(PacketDiagnosticCategory.UNSUPPORTED_ETHERTYPE);

        // 3. Invalid IPv4 (EtherType 0x0800, but IP version 6 in IPv4 payload)
        byte[] invalidIpPayload = new byte[20];
        invalidIpPayload[0] = 0x65; // Version 6, IHL 5
        byte[] invalidIpFrame = createEthernetFrame(0x0800, invalidIpPayload);
        RawPacket invalidIpRaw = createRawPacket(invalidIpFrame);
        ParsedPacket parsedInvalidIp = PacketParser.parse(invalidIpRaw).orElseThrow();
        assertThat(PacketDiagnosticCategory.categorize(invalidIpRaw, parsedInvalidIp)).isEqualTo(PacketDiagnosticCategory.INVALID_IPV4);

        // 4. Unsupported L4 (ICMP: protocol 1)
        byte[] icmpPayload = createIpv4Packet(1, "192.168.1.10", "192.168.1.20", new byte[]{0x08, 0x00, 0x00, 0x00});
        byte[] icmpFrame = createEthernetFrame(0x0800, icmpPayload);
        RawPacket icmpRaw = createRawPacket(icmpFrame);
        ParsedPacket parsedIcmp = PacketParser.parse(icmpRaw).orElseThrow();
        assertThat(PacketDiagnosticCategory.categorize(icmpRaw, parsedIcmp)).isEqualTo(PacketDiagnosticCategory.UNSUPPORTED_L4);

        // 5. Truncated L4 (TCP proto 6, but payload is truncated to 10 bytes < 20 bytes min TCP header)
        byte[] truncatedTcpPayload = createIpv4Packet(6, "192.168.1.10", "192.168.1.20", new byte[10]);
        byte[] truncatedTcpFrame = createEthernetFrame(0x0800, truncatedTcpPayload);
        RawPacket truncatedTcpRaw = createRawPacket(truncatedTcpFrame);
        ParsedPacket parsedTruncatedTcp = PacketParser.parse(truncatedTcpRaw).orElseThrow();
        assertThat(PacketDiagnosticCategory.categorize(truncatedTcpRaw, parsedTruncatedTcp)).isEqualTo(PacketDiagnosticCategory.TRUNCATED_L4);

        // 6. Valid Flow (TCP proto 6 with valid 20-byte TCP header)
        byte[] validTcpPayload = createIpv4Packet(6, "192.168.1.10", "192.168.1.20", createTcpHeader(12345, 80));
        byte[] validTcpFrame = createEthernetFrame(0x0800, validTcpPayload);
        RawPacket validTcpRaw = createRawPacket(validTcpFrame);
        ParsedPacket parsedValidTcp = PacketParser.parse(validTcpRaw).orElseThrow();
        assertThat(PacketDiagnosticCategory.categorize(validTcpRaw, parsedValidTcp)).isEqualTo(PacketDiagnosticCategory.VALID_FLOW);
    }

    // =========================================================================
    // 2. BoundedQueue Saturation and Worker Idle Episodes
    // =========================================================================

    @Test
    @DisplayName("BoundedQueue Diagnostics: Captures saturation count, blocked time, idle episodes, and idle duration")
    void testBoundedQueueDiagnostics() throws Exception {
        BoundedQueue<String> queue = new BoundedQueue<>(2);

        // Phase A: Worker idle episode tracking
        CountDownLatch consumerStarted = new CountDownLatch(1);
        CountDownLatch itemReceived = new CountDownLatch(1);
        Thread consumer = new Thread(() -> {
            try {
                consumerStarted.countDown();
                String item = queue.take(); // Blocks on empty queue
                if (item != null) {
                    itemReceived.countDown();
                }
            } catch (InterruptedException ignored) {}
        });
        consumer.start();

        assertThat(consumerStarted.await(1, TimeUnit.SECONDS)).isTrue();
        Thread.sleep(30); // Allow consumer to block in notEmpty.await()

        queue.put("item-1"); // Wakes consumer
        assertThat(itemReceived.await(1, TimeUnit.SECONDS)).isTrue();
        consumer.join(1000);

        assertThat(queue.getWorkerIdleEpisodes()).isGreaterThanOrEqualTo(1L);
        assertThat(queue.getWorkerIdleNanos()).isGreaterThan(0L);

        // Phase B: Producer saturation tracking
        queue.put("item-2");
        assertThat(queue.size()).isEqualTo(1); // item-1 consumed, item-2 in queue
        queue.put("item-3");
        assertThat(queue.size()).isEqualTo(2); // Queue now full (capacity=2)

        CountDownLatch producerBlocked = new CountDownLatch(1);
        Thread producer = new Thread(() -> {
            try {
                producerBlocked.countDown();
                queue.put("item-4"); // Must block in notFull.await()
            } catch (InterruptedException ignored) {}
        });
        producer.start();

        assertThat(producerBlocked.await(1, TimeUnit.SECONDS)).isTrue();
        Thread.sleep(30); // Allow producer to block

        assertThat(queue.getSaturationCount()).isEqualTo(1L);

        // Drain one element to unblock producer
        String drained = queue.take();
        assertThat(drained).isEqualTo("item-2");
        producer.join(1000);

        assertThat(queue.getSaturationCount()).isEqualTo(1L);
        assertThat(queue.getTotalBlockedNanos()).isGreaterThan(0L);
    }

    // =========================================================================
    // 3. ConnectionTracker Admission / Eviction Lifecycle & TCP/UDP Tracking
    // =========================================================================

    @Test
    @DisplayName("ConnectionTracker Diagnostics: Verifies active = admitted - evicted - purged across all removal paths")
    void testConnectionTrackerDiagnosticsAndInvariants() {
        // Tracker with capacity of 10 connections
        ConnectionTracker tracker = new ConnectionTracker(1, 10);

        // Admit 6 TCP flows
        for (int i = 1; i <= 6; i++) {
            FiveTuple tuple = new FiveTuple("10.0.0." + i, "192.168.0.1", 1000 + i, 80, 6);
            Connection conn = tracker.getOrCreateConnection(tuple);
            if (i <= 3) {
                tracker.classifyConnection(conn, AppType.HTTP, "example.com");
            }
        }

        // Admit 4 UDP flows (Total admitted = 10, capacity reached)
        for (int i = 1; i <= 4; i++) {
            FiveTuple tuple = new FiveTuple("10.0.1." + i, "192.168.0.1", 2000 + i, 53, 17);
            tracker.getOrCreateConnection(tuple);
        }

        ConnectionTracker.TrackerStats st1 = tracker.getStats();
        assertThat(st1.activeConnections()).isEqualTo(10);
        assertThat(st1.activeTcpFlows()).isEqualTo(6);
        assertThat(st1.activeUdpFlows()).isEqualTo(4);
        assertThat(st1.activeClassifiedFlows()).isEqualTo(3);
        assertThat(st1.activeUnclassifiedFlows()).isEqualTo(7);
        assertThat(st1.totalSeen()).isEqualTo(10L);
        assertThat(st1.admittedTcpFlows()).isEqualTo(6L);
        assertThat(st1.admittedUdpFlows()).isEqualTo(4L);
        assertThat(st1.evictedCount()).isEqualTo(0L);
        assertThat(st1.stalePurgedCount()).isEqualTo(0L);

        // Invariant check 1:
        assertThat(st1.activeConnections()).isEqualTo((int) (st1.totalSeen() - st1.evictedCount() - st1.stalePurgedCount()));

        // Admit 3 more flows -> forces 3 evictions (evictOldest)
        for (int i = 7; i <= 9; i++) {
            FiveTuple tuple = new FiveTuple("10.0.0." + i, "192.168.0.1", 1000 + i, 80, 6);
            tracker.getOrCreateConnection(tuple);
        }

        ConnectionTracker.TrackerStats st2 = tracker.getStats();
        assertThat(st2.activeConnections()).isEqualTo(10);
        assertThat(st2.totalSeen()).isEqualTo(13L);
        assertThat(st2.evictedCount()).isEqualTo(3L);
        assertThat(st2.activeConnections()).isEqualTo((int) (st2.totalSeen() - st2.evictedCount() - st2.stalePurgedCount()));
        assertThat(st2.activeTcpFlows() + st2.activeUdpFlows()).isEqualTo(10);

        // Purge stale connections
        int purged = tracker.cleanupStale(Duration.ZERO);
        assertThat(purged).isEqualTo(10);

        ConnectionTracker.TrackerStats st3 = tracker.getStats();
        assertThat(st3.activeConnections()).isEqualTo(0);
        assertThat(st3.activeTcpFlows()).isEqualTo(0);
        assertThat(st3.activeUdpFlows()).isEqualTo(0);
        assertThat(st3.activeClassifiedFlows()).isEqualTo(0);
        assertThat(st3.stalePurgedCount()).isEqualTo(10L);
        assertThat(st3.activeConnections()).isEqualTo((int) (st3.totalSeen() - st3.evictedCount() - st3.stalePurgedCount()));

        // Clear resets all counters
        tracker.clear();
        ConnectionTracker.TrackerStats st4 = tracker.getStats();
        assertThat(st4.activeConnections()).isEqualTo(0);
        assertThat(st4.totalSeen()).isEqualTo(0L);
        assertThat(st4.evictedCount()).isEqualTo(0L);
        assertThat(st4.stalePurgedCount()).isEqualTo(0L);
    }

    // =========================================================================
    // 4. Security Rule Drop Breakdown by Category (IP, Port, Domain, App)
    // =========================================================================

    @Test
    @DisplayName("Security Rule Diagnostics: Tracks drop counts by Category and preserves reason on subsequent packets")
    void testRuleDropBreakdown() {
        RuleManager ruleManager = new RuleManager();
        ruleManager.blockIp("198.51.100.1");
        ruleManager.blockPort(8080);
        ruleManager.blockDomain("malicious.com");
        ruleManager.blockApp(AppType.YOUTUBE);

        WorkerContext context = new WorkerContext(0, 1000, ruleManager);

        // Test IP drop
        context.recordRuleDrop(BlockReason.Type.IP);
        context.recordRuleDrop(BlockReason.Type.IP);

        // Test Port drop
        context.recordRuleDrop(BlockReason.Type.PORT);

        // Test Domain drop
        context.recordRuleDrop(BlockReason.Type.DOMAIN);

        // Test App drop
        context.recordRuleDrop(BlockReason.Type.APP);

        Map<BlockReason.Type, Long> breakdown = context.getRuleDropBreakdown();
        assertThat(breakdown.get(BlockReason.Type.IP)).isEqualTo(2L);
        assertThat(breakdown.get(BlockReason.Type.PORT)).isEqualTo(1L);
        assertThat(breakdown.get(BlockReason.Type.DOMAIN)).isEqualTo(1L);
        assertThat(breakdown.get(BlockReason.Type.APP)).isEqualTo(1L);
        assertThat(context.getRuleDrops(BlockReason.Type.IP)).isEqualTo(2L);

        // Verify connection preservation of blockReason
        FiveTuple tuple = new FiveTuple("10.0.0.1", "10.0.0.2", 1234, 80, 6);
        Connection conn = new Connection(tuple);
        BlockReason reason = new BlockReason(BlockReason.Type.DOMAIN, "malicious.com");
        conn.block(reason);

        assertThat(conn.getState()).isEqualTo(ConnectionState.BLOCKED);
        assertThat(conn.getAction()).isEqualTo(PacketAction.DROP);
        assertThat(conn.getBlockReason()).isEqualTo(reason);
        assertThat(conn.getBlockReason().type()).isEqualTo(BlockReason.Type.DOMAIN);
    }

    // =========================================================================
    // 5. Sequential Engine Diagnostics Parity & Accounting Conservation
    // =========================================================================

    @Test
    @DisplayName("Sequential Engine: Generates full EngineDiagnosticsReport with conservation invariants and sequential parity")
    void testSequentialEngineDiagnostics() throws Exception {
        RuleManager ruleManager = new RuleManager();
        ruleManager.blockPort(80); // Drop all port 80 traffic

        DpiEngine engine = new DpiEngine(ruleManager);
        engine.setTrackDiagnostics(true);

        List<RawPacket> packets = new ArrayList<>();
        // 1. Corrupt packet (2 bytes)
        packets.add(createRawPacket(new byte[]{0x01, 0x02}));

        // 2. Non-flow ARP packet
        packets.add(createRawPacket(createEthernetFrame(0x0806, new byte[28])));

        // 3. Routed TCP packet to port 80 (should be DROPPED by port rule)
        byte[] droppedTcp = createEthernetFrame(0x0800, createIpv4Packet(6, "10.0.0.1", "10.0.0.2", createTcpHeader(1001, 80)));
        packets.add(createRawPacket(droppedTcp));

        // 4. Routed TCP packet to port 443 (should be FORWARDED)
        byte[] fwdTcp = createEthernetFrame(0x0800, createIpv4Packet(6, "10.0.0.1", "10.0.0.2", createTcpHeader(1002, 443)));
        packets.add(createRawPacket(fwdTcp));

        MockPcapReader reader = new MockPcapReader(packets);
        engine.process(reader, null);

        Optional<EngineDiagnosticsReport> optReport = engine.getDiagnosticsReport();
        assertThat(optReport).isPresent();
        EngineDiagnosticsReport report = optReport.get();

        // Check authoritative invariants
        assertThat(report.totalInputPackets()).isEqualTo(4L);
        assertThat(report.corruptPackets()).isEqualTo(1L);
        assertThat(report.nonFlowPackets()).isEqualTo(1L);
        assertThat(report.routedPackets()).isEqualTo(2L);
        assertThat(report.processedPackets()).isEqualTo(2L);
        assertThat(report.forwardedPackets()).isEqualTo(2L); // 1 non-flow forwarded + 1 worker forwarded
        assertThat(report.droppedPackets()).isEqualTo(1L);    // 1 rule dropped
        assertThat(report.isConservationSatisfied()).isTrue();

        // Check parser breakdown
        assertThat(report.corruptL2HeaderPackets()).isEqualTo(1L);
        assertThat(report.unsupportedEtherTypePackets()).isEqualTo(1L);

        // Check rule drop breakdown
        assertThat(report.ruleDropBreakdown().get(BlockReason.Type.PORT)).isEqualTo(1L);

        // Check sequential parity (no concurrency metrics)
        assertThat(report.hasConcurrencyDiagnostics()).isFalse();
        assertThat(report.workerDispatchedPackets()).isEmpty();
        assertThat(report.workerProcessedPackets()).isEmpty();
        assertThat(report.queueSaturationCounts()).isEmpty();
        assertThat(report.inFlightSaturationCount()).isEmpty();
    }

    // =========================================================================
    // 6. Concurrent Engine Diagnostics Integration & Invariants
    // =========================================================================

    @Test
    @DisplayName("Concurrent Engine: Generates full EngineDiagnosticsReport with backpressure, worker balance, and invariants")
    void testConcurrentEngineDiagnostics() throws Exception {
        RuleManager ruleManager = new RuleManager();
        ruleManager.blockPort(80);

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withTrackDiagnostics(true)
            .withRetainResults(true);

        List<RawPacket> packets = new ArrayList<>();
        // 1. Corrupt packet
        packets.add(createRawPacket(new byte[]{0x11, 0x22}));

        // 2. Non-flow ARP packet
        packets.add(createRawPacket(createEthernetFrame(0x0806, new byte[28])));

        // 3. Routed TCP packet to port 80 (DROPPED by rule)
        packets.add(createRawPacket(createEthernetFrame(0x0800, createIpv4Packet(6, "10.0.0.1", "10.0.0.2", createTcpHeader(5001, 80)))));

        // 4. Routed TCP packet to port 443 (FORWARDED)
        packets.add(createRawPacket(createEthernetFrame(0x0800, createIpv4Packet(6, "10.0.0.1", "10.0.0.2", createTcpHeader(5002, 443)))));

        EngineResult result;
        try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config, ruleManager)) {
            MockPcapReader reader = new MockPcapReader(packets);
            result = engine.process(reader, null, null);
        }

        assertThat(result.hasDiagnosticsReport()).isTrue();
        EngineDiagnosticsReport report = result.diagnosticsReport();
        assertThat(report).isNotNull();

        // Invariants
        assertThat(report.isConservationSatisfied()).isTrue();
        assertThat(report.totalInputPackets()).isEqualTo(4L);
        assertThat(report.corruptPackets()).isEqualTo(1L);
        assertThat(report.nonFlowPackets()).isEqualTo(1L);
        assertThat(report.routedPackets()).isEqualTo(2L);
        assertThat(report.processedPackets()).isEqualTo(2L);
        assertThat(report.forwardedPackets()).isEqualTo(2L); // 1 non-flow + 1 worker forwarded
        assertThat(report.droppedPackets()).isEqualTo(1L);

        // Concurrency metrics present
        assertThat(report.hasConcurrencyDiagnostics()).isTrue();
        assertThat(report.workerDispatchedPackets()).hasSize(2);
        assertThat(report.workerProcessedPackets()).hasSize(2);
        long totalDispatched = report.workerDispatchedPackets().stream().mapToLong(Long::longValue).sum();
        assertThat(totalDispatched).isEqualTo(2L);
        long totalProcessed = report.workerProcessedPackets().stream().mapToLong(Long::longValue).sum();
        assertThat(totalProcessed).isEqualTo(2L);

        // In-flight backpressure telemetry initialized
        assertThat(report.inFlightSaturationCount()).isPresent();
        assertThat(report.inFlightBlockedNanos()).isPresent();
    }

    // =========================================================================
    // 7. Deterministic Backpressure: Worker Queue Saturation Isolated From In-Flight
    // =========================================================================

    @Test
    @DisplayName("Backpressure Isolation: Worker queue saturation isolated from global in-flight saturation")
    void testWorkerQueueSaturationIsolatedFromInFlightSaturation() throws Exception {
        RuleManager ruleManager = new RuleManager();
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(1)
            .withQueueCapacity(2)
            .withMaxInFlightPackets(10)
            .withTrackDiagnostics(true)
            .withRetainResults(true);

        // 4 packets of the same flow -> all dispatched to Worker 0
        List<RawPacket> packets = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            byte[] tcp = createEthernetFrame(0x0800, createIpv4Packet(6, "10.0.0.1", "10.0.0.2", createTcpHeader(1000, 80)));
            packets.add(createRawPacket(tcp));
        }

        CountDownLatch workerPaused = new CountDownLatch(1);
        CountDownLatch releaseWorker = new CountDownLatch(1);
        CountDownLatch packet3Read = new CountDownLatch(1);
        AtomicInteger callbackCount = new AtomicInteger(0);
        AtomicInteger packetsRead = new AtomicInteger(0);
        AtomicReference<Throwable> engineError = new AtomicReference<>(null);
        AtomicReference<EngineResult> engineResult = new AtomicReference<>(null);

        Consumer<WorkerResult> blockingConsumer = result -> {
            if (callbackCount.incrementAndGet() == 1) {
                workerPaused.countDown();
                try {
                    boolean released = releaseWorker.await(5, TimeUnit.SECONDS);
                    if (!released) {
                        throw new RuntimeException("Test timeout: worker was not released in time");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException("Worker interrupted while paused", e);
                }
            }
        };

        MockPcapReader reader = new MockPcapReader(packets) {
            @Override
            public RawPacket readNextPacket() {
                RawPacket pkt = super.readNextPacket();
                if (pkt != null && packetsRead.incrementAndGet() == 4) {
                    packet3Read.countDown();
                }
                return pkt;
            }
        };

        Thread engineThread = new Thread(() -> {
            try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config, ruleManager)) {
                engineResult.set(engine.process(reader, null, blockingConsumer));
            } catch (Throwable t) {
                engineError.set(t);
            }
        }, "test-queue-saturation-engine");

        try {
            engineThread.start();

            // 1. Wait for Worker 0 to begin processing packet 0 and pause in callback
            assertThat(workerPaused.await(3, TimeUnit.SECONDS))
                .as("Worker 0 must pause on first result callback")
                .isTrue();

            // 2. Wait for ingestion thread to read packet 3 (packets 1 and 2 already enqueued)
            assertThat(packet3Read.await(3, TimeUnit.SECONDS))
                .as("Ingestion thread must read packet 3")
                .isTrue();

            // 3. Wait for ingestion thread to block on the full queue in BoundedQueue.put()
            long deadline = System.currentTimeMillis() + 3000;
            while (engineThread.getState() == Thread.State.RUNNABLE && System.currentTimeMillis() < deadline) {
                Thread.sleep(10);
            }
            assertThat(engineThread.getState())
                .as("Engine thread must enter WAITING state blocked on full queue")
                .isIn(Thread.State.WAITING, Thread.State.TIMED_WAITING);
        } finally {
            // Release worker latch to allow queue to drain and engine to terminate
            releaseWorker.countDown();
        }

        // 4. Assertions and reconciliation
        engineThread.join(5000);
        assertThat(engineThread.isAlive()).as("Engine thread must terminate cleanly").isFalse();
        if (engineError.get() != null) {
            throw new AssertionError("Engine processing failed unexpectedly", engineError.get());
        }

        EngineResult result = engineResult.get();
        assertThat(result).isNotNull();
        assertThat(result.hasDiagnosticsReport()).isTrue();
        EngineDiagnosticsReport report = result.diagnosticsReport();
        assertThat(report).isNotNull();

        // Queue saturation isolation assertions
        assertThat(report.queueSaturationCounts()).hasSize(1);
        assertThat(report.queueSaturationCounts().get(0))
            .as("Worker 0 queue saturation count must be recorded when producer blocks on full queue")
            .isGreaterThanOrEqualTo(1L);
        assertThat(report.queueBlockedNanos()).hasSize(1);
        assertThat(report.queueBlockedNanos().get(0))
            .as("Worker 0 queue blocked time must be positive")
            .isGreaterThan(0L);

        // In-flight saturation isolation: must be strictly 0 because in-flight limit (10) was unconstrained
        assertThat(report.inFlightSaturationCount()).isPresent();
        assertThat(report.inFlightSaturationCount().get())
            .as("In-flight saturation must remain 0 when in-flight capacity is not exhausted")
            .isEqualTo(0L);
        assertThat(report.inFlightBlockedNanos()).isPresent();
        assertThat(report.inFlightBlockedNanos().get())
            .as("In-flight blocked duration must remain 0")
            .isEqualTo(0L);

        // Worker workload accounting
        assertThat(report.workerDispatchedPackets()).containsExactly(4L);
        assertThat(report.workerProcessedPackets()).containsExactly(4L);

        // Pipeline reconciliation and packet conservation invariants
        assertThat(report.isConservationSatisfied()).as("Authoritative packet conservation invariant").isTrue();
        assertThat(report.totalInputPackets()).isEqualTo(4L);
        assertThat(report.corruptPackets()).isEqualTo(0L);
        assertThat(report.nonFlowPackets()).isEqualTo(0L);
        assertThat(report.routedPackets()).isEqualTo(4L);
        assertThat(report.processedPackets()).isEqualTo(4L);
        assertThat(report.forwardedPackets()).isEqualTo(4L);
        assertThat(report.droppedPackets()).isEqualTo(0L);
        assertThat(result.isFullyReconciled()).isTrue();
    }

    // =========================================================================
    // 8. Deterministic Backpressure: Global In-Flight Saturation Isolated From Queue Saturation
    // =========================================================================

    @Test
    @DisplayName("Backpressure Isolation: Global in-flight saturation isolated from worker queue saturation")
    void testInFlightSaturationIsolatedFromQueueSaturation() throws Exception {
        RuleManager ruleManager = new RuleManager();
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withQueueCapacity(10)
            .withMaxInFlightPackets(2)
            .withTrackDiagnostics(true)
            .withRetainResults(true);

        // Find two distinct FiveTuples that route to Worker 0 and Worker 1
        FiveTuple tuple0 = null;
        FiveTuple tuple1 = null;
        for (int port = 1000; port < 2000; port++) {
            FiveTuple t = new FiveTuple("10.0.0.1", "10.0.0.2", port, 80, 6);
            int worker = WorkerRouter.route(t, 2);
            if (worker == 0 && tuple0 == null) {
                tuple0 = t;
            } else if (worker == 1 && tuple1 == null) {
                tuple1 = t;
            }
            if (tuple0 != null && tuple1 != null) {
                break;
            }
        }
        assertThat(tuple0).isNotNull();
        assertThat(tuple1).isNotNull();

        // 4 packets alternating flows: P0 (W0), P1 (W1), P2 (W0), P3 (W1)
        List<RawPacket> packets = new ArrayList<>();
        packets.add(createRawPacket(createEthernetFrame(0x0800, createIpv4Packet(6, tuple0.getSrcIp(), tuple0.getDstIp(), createTcpHeader(tuple0.getSrcPort(), tuple0.getDstPort())))));
        packets.add(createRawPacket(createEthernetFrame(0x0800, createIpv4Packet(6, tuple1.getSrcIp(), tuple1.getDstIp(), createTcpHeader(tuple1.getSrcPort(), tuple1.getDstPort())))));
        packets.add(createRawPacket(createEthernetFrame(0x0800, createIpv4Packet(6, tuple0.getSrcIp(), tuple0.getDstIp(), createTcpHeader(tuple0.getSrcPort(), tuple0.getDstPort())))));
        packets.add(createRawPacket(createEthernetFrame(0x0800, createIpv4Packet(6, tuple1.getSrcIp(), tuple1.getDstIp(), createTcpHeader(tuple1.getSrcPort(), tuple1.getDstPort())))));

        CountDownLatch workersPaused = new CountDownLatch(2);
        CountDownLatch releaseWorkers = new CountDownLatch(1);
        AtomicInteger callbackCount = new AtomicInteger(0);
        AtomicReference<Throwable> engineError = new AtomicReference<>(null);
        AtomicReference<EngineResult> engineResult = new AtomicReference<>(null);

        Consumer<WorkerResult> blockingConsumer = result -> {
            int count = callbackCount.incrementAndGet();
            if (count <= 2) {
                workersPaused.countDown();
                try {
                    boolean released = releaseWorkers.await(5, TimeUnit.SECONDS);
                    if (!released) {
                        throw new RuntimeException("Test timeout: worker was not released in time");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException("Worker interrupted while paused", e);
                }
            }
        };

        MockPcapReader reader = new MockPcapReader(packets);

        Thread engineThread = new Thread(() -> {
            try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config, ruleManager)) {
                engineResult.set(engine.process(reader, null, blockingConsumer));
            } catch (Throwable t) {
                engineError.set(t);
            }
        }, "test-inflight-saturation-engine");

        try {
            engineThread.start();

            // 1. Wait for both Worker 0 and Worker 1 to pause holding the 2 available in-flight permits
            assertThat(workersPaused.await(3, TimeUnit.SECONDS))
                .as("Both workers must pause in callback holding in-flight permits")
                .isTrue();

            // 2. Wait for ingestion thread to attempt acquiring permit 3 and block on inFlightSemaphore
            long deadline = System.currentTimeMillis() + 3000;
            while (engineThread.getState() == Thread.State.RUNNABLE && System.currentTimeMillis() < deadline) {
                Thread.sleep(10);
            }
            assertThat(engineThread.getState())
                .as("Engine thread must enter WAITING state blocked on inFlightSemaphore")
                .isIn(Thread.State.WAITING, Thread.State.TIMED_WAITING);
        } finally {
            // Release workers to allow completions to be submitted and permits recycled
            releaseWorkers.countDown();
        }

        // 3. Assertions and reconciliation
        engineThread.join(5000);
        assertThat(engineThread.isAlive()).as("Engine thread must terminate cleanly").isFalse();
        if (engineError.get() != null) {
            throw new AssertionError("Engine processing failed unexpectedly", engineError.get());
        }

        EngineResult result = engineResult.get();
        assertThat(result).isNotNull();
        assertThat(result.hasDiagnosticsReport()).isTrue();
        EngineDiagnosticsReport report = result.diagnosticsReport();
        assertThat(report).isNotNull();

        // In-flight saturation isolation assertions
        assertThat(report.inFlightSaturationCount()).isPresent();
        assertThat(report.inFlightSaturationCount().get())
            .as("In-flight saturation count must be recorded when permit semaphore is exhausted")
            .isGreaterThanOrEqualTo(1L);
        assertThat(report.inFlightBlockedNanos()).isPresent();
        assertThat(report.inFlightBlockedNanos().get())
            .as("In-flight blocked duration must be positive")
            .isGreaterThan(0L);

        // Queue saturation isolation: must be strictly 0 for both workers
        assertThat(report.queueSaturationCounts()).hasSize(2);
        assertThat(report.queueSaturationCounts().get(0))
            .as("Worker 0 queue saturation must remain 0")
            .isEqualTo(0L);
        assertThat(report.queueSaturationCounts().get(1))
            .as("Worker 1 queue saturation must remain 0")
            .isEqualTo(0L);
        assertThat(report.queueBlockedNanos()).hasSize(2);
        assertThat(report.queueBlockedNanos().get(0))
            .as("Worker 0 queue blocked time must remain 0")
            .isEqualTo(0L);
        assertThat(report.queueBlockedNanos().get(1))
            .as("Worker 1 queue blocked time must remain 0")
            .isEqualTo(0L);

        // Worker balance and dispatch reconciliation across both workers
        assertThat(report.workerDispatchedPackets()).containsExactly(2L, 2L);
        assertThat(report.workerProcessedPackets()).containsExactly(2L, 2L);

        // Pipeline reconciliation and packet conservation invariants
        assertThat(report.isConservationSatisfied()).as("Authoritative packet conservation invariant").isTrue();
        assertThat(report.totalInputPackets()).isEqualTo(4L);
        assertThat(report.corruptPackets()).isEqualTo(0L);
        assertThat(report.nonFlowPackets()).isEqualTo(0L);
        assertThat(report.routedPackets()).isEqualTo(4L);
        assertThat(report.processedPackets()).isEqualTo(4L);
        assertThat(report.forwardedPackets()).isEqualTo(4L);
        assertThat(report.droppedPackets()).isEqualTo(0L);
        assertThat(result.isFullyReconciled()).isTrue();
    }

    // =========================================================================
    // Helper Methods to build synthetic raw packets without external libraries
    // =========================================================================

    private static RawPacket createRawPacket(byte[] data) {
        PcapPacketHeader header = new PcapPacketHeader(1000L, 0L, data.length, data.length);
        return new RawPacket(header, data);
    }

    private static byte[] createEthernetFrame(int etherType, byte[] payload) {
        byte[] frame = new byte[14 + payload.length];
        // Dst MAC: 00:11:22:33:44:55
        frame[0] = 0x00; frame[1] = 0x11; frame[2] = 0x22; frame[3] = 0x33; frame[4] = 0x44; frame[5] = 0x55;
        // Src MAC: 66:77:88:99:AA:BB
        frame[6] = 0x66; frame[7] = 0x77; frame[8] = (byte)0x88; frame[9] = (byte)0x99; frame[10] = (byte)0xAA; frame[11] = (byte)0xBB;
        // EtherType (Big Endian)
        frame[12] = (byte)((etherType >> 8) & 0xFF);
        frame[13] = (byte)(etherType & 0xFF);
        System.arraycopy(payload, 0, frame, 14, payload.length);
        return frame;
    }

    private static byte[] createIpv4Packet(int protocol, String srcIp, String dstIp, byte[] transportPayload) {
        byte[] ip = new byte[20 + transportPayload.length];
        ip[0] = 0x45; // Version 4, IHL 5 (20 bytes)
        ip[1] = 0x00; // DSCP/ECN
        int totalLen = ip.length;
        ip[2] = (byte)((totalLen >> 8) & 0xFF);
        ip[3] = (byte)(totalLen & 0xFF);
        ip[8] = 64;   // TTL
        ip[9] = (byte)(protocol & 0xFF);
        // Checksum at 10,11 left 0
        String[] srcParts = srcIp.split("\\.");
        for (int i = 0; i < 4; i++) {
            ip[12 + i] = (byte) Integer.parseInt(srcParts[i]);
        }
        String[] dstParts = dstIp.split("\\.");
        for (int i = 0; i < 4; i++) {
            ip[16 + i] = (byte) Integer.parseInt(dstParts[i]);
        }
        System.arraycopy(transportPayload, 0, ip, 20, transportPayload.length);
        return ip;
    }

    private static byte[] createTcpHeader(int srcPort, int dstPort) {
        byte[] tcp = new byte[20];
        tcp[0] = (byte)((srcPort >> 8) & 0xFF);
        tcp[1] = (byte)(srcPort & 0xFF);
        tcp[2] = (byte)((dstPort >> 8) & 0xFF);
        tcp[3] = (byte)(dstPort & 0xFF);
        tcp[12] = 0x50; // Data offset 5 (20 bytes)
        tcp[13] = 0x18; // ACK, PSH
        return tcp;
    }

    private static class MockPcapReader implements PcapReader {
        private final List<RawPacket> packets;
        private int index = 0;
        private boolean open = true;

        public MockPcapReader(List<RawPacket> packets) {
            this.packets = packets;
        }

        @Override
        public void open(File file) {
            this.open = true;
        }

        @Override
        public RawPacket readNextPacket() {
            if (open && index < packets.size()) {
                return packets.get(index++);
            }
            return null;
        }

        @Override
        public ByteOrder getByteOrder() {
            return ByteOrder.BIG_ENDIAN;
        }

        @Override
        public packetanalyzer.model.PcapGlobalHeader getGlobalHeader() {
            return new packetanalyzer.model.PcapGlobalHeader(0xa1b2c3d4L, 2, 4, 0, 0, 65535, 1);
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            this.open = false;
        }
    }
}
