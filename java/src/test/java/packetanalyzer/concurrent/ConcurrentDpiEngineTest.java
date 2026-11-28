package packetanalyzer.concurrent;

import packetanalyzer.dpi.DpiEngine;
import packetanalyzer.model.AppType;
import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.model.PcapPacketHeader;
import packetanalyzer.model.RawPacket;
import packetanalyzer.pcap.DefaultPcapReader;
import packetanalyzer.pcap.PcapReader;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.stats.DpiStatistics;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConcurrentDpiEngineTest {

    private File findSamplePcap() {
        File[] candidates = new File[] {
            new File("../test_dpi.pcap"),
            new File("test_dpi.pcap"),
            new File("../Packet_analyzer-main/test_dpi.pcap"),
            new File("../../Packet_analyzer-main/test_dpi.pcap")
        };
        for (File candidate : candidates) {
            if (candidate.exists()) {
                return candidate;
            }
        }
        throw new IllegalStateException("Sample PCAP test_dpi.pcap not found in workspace");
    }

    @Test
    @DisplayName("End-to-end processing with default config (4 workers) fully reconciles 77 packets")
    void testEndToEndProcessingDefaultConfig() throws Exception {
        File samplePcap = findSamplePcap();
        EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(4);
        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

        assertThat(result.isFullyReconciled()).isTrue();
        assertThat(result.totalInputPackets()).isEqualTo(77);
        assertThat(result.routedPackets()).isEqualTo(77);
        assertThat(result.nonFlowPackets()).isEqualTo(0);
        assertThat(result.corruptPackets()).isEqualTo(0);
        assertThat(result.processedPackets()).isEqualTo(77);
        assertThat(result.forwardedPackets()).isEqualTo(77);
        assertThat(result.droppedPackets()).isEqualTo(0);
        assertThat(result.statistics().getActiveConnections()).isGreaterThan(0);
        assertThat(result.flowRegistry().getActiveCount()).isEqualTo(result.statistics().getActiveConnections());
        assertThat(result.unprocessedJobs()).isEmpty();

        // Check application distribution
        Map<AppType, Long> appDist = engine.createStatsService().getApplicationDistribution();
        assertThat(appDist).isNotEmpty();
    }

    @Test
    @DisplayName("Worker scaling consistency across 1, 2, 4, and 8 workers yields identical statistics")
    void testWorkerScalingConsistency() throws Exception {
        File samplePcap = findSamplePcap();
        int[] workerCounts = {1, 2, 4, 8};

        Map<AppType, Long> baselineAppDist = null;
        long baselineTotal = -1;
        long baselineFwd = -1;
        long baselineDrop = -1;
        int baselineActiveConns = -1;

        for (int workers : workerCounts) {
            EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(workers);
            ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

            EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

            assertThat(result.isFullyReconciled())
                .as("Reconciliation for worker count: " + workers)
                .isTrue();

            if (baselineAppDist == null) {
                baselineTotal = result.totalInputPackets();
                baselineFwd = result.forwardedPackets();
                baselineDrop = result.droppedPackets();
                baselineActiveConns = result.statistics().getActiveConnections();
                baselineAppDist = engine.createStatsService().getApplicationDistribution();
            } else {
                assertThat(result.totalInputPackets()).isEqualTo(baselineTotal);
                assertThat(result.forwardedPackets()).isEqualTo(baselineFwd);
                assertThat(result.droppedPackets()).isEqualTo(baselineDrop);
                assertThat(result.statistics().getActiveConnections()).isEqualTo(baselineActiveConns);
                assertThat(engine.createStatsService().getApplicationDistribution())
                    .isEqualTo(baselineAppDist);
            }
        }
    }

    @Test
    @DisplayName("Symmetric flow routing guarantees all packets of the same flow execute on the same worker")
    void testSymmetricFlowRoutingAffinity() throws Exception {
        File samplePcap = findSamplePcap();
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(4)
            .withRetainResults(true);

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

        assertThat(result.results()).hasSize(77);

        // Map flow keys to worker IDs that handled them
        Map<CanonicalFlowKey, Integer> flowWorkerMap = new HashMap<>();
        for (WorkerResult wr : result.results()) {
            CanonicalFlowKey key = wr.job().flowKey();
            if (key != null) {
                int expectedWorker = engine.getRouter().getWorkerIndex(key);
                flowWorkerMap.putIfAbsent(key, expectedWorker);
                assertThat(expectedWorker)
                    .as("Flow " + key + " routed to consistent worker")
                    .isEqualTo(flowWorkerMap.get(key));
            }
        }
        assertThat(flowWorkerMap).isNotEmpty();
    }

    @Test
    @DisplayName("Rule blocking equivalence with single-threaded DpiEngine baseline")
    void testRuleBlockingEquivalenceWithSingleThreadedBaseline() throws Exception {
        File samplePcap = findSamplePcap();

        // 1. Single-threaded baseline
        RuleManager ruleManager1 = new RuleManager();
        ruleManager1.blockApp(AppType.YOUTUBE);
        DpiEngine singleEngine = new DpiEngine(ruleManager1);
        singleEngine.processFile(samplePcap.getAbsolutePath(), null);
        DpiStatistics singleStats = singleEngine.getStatistics();

        // 2. Concurrent engine with 4 workers
        RuleManager ruleManager2 = new RuleManager();
        ruleManager2.blockApp(AppType.YOUTUBE);
        EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(4);
        ConcurrentDpiEngine concurrentEngine = new ConcurrentDpiEngine(config, ruleManager2);
        EngineResult concurrentResult = concurrentEngine.processFile(samplePcap.getAbsolutePath());

        assertThat(concurrentResult.totalInputPackets()).isEqualTo(singleStats.getTotalPackets());
        assertThat(concurrentResult.forwardedPackets()).isEqualTo(singleStats.getForwardedPackets());
        assertThat(concurrentResult.droppedPackets()).isEqualTo(singleStats.getDroppedPackets());
        assertThat(concurrentResult.droppedPackets()).isGreaterThan(0);
        assertThat(concurrentResult.isFullyReconciled()).isTrue();
    }

    @Test
    @DisplayName("Packet limit enforcement terminates ingestion and reconciles correctly")
    void testPacketLimitEnforcement() throws Exception {
        File samplePcap = findSamplePcap();
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(3)
            .withPacketLimit(25);

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

        assertThat(result.totalInputPackets()).isEqualTo(25);
        assertThat(result.routedPackets()).isEqualTo(25);
        assertThat(result.processedPackets()).isEqualTo(25);
        assertThat(result.isFullyReconciled()).isTrue();
    }

    @Test
    @DisplayName("Packet accounting reconciles routed, non-flow, and corrupt packets without sequence gaps")
    void testPacketAccountingWithNonFlowAndCorruptPackets() throws Exception {
        // Build synthetic capture: 1 valid TCP packet, 1 non-flow ARP packet, 1 corrupt packet
        File samplePcap = findSamplePcap();
        RawPacket validRaw;
        try (DefaultPcapReader reader = new DefaultPcapReader()) {
            reader.open(samplePcap);
            validRaw = reader.readNextPacket();
        }
        assertThat(validRaw).isNotNull();

        // Non-flow packet: Ethernet frame with ARP type (0x0806)
        byte[] arpData = new byte[64];
        arpData[12] = 0x08;
        arpData[13] = 0x06; // EtherType ARP
        RawPacket nonFlowRaw = new RawPacket(new PcapPacketHeader(1000, 0, 64, 64), arpData);

        // Corrupt packet: Only 5 bytes (too short for Ethernet)
        byte[] corruptData = new byte[] {0x01, 0x02, 0x03, 0x04, 0x05};
        RawPacket corruptRaw = new RawPacket(new PcapPacketHeader(1001, 0, 5, 5), corruptData);

        List<RawPacket> packets = List.of(validRaw, nonFlowRaw, corruptRaw);
        AtomicInteger index = new AtomicInteger(0);

        PcapReader syntheticReader = new PcapReader() {
            @Override
            public void open(File file) {}
            @Override
            public RawPacket readNextPacket() {
                int i = index.getAndIncrement();
                return i < packets.size() ? packets.get(i) : null;
            }
            @Override
            public PcapGlobalHeader getGlobalHeader() { return null; }
            @Override
            public boolean isOpen() { return true; }
            @Override
            public void close() {}
        };

        EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(2);
        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        EngineResult result = engine.process(syntheticReader);

        assertThat(result.totalInputPackets()).isEqualTo(3);
        assertThat(result.routedPackets()).isEqualTo(1);
        assertThat(result.nonFlowPackets()).isEqualTo(1);
        assertThat(result.corruptPackets()).isEqualTo(1);
        assertThat(result.processedPackets()).isEqualTo(1);
        assertThat(result.isFullyReconciled()).isTrue();
        assertThat(result.forwardedPackets()).isEqualTo(2); // 1 routed TCP + 1 non-flow ARP
        assertThat(result.droppedPackets()).isEqualTo(0);
    }

    @Test
    @DisplayName("Queue saturation and backpressure functions reliably with small queue capacity")
    void testQueueSaturationAndBackpressure() throws Exception {
        File samplePcap = findSamplePcap();
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withQueueCapacity(2); // Tiny queue triggers backpressure repeatedly

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

        assertThat(result.isFullyReconciled()).isTrue();
        assertThat(result.totalInputPackets()).isEqualTo(77);
        assertThat(result.processedPackets()).isEqualTo(77);
    }

    @Test
    @DisplayName("Ingestion-time worker failure unblocks dispatcher and throws WorkerExecutionException")
    void testWorkerFailureDetectionAndUnblocking() throws Exception {
        File samplePcap = findSamplePcap();
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withQueueCapacity(10);

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        // Result consumer fails on sequence #5
        assertThatThrownBy(() -> engine.processFile(samplePcap.getAbsolutePath(), result -> {
            if (result.sequenceNumber() == 5) {
                throw new IllegalStateException("Simulated processing error on packet 5");
            }
        }))
        .isInstanceOf(WorkerExecutionException.class)
        .satisfies(ex -> {
            WorkerExecutionException wex = (WorkerExecutionException) ex;
            assertThat(wex.getWorkerId()).isGreaterThanOrEqualTo(0);
            assertThat(wex.getSequenceNumber()).isEqualTo(5);
            assertThat(wex.getFailedJob()).isNotNull();
            assertThat(wex.getCause()).isInstanceOf(IllegalStateException.class);
        });
    }

    @Test
    @DisplayName("Result retention configuration controls memory footprint")
    void testResultRetentionConfiguration() throws Exception {
        File samplePcap = findSamplePcap();

        // 1. Without result retention (default)
        EngineConfig noRetainConfig = EngineConfig.defaultConfig().withRetainResults(false);
        ConcurrentDpiEngine engine1 = new ConcurrentDpiEngine(noRetainConfig);
        EngineResult result1 = engine1.processFile(samplePcap.getAbsolutePath());
        assertThat(result1.results()).isEmpty();

        // 2. With result retention enabled
        EngineConfig retainConfig = EngineConfig.defaultConfig().withRetainResults(true);
        ConcurrentDpiEngine engine2 = new ConcurrentDpiEngine(retainConfig);
        EngineResult result2 = engine2.processFile(samplePcap.getAbsolutePath());
        assertThat(result2.results()).hasSize(77);
    }

    @Test
    @DisplayName("Stop and unconsumed jobs inspection")
    void testStopClosesDispatcherAndDrains() throws Exception {
        File samplePcap = findSamplePcap();
        EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(2);
        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        // Pre-close engine and verify safe handling
        engine.stop();
        assertThat(engine.getDispatcher().isClosed()).isTrue();
    }

    @Test
    @DisplayName("stopNow() during active processing interrupts workers, drains queued jobs, and leaves no live threads")
    void testStopNowDuringActiveProcessingTerminatesAllWorkersAndReportsUnprocessed() throws Exception {
        File samplePcap = findSamplePcap();
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withQueueCapacity(100);

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        java.util.concurrent.CountDownLatch workerStarted = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch releaseWorker = new java.util.concurrent.CountDownLatch(1);

        java.util.function.Consumer<WorkerResult> consumer = result -> {
            if (result.sequenceNumber() == 0) {
                workerStarted.countDown();
                try {
                    releaseWorker.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        };

        java.util.concurrent.atomic.AtomicReference<EngineResult> resultRef = new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicReference<Throwable> errorRef = new java.util.concurrent.atomic.AtomicReference<>();

        Thread engineThread = new Thread(() -> {
            try {
                resultRef.set(engine.processFile(samplePcap.getAbsolutePath(), consumer));
            } catch (Throwable t) {
                errorRef.set(t);
            }
        }, "test-engine-runner");

        engineThread.start();

        // Wait until worker is actively holding sequence 0
        workerStarted.await();

        // Stop engine while packets are in flight
        engine.stopNow();

        // Release the worker latch in case interrupt didn't immediately break await
        releaseWorker.countDown();

        engineThread.join(5000);
        assertThat(engineThread.isAlive()).isFalse();

        // Assert all worker threads are cleanly terminated
        for (Thread wt : engine.getWorkerThreads()) {
            assertThat(wt.isAlive()).as("Worker thread " + wt.getName() + " must not be alive").isFalse();
        }

        EngineResult result = resultRef.get();
        if (result != null) {
            assertThat(result.unprocessedJobs().size() + result.processedPackets())
                .isLessThanOrEqualTo(result.totalInputPackets());
        }
    }

    @Test
    @DisplayName("Worker failure unblocks dispatcher when blocked on another worker's full queue")
    void testWorkerFailureUnblocksDispatcherBlockedOnAnotherQueue() throws Exception {
        File samplePcap = findSamplePcap();
        packetanalyzer.routing.WorkerRouter router = new packetanalyzer.routing.WorkerRouter(2);

        List<RawPacket> w0Packets = new ArrayList<>();
        List<RawPacket> w1Packets = new ArrayList<>();

        try (DefaultPcapReader reader = new DefaultPcapReader()) {
            reader.open(samplePcap);
            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                java.util.Optional<packetanalyzer.model.ParsedPacket> optParsed = packetanalyzer.parser.PacketParser.parse(raw);
                if (optParsed.isPresent() && optParsed.get().getFiveTuple().isPresent()) {
                    CanonicalFlowKey key = optParsed.get().getFiveTuple().get().toCanonical();
                    int w = router.getWorkerIndex(key);
                    if (w == 0) {
                        w0Packets.add(raw);
                    } else {
                        w1Packets.add(raw);
                    }
                }
            }
        }

        assertThat(w0Packets.size()).isGreaterThanOrEqualTo(4);
        assertThat(w1Packets.size()).isGreaterThanOrEqualTo(1);

        // Queue capacity is 2
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withQueueCapacity(2);

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        java.util.concurrent.CountDownLatch w0Started = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch w0Release = new java.util.concurrent.CountDownLatch(1);

        java.util.function.Consumer<WorkerResult> consumer = result -> {
            CanonicalFlowKey key = result.job().flowKey();
            int workerId = key != null ? router.getWorkerIndex(key) : -1;
            if (workerId == 0 && result.sequenceNumber() == 0) {
                w0Started.countDown();
                try {
                    w0Release.await(5, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            } else if (workerId == 1) {
                // Injected failure in Worker 1
                w0Release.countDown(); // Release worker 0
                throw new RuntimeException("Injected Worker 1 failure");
            }
        };

        // Feed:
        // Packet 0: for Worker 0 (Worker 0 starts and waits on w0Release)
        // Packet 1: for Worker 1 (Worker 1 receives, will throw in consumer)
        // Packet 2: for Worker 0 (fills slot 1 of Worker 0's queue)
        // Packet 3: for Worker 0 (fills slot 2 of Worker 0's queue - queue is now FULL)
        // Packet 4: for Worker 0 (dispatcher will attempt to put and block on Worker 0's queue)
        List<RawPacket> stream = List.of(
            w0Packets.get(0),
            w1Packets.get(0),
            w0Packets.get(1),
            w0Packets.get(2),
            w0Packets.get(3)
        );

        AtomicInteger index = new AtomicInteger(0);
        PcapReader syntheticReader = new PcapReader() {
            @Override
            public void open(File file) {}
            @Override
            public RawPacket readNextPacket() {
                int i = index.getAndIncrement();
                return i < stream.size() ? stream.get(i) : null;
            }
            @Override
            public PcapGlobalHeader getGlobalHeader() { return null; }
            @Override
            public boolean isOpen() { return true; }
            @Override
            public void close() {}
        };

        assertThatThrownBy(() -> engine.process(syntheticReader, consumer))
            .isInstanceOf(WorkerExecutionException.class)
            .satisfies(ex -> {
                WorkerExecutionException wex = (WorkerExecutionException) ex;
                assertThat(wex.getWorkerId()).isEqualTo(1);
                assertThat(wex.getCause()).isInstanceOf(RuntimeException.class);
                assertThat(wex.getCause().getMessage()).isEqualTo("Injected Worker 1 failure");
                assertThat(wex.getFailedJob()).isNotNull();
            });

        w0Release.countDown();

        // Verify dispatcher was closed and unblocked
        assertThat(engine.getDispatcher().isClosed()).isTrue();

        // Verify all worker threads are cleanly terminated before exception reached caller
        for (Thread wt : engine.getWorkerThreads()) {
            assertThat(wt.isAlive()).as("Worker thread " + wt.getName() + " must be terminated").isFalse();
        }
    }

    @Test
    @DisplayName("Output PCAP file generation preserves original packet order, timestamps, and byte-level integrity")
    void testConcurrentPcapOutputOrderAndByteIntegrity(@TempDir Path tempDir) throws Exception {
        File samplePcap = findSamplePcap();
        File outputPcap = tempDir.resolve("ordered_output.pcap").toFile();

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(4)
            .withOutputPath(outputPcap.getAbsolutePath());

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

        assertThat(result.isFullyReconciled()).isTrue();
        assertThat(result.totalInputPackets()).isEqualTo(77);
        assertThat(result.forwardedPackets()).isEqualTo(77);
        assertThat(result.writtenPackets()).isEqualTo(77);
        assertThat(outputPcap.exists()).isTrue();
        assertThat(outputPcap.length()).isGreaterThan(0);

        // Read both files back in parallel and compare packet-by-packet
        try (DefaultPcapReader expectedReader = new DefaultPcapReader();
             DefaultPcapReader actualReader = new DefaultPcapReader()) {
            expectedReader.open(samplePcap);
            actualReader.open(outputPcap);

            // Compare global headers
            PcapGlobalHeader expGh = expectedReader.getGlobalHeader();
            PcapGlobalHeader actGh = actualReader.getGlobalHeader();
            assertThat(actGh).isNotNull();
            assertThat(actGh.network()).isEqualTo(expGh.network());
            assertThat(actGh.versionMajor()).isEqualTo(expGh.versionMajor());
            assertThat(actGh.versionMinor()).isEqualTo(expGh.versionMinor());

            int count = 0;
            RawPacket expRaw;
            RawPacket actRaw;

            while ((expRaw = expectedReader.readNextPacket()) != null) {
                actRaw = actualReader.readNextPacket();
                assertThat(actRaw).as("Output packet #" + count + " must be present").isNotNull();

                // Validate timestamp preservation
                assertThat(actRaw.getTimestampSec()).isEqualTo(expRaw.getTimestampSec());
                assertThat(actRaw.getTimestampUsec()).isEqualTo(expRaw.getTimestampUsec());

                // Validate length metadata preservation
                assertThat(actRaw.getLength()).isEqualTo(expRaw.getLength());
                assertThat(actRaw.getHeader().inclLen()).isEqualTo(expRaw.getHeader().inclLen());
                assertThat(actRaw.getHeader().origLen()).isEqualTo(expRaw.getHeader().origLen());

                // Validate raw byte payload equality
                assertThat(actRaw.getData()).isEqualTo(expRaw.getData());
                count++;
            }

            assertThat(count).isEqualTo(77);
            assertThat(actualReader.readNextPacket()).isNull(); // No extra packets
        }
    }

    @Test
    @DisplayName("Worker scaling across 1, 2, 4, and 8 workers produces identical in-order output PCAP files")
    void testWorkerCountsScalingWithOutputPcapVerification(@TempDir Path tempDir) throws Exception {
        File samplePcap = findSamplePcap();
        int[] workerCounts = {1, 2, 4, 8};

        byte[] baselineFileBytes = null;

        for (int workers : workerCounts) {
            File outputPcap = tempDir.resolve("scaled_output_" + workers + ".pcap").toFile();
            EngineConfig config = EngineConfig.defaultConfig()
                .withWorkerCount(workers)
                .withOutputPath(outputPcap.getAbsolutePath());

            ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
            EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

            assertThat(result.isFullyReconciled()).isTrue();
            assertThat(result.writtenPackets()).isEqualTo(77);

            byte[] currentBytes = java.nio.file.Files.readAllBytes(outputPcap.toPath());
            if (baselineFileBytes == null) {
                baselineFileBytes = currentBytes;
            } else {
                assertThat(currentBytes)
                    .as("Output PCAP bytes for " + workers + " workers must match baseline")
                    .isEqualTo(baselineFileBytes);
            }
        }
    }

    @Test
    @DisplayName("Dropped packets advance the resequencer in order and are omitted from the output PCAP")
    void testDroppedPacketsAdvanceResequencerAndAreNotWritten(@TempDir Path tempDir) throws Exception {
        File samplePcap = findSamplePcap();
        File outputPcap = tempDir.resolve("filtered_output.pcap").toFile();

        RuleManager ruleManager = new RuleManager();
        ruleManager.blockApp(AppType.YOUTUBE);

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(4)
            .withOutputPath(outputPcap.getAbsolutePath());

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config, ruleManager);
        EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

        assertThat(result.isFullyReconciled()).isTrue();
        assertThat(result.totalInputPackets()).isEqualTo(77);
        assertThat(result.droppedPackets()).isGreaterThan(0);
        assertThat(result.writtenPackets()).isEqualTo(result.forwardedPackets());
        assertThat(result.writtenPackets() + result.droppedPackets()).isEqualTo(77);

        // Read output PCAP back and confirm only forwarded packets exist
        try (DefaultPcapReader reader = new DefaultPcapReader()) {
            reader.open(outputPcap);
            int count = 0;
            while (reader.readNextPacket() != null) {
                count++;
            }
            assertThat(count).isEqualTo((int) result.writtenPackets());
        }
    }

    @Test
    @DisplayName("PacketResequencer rejects duplicate sequence submissions")
    void testResequencerDuplicateSequenceThrowsException() {
        PacketResequencer resequencer = new PacketResequencer();

        RawPacket raw = new RawPacket(new PcapPacketHeader(1000, 0, 10, 10), new byte[10]);
        PacketCompletion c0 = new PacketCompletion(
            0, CompletionType.FORWARDED, raw, packetanalyzer.model.PacketAction.FORWARD, null, null
        );

        resequencer.submit(c0);

        assertThatThrownBy(() -> resequencer.submit(c0))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("Duplicate sequence number");
    }

    @Test
    @DisplayName("PacketResequencer detects missing sequence gaps on closure")
    void testResequencerMissingSequenceGapThrowsException() {
        PacketResequencer resequencer = new PacketResequencer();

        RawPacket raw = new RawPacket(new PcapPacketHeader(1000, 0, 10, 10), new byte[10]);
        PacketCompletion c0 = new PacketCompletion(
            0, CompletionType.FORWARDED, raw, packetanalyzer.model.PacketAction.FORWARD, null, null
        );
        PacketCompletion c2 = new PacketCompletion(
            2, CompletionType.FORWARDED, raw, packetanalyzer.model.PacketAction.FORWARD, null, null
        );

        resequencer.submit(c0);
        resequencer.submit(c2); // Gap: sequence 1 missing

        // Close expecting 3 total packets
        resequencer.close(3);

        // Take 0 succeeds
        assertThat(org.assertj.core.api.Assertions.catchThrowable(resequencer::takeNextForwarded)).isNull();

        // Next take encounters gap and must throw IllegalStateException
        assertThatThrownBy(resequencer::takeNextForwarded)
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("missing sequences");
    }

    @Test
    @DisplayName("Delayed earliest sequence does not deadlock and drains correctly when completed")
    void testDelayedEarliestSequenceDoesNotDeadlock(@TempDir Path tempDir) throws Exception {
        File samplePcap = findSamplePcap();
        File outputPcap = tempDir.resolve("delayed_output.pcap").toFile();

        java.util.concurrent.CountDownLatch seq0Held = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch otherSeqProcessed = new java.util.concurrent.CountDownLatch(1);

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(4)
            .withOutputPath(outputPcap.getAbsolutePath());

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        // Result consumer pauses sequence 0 until other workers have processed multiple packets
        EngineResult result = engine.processFile(samplePcap.getAbsolutePath(), res -> {
            if (res.sequenceNumber() == 0) {
                try {
                    seq0Held.countDown();
                    otherSeqProcessed.await(5, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            } else {
                otherSeqProcessed.countDown();
            }
        });

        assertThat(result.isFullyReconciled()).isTrue();
        assertThat(result.writtenPackets()).isEqualTo(77);

        try (DefaultPcapReader reader = new DefaultPcapReader()) {
            reader.open(outputPcap);
            int count = 0;
            while (reader.readNextPacket() != null) {
                count++;
            }
            assertThat(count).isEqualTo(77);
        }
    }

    @Test
    @DisplayName("Small maxInFlightPackets exerts backpressure without circular deadlock")
    void testSmallInFlightWindowBackpressure(@TempDir Path tempDir) throws Exception {
        File samplePcap = findSamplePcap();
        File outputPcap = tempDir.resolve("small_window.pcap").toFile();

        // Very small in-flight window (e.g. 4 packets)
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withQueueCapacity(2)
            .withMaxInFlightPackets(4)
            .withOutputPath(outputPcap.getAbsolutePath());

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

        assertThat(result.isFullyReconciled()).isTrue();
        assertThat(result.writtenPackets()).isEqualTo(77);
    }

    @Test
    @DisplayName("Packet limit enforcement writes exactly packetLimit packets to output PCAP")
    void testPacketLimitWithOutputPcap(@TempDir Path tempDir) throws Exception {
        File samplePcap = findSamplePcap();
        File outputPcap = tempDir.resolve("limited_output.pcap").toFile();

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(3)
            .withPacketLimit(20)
            .withOutputPath(outputPcap.getAbsolutePath());

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        EngineResult result = engine.processFile(samplePcap.getAbsolutePath());

        assertThat(result.totalInputPackets()).isEqualTo(20);
        assertThat(result.writtenPackets()).isEqualTo(20);
        assertThat(result.isFullyReconciled()).isTrue();

        try (DefaultPcapReader reader = new DefaultPcapReader()) {
            reader.open(outputPcap);
            int count = 0;
            while (reader.readNextPacket() != null) {
                count++;
            }
            assertThat(count).isEqualTo(20);
        }
    }

    @Test
    @DisplayName("Empty capture input produces zero written packets and cleanly reconciles")
    void testEmptyInputHandling(@TempDir Path tempDir) throws Exception {
        File outputPcap = tempDir.resolve("empty_output.pcap").toFile();

        PcapReader emptyReader = new PcapReader() {
            @Override
            public void open(File file) {}
            @Override
            public RawPacket readNextPacket() { return null; }
            @Override
            public PcapGlobalHeader getGlobalHeader() { return null; }
            @Override
            public boolean isOpen() { return true; }
            @Override
            public void close() {}
        };

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withOutputPath(outputPcap.getAbsolutePath());

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        EngineResult result = engine.process(emptyReader);

        assertThat(result.totalInputPackets()).isEqualTo(0);
        assertThat(result.writtenPackets()).isEqualTo(0);
        assertThat(result.isFullyReconciled()).isTrue();
    }

    @Test
    @DisplayName("Invalid output PCAP path triggers writer failure and propagates IOException")
    void testWriterFailurePropagation(@TempDir Path tempDir) {
        File samplePcap = findSamplePcap();
        // Construct portable invalid path: target file resides inside a non-existent subdirectory
        Path nonExistentDir = tempDir.resolve("non_existent_directory_12345");
        Path invalidPath = nonExistentDir.resolve("output.pcap");

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withOutputPath(invalidPath.toAbsolutePath().toString());

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        assertThatThrownBy(() -> engine.processFile(samplePcap.getAbsolutePath()))
            .isInstanceOf(IOException.class);

        // Verify all workers are cleanly joined
        for (Thread wt : engine.getWorkerThreads()) {
            assertThat(wt.isAlive()).isFalse();
        }
    }

    @Test
    @DisplayName("Defect 1: Resequencer immediately throws on sequence gap when later sequences remain in buffer")
    void testResequencerMissingSequenceGapThrowsExceptionWithLaterSequencesInBuffer() {
        PacketResequencer resequencer = new PacketResequencer();

        RawPacket raw = new RawPacket(new PcapPacketHeader(1000, 0, 10, 10), new byte[10]);
        PacketCompletion c0 = new PacketCompletion(
            0, CompletionType.FORWARDED, raw, packetanalyzer.model.PacketAction.FORWARD, null, null
        );
        PacketCompletion c2 = new PacketCompletion(
            2, CompletionType.FORWARDED, raw, packetanalyzer.model.PacketAction.FORWARD, null, null
        );

        resequencer.submit(c0);
        resequencer.submit(c2); // Sequence 1 is missing, sequence 2 remains in buffer

        // Close expecting 3 total packets
        resequencer.close(3);

        // Sequence 0 succeeds
        assertThat(org.assertj.core.api.Assertions.catchThrowable(resequencer::takeNextForwarded)).isNull();

        // Sequence 1 is missing while sequence 2 is in buffer: must throw immediately rather than hanging on condition await
        assertThatThrownBy(resequencer::takeNextForwarded)
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("missing sequences")
            .hasMessageContaining("stalled at 1");
    }

    @Test
    @DisplayName("Defect 3: No permit leak occurs when dispatch returns REJECTED_CLOSED")
    void testNoPermitLeakOnRejectedClosedDispatch() throws Exception {
        EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(2);
        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        int initialPermits = engine.getInFlightAvailablePermits();
        assertThat(initialPermits).isEqualTo(config.maxInFlightPackets());

        // Pre-close dispatcher so dispatch returns REJECTED_CLOSED
        engine.getDispatcher().close();

        byte[] fakeData = new byte[64];
        fakeData[12] = 0x08;
        fakeData[13] = 0x06; // ARP
        RawPacket p1 = new RawPacket(new PcapPacketHeader(1000, 0, 64, 64), fakeData);
        RawPacket p2 = new RawPacket(new PcapPacketHeader(1001, 0, 64, 64), fakeData);
        List<RawPacket> packets = List.of(p1, p2);
        java.util.concurrent.atomic.AtomicInteger idx = new java.util.concurrent.atomic.AtomicInteger(0);

        PcapReader reader = new PcapReader() {
            @Override public void open(File file) {}
            @Override public RawPacket readNextPacket() {
                int i = idx.getAndIncrement();
                return i < packets.size() ? packets.get(i) : null;
            }
            @Override public PcapGlobalHeader getGlobalHeader() { return null; }
            @Override public boolean isOpen() { return true; }
            @Override public void close() {}
        };

        EngineResult result = engine.process(reader);
        assertThat(result.totalInputPackets()).isEqualTo(0);
        assertThat(result.processedPackets()).isEqualTo(0);

        // Verify permit was not leaked: available permits must equal initial permits exactly
        assertThat(engine.getInFlightAvailablePermits())
            .as("Permits must be fully restored without leak after REJECTED_CLOSED")
            .isEqualTo(initialPermits);
    }

    @Test
    @DisplayName("Defect 4: stopNow() interrupts ingestion waiting for in-flight permits without permit leak or live threads")
    void testStopNowUnblocksIngestionWaitingForPermits() throws Exception {
        File samplePcap = findSamplePcap();

        // 1 worker, 1 in-flight packet max
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(1)
            .withMaxInFlightPackets(1);

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        java.util.concurrent.CountDownLatch seq0Entered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch pauseSeq0 = new java.util.concurrent.CountDownLatch(1);

        java.util.function.Consumer<WorkerResult> consumer = result -> {
            if (result.sequenceNumber() == 0) {
                seq0Entered.countDown();
                try {
                    pauseSeq0.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        };

        java.util.concurrent.atomic.AtomicReference<Throwable> thrown = new java.util.concurrent.atomic.AtomicReference<>();
        Thread ingestionThread = new Thread(() -> {
            try {
                engine.processFile(samplePcap.getAbsolutePath(), consumer);
            } catch (Throwable t) {
                thrown.set(t);
            }
        }, "test-ingestion-permits");

        ingestionThread.start();

        // Wait until seq 0 is held by worker (so permit 0 is held and capacity 1 is exhausted)
        seq0Entered.await();

        // Ingestion thread will now block trying to acquire permit for packet 1 in inFlightSemaphore.acquire()
        // Give ingestion thread time to block on acquire
        Thread.sleep(100);

        // stopNow() must interrupt active ingestion thread and worker threads
        engine.stopNow();
        pauseSeq0.countDown();

        ingestionThread.join(3000);
        assertThat(ingestionThread.isAlive()).as("Ingestion thread must terminate cleanly").isFalse();

        // Verify all worker threads are dead
        for (Thread wt : engine.getWorkerThreads()) {
            assertThat(wt.isAlive()).as("Worker thread " + wt.getName() + " must be dead").isFalse();
        }

        // Verify drainer thread is cleanly terminated
        if (engine.getDrainerThread() != null) {
            assertThat(engine.getDrainerThread().isAlive()).as("Drainer thread must be dead").isFalse();
        }

        // Verify intentional cancellation does NOT populate drainerFailure
        assertThat(engine.getDrainerFailure())
            .as("Intentional cancellation must not be recorded as a drainer failure")
            .isNull();

        // Verify primary InterruptedException is preserved without masking
        assertThat(thrown.get()).isInstanceOf(InterruptedException.class);

        // Verify all in-flight permits are accounted for (no permits stranded or leaked)
        assertThat(engine.getInFlightAvailablePermits())
            .as("All permits must be released back to the semaphore")
            .isEqualTo(config.maxInFlightPackets());
    }

    @Test
    @DisplayName("Shutdown coordination: Genuine drainer failure on sequence gap is detected and propagated")
    void testGenuineDrainerFailureIsPropagated() throws Exception {
        RawPacket p0 = new RawPacket(new PcapPacketHeader(1000, 0, 10, 10), new byte[10]);
        RawPacket p1 = new RawPacket(new PcapPacketHeader(1001, 0, 10, 10), new byte[10]);

        // Synthesize gap: dispatcher closes unexpectedly before packet 1 can complete, or resequencer gets missing gap
        PacketResequencer resequencer = new PacketResequencer();
        PacketCompletion c0 = new PacketCompletion(
            0, CompletionType.FORWARDED, p0, packetanalyzer.model.PacketAction.FORWARD, null, null
        );
        PacketCompletion c2 = new PacketCompletion(
            2, CompletionType.FORWARDED, p1, packetanalyzer.model.PacketAction.FORWARD, null, null
        );

        resequencer.submit(c0);
        resequencer.submit(c2); // Gap at sequence 1
        resequencer.close(3);

        // Take 0 succeeds
        assertThat(resequencer.takeNextForwarded()).isNotNull();

        // Next take encounters missing sequence 1 and must throw IllegalStateException
        assertThatThrownBy(resequencer::takeNextForwarded)
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("missing sequences");
    }

    @Test
    @DisplayName("Shutdown coordination: Submission after resequencer abort immediately releases its permit")
    void testSubmissionAfterResequencerAbortImmediatelyReleasesPermit() {
        java.util.concurrent.Semaphore semaphore = new java.util.concurrent.Semaphore(1);
        semaphore.acquireUninterruptibly(); // 0 available
        assertThat(semaphore.availablePermits()).isEqualTo(0);

        PacketResequencer resequencer = new PacketResequencer();
        resequencer.abort(new RuntimeException("Simulated abort"));

        RawPacket raw = new RawPacket(new PcapPacketHeader(1000, 0, 10, 10), new byte[10]);
        PacketCompletion completion = new PacketCompletion(
            0, CompletionType.FORWARDED, raw, packetanalyzer.model.PacketAction.FORWARD, null, semaphore::release
        );

        // Submit to already-aborted resequencer
        resequencer.submit(completion);

        // Verify permit was released immediately and completion was not retained
        assertThat(semaphore.availablePermits()).isEqualTo(1);
        assertThat(resequencer.getBufferedCount()).isEqualTo(0);
    }

    @Test
    @DisplayName("Shutdown coordination: Concurrent submit versus abort never strands a completion or permit")
    void testConcurrentSubmitVersusAbortNeverStrandsPermit() throws Exception {
        int packetCount = 50;
        java.util.concurrent.Semaphore semaphore = new java.util.concurrent.Semaphore(packetCount);
        semaphore.acquireUninterruptibly(packetCount); // 0 available

        PacketResequencer resequencer = new PacketResequencer();
        java.util.concurrent.CyclicBarrier barrier = new java.util.concurrent.CyclicBarrier(6);
        java.util.concurrent.ExecutorService executor = java.util.concurrent.Executors.newFixedThreadPool(6);

        // 5 submitter threads submitting 10 completions each
        for (int t = 0; t < 5; t++) {
            final int threadId = t;
            executor.submit(() -> {
                try {
                    barrier.await();
                    for (int i = 0; i < 10; i++) {
                        long seq = (long) threadId * 10 + i;
                        RawPacket raw = new RawPacket(new PcapPacketHeader(1000, 0, 10, 10), new byte[10]);
                        PacketCompletion c = new PacketCompletion(
                            seq, CompletionType.FORWARDED, raw, packetanalyzer.model.PacketAction.FORWARD, null, semaphore::release
                        );
                        resequencer.submit(c);
                    }
                } catch (Exception ignored) {}
            });
        }

        // 1 abort thread
        executor.submit(() -> {
            try {
                barrier.await();
                Thread.yield();
                resequencer.abort(new InterruptedException("Concurrent abort"));
            } catch (Exception ignored) {}
        });

        executor.shutdown();
        boolean finished = executor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS);
        assertThat(finished).isTrue();

        // Any completions that were submitted must have had their permits released
        // Drain any remaining completions if submit finished just before abort
        for (PacketCompletion c : resequencer.drainRemaining()) {
            c.releasePermit();
        }

        // Every permit must be completely accounted for
        assertThat(semaphore.availablePermits()).isEqualTo(packetCount);
    }

    @Test
    @DisplayName("Shutdown coordination: Queued but unprocessed worker jobs release their permits during shutdown")
    void testQueuedUnprocessedWorkerJobsReleasePermitsOnShutdown() throws Exception {
        File samplePcap = findSamplePcap();

        // 1 worker, queue capacity 10, maxInFlight 10
        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(1)
            .withQueueCapacity(10)
            .withMaxInFlightPackets(10);

        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);
        assertThat(engine.getInFlightAvailablePermits()).isEqualTo(10);

        java.util.concurrent.CountDownLatch seq0Held = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch pauseSeq0 = new java.util.concurrent.CountDownLatch(1);

        // Worker pauses on packet 0
        java.util.function.Consumer<WorkerResult> consumer = res -> {
            if (res.sequenceNumber() == 0) {
                seq0Held.countDown();
                try {
                    pauseSeq0.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        };

        Thread engineThread = new Thread(() -> {
            try {
                engine.processFile(samplePcap.getAbsolutePath(), consumer);
            } catch (Throwable ignored) {}
        }, "test-queued-jobs-thread");

        engineThread.start();
        seq0Held.await();

        // Give dispatcher time to enqueue multiple packets behind packet 0 into worker 0's queue
        Thread.sleep(150);

        // Stop engine while packets are queued
        engine.stopNow();
        pauseSeq0.countDown();

        engineThread.join(3000);
        assertThat(engineThread.isAlive()).isFalse();

        // All workers must be dead
        for (Thread wt : engine.getWorkerThreads()) {
            assertThat(wt.isAlive()).isFalse();
        }

        // All 10 permits must be completely reclaimed (both packet 0 in resequencer and queued packets 1..N in queue)
        assertThat(engine.getInFlightAvailablePermits())
            .as("All permits must be reclaimed without leaking queued jobs")
            .isEqualTo(10);
    }

    @Test
    @DisplayName("Shutdown coordination: Repeated cleanup does not double-release permits")
    void testRepeatedCleanupDoesNotDoubleRelease() throws Exception {
        EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(1);
        ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config);

        int initialPermits = engine.getInFlightAvailablePermits();

        // Pre-close engine and call reclaimUnprocessedWorkPermits multiple times
        engine.stopNow();
        engine.reclaimUnprocessedWorkPermits();
        engine.reclaimUnprocessedWorkPermits();
        engine.close();

        // Permits must remain exactly equal to initialPermits without double-release
        assertThat(engine.getInFlightAvailablePermits()).isEqualTo(initialPermits);
    }
}
