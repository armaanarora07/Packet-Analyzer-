package packetanalyzer.benchmark;

import packetanalyzer.concurrent.ConcurrentDpiEngine;
import packetanalyzer.concurrent.EngineConfig;
import packetanalyzer.concurrent.EngineMemoryReport;
import packetanalyzer.concurrent.EngineResult;
import packetanalyzer.dpi.DpiEngine;
import packetanalyzer.dpi.FlowRegistry;
import packetanalyzer.model.AppType;
import packetanalyzer.model.RawPacket;
import packetanalyzer.pcap.DefaultPcapReader;
import packetanalyzer.pcap.PcapReader;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.stats.DpiStatistics;

import java.io.File;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.TreeMap;

/**
 * Benchmark orchestration engine executing reproducible performance measurements.
 */
public class BenchmarkSuite {

    public record TargetDescriptor(String name, int workerCount) {}

    public BenchmarkReport run(BenchmarkConfig config) throws Exception {
        Objects.requireNonNull(config, "config cannot be null");

        // 1. Prepare packet source
        List<RawPacket> inMemoryPackets = null;
        File fileOnDisk = null;
        boolean tempFileCreated = false;

        if (config.mode() == BenchmarkConfig.BenchmarkMode.IN_MEMORY) {
            inMemoryPackets = SyntheticPcapGenerator.generatePackets(config.packetCount(), config.seed(), config.flowPoolSize());
        } else {
            // FILE_IO mode
            if (config.inputFile() != null && new File(config.inputFile()).exists()) {
                fileOnDisk = new File(config.inputFile());
            } else {
                fileOnDisk = File.createTempFile("benchmark_dataset_", ".pcap");
                fileOnDisk.deleteOnExit();
                tempFileCreated = true;
                SyntheticPcapGenerator.writeToPcapFile(config.packetCount(), config.seed(), config.flowPoolSize(), fileOnDisk);
            }
        }

        try {
            // 2. Warmup Phase across ALL configured engine targets
            if (config.warmupIterations() > 0) {
                runWarmup(config, inMemoryPackets, fileOnDisk);
            }

            // 3. Define target configurations
            List<TargetDescriptor> allTargets = new ArrayList<>();
            allTargets.add(new TargetDescriptor("Sequential", 0));
            for (int workers : config.workerCounts()) {
                allTargets.add(new TargetDescriptor("Concurrent-" + workers, workers));
            }

            Map<String, List<IterationRecord>> recordsByTarget = new LinkedHashMap<>();
            for (TargetDescriptor target : allTargets) {
                recordsByTarget.put(target.name(), new ArrayList<>());
            }

            // 4. Measurement Phase with deterministic, seed-shuffled execution order per round
            Random rng = new Random(config.seed());
            List<String> executionOrderLog = new ArrayList<>();

            for (int iter = 0; iter < config.measurementIterations(); iter++) {
                List<TargetDescriptor> roundTargets = new ArrayList<>(allTargets);
                Collections.shuffle(roundTargets, rng);

                for (TargetDescriptor target : roundTargets) {
                    executionOrderLog.add(String.format("Round %d: %s", iter + 1, target.name()));
                    IterationRecord rec = (target.workerCount() == 0)
                        ? runSequentialIteration(config, inMemoryPackets, fileOnDisk, iter + 1)
                        : runConcurrentIteration(config, target.workerCount(), inMemoryPackets, fileOnDisk, iter + 1);
                    recordsByTarget.get(target.name()).add(rec);
                }
            }

            // 5. Aggregate results
            List<BenchmarkResult> results = new ArrayList<>();
            List<IterationRecord> seqRecords = recordsByTarget.get("Sequential");
            BenchmarkResult seqResult = BenchmarkResult.aggregate("Sequential", 0, seqRecords, 0.0);
            results.add(seqResult);

            double baselineMeanMs = seqResult.wallClockMillis().mean();
            for (int workers : config.workerCounts()) {
                List<IterationRecord> concRecords = recordsByTarget.get("Concurrent-" + workers);
                BenchmarkResult concResult = BenchmarkResult.aggregate("Concurrent-" + workers, workers, concRecords, baselineMeanMs);
                results.add(concResult);
            }

            BenchmarkReport report = new BenchmarkReport(config, results, executionOrderLog);

            if (config.jsonOutputFile() != null && !config.jsonOutputFile().trim().isEmpty()) {
                report.writeJsonToFile(new File(config.jsonOutputFile()));
            }

            return report;
        } finally {
            if (tempFileCreated && fileOnDisk != null && fileOnDisk.exists()) {
                fileOnDisk.delete();
            }
        }
    }

    private void runWarmup(BenchmarkConfig config, List<RawPacket> inMemoryPackets, File fileOnDisk) throws Exception {
        for (int i = 0; i < config.warmupIterations(); i++) {
            // Warmup Sequential
            RuleManager rmSeq = createRuleManager(config.ruleScenario());
            DpiEngine seqEngine = new DpiEngine(rmSeq);
            try (PcapReader reader = openReader(config, inMemoryPackets, fileOnDisk)) {
                seqEngine.process(reader, null);
            }

            // Warmup Concurrent for EVERY configured worker count
            for (int workers : config.workerCounts()) {
                RuleManager rmConc = createRuleManager(config.ruleScenario());
                EngineConfig engineConfig = EngineConfig.defaultConfig()
                    .withWorkerCount(workers)
                    .withOutputPath(null)
                    .withRetainResults(false)
                    .withTrackLatency(config.trackLatency())
                    .withTrackMemory(config.trackMemory())
                    .withMemorySampleIntervalMs(config.memorySampleIntervalMs());
                try (ConcurrentDpiEngine concEngine = new ConcurrentDpiEngine(engineConfig, rmConc)) {
                    try (PcapReader reader = openReader(config, inMemoryPackets, fileOnDisk)) {
                        concEngine.process(reader, null, null);
                    }
                }
            }
        }
    }

    private IterationRecord runSequentialIteration(
        BenchmarkConfig config,
        List<RawPacket> inMemoryPackets,
        File fileOnDisk,
        int iterationIndex
    ) throws Exception {
        RuleManager ruleManager = createRuleManager(config.ruleScenario());
        DpiEngine engine = new DpiEngine(ruleManager);
        engine.setTrackDiagnostics(config.trackDiagnostics());

        File tempOutputFile = null;
        if (config.pcapOutputEnabled()) {
            tempOutputFile = File.createTempFile("benchmark_seq_out_", ".pcap");
        }

        boolean resetSuccess = false;
        MemoryProfiler.GcSnapshot gcBefore = null;
        DpiMemorySampler seqSampler = null;
        long startThreadAlloc = -1L;

        if (config.trackMemory()) {
            resetSuccess = MemoryProfiler.resetHeapPoolPeaks();
            gcBefore = MemoryProfiler.captureGcSnapshot();
            startThreadAlloc = MemoryProfiler.getCurrentThreadAllocatedBytes();
            seqSampler = new DpiMemorySampler(config.memorySampleIntervalMs());
            seqSampler.start();
        }

        long startCpu = getProcessCpuTimeNanos();
        long startNanos = System.nanoTime();
        long startMem = getUsedHeapBytes();

        try {
            try (PcapReader reader = openReader(config, inMemoryPackets, fileOnDisk)) {
                if (tempOutputFile != null) {
                    try (packetanalyzer.pcap.PcapWriter writer = new packetanalyzer.pcap.PcapWriter(tempOutputFile, reader.getByteOrder())) {
                        writer.writeGlobalHeader(reader.getGlobalHeader());
                        engine.process(reader, writer);
                    }
                } else {
                    engine.process(reader, null);
                }
            }
        } finally {
            if (seqSampler != null) {
                try {
                    seqSampler.close();
                } catch (Throwable ignored) {}
            }
            if (tempOutputFile != null && tempOutputFile.exists()) {
                tempOutputFile.delete();
            }
        }

        long elapsedNanos = System.nanoTime() - startNanos;
        long cpuNanos = Math.max(0, getProcessCpuTimeNanos() - startCpu);
        long endMem = getUsedHeapBytes();
        long memBytes = Math.max(0, endMem - startMem);

        MemorySnapshot memSnapshot = null;
        if (config.trackMemory()) {
            MemoryProfiler.GcSnapshot gcAfter = MemoryProfiler.captureGcSnapshot();
            MemoryProfiler.GcDelta gcDelta = MemoryProfiler.calculateGcDelta(gcBefore, gcAfter);
            Map<String, Long> poolPeaks = MemoryProfiler.getHeapPoolPeaks();
            long poolPeaksSum = MemoryProfiler.calculatePoolPeaksSum(poolPeaks, resetSuccess);
            long threadAlloc = (startThreadAlloc >= 0)
                ? Math.max(0, MemoryProfiler.getCurrentThreadAllocatedBytes() - startThreadAlloc)
                : -1L;
            long peakSampled = seqSampler != null ? seqSampler.getPeakSampledBytes() : -1L;
            String samplerStatus = seqSampler != null ? seqSampler.getTerminationStatus() : "DISABLED";

            memSnapshot = new MemorySnapshot(
                startMem,
                endMem,
                MemoryProfiler.getCommittedHeapBytes(),
                MemoryProfiler.getMaxHeapBytes(),
                peakSampled,
                poolPeaks,
                poolPeaksSum,
                resetSuccess,
                gcDelta.youngCollections(),
                gcDelta.youngTimeMs(),
                gcDelta.oldCollections(),
                gcDelta.oldTimeMs(),
                threadAlloc,
                MemoryProfiler.isThreadAllocSupported(),
                samplerStatus
            );
        }

        DpiStatistics stats = engine.getStatistics();
        FlowRegistry registry = engine.getConnectionTracker();
        int activeFlows = registry != null ? registry.getActiveCount() : 0;
        Map<AppType, Integer> appDist = extractAppDistribution(registry);

        return new IterationRecord(
            iterationIndex,
            elapsedNanos,
            cpuNanos,
            memBytes,
            stats.getTotalPackets(),
            stats.getTotalBytes(),
            stats.getForwardedPackets(),
            stats.getDroppedPackets(),
            stats.getTcpPackets(),
            stats.getUdpPackets(),
            stats.getOtherPackets(),
            activeFlows,
            appDist,
            null,
            memSnapshot,
            engine.getDiagnosticsReport().orElse(null)
        );
    }

    private IterationRecord runConcurrentIteration(
        BenchmarkConfig config,
        int workerCount,
        List<RawPacket> inMemoryPackets,
        File fileOnDisk,
        int iterationIndex
    ) throws Exception {
        RuleManager ruleManager = createRuleManager(config.ruleScenario());

        File tempOutputFile = null;
        if (config.pcapOutputEnabled()) {
            tempOutputFile = File.createTempFile("benchmark_conc_out_", ".pcap");
        }

        String outputPath = tempOutputFile != null ? tempOutputFile.getAbsolutePath() : null;

        EngineConfig engineConfig = EngineConfig.defaultConfig()
            .withWorkerCount(workerCount)
            .withOutputPath(outputPath)
            .withRetainResults(false)
            .withTrackLatency(config.trackLatency())
            .withTrackMemory(config.trackMemory())
            .withMemorySampleIntervalMs(config.memorySampleIntervalMs())
            .withTrackDiagnostics(config.trackDiagnostics());

        boolean resetSuccess = false;
        MemoryProfiler.GcSnapshot gcBefore = null;
        if (config.trackMemory()) {
            resetSuccess = MemoryProfiler.resetHeapPoolPeaks();
            gcBefore = MemoryProfiler.captureGcSnapshot();
        }

        long startCpu = getProcessCpuTimeNanos();
        long startNanos = System.nanoTime();
        long startMem = getUsedHeapBytes();

        EngineResult result;
        try {
            try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(engineConfig, ruleManager)) {
                try (PcapReader reader = openReader(config, inMemoryPackets, fileOnDisk)) {
                    result = engine.process(reader, outputPath, null);
                }
            }
        } finally {
            if (tempOutputFile != null && tempOutputFile.exists()) {
                tempOutputFile.delete();
            }
        }

        long elapsedNanos = System.nanoTime() - startNanos;
        long cpuNanos = Math.max(0, getProcessCpuTimeNanos() - startCpu);
        long endMem = getUsedHeapBytes();
        long memBytes = Math.max(0, endMem - startMem);

        MemorySnapshot memSnapshot = null;
        if (config.trackMemory()) {
            MemoryProfiler.GcSnapshot gcAfter = MemoryProfiler.captureGcSnapshot();
            MemoryProfiler.GcDelta gcDelta = MemoryProfiler.calculateGcDelta(gcBefore, gcAfter);
            Map<String, Long> poolPeaks = MemoryProfiler.getHeapPoolPeaks();
            long poolPeaksSum = MemoryProfiler.calculatePoolPeaksSum(poolPeaks, resetSuccess);
            EngineMemoryReport memReport = result.memoryReport();

            if (memReport != null) {
                memSnapshot = new MemorySnapshot(
                    startMem,
                    endMem,
                    MemoryProfiler.getCommittedHeapBytes(),
                    MemoryProfiler.getMaxHeapBytes(),
                    memReport.peakSampledHeapBytes(),
                    poolPeaks,
                    poolPeaksSum,
                    resetSuccess,
                    gcDelta.youngCollections(),
                    gcDelta.youngTimeMs(),
                    gcDelta.oldCollections(),
                    gcDelta.oldTimeMs(),
                    memReport.totalEngineThreadAllocatedBytes(),
                    memReport.allocationTrackingSupported(),
                    memReport.samplerTerminationStatus()
                );
            }
        }

        DpiStatistics stats = result.statistics();
        FlowRegistry registry = result.flowRegistry();
        int activeFlows = registry != null ? registry.getActiveCount() : 0;
        Map<AppType, Integer> appDist = extractAppDistribution(registry);

        return new IterationRecord(
            iterationIndex,
            elapsedNanos,
            cpuNanos,
            memBytes,
            stats.getTotalPackets(),
            stats.getTotalBytes(),
            stats.getForwardedPackets(),
            stats.getDroppedPackets(),
            stats.getTcpPackets(),
            stats.getUdpPackets(),
            stats.getOtherPackets(),
            activeFlows,
            appDist,
            result.latencyReport(),
            memSnapshot,
            result.diagnosticsReport()
        );
    }

    public static Map<AppType, Integer> extractAppDistribution(FlowRegistry registry) {
        Map<AppType, Integer> map = new TreeMap<>();
        if (registry != null) {
            registry.forEach(conn -> map.merge(conn.getAppType(), 1, Integer::sum));
        }
        return Collections.unmodifiableMap(map);
    }

    public static RuleManager createRuleManager(BenchmarkConfig.RuleScenario scenario) {
        RuleManager rm = new RuleManager();
        if (scenario == BenchmarkConfig.RuleScenario.RULE_EVALUATION) {
            // Apply standard representative filtering rules
            rm.blockApp(AppType.YOUTUBE);
            rm.blockDomain("*.facebook.com");
            rm.blockDomain("*.tiktok.com");
            rm.blockPort(8080);
            rm.blockIp("10.1.1.15");
        }
        return rm;
    }

    private PcapReader openReader(BenchmarkConfig config, List<RawPacket> inMemoryPackets, File fileOnDisk) throws IOException {
        if (config.mode() == BenchmarkConfig.BenchmarkMode.IN_MEMORY) {
            return new InMemoryPcapReader(inMemoryPackets);
        } else {
            DefaultPcapReader reader = new DefaultPcapReader();
            reader.open(fileOnDisk);
            return reader;
        }
    }

    private static long getProcessCpuTimeNanos() {
        try {
            OperatingSystemMXBean osBean = ManagementFactory.getOperatingSystemMXBean();
            if (osBean instanceof com.sun.management.OperatingSystemMXBean sunBean) {
                return sunBean.getProcessCpuTime();
            }
        } catch (Throwable ignored) {}
        return System.nanoTime();
    }

    private static long getUsedHeapBytes() {
        return MemoryProfiler.getUsedHeapBytes();
    }
}
