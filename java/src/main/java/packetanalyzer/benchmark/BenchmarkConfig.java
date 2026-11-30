package packetanalyzer.benchmark;

import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Configuration parameters governing benchmark execution.
 */
public record BenchmarkConfig(
    int packetCount,
    int warmupIterations,
    int measurementIterations,
    List<Integer> workerCounts,
    BenchmarkMode mode,
    RuleScenario ruleScenario,
    long seed,
    String inputFile,
    String jsonOutputFile,
    boolean trackLatency,
    boolean trackMemory,
    int memorySampleIntervalMs,
    boolean pcapOutputEnabled,
    int flowPoolSize,
    boolean trackDiagnostics
) {

    public enum BenchmarkMode {
        /**
         * Mode A: In-memory pre-allocated packet buffer.
         * Eliminates disk read I/O, file cache variations, and storage contention.
         */
        IN_MEMORY,

        /**
         * Mode B: File-based end-to-end pipeline.
         * Reads from a synthetic or real .pcap file on disk.
         */
        FILE_IO
    }

    public enum RuleScenario {
        /**
         * Baseline DPI flow tracking and L7 application classification without active block rules.
         */
        BASELINE,

        /**
         * Active rule evaluation checking domains, applications, ports, and IP rules for each flow.
         */
        RULE_EVALUATION
    }

    public static final int DEFAULT_PACKET_COUNT = 100_000;
    public static final int DEFAULT_WARMUP_ITERATIONS = 3;
    public static final int DEFAULT_MEASUREMENT_ITERATIONS = 7;
    public static final List<Integer> DEFAULT_WORKER_COUNTS = List.of(1, 2, 4, 8);
    public static final long DEFAULT_SEED = 42L;
    public static final int DEFAULT_MEMORY_SAMPLE_INTERVAL_MS = DpiMemorySampler.DEFAULT_SAMPLE_INTERVAL_MS;

    /**
     * Backward-compatible 14-parameter constructor without diagnostics tracking.
     */
    public BenchmarkConfig(int packetCount,
                           int warmupIterations,
                           int measurementIterations,
                           List<Integer> workerCounts,
                           BenchmarkMode mode,
                           RuleScenario ruleScenario,
                           long seed,
                           String inputFile,
                           String jsonOutputFile,
                           boolean trackLatency,
                           boolean trackMemory,
                           int memorySampleIntervalMs,
                           boolean pcapOutputEnabled,
                           int flowPoolSize) {
        this(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario,
             seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, false);
    }

    /**
     * Backward-compatible 10-parameter constructor without memory profiling or pcap output options.
     */
    public BenchmarkConfig(int packetCount,
                           int warmupIterations,
                           int measurementIterations,
                           List<Integer> workerCounts,
                           BenchmarkMode mode,
                           RuleScenario ruleScenario,
                           long seed,
                           String inputFile,
                           String jsonOutputFile,
                           boolean trackLatency) {
        this(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario,
             seed, inputFile, jsonOutputFile, trackLatency, false, DEFAULT_MEMORY_SAMPLE_INTERVAL_MS, false, -1, false);
    }

    /**
     * Backward-compatible 9-parameter constructor.
     */
    public BenchmarkConfig(int packetCount,
                           int warmupIterations,
                           int measurementIterations,
                           List<Integer> workerCounts,
                           BenchmarkMode mode,
                           RuleScenario ruleScenario,
                           long seed,
                           String inputFile,
                           String jsonOutputFile) {
        this(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario,
             seed, inputFile, jsonOutputFile, false, false, DEFAULT_MEMORY_SAMPLE_INTERVAL_MS, false, -1, false);
    }

    public BenchmarkConfig {
        if (packetCount <= 0) {
            throw new IllegalArgumentException("packetCount must be > 0, got: " + packetCount);
        }
        if (warmupIterations < 0) {
            throw new IllegalArgumentException("warmupIterations must be >= 0, got: " + warmupIterations);
        }
        if (measurementIterations <= 0) {
            throw new IllegalArgumentException("measurementIterations must be > 0, got: " + measurementIterations);
        }
        if (memorySampleIntervalMs <= 0) {
            throw new IllegalArgumentException("memorySampleIntervalMs must be > 0, got: " + memorySampleIntervalMs);
        }
        workerCounts = workerCounts != null ? List.copyOf(workerCounts) : DEFAULT_WORKER_COUNTS;
        mode = mode != null ? mode : BenchmarkMode.IN_MEMORY;
        ruleScenario = ruleScenario != null ? ruleScenario : RuleScenario.BASELINE;
    }

    public static BenchmarkConfig defaultConfig() {
        return new BenchmarkConfig(
            DEFAULT_PACKET_COUNT,
            DEFAULT_WARMUP_ITERATIONS,
            DEFAULT_MEASUREMENT_ITERATIONS,
            DEFAULT_WORKER_COUNTS,
            BenchmarkMode.IN_MEMORY,
            RuleScenario.BASELINE,
            DEFAULT_SEED,
            null,
            null,
            false,
            false,
            DEFAULT_MEMORY_SAMPLE_INTERVAL_MS,
            false,
            -1,
            false
        );
    }

    public BenchmarkConfig withPacketCount(int count) {
        return new BenchmarkConfig(count, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withWarmupIterations(int warmup) {
        return new BenchmarkConfig(packetCount, warmup, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withMeasurementIterations(int iterations) {
        return new BenchmarkConfig(packetCount, warmupIterations, iterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withWorkerCounts(List<Integer> counts) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, counts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withMode(BenchmarkMode m) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, m, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withRuleScenario(RuleScenario scenario) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, scenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withSeed(long s) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, s, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withInputFile(String file) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, file, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withJsonOutputFile(String file) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, file, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withTrackLatency(boolean track) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, track, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withTrackMemory(boolean track) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, track, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withMemorySampleIntervalMs(int ms) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, ms, pcapOutputEnabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withPcapOutputEnabled(boolean enabled) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, enabled, flowPoolSize, trackDiagnostics);
    }

    public BenchmarkConfig withFlowPoolSize(int size) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, size, trackDiagnostics);
    }

    public BenchmarkConfig withTrackDiagnostics(boolean track) {
        return new BenchmarkConfig(packetCount, warmupIterations, measurementIterations, workerCounts, mode, ruleScenario, seed, inputFile, jsonOutputFile, trackLatency, trackMemory, memorySampleIntervalMs, pcapOutputEnabled, flowPoolSize, track);
    }
}
