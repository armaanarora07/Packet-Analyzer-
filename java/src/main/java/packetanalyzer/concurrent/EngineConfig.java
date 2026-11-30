package packetanalyzer.concurrent;

import packetanalyzer.benchmark.DpiMemorySampler;

/**
 * Immutable configuration for {@link ConcurrentDpiEngine}.
 */
public record EngineConfig(
    int workerCount,
    int queueCapacity,
    int globalMaxConnections,
    int maxInFlightPackets,
    int packetLimit,
    boolean retainResults,
    boolean verbose,
    String outputPath,
    boolean trackLatency,
    boolean trackMemory,
    int memorySampleIntervalMs,
    boolean trackDiagnostics
) {
    public static final int DEFAULT_WORKER_COUNT = Math.max(2, Runtime.getRuntime().availableProcessors());
    public static final int DEFAULT_QUEUE_CAPACITY = 5_000;
    public static final int DEFAULT_GLOBAL_MAX_CONNECTIONS = 100_000;
    public static final int DEFAULT_MAX_IN_FLIGHT_PACKETS = 10_000;
    public static final int DEFAULT_MEMORY_SAMPLE_INTERVAL_MS = DpiMemorySampler.DEFAULT_SAMPLE_INTERVAL_MS;

    /**
     * Backward-compatible constructor for 11-parameter configurations without diagnostics tracking.
     */
    public EngineConfig(int workerCount,
                        int queueCapacity,
                        int globalMaxConnections,
                        int maxInFlightPackets,
                        int packetLimit,
                        boolean retainResults,
                        boolean verbose,
                        String outputPath,
                        boolean trackLatency,
                        boolean trackMemory,
                        int memorySampleIntervalMs) {
        this(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit,
             retainResults, verbose, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, false);
    }

    /**
     * Backward-compatible constructor for 9-parameter configurations without memory tracking.
     */
    public EngineConfig(int workerCount,
                        int queueCapacity,
                        int globalMaxConnections,
                        int maxInFlightPackets,
                        int packetLimit,
                        boolean retainResults,
                        boolean verbose,
                        String outputPath,
                        boolean trackLatency) {
        this(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit,
             retainResults, verbose, outputPath, trackLatency, false, DEFAULT_MEMORY_SAMPLE_INTERVAL_MS);
    }

    /**
     * Backward-compatible constructor for 8-parameter configurations without latency or memory tracking.
     */
    public EngineConfig(int workerCount,
                        int queueCapacity,
                        int globalMaxConnections,
                        int maxInFlightPackets,
                        int packetLimit,
                        boolean retainResults,
                        boolean verbose,
                        String outputPath) {
        this(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit,
             retainResults, verbose, outputPath, false, false, DEFAULT_MEMORY_SAMPLE_INTERVAL_MS);
    }

    /**
     * Backward-compatible constructor for 6-parameter configurations.
     */
    public EngineConfig(int workerCount,
                        int queueCapacity,
                        int globalMaxConnections,
                        int packetLimit,
                        boolean retainResults,
                        boolean verbose) {
        this(workerCount, queueCapacity, globalMaxConnections, DEFAULT_MAX_IN_FLIGHT_PACKETS,
             packetLimit, retainResults, verbose, null, false, false, DEFAULT_MEMORY_SAMPLE_INTERVAL_MS);
    }

    /**
     * Creates a default configuration.
     * Latency, memory, and diagnostics tracking are disabled by default to preserve baseline behavior.
     */
    public static EngineConfig defaultConfig() {
        return new EngineConfig(
            DEFAULT_WORKER_COUNT,
            DEFAULT_QUEUE_CAPACITY,
            DEFAULT_GLOBAL_MAX_CONNECTIONS,
            DEFAULT_MAX_IN_FLIGHT_PACKETS,
            -1,
            false,
            false,
            null,
            false,
            false,
            DEFAULT_MEMORY_SAMPLE_INTERVAL_MS,
            false
        );
    }

    public EngineConfig {
        if (workerCount <= 0) {
            throw new IllegalArgumentException("workerCount must be positive, got: " + workerCount);
        }
        if (queueCapacity <= 0) {
            throw new IllegalArgumentException("queueCapacity must be positive, got: " + queueCapacity);
        }
        if (globalMaxConnections <= 0) {
            throw new IllegalArgumentException("globalMaxConnections must be positive, got: " + globalMaxConnections);
        }
        if (maxInFlightPackets <= 0) {
            throw new IllegalArgumentException("maxInFlightPackets must be positive, got: " + maxInFlightPackets);
        }
        if (memorySampleIntervalMs <= 0) {
            throw new IllegalArgumentException("memorySampleIntervalMs must be positive, got: " + memorySampleIntervalMs);
        }
    }

    public EngineConfig withWorkerCount(int count) {
        return new EngineConfig(count, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withQueueCapacity(int capacity) {
        return new EngineConfig(workerCount, capacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withGlobalMaxConnections(int maxConnections) {
        return new EngineConfig(workerCount, queueCapacity, maxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withMaxInFlightPackets(int inFlight) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, inFlight, packetLimit, retainResults, verbose, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withPacketLimit(int limit) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, limit, retainResults, verbose, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withRetainResults(boolean retain) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retain, verbose, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withVerbose(boolean v) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, v, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withOutputPath(String path) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, path, trackLatency, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withTrackLatency(boolean track) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath, track, trackMemory, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withTrackMemory(boolean track) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath, trackLatency, track, memorySampleIntervalMs, trackDiagnostics);
    }

    public EngineConfig withMemorySampleIntervalMs(int intervalMs) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath, trackLatency, trackMemory, intervalMs, trackDiagnostics);
    }

    public EngineConfig withTrackDiagnostics(boolean track) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath, trackLatency, trackMemory, memorySampleIntervalMs, track);
    }
}
