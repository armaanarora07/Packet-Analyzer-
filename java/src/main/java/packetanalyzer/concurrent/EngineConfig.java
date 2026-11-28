package packetanalyzer.concurrent;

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
    String outputPath
) {
    public static final int DEFAULT_WORKER_COUNT = Math.max(2, Runtime.getRuntime().availableProcessors());
    public static final int DEFAULT_QUEUE_CAPACITY = 5_000;
    public static final int DEFAULT_GLOBAL_MAX_CONNECTIONS = 100_000;
    public static final int DEFAULT_MAX_IN_FLIGHT_PACKETS = 10_000;

    /**
     * Backward-compatible constructor for 6-parameter configurations.
     */
    public EngineConfig(int workerCount,
                        int queueCapacity,
                        int globalMaxConnections,
                        int packetLimit,
                        boolean retainResults,
                        boolean verbose) {
        this(workerCount, queueCapacity, globalMaxConnections, DEFAULT_MAX_IN_FLIGHT_PACKETS, packetLimit, retainResults, verbose, null);
    }

    /**
     * Creates a default configuration.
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
            null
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
    }

    public EngineConfig withWorkerCount(int count) {
        return new EngineConfig(count, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath);
    }

    public EngineConfig withQueueCapacity(int capacity) {
        return new EngineConfig(workerCount, capacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath);
    }

    public EngineConfig withGlobalMaxConnections(int maxConnections) {
        return new EngineConfig(workerCount, queueCapacity, maxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, outputPath);
    }

    public EngineConfig withMaxInFlightPackets(int inFlight) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, inFlight, packetLimit, retainResults, verbose, outputPath);
    }

    public EngineConfig withPacketLimit(int limit) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, limit, retainResults, verbose, outputPath);
    }

    public EngineConfig withRetainResults(boolean retain) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retain, verbose, outputPath);
    }

    public EngineConfig withVerbose(boolean v) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, v, outputPath);
    }

    public EngineConfig withOutputPath(String path) {
        return new EngineConfig(workerCount, queueCapacity, globalMaxConnections, maxInFlightPackets, packetLimit, retainResults, verbose, path);
    }
}
