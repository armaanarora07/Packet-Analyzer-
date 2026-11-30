package packetanalyzer.concurrent;

import packetanalyzer.dpi.ConnectionTracker;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.stats.DpiStatistics;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Encapsulates the thread-confined resources belonging to a single DPI worker.
 *
 * <p>Each worker owns:
 * <ul>
 *   <li>A non-negative worker ID.</li>
 *   <li>A private, isolated {@link ConnectionTracker} instance (never shared with other workers).</li>
 *   <li>A private, worker-local {@link DpiStatistics} instance for tracking packet and volume metrics.</li>
 *   <li>A shared, read-only reference to the global {@link RuleManager}.</li>
 * </ul>
 * </p>
 *
 * <p>By establishing strict flow affinity (via {@link packetanalyzer.routing.WorkerRouter})
 * and assigning an independent {@link ConnectionTracker} to each WorkerContext, workers process
 * network flows completely in parallel with zero lock contention on connection tables and without
 * sharing mutable {@link packetanalyzer.model.Connection} objects.</p>
 */
public class WorkerContext {

    /**
     * The standard system-wide default active connection capacity (100,000 flows).
     */
    public static final int DEFAULT_GLOBAL_MAX_CONNECTIONS = 100_000;

    private final int workerId;
    private final ConnectionTracker connectionTracker;
    private final DpiStatistics statistics;
    private final RuleManager ruleManager;
    private final long[] ruleDropByCategory = new long[packetanalyzer.rules.BlockReason.Type.values().length];

    /**
     * Constructs a WorkerContext with explicitly provided components.
     *
     * @param workerId          Non-negative worker identifier
     * @param connectionTracker Private ConnectionTracker instance (exclusive to this worker)
     * @param statistics        Private DpiStatistics instance (exclusive to this worker)
     * @param ruleManager       Shared RuleManager instance (read-only for workers)
     */
    public WorkerContext(int workerId,
                         ConnectionTracker connectionTracker,
                         DpiStatistics statistics,
                         RuleManager ruleManager) {
        if (workerId < 0) {
            throw new IllegalArgumentException("workerId must be non-negative, got: " + workerId);
        }
        this.workerId = workerId;
        this.connectionTracker = Objects.requireNonNull(connectionTracker, "connectionTracker cannot be null");
        this.statistics = Objects.requireNonNull(statistics, "statistics cannot be null");
        this.ruleManager = Objects.requireNonNull(ruleManager, "ruleManager cannot be null");
    }

    /**
     * Factory constructor creating a WorkerContext with freshly allocated private ConnectionTracker
     * and DpiStatistics instances.
     *
     * @param workerId       Non-negative worker identifier
     * @param maxConnections Maximum flows tracked by this worker's ConnectionTracker
     * @param ruleManager    Shared RuleManager instance
     */
    public WorkerContext(int workerId, int maxConnections, RuleManager ruleManager) {
        this(
            workerId,
            new ConnectionTracker(workerId, maxConnections),
            new DpiStatistics(),
            ruleManager
        );
    }

    /**
     * Convenience constructor creating a WorkerContext with the full 100,000 capacity.
     *
     * <p><b>Warning:</b> This constructor assigns 100,000 slots to this single worker context.
     * When configuring a multi-worker engine, use {@link #createPartitionedContexts(int, int, RuleManager)}
     * or {@link #calculateWorkerCapacity(int, int, int)} to prevent aggregate capacity from multiplying.</p>
     *
     * @param workerId    Non-negative worker identifier
     * @param ruleManager Shared RuleManager instance
     */
    public WorkerContext(int workerId, RuleManager ruleManager) {
        this(workerId, DEFAULT_GLOBAL_MAX_CONNECTIONS, ruleManager);
    }

    /**
     * Calculates the partitioned connection capacity assigned to a specific worker
     * to preserve a global maximum active connection limit across all workers.
     *
     * <p><b>Partitioning Policy:</b>
     * This implementation uses equal partitioning with safe remainder distribution
     * (the first {@code globalCapacity % workerCount} workers receive {@code base + 1} slots).
     * The sum of capacities across all workers is guaranteed to exactly equal {@code globalCapacity}.</p>
     *
     * <p><b>Eviction Limitation:</b>
     * Because flows are dispatched by hash affinity, traffic skew or hash clustering
     * can cause one worker to reach its local capacity and trigger eviction before the
     * aggregate connection count across all workers reaches the global limit.</p>
     *
     * @param globalCapacity Total global connection limit across all workers (must be positive)
     * @param workerCount    Total number of workers (must be positive)
     * @param workerIndex    Index of the target worker in range [0, workerCount - 1]
     * @return Connection capacity allocated to the specified worker
     * @throws IllegalArgumentException If globalCapacity &lt;= 0, workerCount &lt;= 0, or workerIndex is invalid
     */
    public static int calculateWorkerCapacity(int globalCapacity, int workerCount, int workerIndex) {
        if (globalCapacity <= 0) {
            throw new IllegalArgumentException("globalCapacity must be positive, got: " + globalCapacity);
        }
        if (workerCount <= 0) {
            throw new IllegalArgumentException("workerCount must be positive, got: " + workerCount);
        }
        if (workerIndex < 0 || workerIndex >= workerCount) {
            throw new IllegalArgumentException("workerIndex out of range: " + workerIndex + " (workerCount=" + workerCount + ")");
        }

        int base = globalCapacity / workerCount;
        int remainder = globalCapacity % workerCount;
        int capacity = (workerIndex < remainder) ? (base + 1) : base;
        return Math.max(1, capacity);
    }

    /**
     * Factory method creating a list of partitioned WorkerContext instances that collectively
     * preserve the specified global maximum connection capacity.
     *
     * @param workerCount    Total number of workers to instantiate (must be positive)
     * @param globalCapacity Total global connection limit across all workers (must be positive)
     * @param ruleManager    Shared RuleManager instance
     * @return Unmodifiable list of WorkerContext instances with partitioned capacities
     * @throws IllegalArgumentException If workerCount &lt;= 0 or globalCapacity &lt;= 0
     * @throws NullPointerException     If ruleManager is null
     */
    public static List<WorkerContext> createPartitionedContexts(int workerCount,
                                                                 int globalCapacity,
                                                                 RuleManager ruleManager) {
        if (workerCount <= 0) {
            throw new IllegalArgumentException("workerCount must be positive, got: " + workerCount);
        }
        if (globalCapacity <= 0) {
            throw new IllegalArgumentException("globalCapacity must be positive, got: " + globalCapacity);
        }
        Objects.requireNonNull(ruleManager, "ruleManager cannot be null");

        List<WorkerContext> contexts = new ArrayList<>(workerCount);
        for (int i = 0; i < workerCount; i++) {
            int capacity = calculateWorkerCapacity(globalCapacity, workerCount, i);
            contexts.add(new WorkerContext(i, capacity, ruleManager));
        }
        return Collections.unmodifiableList(contexts);
    }

    /**
     * Factory method creating a list of partitioned WorkerContext instances using the
     * default global connection capacity (100,000).
     *
     * @param workerCount Total number of workers (must be positive)
     * @param ruleManager Shared RuleManager instance
     * @return Unmodifiable list of WorkerContext instances with partitioned capacities
     */
    public static List<WorkerContext> createPartitionedContexts(int workerCount, RuleManager ruleManager) {
        return createPartitionedContexts(workerCount, DEFAULT_GLOBAL_MAX_CONNECTIONS, ruleManager);
    }

    public int getWorkerId() {
        return workerId;
    }

    public ConnectionTracker getConnectionTracker() {
        return connectionTracker;
    }

    public DpiStatistics getStatistics() {
        return statistics;
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public void recordRuleDrop(packetanalyzer.rules.BlockReason.Type type) {
        if (type != null) {
            ruleDropByCategory[type.ordinal()]++;
        }
    }

    public long getRuleDrops(packetanalyzer.rules.BlockReason.Type type) {
        return type != null ? ruleDropByCategory[type.ordinal()] : 0L;
    }

    public java.util.Map<packetanalyzer.rules.BlockReason.Type, Long> getRuleDropBreakdown() {
        java.util.Map<packetanalyzer.rules.BlockReason.Type, Long> map = new java.util.EnumMap<>(packetanalyzer.rules.BlockReason.Type.class);
        for (packetanalyzer.rules.BlockReason.Type t : packetanalyzer.rules.BlockReason.Type.values()) {
            map.put(t, ruleDropByCategory[t.ordinal()]);
        }
        return Collections.unmodifiableMap(map);
    }

    @Override
    public String toString() {
        return "WorkerContext[id=" + workerId + ", activeFlows=" + connectionTracker.getActiveCount() +
               ", totalPackets=" + statistics.getTotalPackets() + "]";
    }
}
