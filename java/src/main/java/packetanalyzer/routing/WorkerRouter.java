package packetanalyzer.routing;

import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.FiveTuple;

import java.util.Objects;

/**
 * Routes network flows to worker threads using deterministic flow affinity.
 *
 * <p>Guarantees that packets belonging to the same bidirectional conversation
 * (both forward and reverse) are mapped to the exact same worker index.</p>
 *
 * <p>Handles negative hash values safely and rejects invalid worker counts.</p>
 */
public class WorkerRouter {

    private final int workerCount;

    /**
     * Constructs a WorkerRouter with a configured number of workers.
     *
     * @param workerCount Total worker count (must be positive)
     * @throws IllegalArgumentException If workerCount &lt;= 0
     */
    public WorkerRouter(int workerCount) {
        if (workerCount <= 0) {
            throw new IllegalArgumentException("Worker count must be positive, got: " + workerCount);
        }
        this.workerCount = workerCount;
    }

    /**
     * Returns the configured worker count.
     */
    public int getWorkerCount() {
        return workerCount;
    }

    /**
     * Determines the worker index for a given canonical flow key.
     *
     * @param flowKey Canonical flow key
     * @return Worker index in range [0, workerCount - 1]
     * @throws IllegalArgumentException If flowKey is null
     */
    public int getWorkerIndex(CanonicalFlowKey flowKey) {
        return route(flowKey, this.workerCount);
    }

    /**
     * Convenience method to determine the worker index directly from a {@link FiveTuple}.
     *
     * @param tuple FiveTuple
     * @return Worker index in range [0, workerCount - 1]
     * @throws IllegalArgumentException If tuple is null
     */
    public int getWorkerIndex(FiveTuple tuple) {
        Objects.requireNonNull(tuple, "tuple cannot be null");
        return route(tuple.toCanonical(), this.workerCount);
    }

    /**
     * Routes a canonical flow key to a worker index using the given worker count.
     *
     * <p>Uses high-order bit mixing and {@link Math#floorMod(int, int)} to guarantee
     * a non-negative result in the range [0, workerCount - 1], safely handling negative hash codes.</p>
     *
     * @param flowKey     Canonical flow key
     * @param workerCount Total worker count (must be positive)
     * @return Worker index in range [0, workerCount - 1]
     * @throws IllegalArgumentException If flowKey is null or workerCount &lt;= 0
     */
    public static int route(CanonicalFlowKey flowKey, int workerCount) {
        if (flowKey == null) {
            throw new IllegalArgumentException("flowKey cannot be null");
        }
        if (workerCount <= 0) {
            throw new IllegalArgumentException("Worker count must be positive, got: " + workerCount);
        }

        int hash = flowKey.hashCode();
        // Supplemental bit-mixer to protect against poor clustering on lower bits
        int mixed = hash ^ (hash >>> 16);
        return Math.floorMod(mixed, workerCount);
    }

    /**
     * Routes a FiveTuple to a worker index using the given worker count.
     *
     * @param tuple       FiveTuple
     * @param workerCount Total worker count (must be positive)
     * @return Worker index in range [0, workerCount - 1]
     * @throws IllegalArgumentException If tuple is null or workerCount &lt;= 0
     */
    public static int route(FiveTuple tuple, int workerCount) {
        if (tuple == null) {
            throw new IllegalArgumentException("tuple cannot be null");
        }
        return route(tuple.toCanonical(), workerCount);
    }
}
