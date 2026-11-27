package packetanalyzer.dpi;

import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionSnapshot;

import java.util.List;
import java.util.function.Consumer;

/**
 * Read-only abstraction over active network flow registries.
 *
 * <p>Enables reporting, statistics aggregation, and the REST API to consume
 * flow tables uniformly across both single-threaded execution and multi-worker
 * thread-confined architectures.</p>
 */
public interface FlowRegistry {

    /**
     * Returns the number of currently active connections.
     */
    int getActiveCount();

    /**
     * Returns an unmodifiable list containing immutable snapshots of all active connections.
     */
    List<ConnectionSnapshot> getAllSnapshots();

    /**
     * Performs the given action for each active connection snapshot.
     * Guaranteed not to expose mutable Connection objects across thread boundaries.
     */
    void forEachSnapshot(Consumer<ConnectionSnapshot> consumer);

    /**
     * Returns a list of active connection instances.
     *
     * <p><b>Warning:</b> This method exposes mutable {@link Connection} objects and is retained
     * strictly for backward compatibility with single-threaded execution. Multi-worker or concurrent
     * reporting must use {@link #getAllSnapshots()} to prevent cross-thread data races.</p>
     */
    List<Connection> getAllConnections();

    /**
     * Performs the given action for each active connection instance.
     *
     * <p><b>Warning:</b> This method exposes mutable {@link Connection} objects and is retained
     * strictly for backward compatibility with single-threaded execution. Multi-worker or concurrent
     * reporting must use {@link #forEachSnapshot(Consumer)} to prevent cross-thread data races.</p>
     */
    void forEach(Consumer<Connection> consumer);
}
