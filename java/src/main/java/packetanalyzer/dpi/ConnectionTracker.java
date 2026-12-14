package packetanalyzer.dpi;

import packetanalyzer.model.AppType;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionSnapshot;
import packetanalyzer.model.ConnectionState;
import packetanalyzer.model.FiveTuple;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * Maintains the active connection / flow table.
 * Supports bidirectional flow correlation (matching forward and reverse FiveTuple).
 *
 * <p>Direct equivalent of the C++ {@code ConnectionTracker} class.</p>
 */
public class ConnectionTracker implements FlowRegistry {

    private final int trackerId;
    private final int maxConnections;
    private final Map<FiveTuple, Connection> connections;

    private long totalSeen = 0;
    private long admittedTcpFlows = 0;
    private long admittedUdpFlows = 0;
    private int activeTcpFlows = 0;
    private int activeUdpFlows = 0;
    private int activeClassifiedFlows = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;
    private long evictedCount = 0;
    private long stalePurgedCount = 0;

    public ConnectionTracker(int trackerId, int maxConnections) {
        this.trackerId = trackerId;
        this.maxConnections = maxConnections;
        this.connections = new ConcurrentHashMap<>();
    }

    public ConnectionTracker() {
        this(0, 100_000);
    }

    /**
     * Retrieves an existing connection or creates a new flow record.
     * Also checks the reverse FiveTuple to ensure bidirectional packets map to the same session.
     */
    public synchronized Connection getOrCreateConnection(FiveTuple tuple) {
        Connection existing = getConnection(tuple);
        if (existing != null) {
            return existing;
        }

        if (connections.size() >= maxConnections) {
            evictOldest();
        }

        Connection conn = new Connection(tuple);
        connections.put(tuple, conn);
        totalSeen++;
        if (tuple.getProtocol() == 6) {
            admittedTcpFlows++;
            activeTcpFlows++;
        } else if (tuple.getProtocol() == 17) {
            admittedUdpFlows++;
            activeUdpFlows++;
        }
        return conn;
    }

    /**
     * Looks up an existing connection matching either forward or reverse tuple.
     *
     * @return Existing {@link Connection}, or {@code null} if not found
     */
    public Connection getConnection(FiveTuple tuple) {
        if (tuple == null) return null;
        Connection conn = connections.get(tuple);
        if (conn != null) {
            return conn;
        }
        // Bidirectional matching: check reverse tuple
        return connections.get(tuple.reverse());
    }

    /**
     * Updates traffic volume and timestamp for the specified connection.
     */
    public void updateConnection(Connection conn, long packetSize, boolean isOutbound) {
        if (conn != null) {
            conn.update(packetSize, isOutbound);
        }
    }

    /**
     * Sets the classified application type and SNI hostname.
     */
    public synchronized void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn != null
                && !conn.isClassified()
                && conn.getState() != ConnectionState.CLASSIFIED
                && conn.getState() != ConnectionState.BLOCKED
                && conn.getState() != ConnectionState.CLOSED) {
            conn.classify(app, sni);
            if (conn.isClassified()) {
                classifiedCount++;
                activeClassifiedFlows++;
            }
        }
    }

    /**
     * Marks a connection as blocked.
     */
    public synchronized void blockConnection(Connection conn) {
        if (conn != null) {
            conn.block();
            blockedCount++;
        }
    }

    /**
     * Marks a connection as closed.
     */
    public void closeConnection(FiveTuple tuple) {
        Connection conn = getConnection(tuple);
        if (conn != null) {
            conn.close();
        }
    }

    /**
     * Purges stale or closed connections exceeding the inactivity timeout.
     *
     * @param timeout Inactivity threshold
     * @return Number of connections removed
     */
    public synchronized int cleanupStale(Duration timeout) {
        Instant now = Instant.now();
        List<FiveTuple> toRemove = new ArrayList<>();

        for (Map.Entry<FiveTuple, Connection> entry : connections.entrySet()) {
            Connection conn = entry.getValue();
            Duration idle = Duration.between(conn.getLastSeen(), now);
            if (idle.compareTo(timeout) >= 0 || conn.getState() == ConnectionState.CLOSED) {
                toRemove.add(entry.getKey());
            }
        }

        for (FiveTuple tuple : toRemove) {
            Connection removed = connections.remove(tuple);
            stalePurgedCount++;
            if (tuple.getProtocol() == 6) {
                activeTcpFlows--;
            } else if (tuple.getProtocol() == 17) {
                activeUdpFlows--;
            }
            if (removed != null && (removed.isClassified() || removed.getState() == ConnectionState.CLASSIFIED)) {
                activeClassifiedFlows = Math.max(0, activeClassifiedFlows - 1);
            }
        }
        return toRemove.size();
    }

    private void evictOldest() {
        if (connections.isEmpty()) return;
        FiveTuple oldestKey = null;
        Connection oldestConn = null;
        Instant oldestTime = Instant.MAX;

        for (Map.Entry<FiveTuple, Connection> entry : connections.entrySet()) {
            if (entry.getValue().getLastSeen().isBefore(oldestTime)) {
                oldestTime = entry.getValue().getLastSeen();
                oldestKey = entry.getKey();
                oldestConn = entry.getValue();
            }
        }
        if (oldestKey != null) {
            connections.remove(oldestKey);
            evictedCount++;
            if (oldestKey.getProtocol() == 6) {
                activeTcpFlows--;
            } else if (oldestKey.getProtocol() == 17) {
                activeUdpFlows--;
            }
            if (oldestConn != null && (oldestConn.isClassified() || oldestConn.getState() == ConnectionState.CLASSIFIED)) {
                activeClassifiedFlows = Math.max(0, activeClassifiedFlows - 1);
            }
        }
    }

    public long getEvictedCount() {
        return evictedCount;
    }

    @Override
    public List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    @Override
    public List<ConnectionSnapshot> getAllSnapshots() {
        List<ConnectionSnapshot> snapshots = new ArrayList<>(connections.size());
        for (Connection conn : connections.values()) {
            snapshots.add(conn.snapshot());
        }
        return Collections.unmodifiableList(snapshots);
    }

    @Override
    public int getActiveCount() {
        return connections.size();
    }

    @Override
    public void forEach(Consumer<Connection> consumer) {
        connections.values().forEach(consumer);
    }

    @Override
    public void forEachSnapshot(Consumer<ConnectionSnapshot> consumer) {
        Objects.requireNonNull(consumer, "consumer cannot be null");
        connections.values().forEach(conn -> consumer.accept(conn.snapshot()));
    }

    public int getMaxConnections() {
        return maxConnections;
    }

    public int getTrackerId() {
        return trackerId;
    }

    public synchronized void clear() {
        connections.clear();
        totalSeen = 0;
        admittedTcpFlows = 0;
        admittedUdpFlows = 0;
        activeTcpFlows = 0;
        activeUdpFlows = 0;
        activeClassifiedFlows = 0;
        classifiedCount = 0;
        blockedCount = 0;
        evictedCount = 0;
        stalePurgedCount = 0;
    }

    public synchronized int getActiveTcpCount() {
        return activeTcpFlows;
    }

    public synchronized int getActiveUdpCount() {
        return activeUdpFlows;
    }

    public synchronized int getActiveClassifiedCount() {
        return activeClassifiedFlows;
    }

    public synchronized int getActiveUnclassifiedCount() {
        return Math.max(0, connections.size() - activeClassifiedFlows);
    }

    public synchronized long getAdmittedTcpCount() {
        return admittedTcpFlows;
    }

    public synchronized long getAdmittedUdpCount() {
        return admittedUdpFlows;
    }

    public synchronized long getStalePurgedCount() {
        return stalePurgedCount;
    }

    public record TrackerStats(
        int activeConnections,
        int activeTcpFlows,
        int activeUdpFlows,
        int activeClassifiedFlows,
        int activeUnclassifiedFlows,
        long totalSeen,
        long admittedTcpFlows,
        long admittedUdpFlows,
        long classifiedCount,
        long blockedCount,
        long evictedCount,
        long stalePurgedCount
    ) {
        public TrackerStats(int activeConnections, long totalSeen, long classifiedCount, long blockedCount, long evictedCount) {
            this(activeConnections, 0, 0, 0, 0, totalSeen, 0, 0, classifiedCount, blockedCount, evictedCount, 0);
        }

        public TrackerStats(int activeConnections, long totalSeen, long classifiedCount, long blockedCount) {
            this(activeConnections, 0, 0, 0, 0, totalSeen, 0, 0, classifiedCount, blockedCount, 0L, 0);
        }
    }

    public TrackerStats getStats() {
        return new TrackerStats(
            connections.size(),
            activeTcpFlows,
            activeUdpFlows,
            activeClassifiedFlows,
            Math.max(0, connections.size() - activeClassifiedFlows),
            totalSeen,
            admittedTcpFlows,
            admittedUdpFlows,
            classifiedCount,
            blockedCount,
            evictedCount,
            stalePurgedCount
        );
    }
}
