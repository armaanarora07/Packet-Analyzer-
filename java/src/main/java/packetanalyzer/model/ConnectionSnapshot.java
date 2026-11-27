package packetanalyzer.model;

import java.time.Instant;
import java.util.Objects;

/**
 * An immutable, read-only snapshot of a network connection's state at a point in time.
 *
 * <p>Enables thread-safe reporting, metrics aggregation, and REST API serialization
 * without exposing mutable {@link Connection} objects across thread boundaries.</p>
 */
public record ConnectionSnapshot(
    FiveTuple tuple,
    ConnectionState state,
    AppType appType,
    String sni,
    long packetsIn,
    long packetsOut,
    long bytesIn,
    long bytesOut,
    Instant firstSeen,
    Instant lastSeen,
    PacketAction action,
    boolean synSeen,
    boolean synAckSeen,
    boolean finSeen
) {
    public ConnectionSnapshot {
        Objects.requireNonNull(tuple, "tuple cannot be null");
        Objects.requireNonNull(state, "state cannot be null");
        Objects.requireNonNull(appType, "appType cannot be null");
        sni = sni != null ? sni : "";
        Objects.requireNonNull(action, "action cannot be null");
        Objects.requireNonNull(firstSeen, "firstSeen cannot be null");
        Objects.requireNonNull(lastSeen, "lastSeen cannot be null");
    }

    public long getTotalPackets() {
        return packetsIn + packetsOut;
    }

    public long getTotalBytes() {
        return bytesIn + bytesOut;
    }

    /**
     * Creates an immutable snapshot from a mutable {@link Connection}.
     */
    public static ConnectionSnapshot from(Connection connection) {
        Objects.requireNonNull(connection, "connection cannot be null");
        return new ConnectionSnapshot(
            connection.getTuple(),
            connection.getState(),
            connection.getAppType(),
            connection.getSni(),
            connection.getPacketsIn(),
            connection.getPacketsOut(),
            connection.getBytesIn(),
            connection.getBytesOut(),
            connection.getFirstSeen(),
            connection.getLastSeen(),
            connection.getAction(),
            connection.isSynSeen(),
            connection.isSynAckSeen(),
            connection.isFinSeen()
        );
    }
}
