package packetanalyzer.model;

import packetanalyzer.util.NetworkUtils;

import java.util.Objects;

/**
 * An immutable, canonical representation of a bidirectional network flow.
 *
 * <p>A canonical flow identity treats source and destination endpoints symmetrically.
 * It orders the two communication endpoints deterministically such that packets flowing
 * forward (Client -&gt; Server) and reverse (Server -&gt; Client) produce the exact same
 * identity, equality, and hash code.</p>
 */
public final class CanonicalFlowKey {

    private final Endpoint lowerEndpoint;
    private final Endpoint upperEndpoint;
    private final int protocol;
    private final int cachedHashCode;

    /**
     * Constructs a CanonicalFlowKey from two endpoints and a protocol.
     * Endpoints are automatically sorted into canonical (lower vs upper) order.
     *
     * @param endpoint1 First endpoint
     * @param endpoint2 Second endpoint
     * @param protocol  Transport protocol (e.g. 6 for TCP, 17 for UDP)
     */
    public CanonicalFlowKey(Endpoint endpoint1, Endpoint endpoint2, int protocol) {
        Objects.requireNonNull(endpoint1, "endpoint1 cannot be null");
        Objects.requireNonNull(endpoint2, "endpoint2 cannot be null");
        this.protocol = protocol;

        if (endpoint1.compareTo(endpoint2) <= 0) {
            this.lowerEndpoint = endpoint1;
            this.upperEndpoint = endpoint2;
        } else {
            this.lowerEndpoint = endpoint2;
            this.upperEndpoint = endpoint1;
        }

        this.cachedHashCode = computeHashCode(this.lowerEndpoint, this.upperEndpoint, this.protocol);
    }

    /**
     * Factory method creating a CanonicalFlowKey from individual IP addresses, ports, and protocol.
     */
    public static CanonicalFlowKey of(String ipA, int portA, String ipB, int portB, int protocol) {
        return new CanonicalFlowKey(new Endpoint(ipA, portA), new Endpoint(ipB, portB), protocol);
    }

    /**
     * Factory method creating a CanonicalFlowKey from a {@link FiveTuple}.
     *
     * @param tuple Source FiveTuple
     * @return CanonicalFlowKey
     */
    public static CanonicalFlowKey from(FiveTuple tuple) {
        Objects.requireNonNull(tuple, "tuple cannot be null");
        return of(tuple.getSrcIp(), tuple.getSrcPort(), tuple.getDstIp(), tuple.getDstPort(), tuple.getProtocol());
    }

    private static int computeHashCode(Endpoint lower, Endpoint upper, int protocol) {
        int h = 17;
        h = 31 * h + lower.hashCode();
        h = 31 * h + upper.hashCode();
        h = 31 * h + Integer.hashCode(protocol);
        return h;
    }

    public Endpoint getLowerEndpoint() {
        return lowerEndpoint;
    }

    public Endpoint getUpperEndpoint() {
        return upperEndpoint;
    }

    public int getProtocol() {
        return protocol;
    }

    /**
     * Converts this canonical key into a representative {@link FiveTuple}
     * with lower endpoint as source and upper endpoint as destination.
     */
    public FiveTuple toFiveTuple() {
        return new FiveTuple(
            lowerEndpoint.ip(),
            upperEndpoint.ip(),
            lowerEndpoint.port(),
            upperEndpoint.port(),
            protocol
        );
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CanonicalFlowKey that = (CanonicalFlowKey) o;
        return protocol == that.protocol &&
               lowerEndpoint.equals(that.lowerEndpoint) &&
               upperEndpoint.equals(that.upperEndpoint);
    }

    @Override
    public int hashCode() {
        return cachedHashCode;
    }

    @Override
    public String toString() {
        return "[" + lowerEndpoint + " <-> " + upperEndpoint + " (" + NetworkUtils.protocolToString(protocol) + ")]";
    }
}
