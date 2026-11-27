package packetanalyzer.model;

import java.util.Locale;
import java.util.Objects;

/**
 * An immutable network communication endpoint consisting of an IP address and a transport port.
 * Implements {@link Comparable} with a strict total order to support deterministic canonical flow ordering.
 */
public record Endpoint(String ip, int port) implements Comparable<Endpoint> {

    public Endpoint {
        Objects.requireNonNull(ip, "ip cannot be null");
        ip = ip.trim().toLowerCase(Locale.ROOT);
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("Port must be between 0 and 65535, got: " + port);
        }
    }

    @Override
    public int compareTo(Endpoint other) {
        if (other == null) {
            return 1;
        }
        int ipCmp = this.ip.compareTo(other.ip);
        if (ipCmp != 0) {
            return ipCmp;
        }
        return Integer.compare(this.port, other.port);
    }

    @Override
    public String toString() {
        return ip + ":" + port;
    }
}
