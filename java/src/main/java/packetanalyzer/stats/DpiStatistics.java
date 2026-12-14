package packetanalyzer.stats;

/**
 * Core statistics counters for DPI processing.
 *
 * <p><b>Thread-Safety and Concurrency Contract:</b>
 * <ul>
 *   <li><b>Worker-Confinement Model:</b> In the concurrent DPI engine, each worker thread mutates
 *       only its own private {@code DpiStatistics} instance. Recording methods ({@link #recordPacket},
 *       {@link #recordForwarded}, {@link #recordDropped}, {@link #setActiveConnections}) are {@code synchronized}
 *       to guarantee safe atomic updates.</li>
 *   <li><b>Cross-Thread Reporting:</b> External reporting threads (such as dashboard pollers or REST handlers)
 *       MUST call {@link #snapshot()} to obtain an immutable, atomic, point-in-time copy across thread
 *       boundaries.</li>
 *   <li><b>Direct Primitive Getters:</b> Accessor methods ({@link #getTotalPackets()}, {@link #getTotalBytes()},
 *       etc.) are non-synchronized primitive reads. They are intended exclusively for:
 *       <ol>
 *         <li>The owning worker thread itself.</li>
 *         <li>Reading values from a snapshot instance returned by {@link #snapshot()}.</li>
 *         <li>Final statistics aggregation <i>after</i> all worker threads have terminated and been joined
 *             (where the Java Memory Model guarantees that actions in a thread happen-before any subsequent
 *             actions in a thread that detects that termination via {@code Thread.join()}).</li>
 *       </ol>
 *       Calling direct primitive getters concurrently on an active worker's statistics instance without
 *       first obtaining a {@link #snapshot()} is not supported.</li>
 * </ul>
 * </p>
 */
public class DpiStatistics {

    private long totalPackets;
    private long totalBytes;
    private long forwardedPackets;
    private long forwardedBytes;
    private long droppedPackets;
    private long droppedBytes;
    private long tcpPackets;
    private long udpPackets;
    private long otherPackets;
    private int activeConnections;

    public DpiStatistics() {
    }

    public synchronized void recordPacket(long bytes, boolean isTcp, boolean isUdp) {
        this.totalPackets++;
        this.totalBytes += bytes;
        if (isTcp) {
            this.tcpPackets++;
        } else if (isUdp) {
            this.udpPackets++;
        } else {
            this.otherPackets++;
        }
    }

    public synchronized void recordForwarded() {
        recordForwarded(0L);
    }

    public synchronized void recordForwarded(long bytes) {
        this.forwardedPackets++;
        if (bytes > 0) {
            this.forwardedBytes += bytes;
        }
    }

    public synchronized void recordDropped() {
        recordDropped(0L);
    }

    public synchronized void recordDropped(long bytes) {
        this.droppedPackets++;
        if (bytes > 0) {
            this.droppedBytes += bytes;
        }
    }

    public synchronized void setActiveConnections(int activeConnections) {
        this.activeConnections = activeConnections;
    }

    public long getTotalPackets() {
        return totalPackets;
    }

    public long getTotalBytes() {
        return totalBytes;
    }

    public long getForwardedPackets() {
        return forwardedPackets;
    }

    public long getForwardedBytes() {
        return forwardedBytes;
    }

    public long getDroppedPackets() {
        return droppedPackets;
    }

    public long getDroppedBytes() {
        return droppedBytes;
    }

    public long getTcpPackets() {
        return tcpPackets;
    }

    public long getUdpPackets() {
        return udpPackets;
    }

    public long getOtherPackets() {
        return otherPackets;
    }

    public int getActiveConnections() {
        return activeConnections;
    }

    public double getDropRate() {
        return totalPackets > 0 ? (100.0 * droppedPackets / totalPackets) : 0.0;
    }

    public synchronized DpiStatistics snapshot() {
        DpiStatistics copy = new DpiStatistics();
        copy.totalPackets = this.totalPackets;
        copy.totalBytes = this.totalBytes;
        copy.forwardedPackets = this.forwardedPackets;
        copy.forwardedBytes = this.forwardedBytes;
        copy.droppedPackets = this.droppedPackets;
        copy.droppedBytes = this.droppedBytes;
        copy.tcpPackets = this.tcpPackets;
        copy.udpPackets = this.udpPackets;
        copy.otherPackets = this.otherPackets;
        copy.activeConnections = this.activeConnections;
        return copy;
    }

    /**
     * Merges another DpiStatistics instance into this one by summing all counter values.
     * Thread-safe.
     *
     * @param other Statistics to merge in (ignored if null)
     */
    public synchronized void merge(DpiStatistics other) {
        if (other == null) return;
        DpiStatistics snap = other.snapshot();
        this.totalPackets += snap.totalPackets;
        this.totalBytes += snap.totalBytes;
        this.forwardedPackets += snap.forwardedPackets;
        this.forwardedBytes += snap.forwardedBytes;
        this.droppedPackets += snap.droppedPackets;
        this.droppedBytes += snap.droppedBytes;
        this.tcpPackets += snap.tcpPackets;
        this.udpPackets += snap.udpPackets;
        this.otherPackets += snap.otherPackets;
        this.activeConnections += snap.activeConnections;
    }

    /**
     * Aggregates multiple worker-local DpiStatistics instances into a single consolidated snapshot.
     *
     * @param statsCollection Collection of worker statistics instances
     * @return Consolidated DpiStatistics
     */
    public static DpiStatistics aggregate(java.util.Collection<DpiStatistics> statsCollection) {
        DpiStatistics aggregated = new DpiStatistics();
        if (statsCollection != null) {
            for (DpiStatistics s : statsCollection) {
                aggregated.merge(s);
            }
        }
        return aggregated;
    }

    @Override
    public String toString() {
        return String.format(
            "DpiStatistics[total=%d, bytes=%d, fwd=%d, drop=%d (%.2f%%), tcp=%d, udp=%d, flows=%d]",
            totalPackets, totalBytes, forwardedPackets, droppedPackets, getDropRate(), tcpPackets, udpPackets, activeConnections
        );
    }
}
