package packetanalyzer.model;

import packetanalyzer.concurrent.EnqueueAware;

import java.util.Objects;

/**
 * Packet work item dispatched to a worker queue.
 *
 * <p>Carries:
 * <ul>
 *   <li>The monotonic sequence number preserving original PCAP arrival order.</li>
 *   <li>The original {@link RawPacket} containing raw frame bytes and timestamp headers.</li>
 *   <li>The pre-parsed {@link ParsedPacket} containing dissected layer headers, preventing duplicate parsing.</li>
 *   <li>The derived {@link CanonicalFlowKey} for flow tracking (or {@code null} for non-flow packets).</li>
 *   <li>The monotonic dispatch timestamp ($T_0$) captured when dispatch routing began.</li>
 *   <li>The volatile enqueue timestamp ($T_1$) captured when admitted to the worker queue buffer.</li>
 * </ul>
 * </p>
 */
public final class PacketJob implements EnqueueAware {

    private final long sequenceNumber;
    private final RawPacket rawPacket;
    private final ParsedPacket parsedPacket;
    private final CanonicalFlowKey flowKey;
    private final long dispatchNanos;
    private volatile long enqueueNanos;

    /**
     * Primary constructor with explicit dispatch timestamp.
     *
     * @param sequenceNumber Non-negative packet sequence number
     * @param rawPacket      Original raw frame
     * @param parsedPacket   Pre-parsed header representation
     * @param flowKey        Derived bidirectional flow key, or null for non-flow
     * @param dispatchNanos  Dispatch start timestamp from System.nanoTime()
     */
    public PacketJob(long sequenceNumber,
                     RawPacket rawPacket,
                     ParsedPacket parsedPacket,
                     CanonicalFlowKey flowKey,
                     long dispatchNanos) {
        if (sequenceNumber < 0) {
            throw new IllegalArgumentException("sequenceNumber must be non-negative, got: " + sequenceNumber);
        }
        this.rawPacket = Objects.requireNonNull(rawPacket, "rawPacket cannot be null");
        this.parsedPacket = Objects.requireNonNull(parsedPacket, "parsedPacket cannot be null");
        this.sequenceNumber = sequenceNumber;
        this.flowKey = flowKey;
        this.dispatchNanos = dispatchNanos;
        this.enqueueNanos = -1L;
    }

    /**
     * Backward-compatible 4-argument constructor.
     * Captures dispatchNanos as System.nanoTime().
     */
    public PacketJob(long sequenceNumber,
                     RawPacket rawPacket,
                     ParsedPacket parsedPacket,
                     CanonicalFlowKey flowKey) {
        this(sequenceNumber, rawPacket, parsedPacket, flowKey, System.nanoTime());
    }

    public long sequenceNumber() {
        return sequenceNumber;
    }

    public RawPacket rawPacket() {
        return rawPacket;
    }

    public ParsedPacket parsedPacket() {
        return parsedPacket;
    }

    public CanonicalFlowKey flowKey() {
        return flowKey;
    }

    public long dispatchNanos() {
        return dispatchNanos;
    }

    public long enqueueNanos() {
        return enqueueNanos;
    }

    @Override
    public void setEnqueueNanos(long nanos) {
        this.enqueueNanos = nanos;
    }

    @Override
    public long getEnqueueNanos() {
        return enqueueNanos;
    }

    /**
     * Returns true if this packet has an associated bidirectional flow key.
     */
    public boolean hasFlowKey() {
        return flowKey != null;
    }

    /**
     * Returns a defensive copy of the raw packet bytes.
     */
    public byte[] getRawDataCopy() {
        return rawPacket.getData().clone();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof PacketJob that)) return false;
        return sequenceNumber == that.sequenceNumber &&
               Objects.equals(rawPacket, that.rawPacket) &&
               Objects.equals(parsedPacket, that.parsedPacket) &&
               Objects.equals(flowKey, that.flowKey);
    }

    @Override
    public int hashCode() {
        return Objects.hash(sequenceNumber, rawPacket, parsedPacket, flowKey);
    }

    @Override
    public String toString() {
        return "PacketJob[" +
               "sequenceNumber=" + sequenceNumber +
               ", rawPacket=" + rawPacket +
               ", parsedPacket=" + parsedPacket +
               ", flowKey=" + flowKey +
               ']';
    }
}
