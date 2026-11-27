package packetanalyzer.model;

import java.util.Objects;

/**
 * Immutable packet work item dispatched to a worker queue.
 *
 * <p>Carries:
 * <ul>
 *   <li>The monotonic sequence number preserving original PCAP arrival order.</li>
 *   <li>The original {@link RawPacket} containing raw frame bytes and timestamp headers.</li>
 *   <li>The pre-parsed {@link ParsedPacket} containing dissected layer headers, preventing duplicate parsing.</li>
 *   <li>The derived {@link CanonicalFlowKey} for flow tracking (or {@code null} for non-flow packets).</li>
 * </ul>
 * </p>
 */
public record PacketJob(
    long sequenceNumber,
    RawPacket rawPacket,
    ParsedPacket parsedPacket,
    CanonicalFlowKey flowKey
) {

    public PacketJob {
        if (sequenceNumber < 0) {
            throw new IllegalArgumentException("sequenceNumber must be non-negative, got: " + sequenceNumber);
        }
        Objects.requireNonNull(rawPacket, "rawPacket cannot be null");
        Objects.requireNonNull(parsedPacket, "parsedPacket cannot be null");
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
}
