package packetanalyzer.concurrent;

import packetanalyzer.model.PacketJob;
import packetanalyzer.model.RawPacket;

/**
 * Outcome of dispatching a single packet through {@link PacketDispatcher}.
 *
 * <p>Preserves sequence continuity by returning a deterministic result for every
 * input packet (whether routed, unroutable, corrupt, or rejected).</p>
 */
public record DispatchResult(
    long sequenceNumber,
    DispatchStatus status,
    int targetWorkerId,
    PacketJob job,
    RawPacket rawPacket
) {

    /**
     * Status of packet dispatch.
     */
    public enum DispatchStatus {
        /**
         * Packet parsed, symmetrical flow key derived, and successfully enqueued into target worker queue.
         */
        ROUTED,

        /**
         * Packet parsed successfully, but lacks IP or TCP/UDP headers (e.g. ARP, ICMP).
         * Not routed to any worker queue (targetWorkerId is -1).
         */
        SKIPPED_NON_FLOW,

        /**
         * Packet was truncated or corrupted and could not be decoded by PacketParser.
         * Not routed to any worker queue (targetWorkerId is -1).
         */
        DROPPED_CORRUPT,

        /**
         * The dispatcher has been closed. Packet was rejected and not enqueued.
         */
        REJECTED_CLOSED,

        /**
         * Timed dispatch timed out waiting for space in the target worker's queue.
         */
        TIMED_OUT
    }

    /**
     * Returns true if the packet was successfully placed into a worker queue.
     */
    public boolean isRouted() {
        return status == DispatchStatus.ROUTED;
    }
}
