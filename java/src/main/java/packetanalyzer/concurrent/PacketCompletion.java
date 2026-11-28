package packetanalyzer.concurrent;

import packetanalyzer.model.PacketAction;
import packetanalyzer.model.RawPacket;
import packetanalyzer.rules.BlockReason;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Immutable packet completion token carrying original packet data, monotonic sequence number,
 * final disposition action, and atomic permit release lifecycle.
 */
public final class PacketCompletion {

    private final long sequenceNumber;
    private final CompletionType type;
    private final RawPacket rawPacket;
    private final PacketAction action;
    private final BlockReason blockReason;
    private final Runnable permitReleaseAction;
    private final AtomicBoolean permitReleased;

    /**
     * Constructs a PacketCompletion token.
     *
     * @param sequenceNumber      Monotonically assigned sequence number
     * @param type                Completion classification
     * @param rawPacket           Original raw packet frame
     * @param action              PacketAction (FORWARD or DROP)
     * @param blockReason         Optional block reason if dropped by rule
     * @param permitReleaseAction Callback releasing exactly 1 permit to the global in-flight semaphore
     */
    public PacketCompletion(long sequenceNumber,
                            CompletionType type,
                            RawPacket rawPacket,
                            PacketAction action,
                            BlockReason blockReason,
                            Runnable permitReleaseAction) {
        if (sequenceNumber < 0) {
            throw new IllegalArgumentException("sequenceNumber must be non-negative, got: " + sequenceNumber);
        }
        this.sequenceNumber = sequenceNumber;
        this.type = Objects.requireNonNull(type, "type cannot be null");
        this.rawPacket = Objects.requireNonNull(rawPacket, "rawPacket cannot be null");
        this.action = Objects.requireNonNull(action, "action cannot be null");
        this.blockReason = blockReason;
        this.permitReleaseAction = permitReleaseAction;
        this.permitReleased = new AtomicBoolean(false);
    }

    public long sequenceNumber() {
        return sequenceNumber;
    }

    public CompletionType type() {
        return type;
    }

    public RawPacket rawPacket() {
        return rawPacket;
    }

    public PacketAction action() {
        return action;
    }

    public Optional<BlockReason> blockReason() {
        return Optional.ofNullable(blockReason);
    }

    /**
     * Returns true if this packet should be written to the output PCAP stream.
     */
    public boolean shouldWrite() {
        return type == CompletionType.FORWARDED || type == CompletionType.NON_FLOW_FORWARDED;
    }

    public boolean isForwarded() {
        return action == PacketAction.FORWARD;
    }

    public boolean isDropped() {
        return action == PacketAction.DROP;
    }

    /**
     * Atomically releases the in-flight permit associated with this packet exactly once.
     * Thread-safe and idempotent.
     *
     * @return {@code true} if this call released the permit, {@code false} if already released
     */
    public boolean releasePermit() {
        if (permitReleased.compareAndSet(false, true)) {
            if (permitReleaseAction != null) {
                permitReleaseAction.run();
            }
            return true;
        }
        return false;
    }

    /**
     * Checks whether the in-flight permit has already been released.
     */
    public boolean isPermitReleased() {
        return permitReleased.get();
    }

    @Override
    public String toString() {
        return "PacketCompletion[seq=" + sequenceNumber + ", type=" + type + ", action=" + action + "]";
    }
}
