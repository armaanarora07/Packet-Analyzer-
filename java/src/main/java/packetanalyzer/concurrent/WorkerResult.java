package packetanalyzer.concurrent;

import packetanalyzer.model.PacketAction;
import packetanalyzer.model.PacketJob;
import packetanalyzer.rules.BlockReason;

import java.util.Objects;
import java.util.Optional;

/**
 * Immutable outcome of processing a {@link PacketJob} by a {@link Worker}.
 *
 * <p>Preserves the monotonic sequence number to enable future resequencing
 * and deterministic output writing.</p>
 */
public record WorkerResult(
    long sequenceNumber,
    PacketJob job,
    PacketAction action,
    BlockReason blockReason
) {

    public WorkerResult {
        if (sequenceNumber < 0) {
            throw new IllegalArgumentException("sequenceNumber must be non-negative, got: " + sequenceNumber);
        }
        Objects.requireNonNull(job, "job cannot be null");
        Objects.requireNonNull(action, "action cannot be null");
    }

    /**
     * Returns true if the packet action is {@link PacketAction#FORWARD}.
     */
    public boolean isForwarded() {
        return action == PacketAction.FORWARD;
    }

    /**
     * Returns true if the packet action is {@link PacketAction#DROP}.
     */
    public boolean isDropped() {
        return action == PacketAction.DROP;
    }

    /**
     * Returns an Optional containing the rule block reason, if blocked.
     */
    public Optional<BlockReason> getBlockReason() {
        return Optional.ofNullable(blockReason);
    }
}
