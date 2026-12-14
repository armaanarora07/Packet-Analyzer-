package packetanalyzer.concurrent;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Thread-safe, non-blocking packet resequencer responsible for restoring original PCAP arrival order
 * from concurrent worker completion outcomes.
 *
 * <p>Key Guarantees:
 * <ul>
 *   <li><b>Non-Blocking Worker Submission:</b> Workers deposit {@link PacketCompletion} tokens into
 *       a concurrent map. Total in-flight volume is bounded by the engine's global semaphore, so submissions
 *       never block waiting for writer progress.</li>
 *   <li><b>Monotonic In-Order Advancement:</b> Advances strictly sequentially ($0, 1, 2, ...$).
 *       Never skips sequences or allows out-of-order handoff.</li>
 *   <li><b>Dropped Packet Advancement:</b> Dropped and corrupt frames advance the sequence counter
 *       without dispatching to the writer, releasing their in-flight permit immediately upon retirement.</li>
 *   <li><b>Lock Separation from I/O:</b> Resequencing locks are held only for state updates ($O(1)$ in-memory);
 *       disk I/O is performed exclusively by the single writer thread outside any resequencer lock.</li>
 *   <li><b>Integrity Verification:</b> Rejects duplicate sequence numbers and detects missing sequence gaps on closure.</li>
 * </ul>
 * </p>
 */
public class PacketResequencer {

    private static final Logger logger = LoggerFactory.getLogger(PacketResequencer.class);

    private final ConcurrentMap<Long, PacketCompletion> buffer;
    private final ReentrantLock lock;
    private final Condition readyCondition;

    private long nextExpectedSequence;
    private final AtomicLong droppedRetiredCount;
    private final AtomicBoolean closed;
    private final AtomicBoolean aborted;
    private volatile long totalExpectedPackets = -1;
    private volatile Throwable failure;
    private int peakBufferSize = 0;

    public PacketResequencer() {
        this.buffer = new ConcurrentHashMap<>();
        this.lock = new ReentrantLock();
        this.readyCondition = lock.newCondition();
        this.nextExpectedSequence = 0;
        this.droppedRetiredCount = new AtomicLong(0);
        this.closed = new AtomicBoolean(false);
        this.aborted = new AtomicBoolean(false);
    }

    /**
     * Submits a completion outcome for a sequence number. Thread-safe and coordinated with abort().
     * If the resequencer has already been aborted, the completion's permit is immediately released
     * and the completion is discarded.
     *
     * @param completion Packet completion token
     * @throws IllegalStateException If a duplicate sequence number is detected while active
     * @throws NullPointerException  If completion is null
     */
    public void submit(PacketCompletion completion) {
        Objects.requireNonNull(completion, "completion cannot be null");
        lock.lock();
        try {
            if (aborted.get()) {
                completion.releasePermit();
                return;
            }
            long seq = completion.sequenceNumber();
            PacketCompletion previous = buffer.putIfAbsent(seq, completion);
            if (previous != null) {
                throw new IllegalStateException("Duplicate sequence number submitted to resequencer: " + seq);
            }
            if (buffer.size() > peakBufferSize) {
                peakBufferSize = buffer.size();
            }
            readyCondition.signal();
        } finally {
            lock.unlock();
        }
    }

    public int getPeakBufferSize() {
        lock.lock();
        try {
            return peakBufferSize;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Takes the next contiguous forwarded packet in sequence order.
     * Advances across dropped/corrupt packets in order, retiring them and releasing their permits.
     *
     * <p>Blocks if the next sequence is not yet available. Returns {@code null} when all expected
     * packets have been cleanly retired and the resequencer is closed.</p>
     *
     * @return Next in-order {@link PacketCompletion} to be written, or {@code null} on clean stream completion
     * @throws InterruptedException  If interrupted while waiting for the next sequence
     * @throws IllegalStateException If stream closes with missing sequence numbers
     */
    public PacketCompletion takeNextForwarded() throws InterruptedException {
        lock.lock();
        try {
            while (true) {
                if (aborted.get()) {
                    if (failure instanceof InterruptedException e) {
                        throw e;
                    }
                    if (failure != null) {
                        throw new IllegalStateException("Resequencer aborted due to failure: " + failure.getMessage(), failure);
                    }
                    return null;
                }

                // Check if the contiguous next expected sequence has arrived
                if (buffer.containsKey(nextExpectedSequence)) {
                    PacketCompletion completion = buffer.remove(nextExpectedSequence);
                    nextExpectedSequence++;

                    if (completion.shouldWrite()) {
                        // Forwarded packet ready for writing. Hand off to writer outside lock!
                        return completion;
                    } else {
                        // Dropped or corrupt packet: retired in order without writing
                        droppedRetiredCount.incrementAndGet();
                        completion.releasePermit(); // Release in-flight permit immediately upon retirement
                        // Continue loop to inspect next sequence without waiting
                        continue;
                    }
                }

                // Next sequence not available yet: check completion condition
                if (closed.get()) {
                    if (totalExpectedPackets >= 0 && nextExpectedSequence >= totalExpectedPackets) {
                        // All input packets accounted for and drained
                        return null;
                    }
                    // Stream marked closed, but nextExpectedSequence is unavailable.
                    // This is an unrecoverable sequence gap. Immediately identify the missing sequence and throw;
                    // never wait on readyCondition after closure!
                    throw new IllegalStateException(String.format(
                        "Resequencer stream ended prematurely with missing sequences: expected total %d, stalled at %d",
                        totalExpectedPackets, nextExpectedSequence
                    ));
                }

                readyCondition.await();
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * Signals that ingestion has completed with the specified total input packet count.
     *
     * @param totalPackets Total number of input packets dispatched
     */
    public void close(long totalPackets) {
        lock.lock();
        try {
            this.totalExpectedPackets = totalPackets;
            this.closed.set(true);
            readyCondition.signalAll();
            logger.debug(
                "PacketResequencer closed: totalExpectedPackets={}, nextExpectedSequence={}, buffered={}",
                totalPackets, nextExpectedSequence, buffer.size()
            );
        } finally {
            lock.unlock();
        }
    }

    /**
     * Aborts the resequencer due to failure or cancellation, unblocking waiting threads
     * and releasing permits for any buffered completions atomically.
     *
     * @param cause Root failure cause
     */
    public void abort(Throwable cause) {
        lock.lock();
        try {
            if (closed.get() && totalExpectedPackets >= 0 && nextExpectedSequence >= totalExpectedPackets && buffer.isEmpty()) {
                return;
            }
            this.failure = cause;
            this.aborted.set(true);
            int cleared = buffer.size();
            for (PacketCompletion completion : buffer.values()) {
                completion.releasePermit();
            }
            buffer.clear();
            readyCondition.signalAll();
            logger.warn(
                "PacketResequencer aborted at nextExpectedSequence={} (cleared {} buffered): {}",
                nextExpectedSequence, cleared, cause != null ? cause.getMessage() : "none"
            );
        } finally {
            lock.unlock();
        }
    }

    public long getNextExpectedSequence() {
        lock.lock();
        try {
            return nextExpectedSequence;
        } finally {
            lock.unlock();
        }
    }

    public int getBufferedCount() {
        return buffer.size();
    }

    public long getDroppedRetiredCount() {
        return droppedRetiredCount.get();
    }

    public boolean isClosed() {
        return closed.get();
    }

    public boolean isAborted() {
        return aborted.get();
    }

    public List<PacketCompletion> drainRemaining() {
        lock.lock();
        try {
            List<PacketCompletion> remaining = new ArrayList<>(buffer.values());
            buffer.clear();
            return Collections.unmodifiableList(remaining);
        } finally {
            lock.unlock();
        }
    }
}
