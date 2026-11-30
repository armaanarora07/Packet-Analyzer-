package packetanalyzer.concurrent;

import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.PacketJob;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;
import packetanalyzer.parser.PacketParser;
import packetanalyzer.routing.WorkerRouter;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Dispatches packets from an ingestion stream into bounded worker ingress queues
 * with deterministic flow affinity and backpressure.
 *
 * <p>Key Responsibilities:
 * <ul>
 *   <li>Receives {@link RawPacket} frames in PCAP arrival order.</li>
 *   <li>Assigns a monotonically increasing sequence number ($0, 1, 2, ...$) to each frame.</li>
 *   <li>Parses packet headers once using {@link PacketParser#parse(RawPacket)}.</li>
 *   <li>Derives {@link CanonicalFlowKey} for IP+TCP/UDP packets.</li>
 *   <li>Routes forward and reverse flow packets to the same worker using {@link WorkerRouter}.</li>
 *   <li>Places {@link PacketJob} into the chosen {@link BoundedQueue}, applying backpressure when full.</li>
 *   <li>Produces an explicit {@link DispatchResult} for every sequence number without silent drops.</li>
 * </ul>
 * </p>
 */
public class PacketDispatcher {

    private final WorkerRouter router;
    private final List<BoundedQueue<PacketJob>> workerQueues;
    private final AtomicLong sequenceCounter;
    private final long[] workerDispatchedPackets;
    private volatile boolean closed;

    /**
     * Constructs a PacketDispatcher.
     *
     * @param router       WorkerRouter determining flow affinity
     * @param workerQueues List of bounded ingress queues, one per worker
     * @throws IllegalArgumentException If router is null, workerQueues is null/empty, or queue count does not match router
     */
    public PacketDispatcher(WorkerRouter router, List<BoundedQueue<PacketJob>> workerQueues) {
        this.router = Objects.requireNonNull(router, "router cannot be null");
        Objects.requireNonNull(workerQueues, "workerQueues cannot be null");
        if (workerQueues.isEmpty()) {
            throw new IllegalArgumentException("workerQueues cannot be empty");
        }
        if (workerQueues.size() != router.getWorkerCount()) {
            throw new IllegalArgumentException(
                "workerQueues count (" + workerQueues.size() + ") must match router.getWorkerCount() (" + router.getWorkerCount() + ")"
            );
        }
        for (int i = 0; i < workerQueues.size(); i++) {
            if (workerQueues.get(i) == null) {
                throw new IllegalArgumentException("workerQueue at index " + i + " cannot be null");
            }
        }
        this.workerQueues = Collections.unmodifiableList(new ArrayList<>(workerQueues));
        this.sequenceCounter = new AtomicLong(0);
        this.workerDispatchedPackets = new long[workerQueues.size()];
        this.closed = false;
    }

    /**
     * Dispatches a raw packet, blocking the caller if the destination worker queue is full.
     *
     * @param raw Raw packet frame from capture source
     * @return Explicit {@link DispatchResult} describing the outcome
     * @throws InterruptedException If interrupted while blocked on a full worker queue
     * @throws NullPointerException If raw is null
     */
    public DispatchResult dispatch(RawPacket raw) throws InterruptedException {
        Objects.requireNonNull(raw, "raw packet cannot be null");
        long dispatchNanos = System.nanoTime();
        long seq = sequenceCounter.getAndIncrement();

        if (closed) {
            return new DispatchResult(seq, DispatchResult.DispatchStatus.REJECTED_CLOSED, -1, null, raw);
        }

        Optional<ParsedPacket> optParsed = PacketParser.parse(raw);
        if (optParsed.isEmpty()) {
            return new DispatchResult(seq, DispatchResult.DispatchStatus.DROPPED_CORRUPT, -1, null, raw);
        }

        ParsedPacket parsed = optParsed.get();
        Optional<FiveTuple> optTuple = parsed.getFiveTuple();
        if (optTuple.isEmpty()) {
            PacketJob job = new PacketJob(seq, raw, parsed, null, dispatchNanos);
            return new DispatchResult(seq, DispatchResult.DispatchStatus.SKIPPED_NON_FLOW, -1, job, raw);
        }

        CanonicalFlowKey flowKey = optTuple.get().toCanonical();
        int workerId = router.getWorkerIndex(flowKey);
        PacketJob job = new PacketJob(seq, raw, parsed, flowKey, dispatchNanos);

        try {
            workerQueues.get(workerId).put(job);
            workerDispatchedPackets[workerId]++;
            return new DispatchResult(seq, DispatchResult.DispatchStatus.ROUTED, workerId, job, raw);
        } catch (IllegalStateException e) {
            // Queue was closed while waiting
            return new DispatchResult(seq, DispatchResult.DispatchStatus.REJECTED_CLOSED, workerId, job, raw);
        }
    }

    /**
     * Dispatches a raw packet with a timeout if the destination worker queue is full.
     *
     * @param raw     Raw packet frame from capture source
     * @param timeout Duration to wait
     * @param unit    Time unit of timeout
     * @return Explicit {@link DispatchResult} describing the outcome
     * @throws InterruptedException If interrupted while waiting
     * @throws NullPointerException If raw is null
     */
    public DispatchResult dispatch(RawPacket raw, long timeout, TimeUnit unit) throws InterruptedException {
        Objects.requireNonNull(raw, "raw packet cannot be null");
        long dispatchNanos = System.nanoTime();
        long seq = sequenceCounter.getAndIncrement();

        if (closed) {
            return new DispatchResult(seq, DispatchResult.DispatchStatus.REJECTED_CLOSED, -1, null, raw);
        }

        Optional<ParsedPacket> optParsed = PacketParser.parse(raw);
        if (optParsed.isEmpty()) {
            return new DispatchResult(seq, DispatchResult.DispatchStatus.DROPPED_CORRUPT, -1, null, raw);
        }

        ParsedPacket parsed = optParsed.get();
        Optional<FiveTuple> optTuple = parsed.getFiveTuple();
        if (optTuple.isEmpty()) {
            PacketJob job = new PacketJob(seq, raw, parsed, null, dispatchNanos);
            return new DispatchResult(seq, DispatchResult.DispatchStatus.SKIPPED_NON_FLOW, -1, job, raw);
        }

        CanonicalFlowKey flowKey = optTuple.get().toCanonical();
        int workerId = router.getWorkerIndex(flowKey);
        PacketJob job = new PacketJob(seq, raw, parsed, flowKey, dispatchNanos);

        boolean enqueued = workerQueues.get(workerId).offer(job, timeout, unit);
        if (enqueued) {
            workerDispatchedPackets[workerId]++;
            return new DispatchResult(seq, DispatchResult.DispatchStatus.ROUTED, workerId, job, raw);
        } else {
            DispatchResult.DispatchStatus status = workerQueues.get(workerId).isClosed()
                ? DispatchResult.DispatchStatus.REJECTED_CLOSED
                : DispatchResult.DispatchStatus.TIMED_OUT;
            return new DispatchResult(seq, status, workerId, job, raw);
        }
    }

    /**
     * Closes the dispatcher and all associated worker queues.
     */
    public void close() {
        closed = true;
        for (BoundedQueue<PacketJob> queue : workerQueues) {
            queue.close();
        }
    }

    public boolean isClosed() {
        return closed;
    }

    public int getWorkerCount() {
        return workerQueues.size();
    }

    public long getNextSequenceNumber() {
        return sequenceCounter.get();
    }

    public BoundedQueue<PacketJob> getWorkerQueue(int workerIndex) {
        return workerQueues.get(workerIndex);
    }

    public long[] getWorkerDispatchedPackets() {
        return workerDispatchedPackets.clone();
    }
}
