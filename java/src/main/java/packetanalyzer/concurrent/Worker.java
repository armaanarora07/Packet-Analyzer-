package packetanalyzer.concurrent;

import packetanalyzer.dpi.DpiProcessor;
import packetanalyzer.model.PacketJob;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Worker component executing sequential packet processing within a thread-confined {@link WorkerContext}.
 *
 * <p>Execution Semantics:
 * <ul>
 *   <li><b>Context Ownership:</b> Owns exactly one isolated {@link WorkerContext}. Connection tracking
 *       and statistics are completely confined to this worker.</li>
 *   <li><b>Ingress Consumption:</b> Takes {@link PacketJob} items sequentially from its assigned {@link BoundedQueue}.</li>
 *   <li><b>Logic Reuse:</b> Delegates flow state tracking, payload inspection, and rule evaluation
 *       to {@link DpiProcessor}.</li>
 *   <li><b>Clean Draining on Closure:</b> When the input queue is closed, the worker drains all pre-existing
 *       jobs before terminating cleanly.</li>
 *   <li><b>Interruption Handling:</b> Interruption does not silently discard unconsumed jobs. The interrupted
 *       state is recorded, and unprocessed jobs remain inspectable via {@link #getUnprocessedJobCount()}
 *       and {@link #drainRemainingJobs()}.</li>
 *   <li><b>Failure Observability:</b> If an error occurs during processing or result emission, the worker
 *       records the failing job ({@link #getLastFailedJob()}) and the exception ({@link #getFailure()})
 *       before propagating the failure.</li>
 * </ul>
 * </p>
 */
public class Worker implements Runnable {

    private final WorkerContext context;
    private final BoundedQueue<PacketJob> inputQueue;
    private final Consumer<WorkerResult> resultHandler;
    private final Runnable failureCallback;
    private final WorkerLatencyTracker latencyTracker;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean completed = new AtomicBoolean(false);
    private final AtomicBoolean interrupted = new AtomicBoolean(false);
    private final AtomicReference<Throwable> failure = new AtomicReference<>(null);
    private final AtomicReference<PacketJob> lastFailedJob = new AtomicReference<>(null);

    private long processedCount = 0;
    private volatile long finalThreadAllocatedBytes = -1L;

    /**
     * Constructs a Worker with a context and input queue.
     *
     * @param context    WorkerContext encapsulating private connection table and statistics
     * @param inputQueue Bounded ingress queue
     */
    public Worker(WorkerContext context, BoundedQueue<PacketJob> inputQueue) {
        this(context, inputQueue, null, null, null);
    }

    /**
     * Constructs a Worker with a context, input queue, and result handler.
     *
     * @param context       WorkerContext encapsulating private connection table and statistics
     * @param inputQueue    Bounded ingress queue
     * @param resultHandler Optional consumer for emitted {@link WorkerResult} instances
     */
    public Worker(WorkerContext context, BoundedQueue<PacketJob> inputQueue, Consumer<WorkerResult> resultHandler) {
        this(context, inputQueue, resultHandler, null, null);
    }

    /**
     * Constructs a Worker with a context, input queue, result handler, and failure callback.
     *
     * @param context         WorkerContext encapsulating private connection table and statistics
     * @param inputQueue      Bounded ingress queue
     * @param resultHandler   Optional consumer for emitted {@link WorkerResult} instances
     * @param failureCallback Optional callback invoked immediately when an unhandled error occurs
     */
    public Worker(WorkerContext context,
                  BoundedQueue<PacketJob> inputQueue,
                  Consumer<WorkerResult> resultHandler,
                  Runnable failureCallback) {
        this(context, inputQueue, resultHandler, failureCallback, null);
    }

    /**
     * Constructs a Worker with a context, input queue, result handler, failure callback, and latency tracker.
     *
     * @param context         WorkerContext encapsulating private connection table and statistics
     * @param inputQueue      Bounded ingress queue
     * @param resultHandler   Optional consumer for emitted {@link WorkerResult} instances
     * @param failureCallback Optional callback invoked immediately when an unhandled error occurs
     * @param latencyTracker  Optional worker latency tracker for M2.2 telemetry
     */
    public Worker(WorkerContext context,
                  BoundedQueue<PacketJob> inputQueue,
                  Consumer<WorkerResult> resultHandler,
                  Runnable failureCallback,
                  WorkerLatencyTracker latencyTracker) {
        this.context = Objects.requireNonNull(context, "context cannot be null");
        this.inputQueue = Objects.requireNonNull(inputQueue, "inputQueue cannot be null");
        this.resultHandler = resultHandler;
        this.failureCallback = failureCallback;
        this.latencyTracker = latencyTracker;
    }

    /**
     * Executes the sequential packet processing loop for this worker.
     * Continuously consumes PacketJobs from inputQueue until closed and drained.
     */
    @Override
    public void run() {
        running.set(true);
        try {
            while (true) {
                PacketJob job;
                try {
                    job = inputQueue.take();
                } catch (InterruptedException e) {
                    interrupted.set(true);
                    Thread.currentThread().interrupt();
                    break;
                }

                if (job == null) {
                    // Queue closed and fully drained
                    completed.set(true);
                    break;
                }

                long t2 = 0;
                if (latencyTracker != null) {
                    t2 = System.nanoTime();
                }

                WorkerResult result;
                try {
                    result = processPacket(job);
                } catch (Throwable t) {
                    lastFailedJob.set(job);
                    failure.set(t);
                    inputQueue.close(); // Immediately unblock waiting dispatcher on this queue
                    notifyFailureCallback();
                    throw t;
                }

                if (latencyTracker != null) {
                    long t3 = System.nanoTime();
                    long queueWait = Math.max(0, t2 - job.enqueueNanos());
                    long procTime = Math.max(0, t3 - t2);
                    long pipeTime = Math.max(0, t3 - job.dispatchNanos());
                    latencyTracker.record(queueWait, procTime, pipeTime);
                }

                if (resultHandler != null) {
                    try {
                        resultHandler.accept(result);
                    } catch (Throwable t) {
                        lastFailedJob.set(job);
                        failure.set(t);
                        inputQueue.close(); // Immediately unblock waiting dispatcher on this queue
                        notifyFailureCallback();
                        throw t;
                    }
                }

                // Increment only after processing AND resultHandler delivery have successfully completed
                processedCount++;
            }
        } finally {
            this.finalThreadAllocatedBytes = packetanalyzer.benchmark.MemoryProfiler.getCurrentThreadAllocatedBytes();
            running.set(false);
            // Synchronize final active connection count into worker statistics
            context.getStatistics().setActiveConnections(context.getConnectionTracker().getActiveCount());
        }
    }

    private void notifyFailureCallback() {
        if (failureCallback != null) {
            try {
                failureCallback.run();
            } catch (Throwable ignored) {
                // Suppress callback exception to preserve the root worker failure
            }
        }
    }

    /**
     * Synchronously processes a single packet job using worker-local context.
     *
     * @param job Packet job to inspect
     * @return Deterministic {@link WorkerResult} preserving the sequence number
     */
    public WorkerResult processPacket(PacketJob job) {
        return DpiProcessor.processPacket(job, context);
    }

    /**
     * Drains any remaining unprocessed jobs from the ingress queue.
     * Useful for diagnostics or recovery if the worker was interrupted.
     *
     * @return List of unconsumed PacketJobs
     */
    public List<PacketJob> drainRemainingJobs() {
        List<PacketJob> remaining = new ArrayList<>();
        PacketJob job;
        while ((job = inputQueue.poll()) != null) {
            remaining.add(job);
        }
        return remaining;
    }

    public WorkerContext getContext() {
        return context;
    }

    public int getWorkerId() {
        return context.getWorkerId();
    }

    public BoundedQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    /**
     * Returns the total count of packets that have been successfully processed
     * and delivered to the result handler. Packets that fail during inspection
     * or result emission are not counted as successfully completed results.
     */
    public long getProcessedCount() {
        return processedCount;
    }

    public long getWorkerIdleEpisodes() {
        return inputQueue.getWorkerIdleEpisodes();
    }

    public long getWorkerIdleNanos() {
        return inputQueue.getWorkerIdleNanos();
    }

    public long getFinalThreadAllocatedBytes() {
        return finalThreadAllocatedBytes;
    }

    public int getUnprocessedJobCount() {
        return inputQueue.size();
    }

    public boolean isRunning() {
        return running.get();
    }

    public boolean isCompleted() {
        return completed.get();
    }

    public boolean wasInterrupted() {
        return interrupted.get();
    }

    public boolean hasFailed() {
        return failure.get() != null;
    }

    public Optional<Throwable> getFailure() {
        return Optional.ofNullable(failure.get());
    }

    public Optional<PacketJob> getLastFailedJob() {
        return Optional.ofNullable(lastFailedJob.get());
    }

    public long getFailedSequenceNumber() {
        PacketJob failed = lastFailedJob.get();
        return failed != null ? failed.sequenceNumber() : -1;
    }

    public WorkerLatencyTracker getLatencyTracker() {
        return latencyTracker;
    }
}
