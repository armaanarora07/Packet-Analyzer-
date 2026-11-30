package packetanalyzer.concurrent;

/**
 * Thread-confined latency recorder accumulating elapsed durations for a single worker.
 *
 * <p>Because this tracker is confined strictly to its owning worker thread,
 * recordings execute with zero synchronization, locks, or atomic operations.</p>
 */
public class WorkerLatencyTracker {

    private final int workerId;
    private final LatencyHistogram queueWaitHistogram;
    private final LatencyHistogram processingHistogram;
    private final LatencyHistogram pipelineHistogram;
    private long jobsProcessed;

    public WorkerLatencyTracker(int workerId) {
        this.workerId = workerId;
        this.queueWaitHistogram = new LatencyHistogram();
        this.processingHistogram = new LatencyHistogram();
        this.pipelineHistogram = new LatencyHistogram();
        this.jobsProcessed = 0;
    }

    /**
     * Records a single packet's latency metrics.
     *
     * @param queueWaitNanos  Duration packet waited in queue (T2 - T1)
     * @param processingNanos Duration worker spent inspecting packet (T3 - T2)
     * @param pipelineNanos   Duration from dispatch start to worker finish (T3 - T0)
     */
    public void record(long queueWaitNanos, long processingNanos, long pipelineNanos) {
        queueWaitHistogram.record(queueWaitNanos);
        processingHistogram.record(processingNanos);
        pipelineHistogram.record(pipelineNanos);
        jobsProcessed++;
    }

    public int getWorkerId() {
        return workerId;
    }

    public long getJobsProcessed() {
        return jobsProcessed;
    }

    public LatencyHistogram getQueueWaitHistogram() {
        return queueWaitHistogram;
    }

    public LatencyHistogram getProcessingHistogram() {
        return processingHistogram;
    }

    public LatencyHistogram getPipelineHistogram() {
        return pipelineHistogram;
    }

    /**
     * Produces an immutable snapshot of this worker's current latency distributions.
     */
    public WorkerLatencySnapshot snapshot() {
        return new WorkerLatencySnapshot(
            workerId,
            jobsProcessed,
            queueWaitHistogram.toDistribution(),
            processingHistogram.toDistribution(),
            pipelineHistogram.toDistribution()
        );
    }
}
