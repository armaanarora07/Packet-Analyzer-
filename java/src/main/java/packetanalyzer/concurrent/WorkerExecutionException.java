package packetanalyzer.concurrent;

import packetanalyzer.model.PacketJob;

/**
 * Thrown when a concurrent DPI worker fails during execution.
 * Preserves the failing worker ID, sequence number, and job for diagnostics and recovery.
 */
public class WorkerExecutionException extends RuntimeException {

    private final int workerId;
    private final long sequenceNumber;
    private final PacketJob failedJob;

    public WorkerExecutionException(String message, Throwable cause, int workerId, long sequenceNumber, PacketJob failedJob) {
        super(message, cause);
        this.workerId = workerId;
        this.sequenceNumber = sequenceNumber;
        this.failedJob = failedJob;
    }

    public int getWorkerId() {
        return workerId;
    }

    public long getSequenceNumber() {
        return sequenceNumber;
    }

    public PacketJob getFailedJob() {
        return failedJob;
    }
}
