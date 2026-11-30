package packetanalyzer.concurrent;

/**
 * Interface implemented by queue items capable of tracking their
 * exact enqueue insertion timestamp.
 */
public interface EnqueueAware {

    /**
     * Records the monotonic timestamp (in nanoseconds) at the exact moment
     * this item is added to an ingress queue buffer.
     *
     * @param nanos Timestamp from System.nanoTime()
     */
    void setEnqueueNanos(long nanos);

    /**
     * Returns the monotonic timestamp (in nanoseconds) when this item was enqueued,
     * or -1 if not yet enqueued.
     *
     * @return Enqueue timestamp in nanoseconds
     */
    long getEnqueueNanos();
}
