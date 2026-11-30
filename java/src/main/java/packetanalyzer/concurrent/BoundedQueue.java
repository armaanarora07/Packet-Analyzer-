package packetanalyzer.concurrent;

import java.util.ArrayDeque;
import java.util.Objects;
import java.util.Queue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Generic bounded thread-safe FIFO queue for worker ingress.
 *
 * <p>Key Concurrency Semantics:
 * <ul>
 *   <li><b>Capacity Bounds:</b> Backed by {@link ArrayDeque} with a strict positive capacity bound.</li>
 *   <li><b>FIFO Ordering:</b> Enqueued items are guaranteed to be dequeued in arrival order.</li>
 *   <li><b>Blocking Producer:</b> {@link #put(Object)} blocks when the queue is at capacity.</li>
 *   <li><b>Blocking Consumer:</b> {@link #take()} blocks when the queue is empty.</li>
 *   <li><b>Interruption:</b> {@link InterruptedException} is propagated cleanly from all blocking operations.</li>
 *   <li><b>Shutdown &amp; Draining:</b> {@link #close()} rejects new insertions (throwing {@link IllegalStateException})
 *       and wakes blocked producers, while queued elements remain drainable by consumers until the buffer is empty.</li>
 *   <li><b>Termination Sentinel:</b> {@link #take()} and {@link #poll(long, TimeUnit)} return {@code null}
 *       only when the queue is closed AND completely empty.</li>
 *   <li><b>Pipeline Concurrency Model:</b> In the concurrent DPI pipeline, each worker queue is operated
 *       under a single-producer (PacketDispatcher on the ingestion thread) and single-consumer (Worker thread)
 *       model. Saturation episodes and worker idle wait duration are tracked with zero fast-path timer overhead.</li>
 * </ul>
 * </p>
 *
 * @param <T> Element type
 */
public class BoundedQueue<T> {

    private final int capacity;
    private final Queue<T> buffer;
    private final ReentrantLock lock;
    private final Condition notFull;
    private final Condition notEmpty;
    private volatile boolean closed;
    private int peakSize;
    private long saturationCount;
    private long totalBlockedNanos;
    private long workerIdleEpisodes;
    private long workerIdleNanos;

    /**
     * Constructs a BoundedQueue with the specified maximum capacity.
     *
     * @param capacity Maximum number of elements allowed in the queue (must be positive)
     * @throws IllegalArgumentException If capacity &lt;= 0
     */
    public BoundedQueue(int capacity) {
        if (capacity <= 0) {
            throw new IllegalArgumentException("Capacity must be positive, got: " + capacity);
        }
        this.capacity = capacity;
        this.buffer = new ArrayDeque<>(capacity);
        this.lock = new ReentrantLock();
        this.notFull = lock.newCondition();
        this.notEmpty = lock.newCondition();
        this.closed = false;
    }

    /**
     * Inserts an element into the queue, blocking indefinitely if capacity is reached.
     *
     * @param item Element to insert (cannot be null)
     * @throws InterruptedException  If interrupted while waiting
     * @throws IllegalStateException If the queue has been closed
     * @throws NullPointerException  If item is null
     */
    public void put(T item) throws InterruptedException {
        Objects.requireNonNull(item, "Item cannot be null");
        lock.lockInterruptibly();
        try {
            if (buffer.size() >= capacity) {
                saturationCount++;
                long startBlocked = System.nanoTime();
                while (buffer.size() >= capacity) {
                    if (closed) {
                        throw new IllegalStateException("Queue is closed");
                    }
                    notFull.await();
                }
                totalBlockedNanos += (System.nanoTime() - startBlocked);
            }
            if (closed) {
                throw new IllegalStateException("Queue is closed");
            }
            buffer.add(item);
            if (buffer.size() > peakSize) {
                peakSize = buffer.size();
            }
            if (item instanceof EnqueueAware ea) {
                ea.setEnqueueNanos(System.nanoTime());
            }
            notEmpty.signal();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Inserts an element into the queue, waiting up to the specified timeout if capacity is reached.
     *
     * @param item    Element to insert (cannot be null)
     * @param timeout Maximum duration to wait
     * @param unit    Time unit of timeout
     * @return {@code true} if inserted, {@code false} if timed out or queue is closed
     * @throws InterruptedException If interrupted while waiting
     * @throws NullPointerException If item is null
     */
    public boolean offer(T item, long timeout, TimeUnit unit) throws InterruptedException {
        Objects.requireNonNull(item, "Item cannot be null");
        long nanos = unit.toNanos(timeout);
        lock.lockInterruptibly();
        try {
            if (buffer.size() >= capacity) {
                if (closed || nanos <= 0) {
                    return false;
                }
                saturationCount++;
                long startBlocked = System.nanoTime();
                while (buffer.size() >= capacity) {
                    if (closed || nanos <= 0) {
                        totalBlockedNanos += (System.nanoTime() - startBlocked);
                        return false;
                    }
                    nanos = notFull.awaitNanos(nanos);
                }
                totalBlockedNanos += (System.nanoTime() - startBlocked);
            }
            if (closed) {
                return false;
            }
            buffer.add(item);
            if (buffer.size() > peakSize) {
                peakSize = buffer.size();
            }
            if (item instanceof EnqueueAware ea) {
                ea.setEnqueueNanos(System.nanoTime());
            }
            notEmpty.signal();
            return true;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Non-blocking attempt to insert an element if space is immediately available.
     *
     * @param item Element to insert (cannot be null)
     * @return {@code true} if inserted, {@code false} if full or closed
     * @throws NullPointerException If item is null
     */
    public boolean offer(T item) {
        Objects.requireNonNull(item, "Item cannot be null");
        lock.lock();
        try {
            if (closed || buffer.size() >= capacity) {
                return false;
            }
            buffer.add(item);
            if (buffer.size() > peakSize) {
                peakSize = buffer.size();
            }
            if (item instanceof EnqueueAware ea) {
                ea.setEnqueueNanos(System.nanoTime());
            }
            notEmpty.signal();
            return true;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Retrieves and removes the head of the queue, blocking indefinitely if empty.
     *
     * <p>Returns {@code null} only when the queue is closed AND all pre-existing elements have been drained.</p>
     *
     * @return Head of queue, or {@code null} if closed and empty
     * @throws InterruptedException If interrupted while waiting
     */
    public T take() throws InterruptedException {
        lock.lockInterruptibly();
        try {
            if (buffer.isEmpty() && !closed) {
                workerIdleEpisodes++;
                long startIdle = System.nanoTime();
                while (buffer.isEmpty()) {
                    if (closed) {
                        workerIdleNanos += (System.nanoTime() - startIdle);
                        return null;
                    }
                    notEmpty.await();
                }
                workerIdleNanos += (System.nanoTime() - startIdle);
            }
            if (closed && buffer.isEmpty()) {
                return null;
            }
            T item = buffer.poll();
            notFull.signal();
            return item;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Retrieves and removes the head of the queue, waiting up to the specified timeout if empty.
     *
     * @param timeout Maximum duration to wait
     * @param unit    Time unit of timeout
     * @return Head of queue, or {@code null} if timed out or if closed and drained
     * @throws InterruptedException If interrupted while waiting
     */
    public T poll(long timeout, TimeUnit unit) throws InterruptedException {
        long nanos = unit.toNanos(timeout);
        lock.lockInterruptibly();
        try {
            if (buffer.isEmpty() && !closed) {
                if (nanos <= 0) {
                    return null;
                }
                workerIdleEpisodes++;
                long startIdle = System.nanoTime();
                while (buffer.isEmpty()) {
                    if (closed || nanos <= 0) {
                        workerIdleNanos += (System.nanoTime() - startIdle);
                        return null;
                    }
                    nanos = notEmpty.awaitNanos(nanos);
                }
                workerIdleNanos += (System.nanoTime() - startIdle);
            }
            if (closed && buffer.isEmpty()) {
                return null;
            }
            T item = buffer.poll();
            notFull.signal();
            return item;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Non-blocking poll for the head of the queue.
     *
     * @return Head of queue, or {@code null} if empty
     */
    public T poll() {
        lock.lock();
        try {
            if (buffer.isEmpty()) {
                return null;
            }
            T item = buffer.poll();
            notFull.signal();
            return item;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Closes the queue.
     *
     * <p>Once closed:
     * <ul>
     *   <li>New insertions via {@link #put(Object)} fail immediately with {@link IllegalStateException}.</li>
     *   <li>Waiting producers are unblocked.</li>
     *   <li>Existing queued items remain drainable by consumers.</li>
     *   <li>When the queue becomes empty, waiting consumers are unblocked and receive {@code null}.</li>
     * </ul>
     * </p>
     */
    public void close() {
        lock.lock();
        try {
            if (!closed) {
                closed = true;
                notFull.signalAll();
                notEmpty.signalAll();
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns true if the queue has been closed.
     */
    public boolean isClosed() {
        return closed;
    }

    /**
     * Returns the current number of elements in the queue.
     */
    public int size() {
        lock.lock();
        try {
            return buffer.size();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns the maximum configured capacity of this queue.
     */
    public int getCapacity() {
        return capacity;
    }

    /**
     * Returns the remaining capacity before the queue becomes full.
     */
    public int getRemainingCapacity() {
        lock.lock();
        try {
            return capacity - buffer.size();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns true if the queue currently contains no elements.
     */
    public boolean isEmpty() {
        lock.lock();
        try {
            return buffer.isEmpty();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Clears all elements from the queue.
     *
     * <p><b>Safety Note:</b> This method must NOT be used during normal packet processing or shutdown,
     * as discarding queued packets violates the zero-packet-loss guarantee. It is provided strictly
     * for exceptional pipeline aborts or test harness resets.</p>
     */
    public void clear() {
        lock.lock();
        try {
            buffer.clear();
            notFull.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns the maximum number of elements held in this queue simultaneously (high-water mark).
     */
    public int getPeakSize() {
        lock.lock();
        try {
            return peakSize;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns the number of times a producer encountered a full queue (buffer.size >= capacity)
     * and was forced to block.
     */
    public long getSaturationCount() {
        lock.lock();
        try {
            return saturationCount;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns the cumulative nanoseconds producers spent blocked waiting for queue space.
     */
    public long getTotalBlockedNanos() {
        lock.lock();
        try {
            return totalBlockedNanos;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns the number of times a consumer encountered an empty queue and entered an idle wait episode.
     */
    public long getWorkerIdleEpisodes() {
        lock.lock();
        try {
            return workerIdleEpisodes;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Returns the cumulative nanoseconds consumers spent idle waiting for elements to arrive.
     */
    public long getWorkerIdleNanos() {
        lock.lock();
        try {
            return workerIdleNanos;
        } finally {
            lock.unlock();
        }
    }
}
