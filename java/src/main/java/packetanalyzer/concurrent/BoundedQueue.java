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
            while (buffer.size() >= capacity) {
                if (closed) {
                    throw new IllegalStateException("Queue is closed");
                }
                notFull.await();
            }
            if (closed) {
                throw new IllegalStateException("Queue is closed");
            }
            buffer.add(item);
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
            while (buffer.size() >= capacity) {
                if (closed || nanos <= 0) {
                    return false;
                }
                nanos = notFull.awaitNanos(nanos);
            }
            if (closed) {
                return false;
            }
            buffer.add(item);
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
            while (buffer.isEmpty()) {
                if (closed) {
                    return null;
                }
                notEmpty.await();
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
            while (buffer.isEmpty()) {
                if (closed || nanos <= 0) {
                    return null;
                }
                nanos = notEmpty.awaitNanos(nanos);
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
}
