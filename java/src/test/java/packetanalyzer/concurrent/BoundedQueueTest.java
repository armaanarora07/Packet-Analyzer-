package packetanalyzer.concurrent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BoundedQueueTest {

    @Test
    void testFifoOrdering() throws InterruptedException {
        BoundedQueue<Integer> queue = new BoundedQueue<>(10);
        for (int i = 0; i < 10; i++) {
            queue.put(i);
        }

        assertThat(queue.size()).isEqualTo(10);
        for (int i = 0; i < 10; i++) {
            assertThat(queue.take()).isEqualTo(i);
        }
        assertThat(queue.isEmpty()).isTrue();
    }

    @Test
    void testCapacityEnforcement() throws InterruptedException {
        BoundedQueue<String> queue = new BoundedQueue<>(3);
        assertThat(queue.getCapacity()).isEqualTo(3);
        assertThat(queue.getRemainingCapacity()).isEqualTo(3);

        queue.put("A");
        queue.put("B");
        assertThat(queue.size()).isEqualTo(2);
        assertThat(queue.getRemainingCapacity()).isEqualTo(1);

        queue.put("C");
        assertThat(queue.size()).isEqualTo(3);
        assertThat(queue.getRemainingCapacity()).isEqualTo(0);

        // Non-blocking offer should fail when full
        assertThat(queue.offer("D")).isFalse();
        assertThat(queue.size()).isEqualTo(3);

        // Timed offer should fail after timeout when full
        long start = System.currentTimeMillis();
        boolean offered = queue.offer("D", 50, TimeUnit.MILLISECONDS);
        long elapsed = System.currentTimeMillis() - start;
        assertThat(offered).isFalse();
        assertThat(elapsed).isGreaterThanOrEqualTo(40);
    }

    @Test
    @Timeout(5)
    void testProducerBlockingWhenFull() throws InterruptedException {
        BoundedQueue<Integer> queue = new BoundedQueue<>(2);
        queue.put(1);
        queue.put(2);

        CountDownLatch producerStarted = new CountDownLatch(1);
        CountDownLatch producerFinished = new CountDownLatch(1);
        AtomicBoolean putCompleted = new AtomicBoolean(false);

        Thread producer = new Thread(() -> {
            try {
                producerStarted.countDown();
                queue.put(3); // Should block until consumer takes
                putCompleted.set(true);
                producerFinished.countDown();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });

        producer.start();
        producerStarted.await();

        // Allow some time to ensure producer is actually blocked
        Thread.sleep(100);
        assertThat(putCompleted.get()).isFalse();

        // Now consume one item
        assertThat(queue.take()).isEqualTo(1);

        // Producer should now finish
        producerFinished.await();
        assertThat(putCompleted.get()).isTrue();
        assertThat(queue.take()).isEqualTo(2);
        assertThat(queue.take()).isEqualTo(3);
        producer.join();
    }

    @Test
    @Timeout(5)
    void testConsumerBlockingWhenEmpty() throws InterruptedException {
        BoundedQueue<String> queue = new BoundedQueue<>(2);

        CountDownLatch consumerStarted = new CountDownLatch(1);
        AtomicReference<String> result = new AtomicReference<>();

        Thread consumer = new Thread(() -> {
            try {
                consumerStarted.countDown();
                result.set(queue.take()); // Should block until item is put
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });

        consumer.start();
        consumerStarted.await();

        Thread.sleep(100);
        assertThat(result.get()).isNull();

        queue.put("Hello");
        consumer.join();

        assertThat(result.get()).isEqualTo("Hello");
    }

    @Test
    @Timeout(5)
    void testInterruptionHandlingOnPut() throws InterruptedException {
        BoundedQueue<Integer> queue = new BoundedQueue<>(1);
        queue.put(1);

        CountDownLatch started = new CountDownLatch(1);
        AtomicBoolean interruptedCaught = new AtomicBoolean(false);

        Thread producer = new Thread(() -> {
            try {
                started.countDown();
                queue.put(2); // Will block
            } catch (InterruptedException e) {
                interruptedCaught.set(true);
            }
        });

        producer.start();
        started.await();
        Thread.sleep(50);

        producer.interrupt();
        producer.join();

        assertThat(interruptedCaught.get()).isTrue();
    }

    @Test
    @Timeout(5)
    void testInterruptionHandlingOnTake() throws InterruptedException {
        BoundedQueue<Integer> queue = new BoundedQueue<>(1);

        CountDownLatch started = new CountDownLatch(1);
        AtomicBoolean interruptedCaught = new AtomicBoolean(false);

        Thread consumer = new Thread(() -> {
            try {
                started.countDown();
                queue.take(); // Will block
            } catch (InterruptedException e) {
                interruptedCaught.set(true);
            }
        });

        consumer.start();
        started.await();
        Thread.sleep(50);

        consumer.interrupt();
        consumer.join();

        assertThat(interruptedCaught.get()).isTrue();
    }

    @Test
    void testQueueClosureAndDraining() throws InterruptedException {
        BoundedQueue<String> queue = new BoundedQueue<>(5);
        queue.put("A");
        queue.put("B");
        queue.put("C");

        queue.close();
        assertThat(queue.isClosed()).isTrue();

        // New puts must be rejected
        assertThatThrownBy(() -> queue.put("D"))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("Queue is closed");
        assertThat(queue.offer("D")).isFalse();
        assertThat(queue.offer("D", 10, TimeUnit.MILLISECONDS)).isFalse();

        // Existing items must remain drainable
        assertThat(queue.take()).isEqualTo("A");
        assertThat(queue.take()).isEqualTo("B");
        assertThat(queue.take()).isEqualTo("C");

        // When closed and empty, take() returns null immediately
        assertThat(queue.take()).isNull();
        assertThat(queue.poll(50, TimeUnit.MILLISECONDS)).isNull();
        assertThat(queue.poll()).isNull();
    }

    @Test
    @Timeout(5)
    void testCloseWakesWaitingProducers() throws InterruptedException {
        BoundedQueue<Integer> queue = new BoundedQueue<>(1);
        queue.put(100);

        CountDownLatch producerBlocked = new CountDownLatch(1);
        AtomicReference<Throwable> thrown = new AtomicReference<>();

        Thread producer = new Thread(() -> {
            try {
                producerBlocked.countDown();
                queue.put(200); // Blocks because full
            } catch (Throwable t) {
                thrown.set(t);
            }
        });

        producer.start();
        producerBlocked.await();
        Thread.sleep(50);

        // Closing the queue must wake up the producer with IllegalStateException
        queue.close();
        producer.join();

        assertThat(thrown.get()).isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("Queue is closed");
    }

    @Test
    void testClearOperation() throws InterruptedException {
        BoundedQueue<Integer> queue = new BoundedQueue<>(5);
        queue.put(1);
        queue.put(2);
        queue.put(3);

        assertThat(queue.size()).isEqualTo(3);
        queue.clear();
        assertThat(queue.size()).isEqualTo(0);
        assertThat(queue.isEmpty()).isTrue();
        assertThat(queue.getRemainingCapacity()).isEqualTo(5);
    }

    @Test
    void testValidation() {
        assertThatThrownBy(() -> new BoundedQueue<String>(0))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Capacity must be positive");

        assertThatThrownBy(() -> new BoundedQueue<String>(-5))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Capacity must be positive");

        BoundedQueue<String> queue = new BoundedQueue<>(2);
        assertThatThrownBy(() -> queue.put(null))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("Item cannot be null");
        assertThatThrownBy(() -> queue.offer(null))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("Item cannot be null");
    }
}
