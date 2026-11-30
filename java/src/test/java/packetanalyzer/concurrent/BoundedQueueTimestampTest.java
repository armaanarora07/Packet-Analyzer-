package packetanalyzer.concurrent;

import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BoundedQueueTimestampTest {

    static class TestItem implements EnqueueAware {
        private volatile long enqueueNanos = -1L;

        @Override
        public void setEnqueueNanos(long nanos) {
            this.enqueueNanos = nanos;
        }

        @Override
        public long getEnqueueNanos() {
            return enqueueNanos;
        }
    }

    @Test
    void testPutSetsTimestampOnSuccessfulInsertion() throws Exception {
        BoundedQueue<TestItem> queue = new BoundedQueue<>(2);
        TestItem item = new TestItem();
        assertThat(item.getEnqueueNanos()).isEqualTo(-1L);

        long before = System.nanoTime();
        queue.put(item);
        long after = System.nanoTime();

        assertThat(item.getEnqueueNanos()).isBetween(before, after);
        TestItem dequeued = queue.take();
        assertThat(dequeued).isSameAs(item);
    }

    @Test
    void testOfferWithTimeoutSetsTimestampOnSuccessfulInsertion() throws Exception {
        BoundedQueue<TestItem> queue = new BoundedQueue<>(2);
        TestItem item = new TestItem();

        long before = System.nanoTime();
        boolean inserted = queue.offer(item, 100, TimeUnit.MILLISECONDS);
        long after = System.nanoTime();

        assertThat(inserted).isTrue();
        assertThat(item.getEnqueueNanos()).isBetween(before, after);
    }

    @Test
    void testNonBlockingOfferSetsTimestampOnSuccessfulInsertion() {
        BoundedQueue<TestItem> queue = new BoundedQueue<>(2);
        TestItem item = new TestItem();

        long before = System.nanoTime();
        boolean inserted = queue.offer(item);
        long after = System.nanoTime();

        assertThat(inserted).isTrue();
        assertThat(item.getEnqueueNanos()).isBetween(before, after);
    }

    @Test
    void testFailedInsertionsDoNotReceiveTimestamp() throws Exception {
        BoundedQueue<TestItem> queue = new BoundedQueue<>(1);
        TestItem item1 = new TestItem();
        TestItem item2 = new TestItem();

        queue.put(item1);
        assertThat(item1.getEnqueueNanos()).isGreaterThan(0L);

        // Non-blocking offer should fail because capacity is 1
        boolean offered = queue.offer(item2);
        assertThat(offered).isFalse();
        assertThat(item2.getEnqueueNanos()).isEqualTo(-1L); // Must not receive a timestamp!

        // Timeout offer should fail
        TestItem item3 = new TestItem();
        boolean timedOut = queue.offer(item3, 10, TimeUnit.MILLISECONDS);
        assertThat(timedOut).isFalse();
        assertThat(item3.getEnqueueNanos()).isEqualTo(-1L); // Must not receive a timestamp!

        // Insertion into closed queue should fail
        queue.close();
        TestItem item4 = new TestItem();
        assertThatThrownBy(() -> queue.put(item4)).isInstanceOf(IllegalStateException.class);
        assertThat(item4.getEnqueueNanos()).isEqualTo(-1L); // Must not receive a timestamp!
    }
}
