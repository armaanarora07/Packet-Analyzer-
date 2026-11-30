package packetanalyzer.dpi;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import packetanalyzer.model.FiveTuple;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("ConnectionTracker Eviction & Accounting Verification Tests")
class ConnectionTrackerEvictionTest {

    @Test
    @DisplayName("evictedCount increments strictly when capacity eviction occurs")
    void testEvictedCountTracking() {
        int maxCapacity = 10;
        ConnectionTracker tracker = new ConnectionTracker(1, maxCapacity);

        assertEquals(0, tracker.getEvictedCount());
        assertEquals(0, tracker.getActiveCount());

        // Insert exactly maxCapacity distinct flows
        for (int i = 0; i < maxCapacity; i++) {
            FiveTuple tuple = new FiveTuple("10.0.0.1", "172.16.0." + i, 1000 + i, 80, 6);
            tracker.getOrCreateConnection(tuple);
        }

        assertEquals(maxCapacity, tracker.getActiveCount());
        assertEquals(maxCapacity, tracker.getStats().totalSeen());
        assertEquals(0, tracker.getEvictedCount(), "No evictions should occur until capacity is exceeded");

        // Insert 5 additional distinct flows to force 5 evictions
        for (int i = 0; i < 5; i++) {
            FiveTuple tuple = new FiveTuple("10.0.0.2", "172.16.1." + i, 2000 + i, 443, 6);
            tracker.getOrCreateConnection(tuple);
        }

        assertEquals(maxCapacity, tracker.getActiveCount(), "Active connections must remain capped at maxCapacity");
        assertEquals(maxCapacity + 5, tracker.getStats().totalSeen());
        assertEquals(5, tracker.getEvictedCount(), "Evicted count must match exact number of evicted oldest flows");
        assertEquals(5, tracker.getStats().evictedCount());

        // Re-accessing an existing flow must NOT increment totalSeen or trigger eviction
        FiveTuple existingTuple = new FiveTuple("10.0.0.2", "172.16.1.0", 2000, 443, 6);
        tracker.getOrCreateConnection(existingTuple);

        assertEquals(maxCapacity, tracker.getActiveCount());
        assertEquals(maxCapacity + 5, tracker.getStats().totalSeen());
        assertEquals(5, tracker.getEvictedCount());
    }

    @Test
    @DisplayName("clear() resets evictedCount, activeConnections, and totalSeen")
    void testClearResetsEvictionCounters() {
        ConnectionTracker tracker = new ConnectionTracker(1, 5);
        for (int i = 0; i < 8; i++) {
            tracker.getOrCreateConnection(new FiveTuple("10.0.0.1", "172.16.0." + i, 1000 + i, 80, 6));
        }

        assertEquals(3, tracker.getEvictedCount());
        assertEquals(5, tracker.getActiveCount());

        tracker.clear();

        assertEquals(0, tracker.getEvictedCount());
        assertEquals(0, tracker.getActiveCount());
        assertEquals(0, tracker.getStats().totalSeen());
    }
}
