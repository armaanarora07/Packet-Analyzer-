package packetanalyzer.benchmark;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("MemoryProfiler Deterministic Calculations & Safety Tests")
class MemoryProfilerTest {

    @Test
    @DisplayName("calculateGcDelta accurately subtracts snapshots without negative values")
    void testCalculateGcDelta() {
        MemoryProfiler.GcSnapshot before = new MemoryProfiler.GcSnapshot(10, 150, 2, 80);
        MemoryProfiler.GcSnapshot after = new MemoryProfiler.GcSnapshot(14, 210, 3, 130);

        MemoryProfiler.GcDelta delta = MemoryProfiler.calculateGcDelta(before, after);

        assertEquals(4, delta.youngCollections());
        assertEquals(60, delta.youngTimeMs());
        assertEquals(1, delta.oldCollections());
        assertEquals(50, delta.oldTimeMs());
    }

    @Test
    @DisplayName("calculateGcDelta handles null or non-monotonic inputs safely")
    void testCalculateGcDeltaEdgeCases() {
        MemoryProfiler.GcDelta nullDelta = MemoryProfiler.calculateGcDelta(null, null);
        assertEquals(0, nullDelta.youngCollections());
        assertEquals(0, nullDelta.youngTimeMs());
        assertEquals(0, nullDelta.oldCollections());
        assertEquals(0, nullDelta.oldTimeMs());

        MemoryProfiler.GcSnapshot before = new MemoryProfiler.GcSnapshot(10, 150, 2, 80);
        MemoryProfiler.GcSnapshot after = new MemoryProfiler.GcSnapshot(5, 100, 1, 50);

        MemoryProfiler.GcDelta clampedDelta = MemoryProfiler.calculateGcDelta(before, after);
        assertEquals(0, clampedDelta.youngCollections());
        assertEquals(0, clampedDelta.youngTimeMs());
        assertEquals(0, clampedDelta.oldCollections());
        assertEquals(0, clampedDelta.oldTimeMs());
    }

    @Test
    @DisplayName("calculatePoolPeaksSum returns exact sum when reset was successful")
    void testCalculatePoolPeaksSumSuccess() {
        Map<String, Long> peaks = new LinkedHashMap<>();
        peaks.put("G1 Eden Space", 50_000_000L);
        peaks.put("G1 Survivor Space", 5_000_000L);
        peaks.put("G1 Old Gen", 20_000_000L);

        long sum = MemoryProfiler.calculatePoolPeaksSum(peaks, true);
        assertEquals(75_000_000L, sum);
    }

    @Test
    @DisplayName("calculatePoolPeaksSum returns -1 when reset was unsuccessful or unsupported")
    void testCalculatePoolPeaksSumUnreset() {
        Map<String, Long> peaks = Map.of("G1 Eden Space", 50_000_000L);

        long sum = MemoryProfiler.calculatePoolPeaksSum(peaks, false);
        assertEquals(-1L, sum, "Must return -1 when reset failed to prevent reporting lifetime peaks");

        assertEquals(-1L, MemoryProfiler.calculatePoolPeaksSum(Collections.emptyMap(), true));
        assertEquals(-1L, MemoryProfiler.calculatePoolPeaksSum(null, true));
    }

    @Test
    @DisplayName("Thread allocation telemetry does not throw and returns valid or unavailable status")
    void testThreadAllocationTelemetry() {
        boolean supported = MemoryProfiler.isThreadAllocSupported();
        long currentThreadBytes = MemoryProfiler.getCurrentThreadAllocatedBytes();

        if (supported) {
            assertTrue(currentThreadBytes >= 0, "Current thread allocated bytes should be non-negative on HotSpot");
        } else {
            assertEquals(-1L, currentThreadBytes, "Must return -1 when thread allocation is unsupported");
        }
    }

    @Test
    @DisplayName("resetHeapPoolPeaks executes safely without throwing unhandled exceptions")
    void testResetHeapPoolPeaksSafety() {
        assertDoesNotThrow(() -> {
            boolean result = MemoryProfiler.resetHeapPoolPeaks();
            // result can be true or false depending on environment, but must never throw
        });
    }

    @Test
    @DisplayName("Heap measurement getters return positive memory values")
    void testHeapMeasurementGetters() {
        assertTrue(MemoryProfiler.getUsedHeapBytes() > 0);
        assertTrue(MemoryProfiler.getCommittedHeapBytes() > 0);
        assertTrue(MemoryProfiler.getMaxHeapBytes() > 0);
    }
}
