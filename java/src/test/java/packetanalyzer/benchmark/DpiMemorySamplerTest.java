package packetanalyzer.benchmark;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("DpiMemorySampler Lifecycle & Safety Tests")
class DpiMemorySamplerTest {

    @Test
    @DisplayName("Constructor rejects non-positive sampling intervals")
    void testConstructorValidation() {
        assertThrows(IllegalArgumentException.class, () -> new DpiMemorySampler(0));
        assertThrows(IllegalArgumentException.class, () -> new DpiMemorySampler(-5));
    }

    @Test
    @DisplayName("Sampler starts, samples heap usage, and shuts down cleanly")
    void testStartAndCleanShutdown() {
        try (DpiMemorySampler sampler = new DpiMemorySampler(10)) {
            sampler.start();
            assertTrue(sampler.getPeakSampledBytes() > 0, "Initial sample must capture positive used heap");

            // Allocate a small temporary array to exercise sampling
            byte[] dummy = new byte[100_000];
            sampler.sampleCurrentUsage();

            assertEquals("RUNNING", sampler.getTerminationStatus());
            sampler.close();
            assertEquals("CLEAN", sampler.getTerminationStatus());
        }
    }

    @Test
    @DisplayName("Closing an unstarted sampler records NEVER_STARTED without error")
    void testCloseWithoutStart() {
        DpiMemorySampler sampler = new DpiMemorySampler(20);
        assertEquals("NOT_STARTED", sampler.getTerminationStatus());
        sampler.close();
        assertEquals("NEVER_STARTED", sampler.getTerminationStatus());
    }

    @Test
    @DisplayName("Multiple close calls are idempotent and thread-safe")
    void testIdempotentClose() {
        DpiMemorySampler sampler = new DpiMemorySampler(10);
        sampler.start();
        sampler.close();
        assertEquals("CLEAN", sampler.getTerminationStatus());
        assertDoesNotThrow(sampler::close);
        assertEquals("CLEAN", sampler.getTerminationStatus());
    }
}
