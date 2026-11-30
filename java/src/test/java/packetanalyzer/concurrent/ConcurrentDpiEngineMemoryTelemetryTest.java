package packetanalyzer.concurrent;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import packetanalyzer.benchmark.InMemoryPcapReader;
import packetanalyzer.benchmark.SyntheticPcapGenerator;
import packetanalyzer.model.RawPacket;
import packetanalyzer.rules.RuleManager;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("ConcurrentDpiEngine Memory Telemetry Integration Tests")
class ConcurrentDpiEngineMemoryTelemetryTest {

    @Test
    @DisplayName("Engine collects complete memory telemetry when trackMemory is enabled")
    void testMemoryTelemetryCollection() throws Exception {
        int packetCount = 500;
        List<RawPacket> packets = SyntheticPcapGenerator.generatePackets(packetCount, 42L);

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withTrackMemory(true)
            .withMemorySampleIntervalMs(10);

        EngineResult result;
        try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config, new RuleManager())) {
            try (InMemoryPcapReader reader = new InMemoryPcapReader(packets)) {
                result = engine.process(reader, null, null);
            }
        }

        assertTrue(result.isFullyReconciled());
        assertTrue(result.hasMemoryReport());

        EngineMemoryReport report = result.getMemoryReport().orElseThrow();
        assertEquals(2, report.peakQueueOccupancyPerWorker().size());
        assertEquals(2, report.workerActiveConnections().size());
        assertEquals(2, report.workerCapacity().size());
        assertEquals(2, report.workerTotalSeen().size());
        assertEquals(2, report.workerEvictedCounts().size());
        assertEquals("CLEAN", report.samplerTerminationStatus());
        assertTrue(report.peakSampledHeapBytes() > 0, "Sampled heap should be positive");
    }

    @Test
    @DisplayName("Engine disables memory telemetry by default with zero report")
    void testMemoryTelemetryDisabledByDefault() throws Exception {
        List<RawPacket> packets = SyntheticPcapGenerator.generatePackets(100, 42L);

        EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(2);
        assertFalse(config.trackMemory());

        EngineResult result;
        try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config)) {
            try (InMemoryPcapReader reader = new InMemoryPcapReader(packets)) {
                result = engine.process(reader, null, null);
            }
        }

        assertTrue(result.isFullyReconciled());
        assertFalse(result.hasMemoryReport());
    }
}
