package packetanalyzer.benchmark;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import packetanalyzer.model.AppType;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("BenchmarkReport Memory Telemetry Formatting & JSON Tests")
class BenchmarkReportMemoryFormatTest {

    @Test
    @DisplayName("ASCII table excludes memory section when memory telemetry is disabled")
    void testAsciiTableWhenMemoryDisabled() {
        BenchmarkConfig config = BenchmarkConfig.defaultConfig();
        IterationRecord rec = new IterationRecord(
            1, 500_000_000L, 450_000_000L, 10_000_000L,
            1000, 500_000, 950, 50, 800, 150, 50, 100,
            Collections.emptyMap(), null, null
        );

        BenchmarkResult res = BenchmarkResult.aggregate("Sequential", 0, List.of(rec), 0.0);
        BenchmarkReport report = new BenchmarkReport(config, List.of(res));

        String ascii = report.toAsciiTable();
        assertFalse(ascii.contains("PIPELINE MEMORY PROFILING"),
            "Should not render memory profiling section when memory telemetry is disabled");
    }

    @Test
    @DisplayName("ASCII table includes memory section and notes when memory telemetry is active")
    void testAsciiTableWhenMemoryEnabled() {
        BenchmarkConfig config = BenchmarkConfig.defaultConfig().withTrackMemory(true);

        Map<String, Long> poolPeaks = new LinkedHashMap<>();
        poolPeaks.put("G1 Eden Space", 40_000_000L);
        poolPeaks.put("G1 Old Gen", 15_000_000L);

        MemorySnapshot memSnapshot = new MemorySnapshot(
            20_000_000L, 30_000_000L, 64_000_000L, 512_000_000L,
            55_000_000L, poolPeaks, 55_000_000L, true,
            3, 45, 0, 0,
            80_000_000L, true, "CLEAN"
        );

        IterationRecord rec = new IterationRecord(
            1, 500_000_000L, 450_000_000L, 10_000_000L,
            1000, 500_000, 950, 50, 800, 150, 50, 100,
            Collections.emptyMap(), null, memSnapshot
        );

        BenchmarkResult res = BenchmarkResult.aggregate("Sequential", 0, List.of(rec), 0.0);
        BenchmarkReport report = new BenchmarkReport(config, List.of(res));

        String ascii = report.toAsciiTable();
        assertTrue(ascii.contains("PIPELINE MEMORY PROFILING"));
        assertTrue(ascii.contains("Sampled Peak (MB)"));
        assertTrue(ascii.contains("Pool Peaks Sum (MB)*"));
        assertTrue(ascii.contains("Thread Alloc (MB)"));
        assertTrue(ascii.contains("GC Pause (ms)"));
        assertTrue(ascii.contains("Pool Peaks Sum is an upper-bound estimate valid ONLY when all heap pools were successfully reset"));
    }

    @Test
    @DisplayName("Report renders UNAVAILABLE instead of zero when telemetry is unreset or unsupported")
    void testAsciiTableUnavailableTelemetry() {
        BenchmarkConfig config = BenchmarkConfig.defaultConfig().withTrackMemory(true);

        MemorySnapshot memSnapshot = new MemorySnapshot(
            20_000_000L, 30_000_000L, 64_000_000L, 512_000_000L,
            55_000_000L, Collections.emptyMap(), -1L, false, // unreset
            0, 0, 0, 0,
            -1L, false, "CLEAN" // unsupported thread alloc
        );

        IterationRecord rec = new IterationRecord(
            1, 500_000_000L, 450_000_000L, 10_000_000L,
            1000, 500_000, 950, 50, 800, 150, 50, 100,
            Collections.emptyMap(), null, memSnapshot
        );

        BenchmarkResult res = BenchmarkResult.aggregate("Sequential", 0, List.of(rec), 0.0);
        BenchmarkReport report = new BenchmarkReport(config, List.of(res));

        String ascii = report.toAsciiTable();
        assertTrue(ascii.contains("UNAVAILABLE (unreset)"), "Unreset pool peaks must be reported as UNAVAILABLE (unreset)");
        assertTrue(ascii.contains("UNAVAILABLE (non-HotSpot)"), "Unsupported thread alloc must be reported as UNAVAILABLE (non-HotSpot)");
    }

    @Test
    @DisplayName("JSON output serializes memory object with valid structure")
    void testJsonSerializationWithMemory() {
        BenchmarkConfig config = BenchmarkConfig.defaultConfig().withTrackMemory(true);

        Map<String, Long> poolPeaks = new LinkedHashMap<>();
        poolPeaks.put("Eden", 30_000_000L);
        poolPeaks.put("OldGen", 10_000_000L);

        MemorySnapshot memSnapshot = new MemorySnapshot(
            20_000_000L, 25_000_000L, 64_000_000L, 512_000_000L,
            40_000_000L, poolPeaks, 40_000_000L, true,
            2, 25, 0, 0,
            60_000_000L, true, "CLEAN"
        );

        IterationRecord rec = new IterationRecord(
            1, 500_000_000L, 450_000_000L, 5_000_000L,
            1000, 500_000, 950, 50, 800, 150, 50, 100,
            Collections.emptyMap(), null, memSnapshot
        );

        BenchmarkResult res = BenchmarkResult.aggregate("Concurrent-2", 2, List.of(rec), 500.0);
        BenchmarkReport report = new BenchmarkReport(config, List.of(res));

        String json = report.toJson();
        assertTrue(json.contains("\"memory\": {"));
        assertTrue(json.contains("\"sampledPeakHeapMb\": {"));
        assertTrue(json.contains("\"poolPeaksSumMb\": {"));
        assertTrue(json.contains("\"totalAllocatedMb\": {"));
        assertTrue(json.contains("\"poolPeaksResetSupported\": true"));
        assertTrue(json.contains("\"threadAllocationSupported\": true"));
        assertTrue(json.contains("\"samplerTerminationStatus\": \"CLEAN\""));
        assertTrue(json.contains("\"Eden\": 28.61"));
    }

    @Test
    @DisplayName("JSON serialization remains locale-independent under comma-decimal locales")
    void testJsonSerializationUnderCommaDecimalLocale() {
        java.util.Locale original = java.util.Locale.getDefault();
        try {
            java.util.Locale.setDefault(java.util.Locale.GERMANY);

            BenchmarkConfig config = BenchmarkConfig.defaultConfig();
            IterationRecord rec = new IterationRecord(
                1, 512_345_000L, 450_123_000L, 10_485_760L,
                1000, 500_000, 950, 50, 800, 150, 50, 100,
                Collections.emptyMap(), null, null
            );

            BenchmarkResult seq = BenchmarkResult.aggregate("Sequential", 0, List.of(rec), 0.0);
            BenchmarkResult conc = BenchmarkResult.aggregate("Concurrent-2", 2, List.of(rec), 512.345);
            BenchmarkReport report = new BenchmarkReport(config, List.of(seq, conc));

            String json = report.toJson();
            assertTrue(json.contains("\"speedup\": 1.000"), "Speedup must use dot decimal separator");
            assertTrue(json.contains("\"efficiency\": 0.500"), "Efficiency must use dot decimal separator");
            assertTrue(json.contains("\"mean\": 512.345"), "wallClockMillis mean must use dot decimal separator");
            assertFalse(json.contains("512,345"), "Comma decimal separator must never appear in JSON numbers");
            assertFalse(json.contains("\"speedup\": 1,000"), "Comma decimal separator must never appear in speedup");
        } finally {
            java.util.Locale.setDefault(original);
        }
    }
}
