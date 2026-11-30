package packetanalyzer.benchmark;

import packetanalyzer.model.AppType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class BenchmarkSuiteTest {

    @Test
    void testMiniBenchmarkInMemoryModeAccountingEquivalence(@TempDir Path tempDir) throws Exception {
        File jsonFile = tempDir.resolve("mini_bench.json").toFile();

        BenchmarkConfig config = BenchmarkConfig.defaultConfig()
            .withPacketCount(1_000)
            .withWarmupIterations(1)
            .withMeasurementIterations(2)
            .withWorkerCounts(List.of(1, 2))
            .withMode(BenchmarkConfig.BenchmarkMode.IN_MEMORY)
            .withRuleScenario(BenchmarkConfig.RuleScenario.BASELINE)
            .withJsonOutputFile(jsonFile.getAbsolutePath());

        BenchmarkSuite suite = new BenchmarkSuite();
        BenchmarkReport report = suite.run(config);

        assertThat(report).isNotNull();
        assertThat(report.isAccountingConsistent()).isTrue();
        assertThat(report.getResults()).hasSize(3); // Sequential, Concurrent-1, Concurrent-2

        // Verify sequential result
        BenchmarkResult seq = report.getResults().get(0);
        assertThat(seq.targetName()).isEqualTo("Sequential");
        assertThat(seq.totalPackets()).isEqualTo(1_000);
        assertThat(seq.forwardedPackets() + seq.droppedPackets()).isLessThanOrEqualTo(seq.totalPackets());
        assertThat(seq.activeFlows()).isGreaterThan(0);
        assertThat(seq.appDistribution()).isNotEmpty();

        // Verify concurrent results match sequential across ALL metrics
        for (int i = 1; i < report.getResults().size(); i++) {
            BenchmarkResult conc = report.getResults().get(i);
            assertThat(conc.totalPackets()).isEqualTo(seq.totalPackets());
            assertThat(conc.forwardedPackets()).isEqualTo(seq.forwardedPackets());
            assertThat(conc.droppedPackets()).isEqualTo(seq.droppedPackets());
            assertThat(conc.totalBytes()).isEqualTo(seq.totalBytes());
            assertThat(conc.tcpPackets()).isEqualTo(seq.tcpPackets());
            assertThat(conc.udpPackets()).isEqualTo(seq.udpPackets());
            assertThat(conc.otherPackets()).isEqualTo(seq.otherPackets());
            assertThat(conc.activeFlows()).isEqualTo(seq.activeFlows());
            assertThat(conc.appDistribution()).isEqualTo(seq.appDistribution());
            assertThat(conc.wallClockMillis().mean()).isGreaterThan(0);
            assertThat(conc.throughputPps().mean()).isGreaterThan(0);
        }

        // Verify ASCII table output is non-empty and contains detailed metric headers
        String table = report.toAsciiTable();
        assertThat(table).contains("Sequential").contains("Concurrent-1").contains("Concurrent-2")
            .contains("Wall-Clock Time(ms)")
            .contains("Cumulative CPU(ms)");

        // Verify execution order logging
        assertThat(report.getExecutionOrder()).isNotEmpty();
        assertThat(report.getExecutionOrder()).hasSize(6); // 2 iterations * 3 targets

        // Verify JSON output is generated and readable
        assertThat(jsonFile).exists().isNotEmpty();
        String json = report.toJson();
        assertThat(json).contains("\"equivalenceConsistent\": true")
            .contains("\"Sequential\"")
            .contains("\"timingBoundaries\"")
            .contains("\"executionOrder\": [")
            .contains("\"appDistribution\"");
    }

    @Test
    void testMiniBenchmarkWithRuleEvaluation() throws Exception {
        BenchmarkConfig config = BenchmarkConfig.defaultConfig()
            .withPacketCount(1_000)
            .withWarmupIterations(1)
            .withMeasurementIterations(2)
            .withWorkerCounts(List.of(1, 2))
            .withMode(BenchmarkConfig.BenchmarkMode.IN_MEMORY)
            .withRuleScenario(BenchmarkConfig.RuleScenario.RULE_EVALUATION);

        BenchmarkSuite suite = new BenchmarkSuite();
        BenchmarkReport report = suite.run(config);

        assertThat(report.isAccountingConsistent()).isTrue();
        BenchmarkResult seq = report.getResults().get(0);

        // With active rule evaluation, packets matching YouTube, Facebook, etc. should be dropped
        assertThat(seq.droppedPackets()).isGreaterThan(0);
        assertThat(seq.forwardedPackets() + seq.droppedPackets()).isLessThanOrEqualTo(seq.totalPackets());

        for (int i = 1; i < report.getResults().size(); i++) {
            BenchmarkResult conc = report.getResults().get(i);
            assertThat(conc.droppedPackets()).isEqualTo(seq.droppedPackets());
            assertThat(conc.forwardedPackets()).isEqualTo(seq.forwardedPackets());
            assertThat(conc.activeFlows()).isEqualTo(seq.activeFlows());
            assertThat(conc.appDistribution()).isEqualTo(seq.appDistribution());
        }
    }

    @Test
    void testDetectionOfIntentionallyMismatchedPacketCount() {
        Map<AppType, Integer> apps = Map.of(AppType.YOUTUBE, 5);
        IterationRecord seqRec = new IterationRecord(1, 100_000_000L, 100_000_000L, 1024, 1000, 500_000, 950, 50, 800, 150, 50, 20, apps);
        IterationRecord concRec = new IterationRecord(1, 100_000_000L, 100_000_000L, 1024, 999, 500_000, 949, 50, 800, 150, 49, 20, apps);

        BenchmarkResult seq = BenchmarkResult.aggregate("Sequential", 0, List.of(seqRec), 0.0);
        BenchmarkResult conc = BenchmarkResult.aggregate("Concurrent-1", 1, List.of(concRec), 100.0);

        BenchmarkReport report = new BenchmarkReport(BenchmarkConfig.defaultConfig(), List.of(seq, conc));

        assertThat(report.isAccountingConsistent()).isFalse();
        assertThat(report.getAccountingNotes()).anyMatch(note -> note.contains("totalPackets mismatch"));
    }

    @Test
    void testDetectionOfIntentionallyMismatchedFlowCount() {
        Map<AppType, Integer> apps = Map.of(AppType.YOUTUBE, 5);
        IterationRecord seqRec = new IterationRecord(1, 100_000_000L, 100_000_000L, 1024, 1000, 500_000, 950, 50, 800, 150, 50, 20, apps);
        IterationRecord concRec = new IterationRecord(1, 100_000_000L, 100_000_000L, 1024, 1000, 500_000, 950, 50, 800, 150, 50, 19, apps); // 19 != 20

        BenchmarkResult seq = BenchmarkResult.aggregate("Sequential", 0, List.of(seqRec), 0.0);
        BenchmarkResult conc = BenchmarkResult.aggregate("Concurrent-1", 1, List.of(concRec), 100.0);

        BenchmarkReport report = new BenchmarkReport(BenchmarkConfig.defaultConfig(), List.of(seq, conc));

        assertThat(report.isAccountingConsistent()).isFalse();
        assertThat(report.getAccountingNotes()).anyMatch(note -> note.contains("activeFlows mismatch"));
    }

    @Test
    void testDetectionOfIntentionallyMismatchedAppDistribution() {
        Map<AppType, Integer> seqApps = Map.of(AppType.YOUTUBE, 5, AppType.GOOGLE, 3);
        Map<AppType, Integer> concApps = Map.of(AppType.YOUTUBE, 4, AppType.GOOGLE, 4);

        IterationRecord seqRec = new IterationRecord(1, 100_000_000L, 100_000_000L, 1024, 1000, 500_000, 950, 50, 800, 150, 50, 20, seqApps);
        IterationRecord concRec = new IterationRecord(1, 100_000_000L, 100_000_000L, 1024, 1000, 500_000, 950, 50, 800, 150, 50, 20, concApps);

        BenchmarkResult seq = BenchmarkResult.aggregate("Sequential", 0, List.of(seqRec), 0.0);
        BenchmarkResult conc = BenchmarkResult.aggregate("Concurrent-1", 1, List.of(concRec), 100.0);

        BenchmarkReport report = new BenchmarkReport(BenchmarkConfig.defaultConfig(), List.of(seq, conc));

        assertThat(report.isAccountingConsistent()).isFalse();
        assertThat(report.getAccountingNotes()).anyMatch(note -> note.contains("appDistribution mismatch"));
    }

    @Test
    void testExecutionOrderReproducibilityAndCompleteness() throws Exception {
        BenchmarkConfig configA = BenchmarkConfig.defaultConfig()
            .withPacketCount(100)
            .withWarmupIterations(0)
            .withMeasurementIterations(3)
            .withWorkerCounts(List.of(1, 2, 4))
            .withSeed(42L);

        BenchmarkConfig configB = BenchmarkConfig.defaultConfig()
            .withPacketCount(100)
            .withWarmupIterations(0)
            .withMeasurementIterations(3)
            .withWorkerCounts(List.of(1, 2, 4))
            .withSeed(42L);

        BenchmarkConfig configC = BenchmarkConfig.defaultConfig()
            .withPacketCount(100)
            .withWarmupIterations(0)
            .withMeasurementIterations(3)
            .withWorkerCounts(List.of(1, 2, 4))
            .withSeed(99999L);

        BenchmarkSuite suite = new BenchmarkSuite();
        BenchmarkReport reportA = suite.run(configA);
        BenchmarkReport reportB = suite.run(configB);
        BenchmarkReport reportC = suite.run(configC);

        List<String> orderA = reportA.getExecutionOrder();
        List<String> orderB = reportB.getExecutionOrder();
        List<String> orderC = reportC.getExecutionOrder();

        // 1. Identical seeds produce identical execution orders
        assertThat(orderA).isNotEmpty();
        assertThat(orderA).isEqualTo(orderB);

        // 2. Different seeds produce different execution orders
        assertThat(orderA).isNotEqualTo(orderC);

        // 3. Every configured engine appears exactly once per measurement round
        int totalTargets = 1 + configA.workerCounts().size(); // 1 sequential + 3 concurrent = 4
        assertThat(orderA).hasSize(3 * totalTargets); // 3 rounds * 4 targets = 12

        List<String> expectedTargetNames = List.of("Sequential", "Concurrent-1", "Concurrent-2", "Concurrent-4");
        for (int round = 1; round <= 3; round++) {
            final int r = round;
            List<String> roundEntries = orderA.stream()
                .filter(entry -> entry.startsWith("Round " + r + ":"))
                .map(entry -> entry.substring(entry.indexOf(":") + 2))
                .toList();

            assertThat(roundEntries).hasSize(totalTargets);
            assertThat(roundEntries).containsExactlyInAnyOrderElementsOf(expectedTargetNames);
        }

        // 4. JSON export preserves the order correctly
        String jsonA = reportA.toJson();
        for (String entry : orderA) {
            assertThat(jsonA).contains("\"" + entry + "\"");
        }
    }

    @Test
    void testMiniBenchmarkWithLatencyTracking() throws Exception {
        BenchmarkConfig config = BenchmarkConfig.defaultConfig()
            .withPacketCount(500)
            .withWarmupIterations(1)
            .withMeasurementIterations(2)
            .withWorkerCounts(List.of(1, 2))
            .withMode(BenchmarkConfig.BenchmarkMode.IN_MEMORY)
            .withTrackLatency(true);

        BenchmarkSuite suite = new BenchmarkSuite();
        BenchmarkReport report = suite.run(config);

        assertThat(report.isAccountingConsistent()).isTrue();
        assertThat(report.getResults()).hasSize(3);

        // Sequential has null latencyReport
        assertThat(report.getResults().get(0).latencyReport()).isNull();

        // Concurrent-1 and Concurrent-2 have non-null latencyReport
        for (int i = 1; i < report.getResults().size(); i++) {
            BenchmarkResult concResult = report.getResults().get(i);
            assertThat(concResult.latencyReport()).isNotNull();

            var latency = concResult.latencyReport();
            assertThat(latency.queueWaitDistribution().count()).isGreaterThan(0L).isLessThanOrEqualTo(concResult.totalPackets());
            assertThat(latency.processingDistribution().count()).isEqualTo(latency.queueWaitDistribution().count());
            assertThat(latency.pipelineDistribution().count()).isEqualTo(latency.queueWaitDistribution().count());
            assertThat(latency.workerSnapshots()).hasSize(concResult.workerCount());
        }

        // Verify ASCII table contains latency distribution tables
        String table = report.toAsciiTable();
        assertThat(table).contains("PIPELINE LATENCY DISTRIBUTIONS")
            .contains("PER-WORKER WORKLOAD & PROCESSING LATENCY");

        // Verify JSON export contains latency block
        String json = report.toJson();
        assertThat(json).contains("\"latency\": {")
            .contains("\"queueWait\": {")
            .contains("\"workerProcessing\": {")
            .contains("\"pipelineLatency\": {")
            .contains("\"workers\": [");
    }
}
