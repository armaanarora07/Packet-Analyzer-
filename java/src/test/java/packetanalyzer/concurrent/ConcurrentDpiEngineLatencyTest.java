package packetanalyzer.concurrent;

import org.junit.jupiter.api.Test;
import packetanalyzer.benchmark.InMemoryPcapReader;
import packetanalyzer.benchmark.SyntheticPcapGenerator;
import packetanalyzer.model.RawPacket;
import packetanalyzer.rules.RuleManager;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ConcurrentDpiEngineLatencyTest {

    @Test
    void testEngineWithLatencyTrackingEnabled() throws Exception {
        List<RawPacket> packets = SyntheticPcapGenerator.generatePackets(500, 42L);

        EngineConfig config = EngineConfig.defaultConfig()
            .withWorkerCount(2)
            .withTrackLatency(true);

        EngineResult result;
        try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config, new RuleManager())) {
            try (InMemoryPcapReader reader = new InMemoryPcapReader(packets)) {
                result = engine.process(reader, null, null);
            }
        }

        assertThat(result.hasLatencyReport()).isTrue();
        EngineLatencyReport report = result.latencyReport();
        assertThat(report).isNotNull();

        // Global distributions
        LatencyDistribution queueWait = report.queueWaitDistribution();
        LatencyDistribution processing = report.processingDistribution();
        LatencyDistribution pipeline = report.pipelineDistribution();

        assertThat(queueWait.count()).isEqualTo(result.routedPackets());
        assertThat(processing.count()).isEqualTo(result.routedPackets());
        assertThat(pipeline.count()).isEqualTo(result.routedPackets());

        // Monotonicity checks
        assertThat(queueWait.p50Micros()).isLessThanOrEqualTo(queueWait.p95Micros());
        assertThat(queueWait.p95Micros()).isLessThanOrEqualTo(queueWait.p99Micros());

        assertThat(processing.p50Micros()).isLessThanOrEqualTo(processing.p95Micros());
        assertThat(processing.p95Micros()).isLessThanOrEqualTo(processing.p99Micros());

        assertThat(pipeline.p50Micros()).isLessThanOrEqualTo(pipeline.p95Micros());
        assertThat(pipeline.p95Micros()).isLessThanOrEqualTo(pipeline.p99Micros());

        // Per-worker statistics
        List<WorkerLatencySnapshot> snapshots = report.workerSnapshots();
        assertThat(snapshots).hasSize(2);

        long totalJobsAcrossWorkers = 0;
        for (WorkerLatencySnapshot snapshot : snapshots) {
            totalJobsAcrossWorkers += snapshot.jobsProcessed();
            assertThat(snapshot.processingDistribution().count()).isEqualTo(snapshot.jobsProcessed());
        }
        assertThat(totalJobsAcrossWorkers).isEqualTo(result.routedPackets());
    }

    @Test
    void testEngineWithLatencyTrackingDisabledByDefault() throws Exception {
        List<RawPacket> packets = SyntheticPcapGenerator.generatePackets(200, 42L);

        // Default config has trackLatency = false
        EngineConfig config = EngineConfig.defaultConfig().withWorkerCount(2);
        assertThat(config.trackLatency()).isFalse();

        EngineResult result;
        try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config, new RuleManager())) {
            try (InMemoryPcapReader reader = new InMemoryPcapReader(packets)) {
                result = engine.process(reader, null, null);
            }
        }

        assertThat(result.hasLatencyReport()).isFalse();
        assertThat(result.latencyReport()).isNull();
    }
}
