package packetanalyzer.benchmark;

import packetanalyzer.model.AppType;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

class BenchmarkMetricTest {

    @Test
    void testMetricCalculationOddCount() {
        double[] values = {10.0, 20.0, 30.0, 40.0, 50.0};
        BenchmarkMetric metric = BenchmarkMetric.fromArray(values);

        assertThat(metric.mean()).isCloseTo(30.0, within(0.001));
        assertThat(metric.median()).isCloseTo(30.0, within(0.001));
        assertThat(metric.min()).isCloseTo(10.0, within(0.001));
        assertThat(metric.max()).isCloseTo(50.0, within(0.001));
        // Sample stddev: sqrt((400 + 100 + 0 + 100 + 400) / 4) = sqrt(250) ≈ 15.811
        assertThat(metric.stddev()).isCloseTo(Math.sqrt(250), within(0.001));
        assertThat(metric.getRelativeStddevPercent()).isCloseTo((Math.sqrt(250) / 30.0) * 100.0, within(0.001));
    }

    @Test
    void testMetricCalculationEvenCount() {
        double[] values = {10.0, 20.0, 30.0, 40.0};
        BenchmarkMetric metric = BenchmarkMetric.fromArray(values);

        assertThat(metric.mean()).isCloseTo(25.0, within(0.001));
        assertThat(metric.median()).isCloseTo(25.0, within(0.001));
        assertThat(metric.min()).isCloseTo(10.0, within(0.001));
        assertThat(metric.max()).isCloseTo(40.0, within(0.001));
    }

    @Test
    void testEmptyAndSingleElementMetrics() {
        BenchmarkMetric empty = BenchmarkMetric.fromArray(new double[0]);
        assertThat(empty.mean()).isZero();
        assertThat(empty.stddev()).isZero();

        BenchmarkMetric single = BenchmarkMetric.fromArray(new double[]{42.0});
        assertThat(single.mean()).isEqualTo(42.0);
        assertThat(single.median()).isEqualTo(42.0);
        assertThat(single.min()).isEqualTo(42.0);
        assertThat(single.max()).isEqualTo(42.0);
        assertThat(single.stddev()).isZero();
    }

    @Test
    void testAggregationAndSpeedupCalculation() {
        Map<AppType, Integer> apps = Map.of(AppType.YOUTUBE, 10, AppType.GOOGLE, 20);
        IterationRecord rec1 = new IterationRecord(1, 100_000_000L, 100_000_000L, 1024, 1000, 500_000, 950, 50, 800, 150, 50, 30, apps);
        IterationRecord rec2 = new IterationRecord(2, 100_000_000L, 100_000_000L, 1024, 1000, 500_000, 950, 50, 800, 150, 50, 30, apps);

        // Baseline sequential mean is 200 ms, target is 100 ms -> speedup = 2.0x
        BenchmarkResult result = BenchmarkResult.aggregate("Concurrent-2", 2, List.of(rec1, rec2), 200.0);

        assertThat(result.wallClockMillis().mean()).isCloseTo(100.0, within(0.001));
        assertThat(result.speedup()).isCloseTo(2.0, within(0.001));
        assertThat(result.scalingEfficiency()).isCloseTo(1.0, within(0.001));
        assertThat(result.forwardedPackets()).isEqualTo(950);
        assertThat(result.droppedPackets()).isEqualTo(50);
        assertThat(result.tcpPackets()).isEqualTo(800);
        assertThat(result.udpPackets()).isEqualTo(150);
        assertThat(result.activeFlows()).isEqualTo(30);
        assertThat(result.appDistribution()).isEqualTo(apps);
    }
}
