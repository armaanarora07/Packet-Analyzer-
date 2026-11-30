package packetanalyzer.benchmark;

import packetanalyzer.concurrent.EngineLatencyReport;
import packetanalyzer.model.AppType;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Aggregated benchmark result across measurement iterations for a specific engine configuration.
 */
public record BenchmarkResult(
    String targetName,
    int workerCount,
    List<IterationRecord> iterations,
    BenchmarkMetric wallClockMillis,
    BenchmarkMetric cpuMillis,
    BenchmarkMetric heapDeltaKb,
    BenchmarkMetric throughputPps,
    BenchmarkMetric throughputMBps,
    double speedup,
    double scalingEfficiency,
    long totalPackets,
    long totalBytes,
    long forwardedPackets,
    long droppedPackets,
    long tcpPackets,
    long udpPackets,
    long otherPackets,
    int activeFlows,
    Map<AppType, Integer> appDistribution,
    EngineLatencyReport latencyReport,
    BenchmarkMetric peakSampledHeapMb,
    BenchmarkMetric poolPeaksSumMb,
    BenchmarkMetric totalAllocatedMb,
    BenchmarkMetric gcPauseMillis,
    MemorySnapshot memorySnapshot,
    packetanalyzer.concurrent.EngineDiagnosticsReport diagnosticsReport
) {

    /**
     * Backward-compatible 25-parameter constructor without diagnostics report.
     */
    public BenchmarkResult(String targetName,
                           int workerCount,
                           List<IterationRecord> iterations,
                           BenchmarkMetric wallClockMillis,
                           BenchmarkMetric cpuMillis,
                           BenchmarkMetric heapDeltaKb,
                           BenchmarkMetric throughputPps,
                           BenchmarkMetric throughputMBps,
                           double speedup,
                           double scalingEfficiency,
                           long totalPackets,
                           long totalBytes,
                           long forwardedPackets,
                           long droppedPackets,
                           long tcpPackets,
                           long udpPackets,
                           long otherPackets,
                           int activeFlows,
                           Map<AppType, Integer> appDistribution,
                           EngineLatencyReport latencyReport,
                           BenchmarkMetric peakSampledHeapMb,
                           BenchmarkMetric poolPeaksSumMb,
                           BenchmarkMetric totalAllocatedMb,
                           BenchmarkMetric gcPauseMillis,
                           MemorySnapshot memorySnapshot) {
        this(targetName, workerCount, iterations, wallClockMillis, cpuMillis, heapDeltaKb,
             throughputPps, throughputMBps, speedup, scalingEfficiency, totalPackets, totalBytes,
             forwardedPackets, droppedPackets, tcpPackets, udpPackets, otherPackets, activeFlows,
             appDistribution, latencyReport, peakSampledHeapMb, poolPeaksSumMb, totalAllocatedMb,
             gcPauseMillis, memorySnapshot, null);
    }

    /**
     * Backward-compatible 20-parameter constructor without memory metrics.
     */
    public BenchmarkResult(String targetName,
                           int workerCount,
                           List<IterationRecord> iterations,
                           BenchmarkMetric wallClockMillis,
                           BenchmarkMetric cpuMillis,
                           BenchmarkMetric heapDeltaKb,
                           BenchmarkMetric throughputPps,
                           BenchmarkMetric throughputMBps,
                           double speedup,
                           double scalingEfficiency,
                           long totalPackets,
                           long totalBytes,
                           long forwardedPackets,
                           long droppedPackets,
                           long tcpPackets,
                           long udpPackets,
                           long otherPackets,
                           int activeFlows,
                           Map<AppType, Integer> appDistribution,
                           EngineLatencyReport latencyReport) {
        this(targetName, workerCount, iterations, wallClockMillis, cpuMillis, heapDeltaKb,
             throughputPps, throughputMBps, speedup, scalingEfficiency, totalPackets, totalBytes,
             forwardedPackets, droppedPackets, tcpPackets, udpPackets, otherPackets, activeFlows,
             appDistribution, latencyReport, null, null, null, null, null);
    }

    /**
     * Backward-compatible 19-parameter constructor without latency or memory metrics.
     */
    public BenchmarkResult(String targetName,
                           int workerCount,
                           List<IterationRecord> iterations,
                           BenchmarkMetric wallClockMillis,
                           BenchmarkMetric cpuMillis,
                           BenchmarkMetric heapDeltaKb,
                           BenchmarkMetric throughputPps,
                           BenchmarkMetric throughputMBps,
                           double speedup,
                           double scalingEfficiency,
                           long totalPackets,
                           long totalBytes,
                           long forwardedPackets,
                           long droppedPackets,
                           long tcpPackets,
                           long udpPackets,
                           long otherPackets,
                           int activeFlows,
                           Map<AppType, Integer> appDistribution) {
        this(targetName, workerCount, iterations, wallClockMillis, cpuMillis, heapDeltaKb,
             throughputPps, throughputMBps, speedup, scalingEfficiency, totalPackets, totalBytes,
             forwardedPackets, droppedPackets, tcpPackets, udpPackets, otherPackets, activeFlows,
             appDistribution, null, null, null, null, null, null);
    }

    public static BenchmarkResult aggregate(
        String targetName,
        int workerCount,
        List<IterationRecord> records,
        double baselineSequentialMeanMs
    ) {
        if (records == null || records.isEmpty()) {
            throw new IllegalArgumentException("Cannot aggregate empty iteration records");
        }

        double[] wallClockArray = records.stream().mapToDouble(IterationRecord::getElapsedMillis).toArray();
        double[] cpuArray = records.stream().mapToDouble(IterationRecord::getCpuMillis).toArray();
        double[] heapArray = records.stream().mapToDouble(IterationRecord::getNetHeapDeltaKb).toArray();
        double[] ppsArray = records.stream().mapToDouble(IterationRecord::getThroughputPps).toArray();
        double[] mbpsArray = records.stream().mapToDouble(IterationRecord::getThroughputMBps).toArray();

        BenchmarkMetric wallMetric = BenchmarkMetric.fromArray(wallClockArray);
        BenchmarkMetric cpuMetric = BenchmarkMetric.fromArray(cpuArray);
        BenchmarkMetric heapMetric = BenchmarkMetric.fromArray(heapArray);
        BenchmarkMetric ppsMetric = BenchmarkMetric.fromArray(ppsArray);
        BenchmarkMetric mbpsMetric = BenchmarkMetric.fromArray(mbpsArray);

        double targetMeanMs = wallMetric.mean();
        double speedup = baselineSequentialMeanMs > 0 && targetMeanMs > 0
            ? baselineSequentialMeanMs / targetMeanMs
            : 1.0;

        int effectiveWorkers = Math.max(1, workerCount);
        double efficiency = speedup / effectiveWorkers;

        IterationRecord first = records.get(0);

        // Aggregate latency reports if present
        EngineLatencyReport aggregatedLatency = aggregateLatencyReports(records);

        // Aggregate memory metrics if memory snapshots are present
        BenchmarkMetric peakSampledMetric = null;
        BenchmarkMetric poolPeaksSumMetric = null;
        BenchmarkMetric totalAllocMetric = null;
        BenchmarkMetric gcPauseMetric = null;
        MemorySnapshot representativeMemSnapshot = null;

        List<MemorySnapshot> memSnapshots = records.stream()
            .map(IterationRecord::memorySnapshot)
            .filter(m -> m != null && !"DISABLED".equals(m.samplerTerminationStatus()))
            .toList();

        if (!memSnapshots.isEmpty()) {
            double[] peakSampled = memSnapshots.stream()
                .filter(m -> m.peakSampledHeapBytes() >= 0)
                .mapToDouble(MemorySnapshot::getPeakSampledHeapMb)
                .toArray();
            if (peakSampled.length > 0) {
                peakSampledMetric = BenchmarkMetric.fromArray(peakSampled);
            }

            double[] poolSums = memSnapshots.stream()
                .filter(m -> m.poolPeaksResetSupported() && m.poolPeaksSumBytes() >= 0)
                .mapToDouble(MemorySnapshot::getPoolPeaksSumMb)
                .toArray();
            if (poolSums.length > 0) {
                poolPeaksSumMetric = BenchmarkMetric.fromArray(poolSums);
            }

            double[] allocs = memSnapshots.stream()
                .filter(m -> m.threadAllocationSupported() && m.threadAllocatedBytes() >= 0)
                .mapToDouble(MemorySnapshot::getTotalAllocatedMb)
                .toArray();
            if (allocs.length > 0) {
                totalAllocMetric = BenchmarkMetric.fromArray(allocs);
            }

            double[] gcPauses = memSnapshots.stream()
                .mapToDouble(MemorySnapshot::getTotalGcTimeMillis)
                .toArray();
            gcPauseMetric = BenchmarkMetric.fromArray(gcPauses);

            representativeMemSnapshot = memSnapshots.get(memSnapshots.size() - 1);
        }

        return new BenchmarkResult(
            targetName,
            workerCount,
            Collections.unmodifiableList(records),
            wallMetric,
            cpuMetric,
            heapMetric,
            ppsMetric,
            mbpsMetric,
            speedup,
            efficiency,
            first.totalPackets(),
            first.totalBytes(),
            first.forwardedPackets(),
            first.droppedPackets(),
            first.tcpPackets(),
            first.udpPackets(),
            first.otherPackets(),
            first.activeFlows(),
            first.appDistribution(),
            aggregatedLatency,
            peakSampledMetric,
            poolPeaksSumMetric,
            totalAllocMetric,
            gcPauseMetric,
            representativeMemSnapshot,
            aggregateDiagnosticsReports(records)
        );
    }

    private static packetanalyzer.concurrent.EngineDiagnosticsReport aggregateDiagnosticsReports(List<IterationRecord> records) {
        List<packetanalyzer.concurrent.EngineDiagnosticsReport> validReports = records.stream()
            .map(IterationRecord::diagnosticsReport)
            .filter(r -> r != null)
            .toList();

        if (validReports.isEmpty()) {
            return null;
        }

        return validReports.get(validReports.size() - 1);
    }

    private static EngineLatencyReport aggregateLatencyReports(List<IterationRecord> records) {
        List<EngineLatencyReport> validReports = records.stream()
            .map(IterationRecord::latencyReport)
            .filter(r -> r != null)
            .toList();

        if (validReports.isEmpty()) {
            return null;
        }

        return validReports.get(validReports.size() - 1);
    }
}
