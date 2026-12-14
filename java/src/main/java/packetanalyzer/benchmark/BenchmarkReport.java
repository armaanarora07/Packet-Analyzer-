package packetanalyzer.benchmark;

import packetanalyzer.concurrent.EngineLatencyReport;
import packetanalyzer.concurrent.LatencyDistribution;
import packetanalyzer.concurrent.WorkerLatencySnapshot;
import packetanalyzer.model.AppType;
import packetanalyzer.rules.BlockReason;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Complete benchmark report containing environment metadata, execution results,
 * comprehensive workload and result equivalence validation, ASCII formatted presentation,
 * and structured JSON serialization.
 */
public class BenchmarkReport {

    private final BenchmarkConfig config;
    private final Instant timestamp;
    private final String osName;
    private final String osArch;
    private final int availableProcessors;
    private final String javaVersion;
    private final String javaVmName;
    private final long maxHeapBytes;
    private final List<BenchmarkResult> results;
    private final boolean accountingConsistent;
    private final List<String> accountingNotes;
    private final List<String> executionOrder;

    public BenchmarkReport(BenchmarkConfig config, List<BenchmarkResult> results) {
        this(config, results, Collections.emptyList());
    }

    public BenchmarkReport(BenchmarkConfig config, List<BenchmarkResult> results, List<String> executionOrder) {
        this.config = config;
        this.timestamp = Instant.now();
        this.osName = System.getProperty("os.name");
        this.osArch = System.getProperty("os.arch");
        this.availableProcessors = Runtime.getRuntime().availableProcessors();
        this.javaVersion = System.getProperty("java.version");
        this.javaVmName = System.getProperty("java.vm.name");
        this.maxHeapBytes = Runtime.getRuntime().maxMemory();
        this.results = Collections.unmodifiableList(new ArrayList<>(results));
        this.executionOrder = executionOrder != null ? Collections.unmodifiableList(new ArrayList<>(executionOrder)) : Collections.emptyList();

        // Validate comprehensive equivalence across all engines
        boolean consistent = true;
        List<String> notes = new ArrayList<>();
        if (!results.isEmpty()) {
            BenchmarkResult baseline = results.get(0);
            long expectedTotal = baseline.totalPackets();
            long expectedFwd = baseline.forwardedPackets();
            long expectedDrop = baseline.droppedPackets();
            long expectedBytes = baseline.totalBytes();
            long expectedTcp = baseline.tcpPackets();
            long expectedUdp = baseline.udpPackets();
            long expectedOther = baseline.otherPackets();
            int expectedFlows = baseline.activeFlows();
            Map<AppType, Integer> expectedApps = baseline.appDistribution();

            for (int i = 1; i < results.size(); i++) {
                BenchmarkResult r = results.get(i);
                if (r.totalPackets() != expectedTotal) {
                    consistent = false;
                    notes.add(String.format("%s: totalPackets mismatch (expected %d, got %d)", r.targetName(), expectedTotal, r.totalPackets()));
                }
                if (r.forwardedPackets() != expectedFwd) {
                    consistent = false;
                    notes.add(String.format("%s: forwardedPackets mismatch (expected %d, got %d)", r.targetName(), expectedFwd, r.forwardedPackets()));
                }
                if (r.droppedPackets() != expectedDrop) {
                    consistent = false;
                    notes.add(String.format("%s: droppedPackets mismatch (expected %d, got %d)", r.targetName(), expectedDrop, r.droppedPackets()));
                }
                if (r.totalBytes() != expectedBytes) {
                    consistent = false;
                    notes.add(String.format("%s: totalBytes mismatch (expected %d, got %d)", r.targetName(), expectedBytes, r.totalBytes()));
                }
                if (r.tcpPackets() != expectedTcp) {
                    consistent = false;
                    notes.add(String.format("%s: tcpPackets mismatch (expected %d, got %d)", r.targetName(), expectedTcp, r.tcpPackets()));
                }
                if (r.udpPackets() != expectedUdp) {
                    consistent = false;
                    notes.add(String.format("%s: udpPackets mismatch (expected %d, got %d)", r.targetName(), expectedUdp, r.udpPackets()));
                }
                if (r.otherPackets() != expectedOther) {
                    consistent = false;
                    notes.add(String.format("%s: otherPackets mismatch (expected %d, got %d)", r.targetName(), expectedOther, r.otherPackets()));
                }
                if (r.activeFlows() != expectedFlows) {
                    consistent = false;
                    notes.add(String.format("%s: activeFlows mismatch (expected %d, got %d)", r.targetName(), expectedFlows, r.activeFlows()));
                }
                if (!Objects.equals(r.appDistribution(), expectedApps)) {
                    consistent = false;
                    notes.add(String.format("%s: appDistribution mismatch (expected %s, got %s)", r.targetName(), expectedApps, r.appDistribution()));
                }
            }
        }
        this.accountingConsistent = consistent;
        this.accountingNotes = Collections.unmodifiableList(notes);
    }

    public BenchmarkConfig getConfig() {
        return config;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public List<BenchmarkResult> getResults() {
        return results;
    }

    public boolean isAccountingConsistent() {
        return accountingConsistent;
    }

    public List<String> getAccountingNotes() {
        return accountingNotes;
    }

    public List<String> getExecutionOrder() {
        return executionOrder;
    }

    /**
     * Formats benchmark findings into a clean ASCII table.
     */
    public String toAsciiTable() {
        StringBuilder sb = new StringBuilder();

        sb.append("===============================================================================================================================\n");
        sb.append(String.format(" JAVA PACKET ANALYZER & DPI ENGINE BENCHMARK REPORT (%s)\n", config.mode()));
        sb.append("===============================================================================================================================\n");
        sb.append(String.format(" Timestamp         : %s\n", timestamp));
        sb.append(String.format(" OS / Architecture : %s (%s), %d logical cores\n", osName, osArch, availableProcessors));
        sb.append(String.format(" JVM Runtime       : %s (v%s), Max Heap: %d MB\n", javaVmName, javaVersion, maxHeapBytes / (1024 * 1024)));
        sb.append(String.format(" Scenario / Rules  : %s\n", config.ruleScenario()));
        sb.append(String.format(" Packet Count      : %,d packets per iteration\n", config.packetCount()));
        sb.append(String.format(" Iterations        : %d warmup, %d measurement (deterministic seed-shuffled per round)\n", config.warmupIterations(), config.measurementIterations()));
        sb.append(String.format(" Equivalence Check : %s\n", accountingConsistent ? "PASS (All engines produced identical packet, flow & classification counts)" : "FAIL"));
        if (!accountingConsistent) {
            for (String note : accountingNotes) {
                sb.append("   ! ").append(note).append("\n");
            }
        }
        sb.append("-------------------------------------------------------------------------------------------------------------------------------\n");
        sb.append(" [!] Timing Boundary Note : Wall-Clock Time measures full lifecycle (init, thread startup, ingestion, DPI, thread join).\n");
        sb.append(" [!] CPU Measurement Note : Cumulative CPU Time is total process CPU nanoseconds across all threads, NOT CPU utilization %.\n");
        sb.append(" [!] Heap Measurement Note: Net Heap Delta is instantaneous end-minus-start heap delta, NOT peak memory or total allocations.\n");
        sb.append("-------------------------------------------------------------------------------------------------------------------------------\n");

        sb.append(String.format(
            "| %-16s | %7s | %18s | %18s | %18s | %18s | %14s | %7s | %7s |\n",
            "Target Engine", "Workers", "Wall-Clock Time(ms)", "Throughput (PPS)", "Throughput (MB/s)", "Cumulative CPU(ms)", "Net Heap(KB)", "Speedup", "Effic."
        ));
        sb.append("|------------------|---------|--------------------|--------------------|--------------------|--------------------|----------------|---------|---------|\n");

        for (BenchmarkResult r : results) {
            String wallStr = String.format("%.1f ± %.1f", r.wallClockMillis().mean(), r.wallClockMillis().stddev());
            String ppsStr = String.format("%,.0f", r.throughputPps().mean());
            String mbpsStr = String.format("%.2f", r.throughputMBps().mean());
            String cpuStr = String.format("%.1f", r.cpuMillis().mean());
            String heapStr = String.format("%.0f", r.heapDeltaKb().mean());

            sb.append(String.format(
                "| %-16s | %7d | %18s | %18s | %18s | %18s | %14s | %6.2fx | %6.1f%% |\n",
                r.targetName(),
                r.workerCount(),
                wallStr,
                ppsStr,
                mbpsStr,
                cpuStr,
                heapStr,
                r.speedup(),
                r.scalingEfficiency() * 100.0
            ));
        }

        sb.append("===============================================================================================================================\n");

        boolean hasMemory = results.stream().anyMatch(r -> r.peakSampledHeapMb() != null || (r.memorySnapshot() != null && !"DISABLED".equals(r.memorySnapshot().samplerTerminationStatus())));
        if (hasMemory) {
            sb.append("\n-------------------------------------------------------------------------------------------------------------------------------\n");
            sb.append(" PIPELINE MEMORY PROFILING (MB: Sampled Peak, Upper-Bound Sum, Allocated; GC: Pause ms)\n");
            sb.append("-------------------------------------------------------------------------------------------------------------------------------\n");
            sb.append(String.format(
                "| %-16s | %-22s | %-26s | %-26s | %-16s |\n",
                "Target Engine", "Sampled Peak (MB)", "Pool Peaks Sum (MB)*", "Thread Alloc (MB)", "GC Pause (ms)"
            ));
            sb.append("|------------------|------------------------|----------------------------|----------------------------|------------------|\n");

            for (BenchmarkResult r : results) {
                String sampledPeakStr = r.peakSampledHeapMb() != null
                    ? String.format(Locale.ROOT, "%.2f ± %.2f", r.peakSampledHeapMb().mean(), r.peakSampledHeapMb().stddev())
                    : "N/A";

                String poolSumStr;
                if (r.poolPeaksSumMb() != null) {
                    poolSumStr = String.format(Locale.ROOT, "%.2f ± %.2f", r.poolPeaksSumMb().mean(), r.poolPeaksSumMb().stddev());
                } else if (r.memorySnapshot() != null && !r.memorySnapshot().poolPeaksResetSupported()) {
                    poolSumStr = "UNAVAILABLE (unreset)";
                } else {
                    poolSumStr = "N/A";
                }

                String allocStr;
                if (r.totalAllocatedMb() != null) {
                    allocStr = String.format(Locale.ROOT, "%.2f ± %.2f", r.totalAllocatedMb().mean(), r.totalAllocatedMb().stddev());
                } else if (r.memorySnapshot() != null && !r.memorySnapshot().threadAllocationSupported()) {
                    allocStr = "UNAVAILABLE (non-HotSpot)";
                } else {
                    allocStr = "N/A";
                }

                String gcPauseStr = r.gcPauseMillis() != null
                    ? String.format(Locale.ROOT, "%.1f ± %.1f", r.gcPauseMillis().mean(), r.gcPauseMillis().stddev())
                    : "0.0";

                sb.append(String.format(
                    "| %-16s | %-22s | %-26s | %-26s | %-16s |\n",
                    r.targetName(), sampledPeakStr, poolSumStr, allocStr, gcPauseStr
                ));
            }
            sb.append("-------------------------------------------------------------------------------------------------------------------------------\n");
            sb.append(" [!] * Pool Peaks Sum is an upper-bound estimate valid ONLY when all heap pools were successfully reset for that window.\n");
            sb.append(" [!] Sampled Peak is the primary empirical peak approximation; short-lived allocation spikes between ticks can be missed.\n");
            sb.append("===============================================================================================================================\n");
        }

        boolean hasLatency = results.stream().anyMatch(r -> r.latencyReport() != null);
        if (hasLatency) {
            sb.append("\n-------------------------------------------------------------------------------------------------------------------------------\n");
            sb.append(" PIPELINE LATENCY DISTRIBUTIONS (Microseconds: P50 / P95 / P99 / Mean)\n");
            sb.append("-------------------------------------------------------------------------------------------------------------------------------\n");
            sb.append(String.format("| %-16s | %-28s | %-28s | %-28s |\n",
                "Target Engine", "Queue Wait (\u00b5s)", "Worker Processing (\u00b5s)", "Pipeline Latency (\u00b5s)"));
            sb.append("|------------------|------------------------------|------------------------------|------------------------------|\n");

            for (BenchmarkResult r : results) {
                if (r.latencyReport() != null) {
                    var qw = r.latencyReport().queueWaitDistribution();
                    var wp = r.latencyReport().processingDistribution();
                    var pl = r.latencyReport().pipelineDistribution();

                    String qwStr = String.format(Locale.ROOT, "%.1f / %.1f / %.1f (avg %.1f)", qw.p50Micros(), qw.p95Micros(), qw.p99Micros(), qw.meanMicros());
                    String wpStr = String.format(Locale.ROOT, "%.1f / %.1f / %.1f (avg %.1f)", wp.p50Micros(), wp.p95Micros(), wp.p99Micros(), wp.meanMicros());
                    String plStr = String.format(Locale.ROOT, "%.1f / %.1f / %.1f (avg %.1f)", pl.p50Micros(), pl.p95Micros(), pl.p99Micros(), pl.meanMicros());

                    sb.append(String.format(
                        "| %-16s | %-28s | %-28s | %-28s |\n",
                        r.targetName(), qwStr, wpStr, plStr));
                }
            }

            sb.append("-------------------------------------------------------------------------------------------------------------------------------\n");
            sb.append(" PER-WORKER WORKLOAD & PROCESSING LATENCY (Microseconds)\n");
            sb.append("-------------------------------------------------------------------------------------------------------------------------------\n");
            sb.append(String.format("| %-16s | %-8s | %-16s | %-12s | %-12s | %-12s | %-12s |\n",
                "Target Engine", "Worker", "Processed Jobs", "Mean (\u00b5s)", "P50 (\u00b5s)", "P95 (\u00b5s)", "P99 (\u00b5s)"));
            sb.append("|------------------|----------|------------------|--------------|--------------|--------------|--------------|\n");

            for (BenchmarkResult r : results) {
                if (r.latencyReport() != null) {
                    for (var ws : r.latencyReport().workerSnapshots()) {
                        var dist = ws.processingDistribution();
                        sb.append(String.format(Locale.ROOT,
                            "| %-16s | Worker %-2d| %,16d | %12.1f | %12.1f | %12.1f | %12.1f |\n",
                            r.targetName(),
                            ws.workerId(),
                            ws.jobsProcessed(),
                            dist.meanMicros(),
                            dist.p50Micros(),
                            dist.p95Micros(),
                            dist.p99Micros()
                        ));
                    }
                }
            }
            sb.append("===============================================================================================================================\n");
        }

        boolean hasDiagnostics = results.stream().anyMatch(r -> r.diagnosticsReport() != null);
        if (hasDiagnostics) {
            sb.append("\n===============================================================================================================================\n");
            sb.append(" PIPELINE NETWORK DIAGNOSTICS & RECONCILIATION\n");
            sb.append("===============================================================================================================================\n");
            for (BenchmarkResult r : results) {
                var diag = r.diagnosticsReport();
                if (diag == null) continue;
                sb.append(String.format(" --- %s Engine Diagnostics ---\n", r.targetName()));
                sb.append(String.format("  * Authoritative Accounting : Total=%,d | Corrupt=%,d | NonFlow=%,d | Routed=%,d\n",
                    diag.totalInputPackets(), diag.corruptPackets(), diag.nonFlowPackets(), diag.routedPackets()));
                sb.append(String.format("  * Processing Invariants    : Processed=%,d | Forwarded=%,d | Dropped=%,d | Conservation Valid: %b\n",
                    diag.processedPackets(), diag.forwardedPackets(), diag.droppedPackets(), diag.isConservationSatisfied()));
                sb.append(String.format("  * Parser Breakdown         : Malformed L2=%,d | Unsupported EtherType=%,d | Invalid IPv4=%,d | Unsupported L4=%,d | Truncated L4=%,d\n",
                    diag.corruptL2HeaderPackets(), diag.unsupportedEtherTypePackets(), diag.invalidIpv4HeaderPackets(),
                    diag.unsupportedL4ProtocolPackets(), diag.truncatedL4HeaderPackets()));

                if (diag.hasConcurrencyDiagnostics()) {
                    sb.append("  * Worker Dispatched Jobs   : ");
                    for (int w = 0; w < diag.workerDispatchedPackets().size(); w++) {
                        sb.append(String.format("W%d: %,d  ", w, diag.workerDispatchedPackets().get(w)));
                    }
                    sb.append("\n");

                    sb.append("  * Worker Processed Jobs    : ");
                    for (int w = 0; w < diag.workerProcessedPackets().size(); w++) {
                        sb.append(String.format("W%d: %,d  ", w, diag.workerProcessedPackets().get(w)));
                    }
                    if (diag.workerWorkloadCoefficientOfVariation().isPresent()) {
                        sb.append(String.format(Locale.ROOT, "(CV: %.2f%%)", diag.workerWorkloadCoefficientOfVariation().getAsDouble()));
                    }
                    sb.append("\n");

                    long inFlightSat = diag.inFlightSaturationCount().orElse(0L);
                    double inFlightWaitMs = diag.inFlightBlockedNanos().orElse(0L) / 1_000_000.0;
                    sb.append(String.format(Locale.ROOT, "  * In-Flight Backpressure   : Saturation Events=%,d | Blocked Wait=%.2f ms\n",
                        inFlightSat, inFlightWaitMs));

                    sb.append("  * Worker Queue Saturation  : ");
                    for (int w = 0; w < diag.queueSaturationCounts().size(); w++) {
                        double blockedMs = (w < diag.queueBlockedNanos().size()) ? (diag.queueBlockedNanos().get(w) / 1_000_000.0) : 0.0;
                        sb.append(String.format(Locale.ROOT, "W%d: %,d (%.2f ms)  ", w, diag.queueSaturationCounts().get(w), blockedMs));
                    }
                    sb.append("\n");

                    sb.append("  * Worker Idle Episodes     : ");
                    for (int w = 0; w < diag.workerIdleEpisodes().size(); w++) {
                        double idleMs = (w < diag.workerIdleNanos().size()) ? (diag.workerIdleNanos().get(w) / 1_000_000.0) : 0.0;
                        sb.append(String.format(Locale.ROOT, "W%d: %,d (%.2f ms)  ", w, diag.workerIdleEpisodes().get(w), idleMs));
                    }
                    sb.append("\n");
                } else {
                    sb.append("  * Worker Distribution      : N/A (Sequential engine)\n");
                    sb.append("  * Backpressure & Idle      : N/A (Sequential engine)\n");
                }

                sb.append(String.format(Locale.ROOT, "  * Flow Table Lifecycle     : Active=%,d (TCP %,d, UDP %,d) | Admitted=%,d (TCP %,d, UDP %,d)\n",
                    diag.activeFlowCount(), diag.activeTcpFlows(), diag.activeUdpFlows(),
                    diag.cumulativeAdmittedFlows(), diag.cumulativeAdmittedTcpFlows(), diag.cumulativeAdmittedUdpFlows()));
                sb.append(String.format(Locale.ROOT, "  * Flow Classifications     : Classified=%,d, Unclassified=%,d (Ratio: %.1f%%)\n",
                    diag.activeClassifiedFlows(), diag.activeUnclassifiedFlows(), diag.activeClassificationRatio() * 100.0));
                boolean flowInvariant = diag.activeFlowCount() == (diag.cumulativeAdmittedFlows() - diag.cumulativeEvictedFlows() - diag.cumulativeStalePurgedFlows());
                sb.append(String.format("  * Flow Eviction & Cleanup  : Evicted=%,d | Stale Purged=%,d | Removal Invariant: %b\n",
                    diag.cumulativeEvictedFlows(), diag.cumulativeStalePurgedFlows(), flowInvariant));

                long ipDrops = diag.ruleDropBreakdown().getOrDefault(BlockReason.Type.IP, 0L);
                long portDrops = diag.ruleDropBreakdown().getOrDefault(BlockReason.Type.PORT, 0L);
                long domainDrops = diag.ruleDropBreakdown().getOrDefault(BlockReason.Type.DOMAIN, 0L);
                long appDrops = diag.ruleDropBreakdown().getOrDefault(BlockReason.Type.APP, 0L);
                sb.append(String.format("  * Rule Drops by Category   : IP=%,d | Port=%,d | Domain=%,d | App=%,d (Total=%,d)\n",
                    ipDrops, portDrops, domainDrops, appDrops, diag.droppedPackets()));
                sb.append("-------------------------------------------------------------------------------------------------------------------------------\n");
            }
            sb.append("===============================================================================================================================\n");
        }

        return sb.toString();
    }

    /**
     * Serializes the report into structured, valid JSON without external libraries.
     */
    public String toJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"timestamp\": \"").append(timestamp).append("\",\n");
        sb.append("  \"timingBoundaries\": \"Includes engine initialization, thread creation, packet ingestion, worker processing, and thread join\",\n");
        sb.append("  \"environment\": {\n");
        sb.append("    \"os\": \"").append(escapeJson(osName)).append("\",\n");
        sb.append("    \"arch\": \"").append(escapeJson(osArch)).append("\",\n");
        sb.append("    \"processors\": ").append(availableProcessors).append(",\n");
        sb.append("    \"jvm\": \"").append(escapeJson(javaVmName)).append("\",\n");
        sb.append("    \"jvmVersion\": \"").append(escapeJson(javaVersion)).append("\",\n");
        sb.append("    \"maxHeapMb\": ").append(maxHeapBytes / (1024 * 1024)).append("\n");
        sb.append("  },\n");
        sb.append("  \"config\": {\n");
        sb.append("    \"packetCount\": ").append(config.packetCount()).append(",\n");
        sb.append("    \"warmupIterations\": ").append(config.warmupIterations()).append(",\n");
        sb.append("    \"measurementIterations\": ").append(config.measurementIterations()).append(",\n");
        sb.append("    \"mode\": \"").append(config.mode()).append("\",\n");
        sb.append("    \"ruleScenario\": \"").append(config.ruleScenario()).append("\",\n");
        sb.append("    \"seed\": ").append(config.seed()).append("\n");
        sb.append("  },\n");
        sb.append("  \"executionOrder\": [");
        for (int i = 0; i < executionOrder.size(); i++) {
            sb.append("\"").append(escapeJson(executionOrder.get(i))).append("\"").append(i < executionOrder.size() - 1 ? ", " : "");
        }
        sb.append("],\n");
        sb.append("  \"equivalenceConsistent\": ").append(accountingConsistent).append(",\n");
        sb.append("  \"equivalenceNotes\": [");
        for (int i = 0; i < accountingNotes.size(); i++) {
            sb.append("\"").append(escapeJson(accountingNotes.get(i))).append("\"").append(i < accountingNotes.size() - 1 ? ", " : "");
        }
        sb.append("],\n");
        sb.append("  \"results\": [\n");

        for (int i = 0; i < results.size(); i++) {
            BenchmarkResult r = results.get(i);
            sb.append("    {\n");
            sb.append("      \"target\": \"").append(escapeJson(r.targetName())).append("\",\n");
            sb.append("      \"workers\": ").append(r.workerCount()).append(",\n");
            sb.append("      \"speedup\": ").append(String.format(Locale.ROOT, "%.3f", r.speedup())).append(",\n");
            sb.append("      \"efficiency\": ").append(String.format(Locale.ROOT, "%.3f", r.scalingEfficiency())).append(",\n");
            sb.append("      \"totalPackets\": ").append(r.totalPackets()).append(",\n");
            sb.append("      \"forwardedPackets\": ").append(r.forwardedPackets()).append(",\n");
            sb.append("      \"droppedPackets\": ").append(r.droppedPackets()).append(",\n");
            sb.append("      \"tcpPackets\": ").append(r.tcpPackets()).append(",\n");
            sb.append("      \"udpPackets\": ").append(r.udpPackets()).append(",\n");
            sb.append("      \"otherPackets\": ").append(r.otherPackets()).append(",\n");
            sb.append("      \"activeFlows\": ").append(r.activeFlows()).append(",\n");

            // App distribution
            sb.append("      \"appDistribution\": {");
            int aIdx = 0;
            for (Map.Entry<AppType, Integer> entry : r.appDistribution().entrySet()) {
                sb.append("\"").append(entry.getKey()).append("\": ").append(entry.getValue());
                if (++aIdx < r.appDistribution().size()) sb.append(", ");
            }
            sb.append("},\n");

            sb.append("      \"wallClockMillis\": {\n");
            sb.append("        \"mean\": ").append(String.format(Locale.ROOT, "%.3f", r.wallClockMillis().mean())).append(",\n");
            sb.append("        \"median\": ").append(String.format(Locale.ROOT, "%.3f", r.wallClockMillis().median())).append(",\n");
            sb.append("        \"min\": ").append(String.format(Locale.ROOT, "%.3f", r.wallClockMillis().min())).append(",\n");
            sb.append("        \"max\": ").append(String.format(Locale.ROOT, "%.3f", r.wallClockMillis().max())).append(",\n");
            sb.append("        \"stddev\": ").append(String.format(Locale.ROOT, "%.3f", r.wallClockMillis().stddev())).append("\n");
            sb.append("      },\n");

            sb.append("      \"cumulativeCpuMillis\": {\n");
            sb.append("        \"mean\": ").append(String.format(Locale.ROOT, "%.3f", r.cpuMillis().mean())).append(",\n");
            sb.append("        \"median\": ").append(String.format(Locale.ROOT, "%.3f", r.cpuMillis().median())).append(",\n");
            sb.append("        \"min\": ").append(String.format(Locale.ROOT, "%.3f", r.cpuMillis().min())).append(",\n");
            sb.append("        \"max\": ").append(String.format(Locale.ROOT, "%.3f", r.cpuMillis().max())).append(",\n");
            sb.append("        \"stddev\": ").append(String.format(Locale.ROOT, "%.3f", r.cpuMillis().stddev())).append("\n");
            sb.append("      },\n");

            sb.append("      \"netHeapDeltaKb\": {\n");
            sb.append("        \"mean\": ").append(String.format(Locale.ROOT, "%.2f", r.heapDeltaKb().mean())).append(",\n");
            sb.append("        \"median\": ").append(String.format(Locale.ROOT, "%.2f", r.heapDeltaKb().median())).append(",\n");
            sb.append("        \"min\": ").append(String.format(Locale.ROOT, "%.2f", r.heapDeltaKb().min())).append(",\n");
            sb.append("        \"max\": ").append(String.format(Locale.ROOT, "%.2f", r.heapDeltaKb().max())).append(",\n");
            sb.append("        \"stddev\": ").append(String.format(Locale.ROOT, "%.2f", r.heapDeltaKb().stddev())).append("\n");
            sb.append("      },\n");

            sb.append("      \"throughputPps\": {\n");
            sb.append("        \"mean\": ").append(String.format(Locale.ROOT, "%.1f", r.throughputPps().mean())).append(",\n");
            sb.append("        \"median\": ").append(String.format(Locale.ROOT, "%.1f", r.throughputPps().median())).append(",\n");
            sb.append("        \"min\": ").append(String.format(Locale.ROOT, "%.1f", r.throughputPps().min())).append(",\n");
            sb.append("        \"max\": ").append(String.format(Locale.ROOT, "%.1f", r.throughputPps().max())).append(",\n");
            sb.append("        \"stddev\": ").append(String.format(Locale.ROOT, "%.1f", r.throughputPps().stddev())).append("\n");
            sb.append("      },\n");

            sb.append("      \"throughputMBps\": {\n");
            sb.append("        \"mean\": ").append(String.format(Locale.ROOT, "%.2f", r.throughputMBps().mean())).append(",\n");
            sb.append("        \"median\": ").append(String.format(Locale.ROOT, "%.2f", r.throughputMBps().median())).append(",\n");
            sb.append("        \"min\": ").append(String.format(Locale.ROOT, "%.2f", r.throughputMBps().min())).append(",\n");
            sb.append("        \"max\": ").append(String.format(Locale.ROOT, "%.2f", r.throughputMBps().max())).append(",\n");
            sb.append("        \"stddev\": ").append(String.format(Locale.ROOT, "%.2f", r.throughputMBps().stddev())).append("\n");
            sb.append("      }");

            if (r.latencyReport() != null) {
                sb.append(",\n");
                sb.append("      \"latency\": {\n");
                appendDistributionJson(sb, "queueWait", r.latencyReport().queueWaitDistribution());
                sb.append(",\n");
                appendDistributionJson(sb, "workerProcessing", r.latencyReport().processingDistribution());
                sb.append(",\n");
                appendDistributionJson(sb, "pipelineLatency", r.latencyReport().pipelineDistribution());
                sb.append(",\n");
                sb.append("        \"workers\": [\n");
                List<WorkerLatencySnapshot> wsList = r.latencyReport().workerSnapshots();
                for (int w = 0; w < wsList.size(); w++) {
                    WorkerLatencySnapshot ws = wsList.get(w);
                    sb.append("          {\n");
                    sb.append("            \"workerId\": ").append(ws.workerId()).append(",\n");
                    sb.append("            \"jobsProcessed\": ").append(ws.jobsProcessed()).append(",\n");
                    appendDistributionJson(sb, "processing", ws.processingDistribution());
                    sb.append("\n          }").append(w < wsList.size() - 1 ? "," : "").append("\n");
                }
                sb.append("        ]\n");
                sb.append("      }");
            }

            if (r.peakSampledHeapMb() != null || (r.memorySnapshot() != null && !"DISABLED".equals(r.memorySnapshot().samplerTerminationStatus()))) {
                sb.append(",\n");
                sb.append("      \"memory\": {\n");
                if (r.peakSampledHeapMb() != null) {
                    appendMetricJson(sb, "sampledPeakHeapMb", r.peakSampledHeapMb());
                    sb.append(",\n");
                }
                if (r.poolPeaksSumMb() != null) {
                    appendMetricJson(sb, "poolPeaksSumMb", r.poolPeaksSumMb());
                    sb.append(",\n");
                }
                sb.append("        \"poolPeaksResetSupported\": ").append(r.memorySnapshot() != null && r.memorySnapshot().poolPeaksResetSupported()).append(",\n");
                if (r.totalAllocatedMb() != null) {
                    appendMetricJson(sb, "totalAllocatedMb", r.totalAllocatedMb());
                    sb.append(",\n");
                }
                sb.append("        \"threadAllocationSupported\": ").append(r.memorySnapshot() != null && r.memorySnapshot().threadAllocationSupported()).append(",\n");
                if (r.gcPauseMillis() != null) {
                    appendMetricJson(sb, "gcPauseMillis", r.gcPauseMillis());
                    sb.append(",\n");
                }
                sb.append("        \"samplerTerminationStatus\": \"").append(r.memorySnapshot() != null ? r.memorySnapshot().samplerTerminationStatus() : "DISABLED").append("\",\n");
                sb.append("        \"individualPoolPeaksMb\": {\n");
                if (r.memorySnapshot() != null && !r.memorySnapshot().individualPoolPeaksBytes().isEmpty()) {
                    var poolEntries = new ArrayList<>(r.memorySnapshot().individualPoolPeaksBytes().entrySet());
                    for (int pe = 0; pe < poolEntries.size(); pe++) {
                        var entry = poolEntries.get(pe);
                        double mb = entry.getValue() / (1024.0 * 1024.0);
                        sb.append("          \"").append(escapeJson(entry.getKey())).append("\": ").append(String.format(Locale.ROOT, "%.2f", mb));
                        sb.append(pe < poolEntries.size() - 1 ? ",\n" : "\n");
                    }
                }
                sb.append("        }\n");
                sb.append("      }");
            }

            if (r.diagnosticsReport() != null) {
                sb.append(",\n");
                appendDiagnosticsJson(sb, r.diagnosticsReport());
            }

            sb.append("\n    }").append(i < results.size() - 1 ? "," : "").append("\n");
        }

        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static void appendDiagnosticsJson(StringBuilder sb, packetanalyzer.concurrent.EngineDiagnosticsReport d) {
        sb.append("      \"diagnostics\": {\n");
        sb.append("        \"isConservationSatisfied\": ").append(d.isConservationSatisfied()).append(",\n");
        sb.append("        \"hasConcurrencyDiagnostics\": ").append(d.hasConcurrencyDiagnostics()).append(",\n");
        sb.append("        \"pipelineReconciliation\": {\n");
        sb.append("          \"totalInputPackets\": ").append(d.totalInputPackets()).append(",\n");
        sb.append("          \"corruptPackets\": ").append(d.corruptPackets()).append(",\n");
        sb.append("          \"nonFlowPackets\": ").append(d.nonFlowPackets()).append(",\n");
        sb.append("          \"routedPackets\": ").append(d.routedPackets()).append(",\n");
        sb.append("          \"processedPackets\": ").append(d.processedPackets()).append(",\n");
        sb.append("          \"forwardedPackets\": ").append(d.forwardedPackets()).append(",\n");
        sb.append("          \"droppedPackets\": ").append(d.droppedPackets()).append("\n");
        sb.append("        },\n");
        sb.append("        \"parserDiagnostics\": {\n");
        sb.append("          \"corruptL2HeaderPackets\": ").append(d.corruptL2HeaderPackets()).append(",\n");
        sb.append("          \"unsupportedEtherTypePackets\": ").append(d.unsupportedEtherTypePackets()).append(",\n");
        sb.append("          \"invalidIpv4HeaderPackets\": ").append(d.invalidIpv4HeaderPackets()).append(",\n");
        sb.append("          \"unsupportedL4ProtocolPackets\": ").append(d.unsupportedL4ProtocolPackets()).append(",\n");
        sb.append("          \"truncatedL4HeaderPackets\": ").append(d.truncatedL4HeaderPackets()).append("\n");
        sb.append("        },\n");
        sb.append("        \"workerDiagnostics\": {\n");
        sb.append("          \"workerDispatchedPackets\": [");
        for (int i = 0; i < d.workerDispatchedPackets().size(); i++) {
            sb.append(d.workerDispatchedPackets().get(i)).append(i < d.workerDispatchedPackets().size() - 1 ? ", " : "");
        }
        sb.append("],\n");
        sb.append("          \"workerProcessedPackets\": [");
        for (int i = 0; i < d.workerProcessedPackets().size(); i++) {
            sb.append(d.workerProcessedPackets().get(i)).append(i < d.workerProcessedPackets().size() - 1 ? ", " : "");
        }
        sb.append("],\n");
        sb.append("          \"workloadCoefficientOfVariation\": ");
        if (d.workerWorkloadCoefficientOfVariation().isPresent()) {
            sb.append(String.format(Locale.ROOT, "%.2f", d.workerWorkloadCoefficientOfVariation().getAsDouble()));
        } else {
            sb.append("null");
        }
        sb.append("\n        },\n");
        sb.append("        \"backpressure\": {\n");
        sb.append("          \"inFlightSaturationCount\": ").append(d.inFlightSaturationCount().map(String::valueOf).orElse("null")).append(",\n");
        sb.append("          \"inFlightBlockedMillis\": ").append(d.inFlightBlockedNanos().map(n -> String.format(Locale.ROOT, "%.3f", n / 1_000_000.0)).orElse("null")).append(",\n");
        sb.append("          \"queueSaturationCounts\": [");
        for (int i = 0; i < d.queueSaturationCounts().size(); i++) {
            sb.append(d.queueSaturationCounts().get(i)).append(i < d.queueSaturationCounts().size() - 1 ? ", " : "");
        }
        sb.append("],\n");
        sb.append("          \"queueBlockedMillis\": [");
        for (int i = 0; i < d.queueBlockedNanos().size(); i++) {
            sb.append(String.format(Locale.ROOT, "%.3f", d.queueBlockedNanos().get(i) / 1_000_000.0)).append(i < d.queueBlockedNanos().size() - 1 ? ", " : "");
        }
        sb.append("],\n");
        sb.append("          \"workerIdleEpisodes\": [");
        for (int i = 0; i < d.workerIdleEpisodes().size(); i++) {
            sb.append(d.workerIdleEpisodes().get(i)).append(i < d.workerIdleEpisodes().size() - 1 ? ", " : "");
        }
        sb.append("],\n");
        sb.append("          \"workerIdleMillis\": [");
        for (int i = 0; i < d.workerIdleNanos().size(); i++) {
            sb.append(String.format(Locale.ROOT, "%.3f", d.workerIdleNanos().get(i) / 1_000_000.0)).append(i < d.workerIdleNanos().size() - 1 ? ", " : "");
        }
        sb.append("]\n");
        sb.append("        },\n");
        sb.append("        \"flowTelemetry\": {\n");
        sb.append("          \"activeFlowCount\": ").append(d.activeFlowCount()).append(",\n");
        sb.append("          \"activeTcpFlows\": ").append(d.activeTcpFlows()).append(",\n");
        sb.append("          \"activeUdpFlows\": ").append(d.activeUdpFlows()).append(",\n");
        sb.append("          \"activeClassifiedFlows\": ").append(d.activeClassifiedFlows()).append(",\n");
        sb.append("          \"activeUnclassifiedFlows\": ").append(d.activeUnclassifiedFlows()).append(",\n");
        sb.append("          \"activeClassificationRatio\": ").append(String.format(Locale.ROOT, "%.4f", d.activeClassificationRatio())).append(",\n");
        sb.append("          \"cumulativeAdmittedFlows\": ").append(d.cumulativeAdmittedFlows()).append(",\n");
        sb.append("          \"cumulativeAdmittedTcpFlows\": ").append(d.cumulativeAdmittedTcpFlows()).append(",\n");
        sb.append("          \"cumulativeAdmittedUdpFlows\": ").append(d.cumulativeAdmittedUdpFlows()).append(",\n");
        sb.append("          \"cumulativeEvictedFlows\": ").append(d.cumulativeEvictedFlows()).append(",\n");
        sb.append("          \"cumulativeStalePurgedFlows\": ").append(d.cumulativeStalePurgedFlows()).append(",\n");
        sb.append("          \"activeAppDistribution\": {");
        int appIdx = 0;
        for (Map.Entry<String, Integer> entry : d.activeAppDistribution().entrySet()) {
            sb.append("\"").append(escapeJson(entry.getKey())).append("\": ").append(entry.getValue());
            if (++appIdx < d.activeAppDistribution().size()) sb.append(", ");
        }
        sb.append("}\n");
        sb.append("        },\n");
        sb.append("        \"ruleDropBreakdown\": {\n");
        int rIdx = 0;
        for (BlockReason.Type type : BlockReason.Type.values()) {
            long count = d.ruleDropBreakdown().getOrDefault(type, 0L);
            sb.append("          \"").append(type.name()).append("\": ").append(count);
            if (++rIdx < BlockReason.Type.values().length) sb.append(",\n");
            else sb.append("\n");
        }
        sb.append("        }\n");
        sb.append("      }");
    }

    private static void appendDistributionJson(StringBuilder sb, String name, LatencyDistribution d) {
        sb.append("        \"").append(name).append("\": {\n");
        sb.append("          \"count\": ").append(d.count()).append(",\n");
        sb.append("          \"meanMicros\": ").append(String.format(Locale.ROOT, "%.3f", d.meanMicros())).append(",\n");
        sb.append("          \"p50Micros\": ").append(String.format(Locale.ROOT, "%.3f", d.p50Micros())).append(",\n");
        sb.append("          \"p95Micros\": ").append(String.format(Locale.ROOT, "%.3f", d.p95Micros())).append(",\n");
        sb.append("          \"p99Micros\": ").append(String.format(Locale.ROOT, "%.3f", d.p99Micros())).append(",\n");
        sb.append("          \"minMicros\": ").append(String.format(Locale.ROOT, "%.3f", d.minMicros())).append(",\n");
        sb.append("          \"maxMicros\": ").append(String.format(Locale.ROOT, "%.3f", d.maxMicros())).append("\n");
        sb.append("        }");
    }

    private static void appendMetricJson(StringBuilder sb, String name, BenchmarkMetric m) {
        sb.append("        \"").append(name).append("\": {\n");
        sb.append("          \"mean\": ").append(String.format(Locale.ROOT, "%.3f", m.mean())).append(",\n");
        sb.append("          \"median\": ").append(String.format(Locale.ROOT, "%.3f", m.median())).append(",\n");
        sb.append("          \"min\": ").append(String.format(Locale.ROOT, "%.3f", m.min())).append(",\n");
        sb.append("          \"max\": ").append(String.format(Locale.ROOT, "%.3f", m.max())).append(",\n");
        sb.append("          \"stddev\": ").append(String.format(Locale.ROOT, "%.3f", m.stddev())).append("\n");
        sb.append("        }");
    }

    public void writeJsonToFile(File file) throws IOException {
        File parent = file.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (FileWriter fw = new FileWriter(file, StandardCharsets.UTF_8)) {
            fw.write(toJson());
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\b", "\\b")
                .replace("\f", "\\f")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
