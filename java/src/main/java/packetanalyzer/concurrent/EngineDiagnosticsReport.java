package packetanalyzer.concurrent;

import packetanalyzer.rules.BlockReason;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalDouble;

/**
 * Immutable report consolidating pipeline reconciliation, layer parsing categorization,
 * per-worker workload balance, queue backpressure, flow table lifecycles, and security rule diagnostics.
 */
public record EngineDiagnosticsReport(
    // 1. Authoritative Pipeline Reconciliation
    boolean isConservationSatisfied,
    long totalInputPackets,
    long corruptPackets,
    long nonFlowPackets,
    long routedPackets,
    long processedPackets,
    long forwardedPackets,
    long droppedPackets,

    // 2. Parser Diagnostics Breakdown (Subsets of Corrupt & NonFlow)
    long corruptL2HeaderPackets,
    long unsupportedEtherTypePackets,
    long invalidIpv4HeaderPackets,
    long unsupportedL4ProtocolPackets,
    long truncatedL4HeaderPackets,

    // 3. Worker Diagnostics (Concurrent only; empty in Sequential)
    List<Long> workerDispatchedPackets,
    List<Long> workerProcessedPackets,
    OptionalDouble workerWorkloadCoefficientOfVariation,

    // 4. Queue & Pipeline Backpressure (Concurrent only; empty/null in Sequential)
    List<Long> queueSaturationCounts,
    List<Long> queueBlockedNanos,
    List<Long> workerIdleEpisodes,
    List<Long> workerIdleNanos,
    Optional<Long> inFlightSaturationCount,
    Optional<Long> inFlightBlockedNanos,

    // 5. Flow & Classification Telemetry (Both modes)
    long activeFlowCount,
    long activeTcpFlows,
    long activeUdpFlows,
    long activeClassifiedFlows,
    long activeUnclassifiedFlows,
    double activeClassificationRatio,
    long cumulativeAdmittedFlows,
    long cumulativeAdmittedTcpFlows,
    long cumulativeAdmittedUdpFlows,
    long cumulativeEvictedFlows,
    long cumulativeStalePurgedFlows,
    Map<String, Integer> activeAppDistribution,

    // 6. Security Rule Drop Breakdown (Packet-level counts by category)
    Map<BlockReason.Type, Long> ruleDropBreakdown
) {
    public EngineDiagnosticsReport {
        workerDispatchedPackets = workerDispatchedPackets != null ? Collections.unmodifiableList(workerDispatchedPackets) : Collections.emptyList();
        workerProcessedPackets = workerProcessedPackets != null ? Collections.unmodifiableList(workerProcessedPackets) : Collections.emptyList();
        queueSaturationCounts = queueSaturationCounts != null ? Collections.unmodifiableList(queueSaturationCounts) : Collections.emptyList();
        queueBlockedNanos = queueBlockedNanos != null ? Collections.unmodifiableList(queueBlockedNanos) : Collections.emptyList();
        workerIdleEpisodes = workerIdleEpisodes != null ? Collections.unmodifiableList(workerIdleEpisodes) : Collections.emptyList();
        workerIdleNanos = workerIdleNanos != null ? Collections.unmodifiableList(workerIdleNanos) : Collections.emptyList();
        activeAppDistribution = activeAppDistribution != null ? Collections.unmodifiableMap(activeAppDistribution) : Collections.emptyMap();
        ruleDropBreakdown = ruleDropBreakdown != null ? Collections.unmodifiableMap(ruleDropBreakdown) : Collections.emptyMap();
        inFlightSaturationCount = inFlightSaturationCount != null ? inFlightSaturationCount : Optional.empty();
        inFlightBlockedNanos = inFlightBlockedNanos != null ? inFlightBlockedNanos : Optional.empty();
        workerWorkloadCoefficientOfVariation = workerWorkloadCoefficientOfVariation != null ? workerWorkloadCoefficientOfVariation : OptionalDouble.empty();
    }

    public boolean hasConcurrencyDiagnostics() {
        return !workerDispatchedPackets.isEmpty();
    }
}
