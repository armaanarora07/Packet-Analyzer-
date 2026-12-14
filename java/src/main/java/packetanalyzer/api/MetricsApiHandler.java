package packetanalyzer.api;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import packetanalyzer.benchmark.MemoryProfiler;
import packetanalyzer.model.AppType;
import packetanalyzer.stats.DpiStatistics;
import packetanalyzer.stats.DpiStatsService;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Handles GET /metrics requests using Prometheus text exposition format 0.0.4.
 * Zero external metrics dependencies required.
 */
public class MetricsApiHandler implements HttpHandler {

    public static final String PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8";

    private final DpiStatsService statsService;

    public MetricsApiHandler(DpiStatsService statsService) {
        this.statsService = Objects.requireNonNull(statsService, "statsService cannot be null");
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!ApiServer.prepareGetRequest(exchange)) {
            return;
        }

        String metricsText = formatPrometheusMetrics();
        ApiServer.sendResponse(exchange, 200, PROMETHEUS_CONTENT_TYPE, metricsText);
    }

    String formatPrometheusMetrics() {
        DpiStatistics stats = statsService.getStatistics();
        Map<AppType, Long> appDist = statsService.getApplicationDistribution();

        long totalPackets = stats != null ? stats.getTotalPackets() : 0L;
        long forwardedPackets = stats != null ? stats.getForwardedPackets() : 0L;
        long droppedPackets = stats != null ? stats.getDroppedPackets() : 0L;
        long totalBytes = stats != null ? stats.getTotalBytes() : 0L;
        long forwardedBytes = stats != null ? stats.getForwardedBytes() : 0L;
        long droppedBytes = stats != null ? stats.getDroppedBytes() : 0L;
        long tcpPackets = stats != null ? stats.getTcpPackets() : 0L;
        long udpPackets = stats != null ? stats.getUdpPackets() : 0L;
        long otherPackets = stats != null ? stats.getOtherPackets() : 0L;
        int activeFlows = stats != null ? stats.getActiveConnections() : 0;

        StringBuilder sb = new StringBuilder(1536);

        appendMetric(sb, "dpi_packets_total", "Total packets inspected in the completed PCAP run.", "counter", totalPackets);
        appendMetric(sb, "dpi_packets_forwarded_total", "Total packets forwarded after DPI inspection.", "counter", forwardedPackets);
        appendMetric(sb, "dpi_packets_dropped_total", "Total packets dropped by DPI filtering rules.", "counter", droppedPackets);

        appendMetric(sb, "dpi_bytes_total", "Total bytes across inspected packets.", "counter", totalBytes);
        appendMetric(sb, "dpi_bytes_forwarded_total", "Total bytes across forwarded packets.", "counter", forwardedBytes);
        appendMetric(sb, "dpi_bytes_dropped_total", "Total bytes across dropped packets.", "counter", droppedBytes);

        appendHeader(sb, "dpi_protocol_packets_total", "Total inspected packets partitioned by L4 transport protocol.", "counter");
        sb.append("dpi_protocol_packets_total{protocol=\"tcp\"} ").append(tcpPackets).append('\n');
        sb.append("dpi_protocol_packets_total{protocol=\"udp\"} ").append(udpPackets).append('\n');
        sb.append("dpi_protocol_packets_total{protocol=\"other\"} ").append(otherPackets).append('\n');

        appendMetric(sb, "dpi_active_flows", "Tracked network flows present at completion of inspection.", "gauge", activeFlows);

        appendHeader(sb, "dpi_app_flows", "Tracked network flows by bounded application classification.", "gauge");
        if (appDist != null) {
            for (Map.Entry<AppType, Long> entry : appDist.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null) {
                    sb.append("dpi_app_flows{app=\"")
                      .append(escapeLabelValue(entry.getKey().getDisplayName()))
                      .append("\"} ")
                      .append(entry.getValue())
                      .append('\n');
                }
            }
        }

        long usedHeap = MemoryProfiler.getUsedHeapBytes();
        if (usedHeap >= 0) {
            appendMetric(sb, "jvm_memory_heap_used_bytes", "Current JVM heap memory used in bytes.", "gauge", usedHeap);
        }

        long committedHeap = MemoryProfiler.getCommittedHeapBytes();
        if (committedHeap >= 0) {
            appendMetric(sb, "jvm_memory_heap_committed_bytes", "Current JVM heap memory committed in bytes.", "gauge", committedHeap);
        }

        long maxHeap = MemoryProfiler.getMaxHeapBytes();
        if (maxHeap >= 0) {
            appendMetric(sb, "jvm_memory_heap_max_bytes", "Maximum JVM heap memory in bytes.", "gauge", maxHeap);
        }

        MemoryProfiler.GcSnapshot gc = MemoryProfiler.captureGcSnapshot();
        appendHeader(sb, "jvm_gc_collections_total", "Cumulative JVM garbage collection counts by generation.", "counter");
        sb.append("jvm_gc_collections_total{generation=\"young\"} ").append(gc.youngCollections()).append('\n');
        sb.append("jvm_gc_collections_total{generation=\"old\"} ").append(gc.oldCollections()).append('\n');

        appendHeader(sb, "jvm_gc_collection_seconds_total", "Cumulative JVM garbage collection pause time in seconds by generation.", "counter");
        sb.append("jvm_gc_collection_seconds_total{generation=\"young\"} ")
          .append(String.format(Locale.ROOT, "%.3f", gc.youngTimeMs() / 1000.0)).append('\n');
        sb.append("jvm_gc_collection_seconds_total{generation=\"old\"} ")
          .append(String.format(Locale.ROOT, "%.3f", gc.oldTimeMs() / 1000.0)).append('\n');

        double uptimeSeconds = Math.max(0L, ManagementFactory.getRuntimeMXBean().getUptime()) / 1000.0;
        appendHeader(sb, "process_uptime_seconds", "JVM process uptime in seconds.", "gauge");
        sb.append("process_uptime_seconds ")
          .append(String.format(Locale.ROOT, "%.3f", uptimeSeconds)).append('\n');

        return sb.toString();
    }

    private static void appendHeader(StringBuilder sb, String name, String help, String type) {
        sb.append("# HELP ").append(name).append(' ').append(help).append('\n');
        sb.append("# TYPE ").append(name).append(' ').append(type).append('\n');
    }

    private static void appendMetric(StringBuilder sb, String name, String help, String type, long value) {
        appendHeader(sb, name, help, type);
        sb.append(name).append(' ').append(value).append('\n');
    }

    /**
     * Escapes Prometheus label values according to text exposition format 0.0.4:
     * backslash, double-quote, and line-feed must be escaped.
     */
    static String escapeLabelValue(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        StringBuilder escaped = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\' -> escaped.append("\\\\");
                case '"' -> escaped.append("\\\"");
                case '\n' -> escaped.append("\\n");
                default -> escaped.append(c);
            }
        }
        return escaped.toString();
    }
}
