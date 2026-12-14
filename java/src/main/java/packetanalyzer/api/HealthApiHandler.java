package packetanalyzer.api;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import packetanalyzer.stats.DpiStatistics;
import packetanalyzer.stats.DpiStatsService;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.util.Locale;
import java.util.Objects;

/**
 * Handles GET /health requests for API liveness and completed offline batch metadata.
 */
public class HealthApiHandler implements HttpHandler {

    private final DpiStatsService statsService;
    private final int port;

    public HealthApiHandler(DpiStatsService statsService, int port) {
        this.statsService = Objects.requireNonNull(statsService, "statsService cannot be null");
        this.port = port;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!ApiServer.prepareGetRequest(exchange)) {
            return;
        }

        String json = buildHealthJson();
        ApiServer.sendResponse(exchange, 200, "application/json; charset=UTF-8", json);
    }

    String buildHealthJson() {
        DpiStatistics stats = statsService.getStatistics();
        long processedPackets = stats != null ? stats.getTotalPackets() : 0L;
        int activeFlows = stats != null ? stats.getActiveConnections() : 0;
        double uptimeSeconds = Math.max(0L, ManagementFactory.getRuntimeMXBean().getUptime()) / 1000.0;

        StringBuilder sb = new StringBuilder(256);
        sb.append("{\n");
        sb.append("  \"status\": \"UP\",\n");
        sb.append("  \"mode\": \"offline-pcap-api\",\n");
        sb.append("  \"port\": ").append(port).append(",\n");
        sb.append("  \"uptimeSeconds\": ").append(String.format(Locale.ROOT, "%.3f", uptimeSeconds)).append(",\n");
        sb.append("  \"processedPackets\": ").append(processedPackets).append(",\n");
        sb.append("  \"activeFlows\": ").append(activeFlows).append("\n");
        sb.append("}");
        return sb.toString();
    }
}
