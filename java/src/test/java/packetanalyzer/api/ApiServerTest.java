package packetanalyzer.api;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import packetanalyzer.dpi.ConnectionTracker;
import packetanalyzer.model.AppType;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionState;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.PacketAction;
import packetanalyzer.stats.DpiStatistics;
import packetanalyzer.stats.DpiStatsService;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class ApiServerTest {

    private static ApiServer server;
    private static HttpClient client;
    private static String baseUrl;

    @BeforeAll
    static void setUp() throws IOException {
        DpiStatistics stats = new DpiStatistics();
        ConnectionTracker tracker = new ConnectionTracker();
        DpiStatsService statsService = new DpiStatsService(stats, tracker);

        // Add dummy data for inspection
        FiveTuple tuple = new FiveTuple("192.168.1.50", "172.217.16.206", 52100, 443, 6);
        Connection conn = tracker.getOrCreateConnection(tuple);
        conn.setAppType(AppType.YOUTUBE);
        conn.setSni("youtube.com");
        conn.setState(ConnectionState.ESTABLISHED);
        conn.setAction(PacketAction.FORWARD);
        conn.update(1400, true);

        stats.recordPacket(1400, true, false);
        stats.recordForwarded(1400);
        stats.setActiveConnections(1);

        // Port 0 binds to any available ephemeral port
        server = new ApiServer(statsService, 0);
        server.start();

        baseUrl = server.getBaseUrl();
        client = HttpClient.newHttpClient();
    }

    @AfterAll
    static void tearDown() {
        if (server != null) {
            server.stop();
        }
    }

    @Test
    void testGetStatsEndpoint() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/stats"))
                .GET()
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json; charset=UTF-8");
        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).hasValue("*");

        String body = response.body();
        assertThat(body).contains("\"totalPackets\": 1");
        assertThat(body).contains("\"forwardedPackets\": 1");
        assertThat(body).contains("\"forwardedBytes\": 1400");
        assertThat(body).contains("\"droppedPackets\": 0");
        assertThat(body).contains("\"applicationDistribution\":");
        assertThat(body).contains("\"YouTube\": 1");
    }

    @Test
    void testGetFlowsEndpoint() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/flows"))
                .GET()
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json; charset=UTF-8");
        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).hasValue("*");

        String body = response.body();
        assertThat(body).contains("\"srcIp\": \"192.168.1.50\"");
        assertThat(body).contains("\"dstIp\": \"172.217.16.206\"");
        assertThat(body).contains("\"srcPort\": 52100");
        assertThat(body).contains("\"dstPort\": 443");
        assertThat(body).contains("\"protocol\": \"TCP\"");
        assertThat(body).contains("\"application\": \"YouTube\"");
        assertThat(body).contains("\"sni\": \"youtube.com\"");
        assertThat(body).contains("\"state\": \"ESTABLISHED\"");
    }

    @Test
    void testCorsOptionsRequest() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/stats"))
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
                .build();

        HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).hasValue("*");
        assertThat(response.headers().firstValue("Access-Control-Allow-Methods")).hasValue("GET, OPTIONS");
    }

    @Test
    void testMethodNotAllowed() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/stats"))
                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                .build();

        HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
        assertThat(response.statusCode()).isEqualTo(405);
    }

    @Test
    void testDashboardStaticFiles() throws Exception {
        // Test root serving index.html
        HttpRequest reqRoot = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/"))
                .GET()
                .build();
        HttpResponse<String> resRoot = client.send(reqRoot, HttpResponse.BodyHandlers.ofString());
        assertThat(resRoot.statusCode()).isEqualTo(200);
        assertThat(resRoot.headers().firstValue("Content-Type")).hasValue("text/html; charset=UTF-8");
        assertThat(resRoot.body()).contains("DPI Engine Dashboard");

        // Test style.css
        HttpRequest reqCss = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/style.css"))
                .GET()
                .build();
        HttpResponse<String> resCss = client.send(reqCss, HttpResponse.BodyHandlers.ofString());
        assertThat(resCss.statusCode()).isEqualTo(200);
        assertThat(resCss.headers().firstValue("Content-Type")).hasValue("text/css; charset=UTF-8");
        assertThat(resCss.body()).contains("--bg-base");

        // Test app.js
        HttpRequest reqJs = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/app.js"))
                .GET()
                .build();
        HttpResponse<String> resJs = client.send(reqJs, HttpResponse.BodyHandlers.ofString());
        assertThat(resJs.statusCode()).isEqualTo(200);
        assertThat(resJs.headers().firstValue("Content-Type")).hasValue("application/javascript; charset=UTF-8");
        assertThat(resJs.body()).contains("fetchDashboardData");
    }

    @Test
    void testNotFoundStaticFile() throws Exception {
        HttpRequest reqNotFound = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/nonexistent-page.html"))
                .GET()
                .build();
        HttpResponse<String> resNotFound = client.send(reqNotFound, HttpResponse.BodyHandlers.ofString());
        assertThat(resNotFound.statusCode()).isEqualTo(404);
    }

    @Test
    void testShutdownAndRepeatedStartStopLifecycle() throws Exception {
        DpiStatsService statsService = new DpiStatsService(new DpiStatistics(), new ConnectionTracker());
        ApiServer lifecycleServer = new ApiServer(statsService, 0);

        lifecycleServer.start();
        assertThat(lifecycleServer.isRunning()).isTrue();
        var firstExecutor = lifecycleServer.getExecutor();
        assertThat(firstExecutor).isNotNull();
        assertThat(firstExecutor.isShutdown()).isFalse();

        // Repeated start while running is a no-op
        lifecycleServer.start();
        assertThat(lifecycleServer.getExecutor()).isSameAs(firstExecutor);

        lifecycleServer.stop();
        assertThat(lifecycleServer.isRunning()).isFalse();
        assertThat(lifecycleServer.getExecutor()).isNull();
        assertThat(firstExecutor.isShutdown()).isTrue();
        assertThat(firstExecutor.isTerminated()).isTrue();

        // Repeated stop is safe and idempotent
        lifecycleServer.stop();
        assertThat(lifecycleServer.isRunning()).isFalse();

        // Restart allocates a fresh executor and serves requests
        lifecycleServer.start();
        var secondExecutor = lifecycleServer.getExecutor();
        assertThat(secondExecutor).isNotNull().isNotSameAs(firstExecutor);
        assertThat(lifecycleServer.isRunning()).isTrue();

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(lifecycleServer.getBaseUrl() + "/api/stats"))
                .GET()
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);

        lifecycleServer.stop();
        assertThat(secondExecutor.isShutdown()).isTrue();
        assertThat(secondExecutor.isTerminated()).isTrue();
    }

    @Test
    void testHealthEndpoint() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/health"))
                .GET()
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json; charset=UTF-8");
        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).hasValue("*");

        String body = response.body();
        assertThat(body).startsWith("{").endsWith("}");
        assertThat(body).contains("\"status\": \"UP\"");
        assertThat(body).contains("\"mode\": \"offline-pcap-api\"");
        assertThat(body).contains("\"port\": " + server.getPort());
        assertThat(body).contains("\"processedPackets\": 1");
        assertThat(body).contains("\"activeFlows\": 1");
        assertThat(body).containsPattern("\"uptimeSeconds\": \\d+\\.\\d{3}");
    }

    @Test
    void testMetricsEndpointAndValues() throws Exception {
        DpiStatistics stats = new DpiStatistics();
        ConnectionTracker tracker = new ConnectionTracker();

        FiveTuple tcpTuple = new FiveTuple("10.0.0.1", "93.184.216.34", 51000, 443, 6);
        Connection tcpConn = tracker.getOrCreateConnection(tcpTuple);
        tcpConn.setAppType(AppType.YOUTUBE);
        tcpConn.setSni("secret-high-cardinality.youtube.com");
        tcpConn.setState(ConnectionState.BLOCKED);
        tcpConn.setAction(PacketAction.DROP);
        tcpConn.update(500, true);

        FiveTuple udpTuple = new FiveTuple("10.0.0.1", "8.8.8.8", 52000, 53, 17);
        Connection udpConn = tracker.getOrCreateConnection(udpTuple);
        udpConn.setAppType(AppType.DNS);
        udpConn.setSni("dns.google");
        udpConn.setState(ConnectionState.CLASSIFIED);
        udpConn.setAction(PacketAction.FORWARD);
        udpConn.update(120, false);

        stats.recordPacket(500, true, false);
        stats.recordDropped(500);
        stats.recordPacket(120, false, true);
        stats.recordForwarded(120);
        stats.recordPacket(64, false, false);
        stats.recordForwarded(64);
        stats.setActiveConnections(2);

        ApiServer customServer = new ApiServer(new DpiStatsService(stats, tracker), 0);
        customServer.start();
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(customServer.getBaseUrl() + "/metrics"))
                    .GET()
                    .build();

            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.headers().firstValue("Content-Type"))
                    .hasValue("text/plain; version=0.0.4; charset=utf-8");
            assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).hasValue("*");

            String body = response.body();
            assertThat(body).contains("# HELP dpi_packets_total");
            assertThat(body).contains("# TYPE dpi_packets_total counter");
            assertThat(body).contains("dpi_packets_total 3\n");
            assertThat(body).contains("# TYPE dpi_packets_forwarded_total counter\ndpi_packets_forwarded_total 2\n");
            assertThat(body).contains("# TYPE dpi_packets_dropped_total counter\ndpi_packets_dropped_total 1\n");
            assertThat(body).contains("dpi_bytes_total 684\n");
            assertThat(body).contains("dpi_bytes_forwarded_total 184\n");
            assertThat(body).contains("dpi_bytes_dropped_total 500\n");
            assertThat(body).contains("dpi_protocol_packets_total{protocol=\"tcp\"} 1\n");
            assertThat(body).contains("dpi_protocol_packets_total{protocol=\"udp\"} 1\n");
            assertThat(body).contains("dpi_protocol_packets_total{protocol=\"other\"} 1\n");
            assertThat(body).contains("# TYPE dpi_active_flows gauge\ndpi_active_flows 2\n");
            assertThat(body).contains("dpi_app_flows{app=\"YouTube\"} 1\n");
            assertThat(body).contains("dpi_app_flows{app=\"DNS\"} 1\n");

            // Ensure high-cardinality SNI/domains and uncollected live metrics are absent
            assertThat(body).doesNotContain("secret-high-cardinality.youtube.com");
            assertThat(body).doesNotContain("dns.google");
            assertThat(body).doesNotContain("queue_depth");
            assertThat(body).doesNotContain("worker_utilization");

            // Verify JVM & GC metrics exist and have non-negative numeric values
            assertNonNegativeMetric(body, "jvm_memory_heap_used_bytes");
            assertNonNegativeMetric(body, "jvm_memory_heap_committed_bytes");
            assertNonNegativeMetric(body, "jvm_memory_heap_max_bytes");
            assertNonNegativeMetric(body, "jvm_gc_collections_total\\{generation=\"young\"\\}");
            assertNonNegativeMetric(body, "jvm_gc_collections_total\\{generation=\"old\"\\}");
            assertNonNegativeMetric(body, "jvm_gc_collection_seconds_total\\{generation=\"young\"\\}");
            assertNonNegativeMetric(body, "jvm_gc_collection_seconds_total\\{generation=\"old\"\\}");
            assertNonNegativeMetric(body, "process_uptime_seconds");
        } finally {
            customServer.stop();
        }
    }

    @Test
    void testHealthAndMetricsCorsAndUnsupportedMethods() throws Exception {
        for (String path : new String[]{"/health", "/metrics"}) {
            HttpRequest optionsReq = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + path))
                    .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
                    .build();
            HttpResponse<Void> optionsRes = client.send(optionsReq, HttpResponse.BodyHandlers.discarding());
            assertThat(optionsRes.statusCode()).isEqualTo(204);
            assertThat(optionsRes.headers().firstValue("Access-Control-Allow-Origin")).hasValue("*");
            assertThat(optionsRes.headers().firstValue("Access-Control-Allow-Methods")).hasValue("GET, OPTIONS");

            HttpRequest postReq = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + path))
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build();
            HttpResponse<Void> postRes = client.send(postReq, HttpResponse.BodyHandlers.discarding());
            assertThat(postRes.statusCode()).isEqualTo(405);
        }
    }

    @Test
    void testHealthAndMetricsIgnoreDecimalCommaLocale() throws Exception {
        Locale previous = Locale.getDefault();
        try {
            Locale.setDefault(Locale.GERMANY);

            HttpResponse<String> healthRes = client.send(
                    HttpRequest.newBuilder().uri(URI.create(baseUrl + "/health")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertThat(healthRes.statusCode()).isEqualTo(200);
            assertThat(healthRes.body()).containsPattern("\"uptimeSeconds\": \\d+\\.\\d{3}");

            HttpResponse<String> metricsRes = client.send(
                    HttpRequest.newBuilder().uri(URI.create(baseUrl + "/metrics")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertThat(metricsRes.statusCode()).isEqualTo(200);
            assertThat(metricsRes.body()).containsPattern("process_uptime_seconds \\d+\\.\\d{3}");
            assertThat(metricsRes.body()).containsPattern(
                    "jvm_gc_collection_seconds_total\\{generation=\"young\"\\} \\d+\\.\\d{3}");
            assertThat(metricsRes.body()).doesNotContainPattern("\\d+,\\d+");
        } finally {
            Locale.setDefault(previous);
        }
    }

    @Test
    void testPrometheusLabelValueEscaping() {
        assertThat(MetricsApiHandler.escapeLabelValue("plain-label")).isEqualTo("plain-label");
        assertThat(MetricsApiHandler.escapeLabelValue("a\\b\"c\nd"))
                .isEqualTo("a\\\\b\\\"c\\nd");
        assertThat(MetricsApiHandler.escapeLabelValue(null)).isEmpty();
    }

    private static void assertNonNegativeMetric(String body, String metricPattern) {
        Matcher matcher = Pattern.compile("^" + metricPattern + "\\s+([0-9]+(?:\\.[0-9]+)?)$",
                Pattern.MULTILINE).matcher(body);
        assertThat(matcher.find())
                .as("Expected non-negative metric matching %s", metricPattern)
                .isTrue();
        double value = Double.parseDouble(matcher.group(1));
        assertThat(value).isGreaterThanOrEqualTo(0.0);
    }
}
