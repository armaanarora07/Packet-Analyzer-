package packetanalyzer.api;

import com.sun.net.httpserver.HttpServer;
import packetanalyzer.stats.DpiStatsService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Embedded HTTP Server built on JDK's built-in {@link HttpServer}.
 * Exposes REST API endpoints (/api/stats, /api/flows) and serves the static Web Dashboard.
 *
 * <p>Zero external web frameworks required.</p>
 */
public class ApiServer {

    private static final Logger logger = LoggerFactory.getLogger(ApiServer.class);

    private final DpiStatsService statsService;
    private final int requestedPort;
    private HttpServer server;
    private ExecutorService executor;
    private int actualPort;
    private boolean running = false;

    public ApiServer(DpiStatsService statsService, int port) {
        this.statsService = statsService;
        this.requestedPort = port;
    }

    public ApiServer(DpiStatsService statsService) {
        this(statsService, 8080);
    }

    /**
     * Initializes and starts the HTTP server.
     */
    public synchronized void start() throws IOException {
        if (running) {
            return;
        }

        server = HttpServer.create(new InetSocketAddress(requestedPort), 0);
        actualPort = server.getAddress().getPort();

        // Register API Routes
        server.createContext("/api/stats", new StatsApiHandler(statsService));
        server.createContext("/api/flows", new FlowsApiHandler(statsService));

        // Register Static Dashboard Handler
        server.createContext("/", new DashboardHandler());

        // Managed thread pool for handling requests
        executor = Executors.newFixedThreadPool(6);
        server.setExecutor(executor);
        server.start();
        running = true;

        logger.info("DPI REST API Server started at http://localhost:{}/", actualPort);
    }

    /**
     * Stops the HTTP server and shuts down its request executor cleanly.
     */
    public synchronized void stop() {
        if (!running && server == null && executor == null) {
            return;
        }
        try {
            if (server != null) {
                server.stop(0);
                server = null;
            }
        } finally {
            if (executor != null) {
                executor.shutdown();
                try {
                    if (!executor.awaitTermination(2, TimeUnit.SECONDS)) {
                        executor.shutdownNow();
                    }
                } catch (InterruptedException e) {
                    executor.shutdownNow();
                    Thread.currentThread().interrupt();
                } finally {
                    executor = null;
                }
            }
            running = false;
        }
        logger.info("DPI REST API Server stopped");
    }

    ExecutorService getExecutor() {
        return executor;
    }

    public int getPort() {
        return actualPort;
    }

    public String getBaseUrl() {
        return "http://localhost:" + actualPort;
    }

    public boolean isRunning() {
        return running;
    }
}
