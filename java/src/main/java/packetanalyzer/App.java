package packetanalyzer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import packetanalyzer.api.ApiServer;
import packetanalyzer.concurrent.ConcurrentDpiEngine;
import packetanalyzer.concurrent.EngineConfig;
import packetanalyzer.concurrent.EngineResult;
import packetanalyzer.concurrent.WorkerResult;
import packetanalyzer.dpi.DpiEngine;
import packetanalyzer.model.AppType;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.stats.DpiStatsService;

import java.io.File;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * Command-line entry point for the Java Packet Analyzer &amp; DPI System.
 *
 * <p>Usage examples:</p>
 * <pre>
 *   # Batch CLI Analysis (Sequential default or Concurrent):
 *   java -jar packet-analyzer.jar capture.pcap
 *   java -jar packet-analyzer.jar capture.pcap 100
 *   java -jar packet-analyzer.jar capture.pcap filtered.pcap --block-app YouTube
 *   java -jar packet-analyzer.jar capture.pcap filtered.pcap --engine concurrent --workers 4
 *
 *   # Process PCAP and Launch REST API &amp; Web Dashboard:
 *   java -jar packet-analyzer.jar capture.pcap --server
 *   java -jar packet-analyzer.jar capture.pcap --server 8080
 *   java -jar packet-analyzer.jar capture.pcap filtered.pcap --engine concurrent --workers 4 --server --port 8080 --block-domain *.tiktok.com
 * </pre>
 */
public class App {

    private static final Logger logger = LoggerFactory.getLogger(App.class);

    public enum EngineMode {
        SEQUENTIAL,
        CONCURRENT
    }

    public record CliOptions(
        boolean helpRequested,
        String inputFile,
        String outputFile,
        int packetLimit,
        boolean verbose,
        boolean startServer,
        int serverPort,
        EngineMode engineMode,
        boolean engineExplicit,
        int workerCount,
        boolean workersExplicit,
        int queueCapacity,
        boolean queueCapacityExplicit,
        String rulesFile,
        RuleManager ruleManager
    ) {}

    public static void main(String[] args) {
        int exitCode = run(args, true);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    /**
     * Parses CLI arguments and executes the requested mode.
     *
     * @param args          CLI arguments
     * @param blockOnServer If true, blocks the calling thread while the HTTP server is active
     * @return Process exit code (0 on success, non-zero on validation or execution failure)
     */
    public static int run(String[] args, boolean blockOnServer) {
        if (args == null || args.length < 1) {
            printUsage();
            return 1;
        }

        for (String arg : args) {
            if ("--help".equals(arg) || "-h".equals(arg)) {
                printUsage();
                return 0;
            }
        }

        for (String arg : args) {
            if ("--benchmark".equals(arg)) {
                packetanalyzer.benchmark.BenchmarkRunner.main(args);
                return 0;
            }
        }

        CliOptions options;
        try {
            options = parseArgs(args);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            System.err.println("Run with --help for usage information.");
            return 1;
        }

        if (options.helpRequested()) {
            printUsage();
            return 0;
        }

        if (options.rulesFile() != null) {
            boolean loaded = options.ruleManager().loadRules(new File(options.rulesFile()));
            if (!loaded) {
                System.err.println("Error: Failed to load rules file: " + options.rulesFile());
                return 1;
            }
        }

        File input = new File(options.inputFile());
        if (!input.exists() || !input.isFile()) {
            System.err.println("Error: Input PCAP file does not exist: " + options.inputFile());
            return 1;
        }

        printBanner();
        logger.info(
            "Starting Packet Analyzer: engine={}, input={}, output={}, packetLimit={}, server={}",
            options.engineMode(),
            options.inputFile(),
            options.outputFile() != null ? options.outputFile() : "none",
            options.packetLimit(),
            options.startServer() ? options.serverPort() : "disabled"
        );
        System.out.println("Input PCAP:  " + options.inputFile());
        if (options.outputFile() != null) {
            System.out.println("Output PCAP: " + options.outputFile());
        }
        if (options.engineMode() == EngineMode.CONCURRENT) {
            System.out.println(String.format(
                "Engine:      Concurrent (workers=%d, queueCapacity=%d)",
                options.workerCount(), options.queueCapacity()
            ));
        } else {
            System.out.println("Engine:      Sequential");
        }
        if (options.packetLimit() > 0) {
            System.out.println("Limit:       " + options.packetLimit() + " packets");
        }
        System.out.println();

        try {
            long startTime = System.currentTimeMillis();
            DpiStatsService statsService;

            if (options.engineMode() == EngineMode.CONCURRENT) {
                EngineConfig config = EngineConfig.defaultConfig()
                    .withWorkerCount(options.workerCount())
                    .withQueueCapacity(options.queueCapacity())
                    .withPacketLimit(options.packetLimit())
                    .withVerbose(options.verbose())
                    .withOutputPath(options.outputFile());

                Consumer<WorkerResult> verboseConsumer = options.verbose()
                    ? result -> {
                        if (result.isDropped()) {
                            var parsed = result.job().parsedPacket();
                            logger.info(
                                "[BLOCKED] worker={} seq={} {} -> {} Reason: {}",
                                Thread.currentThread().getName(),
                                result.sequenceNumber() + 1,
                                parsed.getSrcIp(),
                                parsed.getDestIp(),
                                result.blockReason()
                            );
                        }
                    }
                    : null;

                try (ConcurrentDpiEngine engine = new ConcurrentDpiEngine(config, options.ruleManager())) {
                    EngineResult result = engine.processFile(options.inputFile(), options.outputFile(), verboseConsumer);
                    if (!result.isFullyReconciled()) {
                        System.err.println("Error: Concurrent DPI processing failed packet reconciliation.");
                        return 1;
                    }
                    statsService = engine.createStatsService();
                }
            } else {
                DpiEngine engine = new DpiEngine(options.ruleManager());
                engine.setPacketLimit(options.packetLimit());
                engine.setVerbose(options.verbose());

                boolean success = engine.processFile(options.inputFile(), options.outputFile());
                if (!success) {
                    System.err.println("DPI processing encountered an error.");
                    return 1;
                }
                statsService = engine.getStatsService();
            }

            long elapsed = System.currentTimeMillis() - startTime;
            logger.info("Packet Analyzer finished processing in {} ms (engine={})", elapsed, options.engineMode());
            System.out.println(statsService.generateSummaryReport());
            System.out.println(statsService.generateClassificationReport());
            System.out.println(String.format("Processing completed in %d ms.", elapsed));

            if (options.startServer()) {
                ApiServer apiServer = new ApiServer(statsService, options.serverPort());
                apiServer.start();

                System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
                System.out.println("║   🚀 DPI REST API & Web Dashboard Active                     ║");
                System.out.println("╠══════════════════════════════════════════════════════════════╣");
                System.out.println(String.format("║   Dashboard URL:  %-42s ║", apiServer.getBaseUrl() + "/"));
                System.out.println("║   API Endpoints:                                             ║");
                System.out.println(String.format("║     • GET %-49s ║", apiServer.getBaseUrl() + "/api/stats"));
                System.out.println(String.format("║     • GET %-49s ║", apiServer.getBaseUrl() + "/api/flows"));
                System.out.println("║                                                              ║");
                System.out.println("║   Press Ctrl+C to terminate server.                          ║");
                System.out.println("╚══════════════════════════════════════════════════════════════╝");

                if (blockOnServer) {
                    Runtime.getRuntime().addShutdownHook(new Thread(apiServer::stop));
                    Thread.currentThread().join();
                } else {
                    apiServer.stop();
                }
            }

            return 0;
        } catch (InterruptedException e) {
            logger.warn("Execution interrupted; shutting down", e);
            System.out.println("\nServer shutdown requested. Exiting.");
            Thread.currentThread().interrupt();
            return 0;
        } catch (Exception e) {
            logger.error("Fatal error processing PCAP '{}' in {} mode: {}", options.inputFile(), options.engineMode(), e.getMessage(), e);
            System.err.println("Fatal error processing PCAP: " + e.getMessage());
            return 1;
        }
    }

    /**
     * Parses and validates CLI arguments without mutating global process state.
     */
    public static CliOptions parseArgs(String[] args) {
        if (args == null || args.length == 0) {
            throw new IllegalArgumentException("No arguments provided.");
        }

        for (String arg : args) {
            if ("--help".equals(arg) || "-h".equals(arg)) {
                return new CliOptions(
                    true, null, null, -1, false, false, 8080,
                    EngineMode.SEQUENTIAL, false, EngineConfig.DEFAULT_WORKER_COUNT, false,
                    EngineConfig.DEFAULT_QUEUE_CAPACITY, false, null, new RuleManager()
                );
            }
        }

        if (args[0].startsWith("-")) {
            throw new IllegalArgumentException("Missing <input.pcap> argument before option: " + args[0]);
        }

        String inputFile = args[0];
        String outputFile = null;
        int packetLimit = -1;
        boolean verbose = false;

        boolean startServer = false;
        int serverPort = 8080;

        EngineMode engineMode = EngineMode.SEQUENTIAL;
        boolean engineExplicit = false;
        int workerCount = EngineConfig.DEFAULT_WORKER_COUNT;
        boolean workersExplicit = false;
        int queueCapacity = EngineConfig.DEFAULT_QUEUE_CAPACITY;
        boolean queueCapacityExplicit = false;

        RuleManager ruleManager = new RuleManager();
        String rulesFile = null;

        int argIndex = 1;

        // Check if argument 1 is an integer packet limit or an output file
        if (args.length >= 2 && !args[1].startsWith("-")) {
            try {
                int parsedLimit = Integer.parseInt(args[1]);
                if (parsedLimit <= 0) {
                    throw new IllegalArgumentException("Packet limit must be positive, got: " + parsedLimit);
                }
                packetLimit = parsedLimit;
                argIndex = 2;
            } catch (NumberFormatException e) {
                outputFile = args[1];
                argIndex = 2;
            }
        }

        while (argIndex < args.length) {
            String arg = args[argIndex];

            switch (arg) {
                case "--engine" -> {
                    String val = requireValue(args, argIndex, "--engine");
                    argIndex++;
                    String normalized = val.trim().toLowerCase(Locale.ROOT);
                    switch (normalized) {
                        case "sequential" -> engineMode = EngineMode.SEQUENTIAL;
                        case "concurrent" -> engineMode = EngineMode.CONCURRENT;
                        default -> throw new IllegalArgumentException(
                            "Invalid --engine value '" + val + "'. Expected 'sequential' or 'concurrent'."
                        );
                    }
                    engineExplicit = true;
                }
                case "--workers" -> {
                    String val = requireValue(args, argIndex, "--workers");
                    argIndex++;
                    workerCount = parsePositiveInt(val, "--workers");
                    workersExplicit = true;
                }
                case "--queue-capacity" -> {
                    String val = requireValue(args, argIndex, "--queue-capacity");
                    argIndex++;
                    queueCapacity = parsePositiveInt(val, "--queue-capacity");
                    queueCapacityExplicit = true;
                }
                case "--server", "--dashboard", "--serve" -> {
                    startServer = true;
                    if (argIndex + 1 < args.length && !args[argIndex + 1].startsWith("-")) {
                        String candidate = args[argIndex + 1];
                        if (looksNumeric(candidate)) {
                            serverPort = parsePort(candidate, arg);
                            argIndex++;
                        } else {
                            throw new IllegalArgumentException("Invalid port number for " + arg + ": " + candidate);
                        }
                    }
                }
                case "--port", "-p" -> {
                    String val = requireValue(args, argIndex, arg);
                    argIndex++;
                    serverPort = parsePort(val, arg);
                    startServer = true;
                }
                case "--block-ip" -> {
                    String ip = requireValue(args, argIndex, "--block-ip");
                    argIndex++;
                    if (ip.trim().isEmpty()) {
                        throw new IllegalArgumentException("--block-ip requires a non-empty IP address");
                    }
                    ruleManager.blockIp(ip);
                }
                case "--block-app" -> {
                    String appName = requireValue(args, argIndex, "--block-app");
                    argIndex++;
                    AppType app = AppType.fromString(appName);
                    if (app == AppType.UNKNOWN) {
                        throw new IllegalArgumentException("Unrecognized application name for --block-app: " + appName);
                    }
                    ruleManager.blockApp(app);
                }
                case "--block-domain" -> {
                    String domain = requireValue(args, argIndex, "--block-domain");
                    argIndex++;
                    if (domain.trim().isEmpty()) {
                        throw new IllegalArgumentException("--block-domain requires a non-empty domain");
                    }
                    ruleManager.blockDomain(domain);
                }
                case "--block-port" -> {
                    String val = requireValue(args, argIndex, "--block-port");
                    argIndex++;
                    ruleManager.blockPort(parsePort(val, "--block-port"));
                }
                case "--rules" -> {
                    rulesFile = requireValue(args, argIndex, "--rules");
                    argIndex++;
                }
                case "--limit" -> {
                    String val = requireValue(args, argIndex, "--limit");
                    argIndex++;
                    packetLimit = parsePositiveInt(val, "--limit");
                }
                case "--verbose", "-v" -> verbose = true;
                default -> throw new IllegalArgumentException("Unknown option or unexpected argument: " + arg);
            }
            argIndex++;
        }

        if (engineMode != EngineMode.CONCURRENT && (workersExplicit || queueCapacityExplicit)) {
            throw new IllegalArgumentException(
                "--workers and --queue-capacity require '--engine concurrent'."
            );
        }

        return new CliOptions(
            false,
            inputFile,
            outputFile,
            packetLimit,
            verbose,
            startServer,
            serverPort,
            engineMode,
            engineExplicit,
            workerCount,
            workersExplicit,
            queueCapacity,
            queueCapacityExplicit,
            rulesFile,
            ruleManager
        );
    }

    private static String requireValue(String[] args, int index, String flag) {
        if (index + 1 >= args.length || args[index + 1].startsWith("-")) {
            throw new IllegalArgumentException("Missing value for option: " + flag);
        }
        return args[index + 1];
    }

    private static int parsePositiveInt(String val, String flag) {
        try {
            int parsed = Integer.parseInt(val);
            if (parsed <= 0) {
                throw new IllegalArgumentException(flag + " must be a positive integer, got: " + val);
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + flag + ": " + val, e);
        }
    }

    private static int parsePort(String val, String flag) {
        try {
            int port = Integer.parseInt(val);
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException(flag + " port must be between 1 and 65535, got: " + val);
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid port number for " + flag + ": " + val, e);
        }
    }

    private static boolean looksNumeric(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!Character.isDigit(c) && !(i == 0 && (c == '-' || c == '+'))) {
                return false;
            }
        }
        return true;
    }

    private static void printBanner() {
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║            JAVA PACKET ANALYZER & DPI ENGINE v1.0            ║");
        System.out.println("║            Deep Packet Inspection & Flow Classifier          ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
    }

    private static void printUsage() {
        System.out.println("""
            Java Packet Analyzer & DPI Engine
            ==================================
            Usage:
              java -jar packet-analyzer.jar <input.pcap> [output.pcap or packet_limit] [options]

            Arguments:
              input.pcap              Source capture file to inspect
              output.pcap             (Optional) Destination file for forwarded packets
              packet_limit            (Optional) Maximum number of packets to process

            Options:
              --engine <mode>         Execution engine: sequential (default) or concurrent
              --workers <n>           Worker thread count for concurrent mode (positive integer)
              --queue-capacity <n>    Bounded queue capacity per worker (positive integer)
              --server [port]         Start REST API and Dashboard server (default port: 8080)
              --port <port>, -p       Port number for REST API and Dashboard server
              --block-ip <ip>         Block packets originating from specified IP
              --block-app <app>       Block application (YouTube, Facebook, Netflix, etc.)
              --block-domain <domain> Block domain name (supports wildcards, e.g. *.tiktok.com)
              --block-port <port>     Block destination TCP/UDP port
              --rules <file>          Load blocking rules from file
              --limit <n>             Limit processing to n packets
              --verbose, -v           Print real-time packet-by-packet logs
              --benchmark             Run reproducible DPI benchmark suite (Sequential vs Concurrent)
                                        Options: --packets, --warmup, --iterations, --workers,
                                                 --mode <IN_MEMORY|FILE_IO>, --rules-scenario, --json-out
              --help, -h              Display this help message

            Supported Application Categories:
              Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
              Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub, Cloudflare
            """);
    }
}
