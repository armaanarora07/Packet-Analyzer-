package packetanalyzer.benchmark;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Command-line entry point and runner for the DPI benchmarking suite.
 */
public class BenchmarkRunner {

    public static void main(String[] args) {
        BenchmarkConfig config = parseArgs(args);
        try {
            BenchmarkSuite suite = new BenchmarkSuite();
            BenchmarkReport report = suite.run(config);

            System.out.println();
            System.out.println(report.toAsciiTable());

            if (config.jsonOutputFile() != null) {
                System.out.printf("Exported JSON report to: %s\n", new File(config.jsonOutputFile()).getAbsolutePath());
            }

            if (!report.isAccountingConsistent()) {
                System.err.println("WARNING: Packet accounting discrepancy detected across engine configurations!");
                System.exit(2);
            }
        } catch (Exception e) {
            System.err.println("Benchmark failed with error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }

    public static BenchmarkConfig parseArgs(String[] args) {
        BenchmarkConfig config = BenchmarkConfig.defaultConfig();

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--benchmark")) {
                continue;
            }

            if (arg.equals("--packets") || arg.equals("-n")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    config = config.withPacketCount(Integer.parseInt(args[++i]));
                }
            } else if (arg.equals("--warmup") || arg.equals("-w")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    config = config.withWarmupIterations(Integer.parseInt(args[++i]));
                }
            } else if (arg.equals("--iterations") || arg.equals("-i")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    config = config.withMeasurementIterations(Integer.parseInt(args[++i]));
                }
            } else if (arg.equals("--workers")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    String[] parts = args[++i].split(",");
                    List<Integer> list = new ArrayList<>();
                    for (String p : parts) {
                        list.add(Integer.parseInt(p.trim()));
                    }
                    config = config.withWorkerCounts(list);
                }
            } else if (arg.equals("--mode") || arg.equals("-m")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    String val = args[++i].toUpperCase();
                    BenchmarkConfig.BenchmarkMode mode = val.contains("FILE")
                        ? BenchmarkConfig.BenchmarkMode.FILE_IO
                        : BenchmarkConfig.BenchmarkMode.IN_MEMORY;
                    config = config.withMode(mode);
                }
            } else if (arg.equals("--rules-scenario")) {
                config = config.withRuleScenario(BenchmarkConfig.RuleScenario.RULE_EVALUATION);
            } else if (arg.equals("--baseline-scenario")) {
                config = config.withRuleScenario(BenchmarkConfig.RuleScenario.BASELINE);
            } else if (arg.equals("--scenario")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    String val = args[++i].toUpperCase();
                    BenchmarkConfig.RuleScenario scenario = val.contains("RULE")
                        ? BenchmarkConfig.RuleScenario.RULE_EVALUATION
                        : BenchmarkConfig.RuleScenario.BASELINE;
                    config = config.withRuleScenario(scenario);
                } else {
                    config = config.withRuleScenario(BenchmarkConfig.RuleScenario.RULE_EVALUATION);
                }
            } else if (arg.equals("--seed")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    config = config.withSeed(Long.parseLong(args[++i]));
                }
            } else if (arg.equals("--input") || arg.equals("-f")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    config = config.withInputFile(args[++i]);
                }
            } else if (arg.equals("--json-out") || arg.equals("-o")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    config = config.withJsonOutputFile(args[++i]);
                }
            } else if (arg.equals("--track-latency") || arg.equals("--latency")) {
                config = config.withTrackLatency(true);
            } else if (arg.equals("--no-latency")) {
                config = config.withTrackLatency(false);
            } else if (arg.equals("--track-memory") || arg.equals("--memory")) {
                config = config.withTrackMemory(true);
            } else if (arg.equals("--no-memory")) {
                config = config.withTrackMemory(false);
            } else if (arg.equals("--memory-sample-ms")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    config = config.withMemorySampleIntervalMs(Integer.parseInt(args[++i]));
                }
            } else if (arg.equals("--pcap-output")) {
                config = config.withPcapOutputEnabled(true);
            } else if (arg.equals("--no-pcap-output")) {
                config = config.withPcapOutputEnabled(false);
            } else if (arg.equals("--flows")) {
                if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    config = config.withFlowPoolSize(Integer.parseInt(args[++i]));
                }
            } else if (arg.equals("--track-diagnostics") || arg.equals("--diagnostics")) {
                config = config.withTrackDiagnostics(true);
            } else if (arg.equals("--no-diagnostics")) {
                config = config.withTrackDiagnostics(false);
            }
        }

        return config;
    }
}
