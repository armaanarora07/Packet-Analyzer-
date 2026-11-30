package packetanalyzer.benchmark;

import org.junit.jupiter.api.Test;
import packetanalyzer.model.AppType;
import packetanalyzer.rules.RuleManager;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class BenchmarkRunnerTest {

    @Test
    void testDefaultInvocationSelectsBaseline() {
        BenchmarkConfig config = BenchmarkRunner.parseArgs(new String[]{"--benchmark"});
        assertThat(config.ruleScenario()).isEqualTo(BenchmarkConfig.RuleScenario.BASELINE);
        assertThat(config.jsonOutputFile()).isNull();
    }

    @Test
    void testRulesScenarioFlagSelectsRuleEvaluationAndPreservesSubsequentArgs() {
        String[] args = new String[]{
            "--benchmark",
            "--packets", "100000",
            "--warmup", "3",
            "--iterations", "7",
            "--workers", "1,2,4,8",
            "--rules-scenario",
            "--json-out", "benchmark_rules_100k.json"
        };

        BenchmarkConfig config = BenchmarkRunner.parseArgs(args);

        assertThat(config.ruleScenario()).isEqualTo(BenchmarkConfig.RuleScenario.RULE_EVALUATION);
        assertThat(config.jsonOutputFile()).isEqualTo("benchmark_rules_100k.json");
        assertThat(config.packetCount()).isEqualTo(100_000);
        assertThat(config.warmupIterations()).isEqualTo(3);
        assertThat(config.measurementIterations()).isEqualTo(7);
        assertThat(config.workerCounts()).containsExactly(1, 2, 4, 8);
    }

    @Test
    void testScenarioArgumentExplicitValues() {
        BenchmarkConfig configRules = BenchmarkRunner.parseArgs(new String[]{
            "--scenario", "RULE_EVALUATION",
            "--json-out", "out.json"
        });
        assertThat(configRules.ruleScenario()).isEqualTo(BenchmarkConfig.RuleScenario.RULE_EVALUATION);
        assertThat(configRules.jsonOutputFile()).isEqualTo("out.json");

        BenchmarkConfig configBaseline = BenchmarkRunner.parseArgs(new String[]{
            "--scenario", "BASELINE",
            "--json-out", "out2.json"
        });
        assertThat(configBaseline.ruleScenario()).isEqualTo(BenchmarkConfig.RuleScenario.BASELINE);
        assertThat(configBaseline.jsonOutputFile()).isEqualTo("out2.json");

        BenchmarkConfig configBareRules = BenchmarkRunner.parseArgs(new String[]{
            "--rules-scenario"
        });
        assertThat(configBareRules.ruleScenario()).isEqualTo(BenchmarkConfig.RuleScenario.RULE_EVALUATION);

        BenchmarkConfig configBareBaseline = BenchmarkRunner.parseArgs(new String[]{
            "--baseline-scenario"
        });
        assertThat(configBareBaseline.ruleScenario()).isEqualTo(BenchmarkConfig.RuleScenario.BASELINE);
    }

    @Test
    void testRuleEvaluationInstallsIntendedFilteringRules() {
        RuleManager baselineRm = BenchmarkSuite.createRuleManager(BenchmarkConfig.RuleScenario.BASELINE);
        assertThat(baselineRm.isAppBlocked(AppType.YOUTUBE)).isFalse();
        assertThat(baselineRm.isDomainBlocked("www.facebook.com")).isFalse();
        assertThat(baselineRm.isDomainBlocked("v.tiktok.com")).isFalse();
        assertThat(baselineRm.isPortBlocked(8080)).isFalse();
        assertThat(baselineRm.isIpBlocked("10.1.1.15")).isFalse();

        RuleManager rulesRm = BenchmarkSuite.createRuleManager(BenchmarkConfig.RuleScenario.RULE_EVALUATION);
        assertThat(rulesRm.isAppBlocked(AppType.YOUTUBE)).isTrue();
        assertThat(rulesRm.isDomainBlocked("www.facebook.com")).isTrue();
        assertThat(rulesRm.isDomainBlocked("v.tiktok.com")).isTrue();
        assertThat(rulesRm.isPortBlocked(8080)).isTrue();
        assertThat(rulesRm.isIpBlocked("10.1.1.15")).isTrue();

        // Control checks - non-blocked entities should remain unblocked
        assertThat(rulesRm.isAppBlocked(AppType.NETFLIX)).isFalse();
        assertThat(rulesRm.isDomainBlocked("google.com")).isFalse();
        assertThat(rulesRm.isPortBlocked(80)).isFalse();
        assertThat(rulesRm.isIpBlocked("192.168.1.1")).isFalse();
    }

    @Test
    void testBenchmarkReportIdentifiesCorrectScenario() {
        BenchmarkConfig baselineConfig = BenchmarkConfig.defaultConfig()
            .withRuleScenario(BenchmarkConfig.RuleScenario.BASELINE);
        BenchmarkReport baselineReport = new BenchmarkReport(baselineConfig, List.of());

        assertThat(baselineReport.toAsciiTable()).contains("Scenario / Rules  : BASELINE");
        assertThat(baselineReport.toJson()).contains("\"ruleScenario\": \"BASELINE\"");

        BenchmarkConfig rulesConfig = BenchmarkConfig.defaultConfig()
            .withRuleScenario(BenchmarkConfig.RuleScenario.RULE_EVALUATION);
        BenchmarkReport rulesReport = new BenchmarkReport(rulesConfig, List.of());

        assertThat(rulesReport.toAsciiTable()).contains("Scenario / Rules  : RULE_EVALUATION");
        assertThat(rulesReport.toJson()).contains("\"ruleScenario\": \"RULE_EVALUATION\"");
    }

    @Test
    void testTrackLatencyCliArgument() {
        BenchmarkConfig defaultCfg = BenchmarkRunner.parseArgs(new String[]{"--benchmark"});
        assertThat(defaultCfg.trackLatency()).isFalse();

        BenchmarkConfig enabledCfg = BenchmarkRunner.parseArgs(new String[]{"--benchmark", "--track-latency"});
        assertThat(enabledCfg.trackLatency()).isTrue();

        BenchmarkConfig enabledAlias = BenchmarkRunner.parseArgs(new String[]{"--benchmark", "--latency"});
        assertThat(enabledAlias.trackLatency()).isTrue();

        BenchmarkConfig disabledCfg = BenchmarkRunner.parseArgs(new String[]{"--benchmark", "--track-latency", "--no-latency"});
        assertThat(disabledCfg.trackLatency()).isFalse();
    }
}
