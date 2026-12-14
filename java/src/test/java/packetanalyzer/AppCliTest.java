package packetanalyzer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import packetanalyzer.model.AppType;
import packetanalyzer.pcap.DefaultPcapReader;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AppCliTest {

    private File findSamplePcap() {
        File[] candidates = new File[] {
            new File("../test_dpi.pcap"),
            new File("test_dpi.pcap"),
            new File("../Packet_analyzer-main/test_dpi.pcap")
        };
        for (File candidate : candidates) {
            if (candidate.exists()) {
                return candidate;
            }
        }
        throw new IllegalStateException("Sample PCAP test_dpi.pcap not found in workspace");
    }

    @Test
    void testHelpAsFirstArgumentReturnsZeroAndPrintsUsage() {
        PrintStream origOut = System.out;
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(outBuf));
            assertThat(App.run(new String[]{"--help"}, false)).isEqualTo(0);
            assertThat(outBuf.toString()).contains("Java Packet Analyzer & DPI Engine");
            assertThat(outBuf.toString()).contains("--engine <mode>");

            outBuf.reset();
            assertThat(App.run(new String[]{"-h"}, false)).isEqualTo(0);
            assertThat(outBuf.toString()).contains("Usage:");

            outBuf.reset();
            assertThat(App.run(new String[]{"--benchmark", "--help"}, false)).isEqualTo(0);
            assertThat(outBuf.toString()).contains("Java Packet Analyzer & DPI Engine");
        } finally {
            System.setOut(origOut);
        }
    }

    @Test
    void testInvalidCliArgumentsReturnNonZeroAndThrowInParseArgs() {
        assertThat(App.run(new String[]{}, false)).isEqualTo(1);
        assertThat(App.run(new String[]{"--engine", "concurrent"}, false)).isEqualTo(1);
        assertThat(App.run(new String[]{"nonexistent.pcap"}, false)).isEqualTo(1);

        File sample = findSamplePcap();
        String path = sample.getAbsolutePath();

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--engine", "turbo"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Invalid --engine");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--engine", "concurrent", "--workers", "0"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("positive integer");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--engine", "concurrent", "--workers", "-2"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Missing value");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--engine", "concurrent", "--workers", "abc"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Invalid integer");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--engine", "concurrent", "--queue-capacity", "0"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("positive integer");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--block-port", "70000"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("between 1 and 65535");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--block-app", "NotARealApp"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Unrecognized application");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--unknown-flag"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Unknown option");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--workers", "4"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("--engine concurrent");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--queue-capacity", "64"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("--engine concurrent");

        assertThatThrownBy(() -> App.parseArgs(new String[]{path, "--engine", "sequential", "--workers", "4"}))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("--engine concurrent");

        assertThat(App.run(new String[]{path, "--workers", "4"}, false)).isEqualTo(1);
        assertThat(App.run(new String[]{path, "--queue-capacity", "64"}, false)).isEqualTo(1);
        assertThat(App.run(new String[]{path, "--workers", "0"}, false)).isEqualTo(1);
    }

    @Test
    void testParseConcurrentFlagsAndDefaults() {
        File sample = findSamplePcap();

        App.CliOptions seqDefaults = App.parseArgs(new String[]{sample.getAbsolutePath()});
        assertThat(seqDefaults.engineMode()).isEqualTo(App.EngineMode.SEQUENTIAL);

        App.CliOptions concOpts = App.parseArgs(new String[]{
            sample.getAbsolutePath(),
            "out.pcap",
            "--engine", "concurrent",
            "--workers", "4",
            "--queue-capacity", "256",
            "--block-app", "YouTube",
            "--limit", "50"
        });

        assertThat(concOpts.engineMode()).isEqualTo(App.EngineMode.CONCURRENT);
        assertThat(concOpts.workerCount()).isEqualTo(4);
        assertThat(concOpts.queueCapacity()).isEqualTo(256);
        assertThat(concOpts.outputFile()).isEqualTo("out.pcap");
        assertThat(concOpts.packetLimit()).isEqualTo(50);
        assertThat(concOpts.ruleManager().isAppBlocked(AppType.YOUTUBE)).isTrue();
    }

    @Test
    void testSequentialAndConcurrentCliProduceIdenticalFilteredPcap(@TempDir Path tempDir) throws Exception {
        File sample = findSamplePcap();
        File seqOut = tempDir.resolve("seq_filtered.pcap").toFile();
        File concOut = tempDir.resolve("conc_filtered.pcap").toFile();

        int seqExit = App.run(new String[]{
            sample.getAbsolutePath(),
            seqOut.getAbsolutePath(),
            "--engine", "sequential",
            "--block-app", "YouTube"
        }, false);

        int concExit = App.run(new String[]{
            sample.getAbsolutePath(),
            concOut.getAbsolutePath(),
            "--engine", "concurrent",
            "--workers", "4",
            "--queue-capacity", "128",
            "--block-app", "YouTube"
        }, false);

        assertThat(seqExit).isEqualTo(0);
        assertThat(concExit).isEqualTo(0);
        assertThat(seqOut).exists();
        assertThat(concOut).exists();

        byte[] seqBytes = Files.readAllBytes(seqOut.toPath());
        byte[] concBytes = Files.readAllBytes(concOut.toPath());
        assertThat(concBytes).isEqualTo(seqBytes);

        int count = 0;
        try (DefaultPcapReader reader = new DefaultPcapReader()) {
            reader.open(concOut);
            while (reader.readNextPacket() != null) {
                count++;
            }
        }
        assertThat(count).isGreaterThan(0).isLessThan(77);
    }

    @Test
    void testConcurrentVerboseAndCorruptPcapErrorHandling(@TempDir Path tempDir) throws Exception {
        File sample = findSamplePcap();
        File concOut = tempDir.resolve("conc_verbose.pcap").toFile();

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        PrintStream origOut = System.out;
        try {
            System.setOut(new PrintStream(outBuf));
            int concExit = App.run(new String[]{
                sample.getAbsolutePath(),
                concOut.getAbsolutePath(),
                "--engine", "concurrent",
                "--workers", "2",
                "--block-app", "YouTube",
                "--verbose"
            }, false);

            assertThat(concExit).isEqualTo(0);
            assertThat(concOut).exists();
            String stdout = outBuf.toString();
            assertThat(stdout).contains("DPI ENGINE STATISTICS");
            assertThat(stdout).contains("APPLICATION CLASSIFICATION REPORT");
        } finally {
            System.setOut(origOut);
        }

        // Corrupted PCAP file (invalid magic number) should fail cleanly with exit code 1
        File invalidPcap = tempDir.resolve("bad_magic.pcap").toFile();
        Files.write(invalidPcap.toPath(), new byte[]{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18});

        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        PrintStream origErr = System.err;
        try {
            System.setErr(new PrintStream(errBuf));
            int badExit = App.run(new String[]{
                invalidPcap.getAbsolutePath(),
                "--engine", "concurrent",
                "--workers", "2"
            }, false);
            assertThat(badExit).isEqualTo(1);
            assertThat(errBuf.toString()).contains("Fatal error processing PCAP");
        } finally {
            System.setErr(origErr);
        }
    }

    @Test
    void testNormalCliExecutionDoesNotStartApiServer() {
        File sample = findSamplePcap();
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        PrintStream origOut = System.out;
        try {
            System.setOut(new PrintStream(outBuf));
            int exitCode = App.run(new String[]{sample.getAbsolutePath()}, false);
            assertThat(exitCode).isEqualTo(0);
            String stdout = outBuf.toString();
            assertThat(stdout).contains("DPI ENGINE STATISTICS");
            assertThat(stdout).doesNotContain("DPI REST API & Web Dashboard Active");
        } finally {
            System.setOut(origOut);
        }
    }
}
