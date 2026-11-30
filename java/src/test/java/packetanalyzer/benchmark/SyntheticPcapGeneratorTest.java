package packetanalyzer.benchmark;

import packetanalyzer.dpi.DnsExtractor;
import packetanalyzer.dpi.HttpHostExtractor;
import packetanalyzer.dpi.SniExtractor;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;
import packetanalyzer.parser.PacketParser;
import packetanalyzer.pcap.DefaultPcapReader;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class SyntheticPcapGeneratorTest {

    @Test
    void testDeterminismWithSameSeed() {
        int count = 500;
        long seed = 12345L;

        List<RawPacket> run1 = SyntheticPcapGenerator.generatePackets(count, seed);
        List<RawPacket> run2 = SyntheticPcapGenerator.generatePackets(count, seed);

        assertThat(run1).hasSize(count);
        assertThat(run2).hasSize(count);

        for (int i = 0; i < count; i++) {
            assertThat(run1.get(i).getData()).isEqualTo(run2.get(i).getData());
            assertThat(run1.get(i).getTimestampSec()).isEqualTo(run2.get(i).getTimestampSec());
            assertThat(run1.get(i).getTimestampUsec()).isEqualTo(run2.get(i).getTimestampUsec());
        }
    }

    @Test
    void testDistinctFiveTuplesDiversity() {
        // Generating 3,000 packets should yield well over 1,000 distinct 5-tuples
        int count = 5_000;
        List<RawPacket> packets = SyntheticPcapGenerator.generatePackets(count, 42L);

        Set<FiveTuple> tuples = new HashSet<>();
        for (RawPacket pkt : packets) {
            Optional<ParsedPacket> parsed = PacketParser.parse(pkt);
            if (parsed.isPresent() && parsed.get().getFiveTuple().isPresent()) {
                tuples.add(parsed.get().getFiveTuple().get());
            }
        }

        assertThat(tuples.size()).isGreaterThanOrEqualTo(1_000);
    }

    @Test
    void testTlsClientHelloSniExtraction() {
        String testDomain = "www.youtube.com";
        byte[] payload = SyntheticPcapGenerator.buildTlsClientHelloPayload(testDomain);

        assertThat(SniExtractor.isTlsClientHello(payload, 0, payload.length)).isTrue();
        Optional<String> sni = SniExtractor.extract(payload, 0, payload.length);
        assertThat(sni).isPresent().contains(testDomain);
    }

    @Test
    void testHttpHostExtraction() {
        String testHost = "www.google.com";
        byte[] payload = SyntheticPcapGenerator.buildHttpRequestPayload(testHost);

        assertThat(HttpHostExtractor.isHttpRequest(payload, 0, payload.length)).isTrue();
        Optional<String> host = HttpHostExtractor.extract(payload, 0, payload.length);
        assertThat(host).isPresent().contains(testHost);
    }

    @Test
    void testDnsQueryExtraction() {
        String testDomain = "www.netflix.com";
        byte[] payload = SyntheticPcapGenerator.buildDnsQueryPayload(testDomain);

        assertThat(DnsExtractor.isDnsQuery(payload, 0, payload.length)).isTrue();
        Optional<String> qname = DnsExtractor.extractQuery(payload, 0, payload.length);
        assertThat(qname).isPresent().contains(testDomain);
    }

    @Test
    void testWriteAndReadFromDisk(@TempDir Path tempDir) throws IOException {
        int count = 200;
        File pcapFile = tempDir.resolve("test_synthetic.pcap").toFile();

        SyntheticPcapGenerator.writeToPcapFile(count, 999L, pcapFile);
        assertThat(pcapFile).exists().isNotEmpty();

        int readCount = 0;
        try (DefaultPcapReader reader = new DefaultPcapReader()) {
            reader.open(pcapFile);
            assertThat(reader.getGlobalHeader()).isNotNull();

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                readCount++;
                assertThat(raw.getData()).isNotEmpty();
            }
        }

        assertThat(readCount).isEqualTo(count);
    }
}
