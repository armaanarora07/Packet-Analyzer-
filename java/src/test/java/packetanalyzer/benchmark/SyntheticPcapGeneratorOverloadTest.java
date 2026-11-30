package packetanalyzer.benchmark;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;
import packetanalyzer.parser.PacketParser;

import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("SyntheticPcapGenerator Flow Pool Overload Tests")
class SyntheticPcapGeneratorOverloadTest {

    @Test
    @DisplayName("generatePackets with custom flowPoolSize constrains unique flows")
    void testCustomFlowPoolSize() {
        int packetCount = 2000;
        int targetPoolSize = 50;
        long seed = 12345L;

        List<RawPacket> packets = SyntheticPcapGenerator.generatePackets(packetCount, seed, targetPoolSize);
        assertEquals(packetCount, packets.size());

        Set<CanonicalFlowKey> uniqueFlows = new HashSet<>();
        for (RawPacket pkt : packets) {
            Optional<ParsedPacket> optParsed = PacketParser.parse(pkt);
            if (optParsed.isPresent() && optParsed.get().getFiveTuple().isPresent()) {
                uniqueFlows.add(optParsed.get().getFiveTuple().get().toCanonical());
            }
        }

        assertTrue(uniqueFlows.size() <= targetPoolSize,
            "Unique canonical flows (" + uniqueFlows.size() + ") should be bounded by flowPoolSize (" + targetPoolSize + ")");
        assertTrue(uniqueFlows.size() >= targetPoolSize * 0.8,
            "Most pool flows should be exercised across 2000 packets");
    }

    @Test
    @DisplayName("generatePackets with default flowPoolSize <= 0 matches standard generator")
    void testDefaultFlowPoolOverload() {
        int packetCount = 1000;
        long seed = 42L;

        List<RawPacket> defaultPackets = SyntheticPcapGenerator.generatePackets(packetCount, seed);
        List<RawPacket> overloadPackets = SyntheticPcapGenerator.generatePackets(packetCount, seed, -1);

        assertEquals(defaultPackets.size(), overloadPackets.size());
        for (int i = 0; i < defaultPackets.size(); i++) {
            assertEquals(defaultPackets.get(i).getLength(), overloadPackets.get(i).getLength());
            assertArrayEquals(defaultPackets.get(i).getData(), overloadPackets.get(i).getData());
        }
    }
}
