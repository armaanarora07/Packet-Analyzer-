package packetanalyzer;

import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.PcapPacketHeader;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;
import packetanalyzer.parser.PacketParser;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class PacketParserTest {

    @Test
    void testParseValidTcpPacket() throws IOException {
        byte[] frame = createSyntheticTcpPacket(
            "00:11:22:33:44:55", "66:77:88:99:aa:bb",
            "192.168.1.10", "142.250.190.46",
            50000, 443,
            0x02, // SYN
            "Hello TLS".getBytes()
        );

        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 123456L, frame.length, frame.length);
        RawPacket raw = new RawPacket(header, frame);

        Optional<ParsedPacket> optParsed = PacketParser.parse(raw);
        assertThat(optParsed).isPresent();

        ParsedPacket parsed = optParsed.get();
        assertThat(parsed.getEthernetHeader().srcMac()).isEqualTo("00:11:22:33:44:55");
        assertThat(parsed.getEthernetHeader().destMac()).isEqualTo("66:77:88:99:aa:bb");
        assertThat(parsed.hasIp()).isTrue();
        assertThat(parsed.getSrcIp()).isEqualTo("192.168.1.10");
        assertThat(parsed.getDestIp()).isEqualTo("142.250.190.46");
        assertThat(parsed.getProtocol()).isEqualTo(6); // TCP
        assertThat(parsed.hasTcp()).isTrue();
        assertThat(parsed.getSrcPort()).isEqualTo(50000);
        assertThat(parsed.getDestPort()).isEqualTo(443);
        assertThat(parsed.getTcpHeader().get().isSyn()).isTrue();
        assertThat(parsed.getPayloadLength()).isEqualTo("Hello TLS".getBytes().length);
    }

    @Test
    void testParseValidUdpPacket() throws IOException {
        byte[] frame = createSyntheticUdpPacket(
            "192.168.1.100", "8.8.8.8",
            5353, 53,
            new byte[]{0, 1, 2, 3}
        );

        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 0, frame.length, frame.length);
        RawPacket raw = new RawPacket(header, frame);

        Optional<ParsedPacket> optParsed = PacketParser.parse(raw);
        assertThat(optParsed).isPresent();

        ParsedPacket parsed = optParsed.get();
        assertThat(parsed.hasIp()).isTrue();
        assertThat(parsed.hasUdp()).isTrue();
        assertThat(parsed.getSrcPort()).isEqualTo(5353);
        assertThat(parsed.getDestPort()).isEqualTo(53);
        assertThat(parsed.getProtocol()).isEqualTo(17);
        assertThat(parsed.getPayloadLength()).isEqualTo(4);
    }

    @Test
    void testMalformedTruncatedPacket() {
        // Less than 14 bytes (Ethernet header length)
        byte[] tiny = new byte[]{1, 2, 3};
        RawPacket raw = new RawPacket(new PcapPacketHeader(0, 0, tiny.length, tiny.length), tiny);
        assertThat(PacketParser.parse(raw)).isEmpty();
    }

    @Test
    void testParseEthernetHeaderMacVariations() throws IOException {
        byte[] frame = createSyntheticTcpPacket(
            "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00",
            "192.168.1.1", "10.0.0.1",
            12345, 80,
            0x02,
            new byte[0]
        );
        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 0L, frame.length, frame.length);
        RawPacket raw = new RawPacket(header, frame);

        Optional<ParsedPacket> optParsed = PacketParser.parse(raw);
        assertThat(optParsed).isPresent();

        ParsedPacket parsed = optParsed.get();
        assertThat(parsed.getEthernetHeader().srcMac()).isEqualTo("ff:ff:ff:ff:ff:ff");
        assertThat(parsed.getEthernetHeader().destMac()).isEqualTo("00:00:00:00:00:00");
    }

    @Test
    void testFiveTupleEagerCachingAndIdentityTcp() throws IOException {
        byte[] frame = createSyntheticTcpPacket(
            "00:11:22:33:44:55", "66:77:88:99:aa:bb",
            "192.168.1.10", "142.250.190.46",
            50000, 443,
            0x02,
            "Payload".getBytes()
        );
        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 123456L, frame.length, frame.length);
        RawPacket raw = new RawPacket(header, frame);

        Optional<ParsedPacket> optParsed = PacketParser.parse(raw);
        assertThat(optParsed).isPresent();
        ParsedPacket parsed = optParsed.get();

        Optional<FiveTuple> tupleOpt1 = parsed.getFiveTuple();
        Optional<FiveTuple> tupleOpt2 = parsed.getFiveTuple();
        assertThat(tupleOpt1).isPresent();
        assertThat(tupleOpt2).isPresent();

        // Exact reference identity asserting eager caching without re-allocations
        assertThat(tupleOpt1).isSameAs(tupleOpt2);
        assertThat(tupleOpt1.get()).isSameAs(tupleOpt2.get());

        FiveTuple tuple = tupleOpt1.get();
        assertThat(tuple.getSrcIp()).isEqualTo("192.168.1.10");
        assertThat(tuple.getDstIp()).isEqualTo("142.250.190.46");
        assertThat(tuple.getSrcPort()).isEqualTo(50000);
        assertThat(tuple.getDstPort()).isEqualTo(443);
        assertThat(tuple.getProtocol()).isEqualTo(6);
    }

    @Test
    void testFiveTupleEagerCachingAndIdentityUdp() throws IOException {
        byte[] frame = createSyntheticUdpPacket(
            "10.0.0.1", "10.0.0.2",
            5353, 53,
            new byte[]{1, 2, 3, 4}
        );
        PcapPacketHeader header = new PcapPacketHeader(1700000000L, 0L, frame.length, frame.length);
        RawPacket raw = new RawPacket(header, frame);

        Optional<ParsedPacket> optParsed = PacketParser.parse(raw);
        assertThat(optParsed).isPresent();
        ParsedPacket parsed = optParsed.get();

        Optional<FiveTuple> tupleOpt1 = parsed.getFiveTuple();
        Optional<FiveTuple> tupleOpt2 = parsed.getFiveTuple();
        assertThat(tupleOpt1).isPresent();

        // Exact reference identity asserting eager caching without re-allocations
        assertThat(tupleOpt1).isSameAs(tupleOpt2);
        assertThat(tupleOpt1.get()).isSameAs(tupleOpt2.get());

        FiveTuple tuple = tupleOpt1.get();
        assertThat(tuple.getSrcIp()).isEqualTo("10.0.0.1");
        assertThat(tuple.getDstIp()).isEqualTo("10.0.0.2");
        assertThat(tuple.getSrcPort()).isEqualTo(5353);
        assertThat(tuple.getDstPort()).isEqualTo(53);
        assertThat(tuple.getProtocol()).isEqualTo(17);
    }

    @Test
    void testFiveTupleNonFlowPacketsReturnEmpty() {
        // 1. ARP frame (EtherType 0x0806)
        byte[] arpFrame = new byte[42];
        arpFrame[12] = 0x08;
        arpFrame[13] = 0x06;
        RawPacket arpRaw = new RawPacket(new PcapPacketHeader(1700000000L, 0L, arpFrame.length, arpFrame.length), arpFrame);
        Optional<ParsedPacket> parsedArp = PacketParser.parse(arpRaw);
        assertThat(parsedArp).isPresent();
        assertThat(parsedArp.get().getFiveTuple()).isEmpty();
        assertThat(parsedArp.get().getFiveTuple()).isSameAs(parsedArp.get().getFiveTuple());

        // 2. IPv6 frame (EtherType 0x86DD)
        byte[] ipv6Frame = new byte[54];
        ipv6Frame[12] = (byte) 0x86;
        ipv6Frame[13] = (byte) 0xDD;
        RawPacket ipv6Raw = new RawPacket(new PcapPacketHeader(1700000000L, 0L, ipv6Frame.length, ipv6Frame.length), ipv6Frame);
        Optional<ParsedPacket> parsedIpv6 = PacketParser.parse(ipv6Raw);
        assertThat(parsedIpv6).isPresent();
        assertThat(parsedIpv6.get().getFiveTuple()).isEmpty();

        // 3. ICMP frame (IPv4 protocol 1, no L4 TCP/UDP)
        byte[] icmpFrame = new byte[38]; // 14 Ethernet + 20 IPv4 + 4 ICMP
        icmpFrame[12] = 0x08;
        icmpFrame[13] = 0x00; // IPv4
        icmpFrame[14] = 0x45; // version 4, IHL 5 (20 bytes)
        icmpFrame[16] = 0x00;
        icmpFrame[17] = 24;   // total length 24
        icmpFrame[23] = 1;    // protocol ICMP (1)
        // src IP: 1.2.3.4
        icmpFrame[26] = 1; icmpFrame[27] = 2; icmpFrame[28] = 3; icmpFrame[29] = 4;
        // dest IP: 5.6.7.8
        icmpFrame[30] = 5; icmpFrame[31] = 6; icmpFrame[32] = 7; icmpFrame[33] = 8;
        RawPacket icmpRaw = new RawPacket(new PcapPacketHeader(1700000000L, 0L, icmpFrame.length, icmpFrame.length), icmpFrame);
        Optional<ParsedPacket> parsedIcmp = PacketParser.parse(icmpRaw);
        assertThat(parsedIcmp).isPresent();
        assertThat(parsedIcmp.get().hasIp()).isTrue();
        assertThat(parsedIcmp.get().getProtocol()).isEqualTo(1);
        assertThat(parsedIcmp.get().getFiveTuple()).isEmpty();

        // 4. Truncated L4 transport frame (IPv4 TCP protocol 6, but only 10 bytes after IPv4)
        byte[] truncFrame = new byte[14 + 20 + 10];
        truncFrame[12] = 0x08;
        truncFrame[13] = 0x00; // IPv4
        truncFrame[14] = 0x45; // IHL 5
        truncFrame[16] = 0x00;
        truncFrame[17] = 30;   // total length 30
        truncFrame[23] = 6;    // protocol TCP (needs 20 bytes for header, only 10 provided)
        RawPacket truncRaw = new RawPacket(new PcapPacketHeader(1700000000L, 0L, truncFrame.length, truncFrame.length), truncFrame);
        Optional<ParsedPacket> parsedTrunc = PacketParser.parse(truncRaw);
        assertThat(parsedTrunc).isPresent();
        assertThat(parsedTrunc.get().hasIp()).isTrue();
        assertThat(parsedTrunc.get().hasTcp()).isFalse();
        assertThat(parsedTrunc.get().getFiveTuple()).isEmpty();

        // 5. Synthetic ParsedPacket with null headers
        ParsedPacket nullPacket = new ParsedPacket(0L, 0L, null, null, null, null, new byte[0], 0, 0);
        assertThat(nullPacket.getFiveTuple()).isEmpty();
        assertThat(nullPacket.getFiveTuple()).isSameAs(Optional.<FiveTuple>empty());
    }

    private byte[] createSyntheticTcpPacket(String srcMac, String dstMac,
                                           String srcIp, String dstIp,
                                           int srcPort, int dstPort,
                                           int flags, byte[] payload) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        // 1. Ethernet (14 bytes)
        out.write(parseMacBytes(dstMac));
        out.write(parseMacBytes(srcMac));
        out.write(0x08); // IPv4 (0x0800)
        out.write(0x00);

        // 2. IPv4 (20 bytes)
        int totalLen = 20 + 20 + payload.length;
        out.write(0x45); // version 4, IHL 5 (20 bytes)
        out.write(0x00); // TOS
        out.write((totalLen >> 8) & 0xFF);
        out.write(totalLen & 0xFF);
        out.write(0x12); // Ident
        out.write(0x34);
        out.write(0x40); // Flags (DF)
        out.write(0x00);
        out.write(64);   // TTL
        out.write(6);    // TCP
        out.write(0);    // Checksum
        out.write(0);
        out.write(parseIpBytes(srcIp));
        out.write(parseIpBytes(dstIp));

        // 3. TCP (20 bytes)
        out.write((srcPort >> 8) & 0xFF);
        out.write(srcPort & 0xFF);
        out.write((dstPort >> 8) & 0xFF);
        out.write(dstPort & 0xFF);
        out.write(ByteBuffer.allocate(4).putInt(1001).array()); // Seq
        out.write(ByteBuffer.allocate(4).putInt(0).array());    // Ack
        out.write((5 << 4)); // Data offset = 5 words (20 bytes)
        out.write(flags);    // Flags
        out.write(0xFF);     // Window
        out.write(0xFF);
        out.write(0);        // Checksum
        out.write(0);
        out.write(0);        // Urgent
        out.write(0);

        // 4. Payload
        out.write(payload);

        return out.toByteArray();
    }

    private byte[] createSyntheticUdpPacket(String srcIp, String dstIp,
                                           int srcPort, int dstPort,
                                           byte[] payload) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        // Ethernet
        out.write(new byte[]{0, 0, 0, 0, 0, 1});
        out.write(new byte[]{0, 0, 0, 0, 0, 2});
        out.write(0x08);
        out.write(0x00);

        // IPv4
        int totalLen = 20 + 8 + payload.length;
        out.write(0x45);
        out.write(0);
        out.write((totalLen >> 8) & 0xFF);
        out.write(totalLen & 0xFF);
        out.write(0);
        out.write(1);
        out.write(0);
        out.write(0);
        out.write(64);
        out.write(17); // UDP
        out.write(0);
        out.write(0);
        out.write(parseIpBytes(srcIp));
        out.write(parseIpBytes(dstIp));

        // UDP (8 bytes)
        out.write((srcPort >> 8) & 0xFF);
        out.write(srcPort & 0xFF);
        out.write((dstPort >> 8) & 0xFF);
        out.write(dstPort & 0xFF);
        int udpLen = 8 + payload.length;
        out.write((udpLen >> 8) & 0xFF);
        out.write(udpLen & 0xFF);
        out.write(0);
        out.write(0);

        // Payload
        out.write(payload);

        return out.toByteArray();
    }

    private byte[] parseMacBytes(String mac) {
        String[] parts = mac.split(":");
        byte[] bytes = new byte[6];
        for (int i = 0; i < 6; i++) {
            bytes[i] = (byte) Integer.parseInt(parts[i], 16);
        }
        return bytes;
    }

    private byte[] parseIpBytes(String ip) {
        String[] parts = ip.split("\\.");
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            bytes[i] = (byte) Integer.parseInt(parts[i]);
        }
        return bytes;
    }
}
