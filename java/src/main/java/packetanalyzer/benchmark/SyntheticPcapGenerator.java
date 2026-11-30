package packetanalyzer.benchmark;

import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.model.PcapPacketHeader;
import packetanalyzer.model.RawPacket;
import packetanalyzer.pcap.PcapWriter;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Random;

/**
 * Deterministic synthetic PCAP generator for benchmarking.
 *
 * <p>Produces realistic network packet distributions containing:
 * <ul>
 *   <li>&ge; 1,000 distinct 5-tuples</li>
 *   <li>Bidirectional flows (initiator and responder packets)</li>
 *   <li>TLS Client Hello handshakes with Server Name Indication (SNI)</li>
 *   <li>HTTP/1.1 GET requests with Host headers</li>
 *   <li>DNS queries for popular domains</li>
 *   <li>TCP lifecycle packets (SYN, ACK, FIN)</li>
 *   <li>Non-flow frames (e.g. ARP) and intentionally truncated/corrupted frames</li>
 * </ul>
 * </p>
 */
public class SyntheticPcapGenerator {

    public static final String[] BENCHMARK_DOMAINS = {
        "www.youtube.com",
        "m.youtube.com",
        "googlevideo.com",
        "www.google.com",
        "mail.google.com",
        "www.instagram.com",
        "api.instagram.com",
        "web.whatsapp.com",
        "chat.whatsapp.net",
        "www.facebook.com",
        "graph.facebook.com",
        "www.netflix.com",
        "api.netflix.com",
        "open.spotify.com",
        "api.spotify.com",
        "www.tiktok.com",
        "api.tiktokv.com",
        "twitter.com",
        "api.twitter.com",
        "www.amazon.com",
        "wikipedia.org",
        "github.com",
        "cloudflare.com",
        "example.org"
    };

    private static final byte[] MAC_CLIENT = new byte[]{0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E};
    private static final byte[] MAC_ROUTER = new byte[]{0x00, 0x50, 0x56, (byte) 0xC0, 0x00, 0x01};

    private static final int ETH_TYPE_IPV4 = 0x0800;
    private static final int ETH_TYPE_ARP = 0x0806;

    private static final int PROTO_TCP = 6;
    private static final int PROTO_UDP = 17;

    private static final int TCP_SYN = 0x02;
    private static final int TCP_ACK = 0x10;
    private static final int TCP_PSH_ACK = 0x18;
    private static final int TCP_FIN_ACK = 0x11;

    public record FlowDefinition(
        String srcIp,
        String dstIp,
        int srcPort,
        int dstPort,
        int protocol,
        String domain,
        TrafficType trafficType
    ) {}

    public enum TrafficType {
        TLS_HTTPS,
        HTTP,
        DNS,
        TCP_BULK
    }

    /**
     * Generates a deterministic list of {@link RawPacket}s using default flow pool sizing.
     *
     * @param count Target number of packets to generate
     * @param seed  PRNG seed for reproducible generation
     * @return Deterministic list of raw packets
     */
    public static List<RawPacket> generatePackets(int count, long seed) {
        return generatePackets(count, seed, -1);
    }

    /**
     * Generates a deterministic list of {@link RawPacket}s with configurable flow pool sizing.
     *
     * @param count        Target number of packets to generate
     * @param seed         PRNG seed for reproducible generation
     * @param flowPoolSize Number of unique flow definitions to generate (or &le; 0 for default count / 50)
     * @return Deterministic list of raw packets
     */
    public static List<RawPacket> generatePackets(int count, long seed, int flowPoolSize) {
        if (count <= 0) {
            return Collections.emptyList();
        }

        Random rng = new Random(seed);
        int poolSize = flowPoolSize > 0 ? flowPoolSize : Math.max(1000, count / 50);
        List<FlowDefinition> flows = createFlowPool(rng, poolSize);
        List<RawPacket> packets = new ArrayList<>(count);

        long currentSec = 1700000000L;
        long currentUsec = 0L;

        for (int i = 0; i < count; i++) {
            currentUsec += (10 + rng.nextInt(40));
            if (currentUsec >= 1_000_000L) {
                currentSec += (currentUsec / 1_000_000L);
                currentUsec %= 1_000_000L;
            }

            // Intersperse small fraction of non-flow and corrupt packets
            int r = rng.nextInt(100);
            byte[] frameData;

            if (r == 0) {
                // 1% corrupt/truncated frame
                frameData = new byte[]{0x00, 0x11, 0x22, 0x33, 0x44};
            } else if (r <= 3) {
                // 3% non-flow ARP packet
                frameData = createArpPacket();
            } else {
                // 96% standard DPI flow traffic
                FlowDefinition flow = flows.get(rng.nextInt(flows.size()));
                boolean isReverse = rng.nextBoolean();
                frameData = buildFlowPacket(flow, isReverse, rng);
            }

            PcapPacketHeader header = new PcapPacketHeader(
                currentSec,
                currentUsec,
                frameData.length,
                frameData.length
            );
            packets.add(new RawPacket(header, frameData));
        }

        return packets;
    }

    /**
     * Generates packets and writes them directly to a standard PCAP file.
     */
    public static void writeToPcapFile(int count, long seed, File file) throws IOException {
        writeToPcapFile(count, seed, -1, file);
    }

    public static void writeToPcapFile(int count, long seed, int flowPoolSize, File file) throws IOException {
        List<RawPacket> packets = generatePackets(count, seed, flowPoolSize);
        writeToPcapFile(packets, file);
    }

    /**
     * Writes an existing list of raw packets to a PCAP file.
     */
    public static void writeToPcapFile(List<RawPacket> packets, File file) throws IOException {
        Objects.requireNonNull(packets, "packets cannot be null");
        Objects.requireNonNull(file, "file cannot be null");

        File parent = file.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }

        try (PcapWriter writer = new PcapWriter(file, ByteOrder.LITTLE_ENDIAN)) {
            PcapGlobalHeader gh = InMemoryPcapReader.createDefaultGlobalHeader();
            writer.writeGlobalHeader(gh);
            for (RawPacket pkt : packets) {
                writer.writePacket(pkt);
            }
            writer.flush();
        }
    }

    private static List<FlowDefinition> createFlowPool(Random rng, int poolSize) {
        List<FlowDefinition> flows = new ArrayList<>(poolSize);

        for (int i = 0; i < poolSize; i++) {
            // Generate distinct IPs
            int subnetA = (i / 254) % 254 + 1;
            int hostA = (i % 254) + 1;
            String srcIp = "10." + subnetA + "." + hostA + ".15";

            int serverSubnet = (i % 200) + 1;
            String dstIp = "172.16." + serverSubnet + ".80";

            int srcPort = 10000 + (i % 50000);
            int domainIdx = rng.nextInt(BENCHMARK_DOMAINS.length);
            String domain = BENCHMARK_DOMAINS[domainIdx];

            int typeChoice = rng.nextInt(10);
            TrafficType type;
            int dstPort;
            int proto = PROTO_TCP;

            if (typeChoice < 5) {
                // 50% HTTPS TLS with SNI
                type = TrafficType.TLS_HTTPS;
                dstPort = 443;
            } else if (typeChoice < 7) {
                // 20% HTTP with Host header
                type = TrafficType.HTTP;
                dstPort = 80;
            } else if (typeChoice < 9) {
                // 20% DNS queries
                type = TrafficType.DNS;
                dstPort = 53;
                proto = PROTO_UDP;
            } else {
                // 10% TCP bulk data
                type = TrafficType.TCP_BULK;
                dstPort = 8080 + (i % 100);
            }

            flows.add(new FlowDefinition(srcIp, dstIp, srcPort, dstPort, proto, domain, type));
        }

        return flows;
    }

    private static byte[] buildFlowPacket(FlowDefinition flow, boolean isReverse, Random rng) {
        String sIp = isReverse ? flow.dstIp() : flow.srcIp();
        String dIp = isReverse ? flow.srcIp() : flow.dstIp();
        int sPort = isReverse ? flow.dstPort() : flow.srcPort();
        int dPort = isReverse ? flow.srcPort() : flow.dstPort();

        byte[] payload;
        int tcpFlags = TCP_ACK;

        if (flow.protocol() == PROTO_TCP) {
            if (isReverse) {
                // Server response (e.g. ACK)
                payload = new byte[0];
                tcpFlags = TCP_ACK;
            } else {
                // Client packet: either handshake or payload
                int stage = rng.nextInt(4);
                if (stage == 0 && flow.trafficType() == TrafficType.TLS_HTTPS) {
                    payload = buildTlsClientHelloPayload(flow.domain());
                    tcpFlags = TCP_PSH_ACK;
                } else if (stage == 1 && flow.trafficType() == TrafficType.HTTP) {
                    payload = buildHttpRequestPayload(flow.domain());
                    tcpFlags = TCP_PSH_ACK;
                } else if (stage == 2) {
                    payload = new byte[0];
                    tcpFlags = TCP_SYN;
                } else {
                    payload = new byte[rng.nextInt(128)];
                    tcpFlags = TCP_ACK;
                }
            }
            return buildTcpFrame(sIp, dIp, sPort, dPort, tcpFlags, payload);
        } else {
            // UDP (DNS)
            if (isReverse) {
                payload = new byte[32]; // dummy UDP response
            } else {
                payload = buildDnsQueryPayload(flow.domain());
            }
            return buildUdpFrame(sIp, dIp, sPort, dPort, payload);
        }
    }

    public static byte[] buildTlsClientHelloPayload(String sni) {
        byte[] hostnameBytes = sni.getBytes(StandardCharsets.US_ASCII);
        int sniNameLen = hostnameBytes.length;
        int sniListLen = sniNameLen + 3; // 1 byte type + 2 bytes len + name
        int extLen = sniListLen + 2;     // 2 bytes list length + list
        int extensionsLen = extLen + 4;  // 2 bytes type + 2 bytes len + ext data

        // Client Hello body:
        // 2 (version) + 32 (random) + 1 (session id len) + 2 (cipher suites len) + 2 (1 cipher) + 1 (comp len) + 1 (comp) + 2 (ext len) + extensionsLen
        int clientHelloLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensionsLen;
        int handshakeLen = 4 + clientHelloLen; // 1 byte type + 3 bytes length + client hello
        int recordLen = 5 + clientHelloLen + 4; // 5 bytes record header + handshake

        ByteBuffer buf = ByteBuffer.allocate(recordLen);

        // 1. TLS Record Header
        buf.put((byte) 0x16); // ContentType: Handshake
        buf.putShort((short) 0x0303); // TLS 1.2
        buf.putShort((short) handshakeLen); // Record length

        // 2. Handshake Header
        buf.put((byte) 0x01); // HandshakeType: Client Hello
        buf.put((byte) 0x00); // 24-bit length
        buf.putShort((short) clientHelloLen);

        // 3. Client Hello
        buf.putShort((short) 0x0303); // Version: TLS 1.2
        byte[] randomBytes = new byte[32];
        randomBytes[0] = (byte) 0x42;
        buf.put(randomBytes); // 32 random bytes
        buf.put((byte) 0x00); // Session ID length: 0
        buf.putShort((short) 0x0002); // Cipher suites length: 2
        buf.putShort((short) 0x1301); // TLS_AES_128_GCM_SHA256
        buf.put((byte) 0x01); // Compression methods length: 1
        buf.put((byte) 0x00); // Compression method: null

        // 4. Extensions
        buf.putShort((short) extensionsLen); // Extensions length
        buf.putShort((short) 0x0000); // Extension: SNI
        buf.putShort((short) extLen); // Extension data length
        buf.putShort((short) sniListLen); // Server Name list length
        buf.put((byte) 0x00); // Server Name type: Hostname
        buf.putShort((short) sniNameLen);
        buf.put(hostnameBytes);

        return buf.array();
    }

    public static byte[] buildHttpRequestPayload(String host) {
        String request = "GET /index.html HTTP/1.1\r\n" +
                         "Host: " + host + "\r\n" +
                         "User-Agent: SyntheticBenchmark/1.0\r\n" +
                         "Accept: */*\r\n" +
                         "Connection: keep-alive\r\n\r\n";
        return request.getBytes(StandardCharsets.US_ASCII);
    }

    public static byte[] buildDnsQueryPayload(String domain) {
        ByteBuffer buf = ByteBuffer.allocate(128);
        // DNS Header (12 bytes)
        buf.putShort((short) 0x1234); // Transaction ID
        buf.putShort((short) 0x0100); // Flags: standard query, recursion desired
        buf.putShort((short) 0x0001); // Questions: 1
        buf.putShort((short) 0x0000); // Answers: 0
        buf.putShort((short) 0x0000); // Authority: 0
        buf.putShort((short) 0x0000); // Additional: 0

        // Question: QNAME
        String[] labels = domain.split("\\.");
        for (String label : labels) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            buf.put((byte) bytes.length);
            buf.put(bytes);
        }
        buf.put((byte) 0x00); // Root label null terminator

        buf.putShort((short) 0x0001); // QTYPE: A
        buf.putShort((short) 0x0001); // QCLASS: IN

        byte[] payload = new byte[buf.position()];
        System.arraycopy(buf.array(), 0, payload, 0, payload.length);
        return payload;
    }

    private static byte[] buildTcpFrame(String srcIp, String dstIp, int srcPort, int dstPort, int flags, byte[] payload) {
        int ipHeaderLen = 20;
        int tcpHeaderLen = 20;
        int payloadLen = payload != null ? payload.length : 0;
        int totalLen = 14 + ipHeaderLen + tcpHeaderLen + payloadLen;

        ByteBuffer buf = ByteBuffer.allocate(totalLen);

        // Ethernet (14 bytes)
        buf.put(MAC_ROUTER);
        buf.put(MAC_CLIENT);
        buf.putShort((short) ETH_TYPE_IPV4);

        // IPv4 (20 bytes)
        buf.put((byte) 0x45); // Version 4, IHL 5
        buf.put((byte) 0x00); // TOS
        buf.putShort((short) (ipHeaderLen + tcpHeaderLen + payloadLen));
        buf.putShort((short) 0x1A2B); // Ident
        buf.putShort((short) 0x4000); // Flags: Don't Fragment
        buf.put((byte) 64); // TTL
        buf.put((byte) PROTO_TCP);
        buf.putShort((short) 0x0000); // Checksum (0 for benchmark)
        buf.put(parseIpAddress(srcIp));
        buf.put(parseIpAddress(dstIp));

        // TCP (20 bytes)
        buf.putShort((short) srcPort);
        buf.putShort((short) dstPort);
        buf.putInt(100000); // Sequence Number
        buf.putInt(200000); // Ack Number
        buf.put((byte) 0x50); // Data offset: 5 (20 bytes)
        buf.put((byte) flags);
        buf.putShort((short) 65535); // Window size
        buf.putShort((short) 0x0000); // Checksum
        buf.putShort((short) 0x0000); // Urgent pointer

        if (payloadLen > 0) {
            buf.put(payload);
        }

        return buf.array();
    }

    private static byte[] buildUdpFrame(String srcIp, String dstIp, int srcPort, int dstPort, byte[] payload) {
        int ipHeaderLen = 20;
        int udpHeaderLen = 8;
        int payloadLen = payload != null ? payload.length : 0;
        int totalLen = 14 + ipHeaderLen + udpHeaderLen + payloadLen;

        ByteBuffer buf = ByteBuffer.allocate(totalLen);

        // Ethernet (14 bytes)
        buf.put(MAC_ROUTER);
        buf.put(MAC_CLIENT);
        buf.putShort((short) ETH_TYPE_IPV4);

        // IPv4 (20 bytes)
        buf.put((byte) 0x45);
        buf.put((byte) 0x00);
        buf.putShort((short) (ipHeaderLen + udpHeaderLen + payloadLen));
        buf.putShort((short) 0x2C3D);
        buf.putShort((short) 0x0000);
        buf.put((byte) 64);
        buf.put((byte) PROTO_UDP);
        buf.putShort((short) 0x0000);
        buf.put(parseIpAddress(srcIp));
        buf.put(parseIpAddress(dstIp));

        // UDP (8 bytes)
        buf.putShort((short) srcPort);
        buf.putShort((short) dstPort);
        buf.putShort((short) (udpHeaderLen + payloadLen));
        buf.putShort((short) 0x0000); // Checksum

        if (payloadLen > 0) {
            buf.put(payload);
        }

        return buf.array();
    }

    private static byte[] createArpPacket() {
        ByteBuffer buf = ByteBuffer.allocate(42);
        // Broadcast Ethernet
        buf.put(new byte[]{(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF});
        buf.put(MAC_CLIENT);
        buf.putShort((short) ETH_TYPE_ARP);

        // ARP payload (28 bytes)
        buf.putShort((short) 1); // Hardware type: Ethernet
        buf.putShort((short) 0x0800); // Protocol: IPv4
        buf.put((byte) 6); // HW addr len
        buf.put((byte) 4); // Proto addr len
        buf.putShort((short) 1); // Opcode: Request
        buf.put(MAC_CLIENT);
        buf.put(parseIpAddress("10.0.0.1"));
        buf.put(new byte[6]);
        buf.put(parseIpAddress("10.0.0.254"));

        return buf.array();
    }

    private static byte[] parseIpAddress(String ip) {
        String[] parts = ip.split("\\.");
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            bytes[i] = (byte) (Integer.parseInt(parts[i]) & 0xFF);
        }
        return bytes;
    }
}
