package packetanalyzer.model;

/**
 * Diagnostic categorization for network packets, explaining whether a packet is a valid flow,
 * an unsupported protocol, a truncated header, or physically corrupt.
 *
 * <p>These categories are hierarchical sub-classifications of authoritative pipeline buckets
 * (Corrupt, NonFlow, Routed) and do NOT replace or alter existing packet forwarding or dropping decisions.</p>
 */
public enum PacketDiagnosticCategory {
    /**
     * Physically corrupt or truncated at Layer 2 (e.g., packet length &lt; 14 bytes).
     * Sub-bucket of CorruptPackets.
     */
    CORRUPT_L2,

    /**
     * Valid Layer 2 frame, but EtherType is not IPv4 (e.g. ARP 0x0806, IPv6 0x86DD).
     * Sub-bucket of NonFlowPackets.
     */
    UNSUPPORTED_ETHERTYPE,

    /**
     * EtherType indicates IPv4 (0x0800), but IPv4 header could not be decoded
     * (e.g. version != 4, IHL &lt; 5, or packet truncated before IHL boundary).
     * Sub-bucket of NonFlowPackets.
     */
    INVALID_IPV4,

    /**
     * Valid IPv4 header, but protocol is neither TCP (6) nor UDP (17) (e.g. ICMP 1, IGMP 2, GRE 47).
     * Sub-bucket of NonFlowPackets.
     */
    UNSUPPORTED_L4,

    /**
     * Valid IPv4 header and protocol is TCP or UDP, but packet payload is truncated
     * before the minimum transport header boundary (20 bytes for TCP, 8 bytes for UDP).
     * Sub-bucket of NonFlowPackets.
     */
    TRUNCATED_L4,

    /**
     * Valid Ethernet, IPv4, and TCP/UDP headers producing an unambiguous 5-tuple flow key.
     * Maps to RoutedPackets.
     */
    VALID_FLOW;

    /**
     * Categorizes a packet using the already-parsed {@link ParsedPacket} representation.
     * This operation performs ZERO re-parsing of raw byte arrays.
     *
     * @param raw    Raw packet frame
     * @param parsed Parsed packet representation (or null if parsing failed)
     * @return Deterministic {@link PacketDiagnosticCategory}
     */
    public static PacketDiagnosticCategory categorize(RawPacket raw, ParsedPacket parsed) {
        if (raw == null || raw.getData() == null || raw.getLength() < 14 || parsed == null) {
            return CORRUPT_L2;
        }
        if (parsed.getEthernetHeader().etherType() != EthernetHeader.ETHERTYPE_IPV4) {
            return UNSUPPORTED_ETHERTYPE;
        }
        if (!parsed.hasIp()) {
            return INVALID_IPV4;
        }
        int proto = parsed.getProtocol();
        if (proto != IPv4Header.PROTOCOL_TCP && proto != IPv4Header.PROTOCOL_UDP) {
            return UNSUPPORTED_L4;
        }
        if (!parsed.hasTcp() && !parsed.hasUdp()) {
            return TRUNCATED_L4;
        }
        return VALID_FLOW;
    }
}
