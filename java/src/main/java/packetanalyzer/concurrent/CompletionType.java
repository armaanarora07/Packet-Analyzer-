package packetanalyzer.concurrent;

/**
 * Classification of packet completion outcomes in the concurrent processing pipeline.
 */
public enum CompletionType {
    /**
     * Flow packet successfully inspected by a worker and forwarded.
     * Must be written to the output PCAP in sequence order.
     */
    FORWARDED,

    /**
     * Flow packet blocked by security rule or firewall policy.
     * Advances the resequencer without writing to the output PCAP.
     */
    DROPPED,

    /**
     * Non-IP or non-TCP/UDP packet (e.g. ARP, ICMP) dispatched at engine level.
     * Forwarded to the output PCAP in DPI baseline semantics.
     */
    NON_FLOW_FORWARDED,

    /**
     * Malformed, truncated, or unparseable packet dispatched at engine level.
     * Advances the resequencer without writing to the output PCAP.
     */
    CORRUPT_DROPPED
}
