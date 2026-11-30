package packetanalyzer.benchmark;

import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.model.RawPacket;
import packetanalyzer.pcap.PcapReader;

import java.io.File;
import java.io.IOException;
import java.nio.ByteOrder;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * High-performance in-memory PCAP reader replaying pre-allocated {@link RawPacket} lists.
 *
 * <p>Used in Mode A benchmarking to isolate CPU processing throughput, parsing, and DPI
 * classification from disk I/O bottlenecks and file system caching artifacts.</p>
 */
public class InMemoryPcapReader implements PcapReader {

    private final List<RawPacket> packets;
    private final PcapGlobalHeader globalHeader;
    private final ByteOrder byteOrder;
    private int cursor;
    private boolean open;

    public InMemoryPcapReader(List<RawPacket> packets) {
        this(packets, createDefaultGlobalHeader(), ByteOrder.LITTLE_ENDIAN);
    }

    public InMemoryPcapReader(List<RawPacket> packets, PcapGlobalHeader globalHeader, ByteOrder byteOrder) {
        this.packets = Objects.requireNonNull(packets, "packets cannot be null");
        this.globalHeader = globalHeader != null ? globalHeader : createDefaultGlobalHeader();
        this.byteOrder = byteOrder != null ? byteOrder : ByteOrder.LITTLE_ENDIAN;
        this.cursor = 0;
        this.open = true;
    }

    public static PcapGlobalHeader createDefaultGlobalHeader() {
        return new PcapGlobalHeader(
            PcapGlobalHeader.MAGIC_NATIVE,
            2,
            4,
            0,
            0,
            65535,
            PcapGlobalHeader.LINKTYPE_ETHERNET
        );
    }

    @Override
    public void open(File file) {
        this.cursor = 0;
        this.open = true;
    }

    @Override
    public RawPacket readNextPacket() throws IOException {
        if (!open || cursor >= packets.size()) {
            return null;
        }
        return packets.get(cursor++);
    }

    @Override
    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }

    @Override
    public ByteOrder getByteOrder() {
        return byteOrder;
    }

    @Override
    public boolean isOpen() {
        return open;
    }

    /**
     * Resets the reading cursor back to the first packet.
     */
    public void reset() {
        this.cursor = 0;
        this.open = true;
    }

    public int getPacketCount() {
        return packets.size();
    }

    public List<RawPacket> getPackets() {
        return Collections.unmodifiableList(packets);
    }

    @Override
    public void close() {
        this.open = false;
    }
}
