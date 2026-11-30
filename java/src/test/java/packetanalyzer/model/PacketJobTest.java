package packetanalyzer.model;

import org.junit.jupiter.api.Test;
import packetanalyzer.concurrent.EnqueueAware;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PacketJobTest {

    private final PcapPacketHeader dummyHeader = new PcapPacketHeader(1700000000L, 0L, 3, 3);
    private final RawPacket dummyRaw = new RawPacket(dummyHeader, new byte[]{1, 2, 3});
    private final ParsedPacket dummyParsed = new ParsedPacket(1700000000L, 0L, null, null, null, null, new byte[]{1, 2, 3}, 0, 3);

    @Test
    void testConstructorsAndAccessors() {
        long t0 = 123456789L;
        PacketJob job = new PacketJob(1L, dummyRaw, dummyParsed, null, t0);

        assertThat(job.sequenceNumber()).isEqualTo(1L);
        assertThat(job.rawPacket()).isSameAs(dummyRaw);
        assertThat(job.parsedPacket()).isSameAs(dummyParsed);
        assertThat(job.flowKey()).isNull();
        assertThat(job.hasFlowKey()).isFalse();
        assertThat(job.dispatchNanos()).isEqualTo(t0);
        assertThat(job.enqueueNanos()).isEqualTo(-1L);
        assertThat(job.getEnqueueNanos()).isEqualTo(-1L);

        // Test EnqueueAware interface
        assertThat(job).isInstanceOf(EnqueueAware.class);
        job.setEnqueueNanos(987654321L);
        assertThat(job.enqueueNanos()).isEqualTo(987654321L);
        assertThat(job.getEnqueueNanos()).isEqualTo(987654321L);

        // Test defensive copy
        byte[] copy = job.getRawDataCopy();
        assertThat(copy).containsExactly(1, 2, 3);
        copy[0] = 99;
        assertThat(job.rawPacket().getData()[0]).isEqualTo((byte) 1);
    }

    @Test
    void testBackwardCompatible4ArgConstructor() {
        PacketJob job = new PacketJob(0L, dummyRaw, dummyParsed, null);
        assertThat(job.sequenceNumber()).isEqualTo(0L);
        assertThat(job.dispatchNanos()).isGreaterThan(0L);
        assertThat(job.enqueueNanos()).isEqualTo(-1L);
    }

    @Test
    void testValidation() {
        assertThatThrownBy(() -> new PacketJob(-1L, dummyRaw, dummyParsed, null))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PacketJob(0L, null, dummyParsed, null))
            .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new PacketJob(0L, dummyRaw, null, null))
            .isInstanceOf(NullPointerException.class);
    }

    @Test
    void testFourComponentEqualityAndHashCode() {
        PacketJob job1 = new PacketJob(10L, dummyRaw, dummyParsed, null, 100L);
        PacketJob job2 = new PacketJob(10L, dummyRaw, dummyParsed, null, 200L); // different dispatchNanos
        job1.setEnqueueNanos(500L);
        job2.setEnqueueNanos(600L); // different enqueueNanos

        // Equality strictly depends on sequenceNumber, rawPacket, parsedPacket, flowKey
        assertThat(job1).isEqualTo(job2);
        assertThat(job1.hashCode()).isEqualTo(job2.hashCode());

        PacketJob differentSeq = new PacketJob(11L, dummyRaw, dummyParsed, null, 100L);
        assertThat(job1).isNotEqualTo(differentSeq);
    }

    @Test
    void testToStringRepresentation() {
        PacketJob job = new PacketJob(42L, dummyRaw, dummyParsed, null);
        String s = job.toString();
        assertThat(s).contains("PacketJob").contains("sequenceNumber=42");
    }

    @Test
    void testRecordCompatibilityDifference() {
        // Verify that PacketJob is a final class and explicitly not a Java record
        assertThat(PacketJob.class.isRecord()).isFalse();
        assertThat(Record.class.isAssignableFrom(PacketJob.class)).isFalse();
    }
}
