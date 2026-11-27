package packetanalyzer.model;

import org.junit.jupiter.api.Test;
import packetanalyzer.api.JsonUtils;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConnectionSnapshotTest {

    @Test
    void testSnapshotImmutabilityFromConnection() {
        FiveTuple tuple = new FiveTuple("192.168.1.10", "142.250.190.46", 54321, 443, 6);
        Connection conn = new Connection(tuple);
        conn.setAppType(AppType.GOOGLE);
        conn.setSni("google.com");
        conn.update(1000, true);

        ConnectionSnapshot snapshot = conn.snapshot();

        assertThat(snapshot.tuple()).isEqualTo(tuple);
        assertThat(snapshot.appType()).isEqualTo(AppType.GOOGLE);
        assertThat(snapshot.sni()).isEqualTo("google.com");
        assertThat(snapshot.getTotalBytes()).isEqualTo(1000);
        assertThat(snapshot.getTotalPackets()).isEqualTo(1);
        assertThat(snapshot.state()).isEqualTo(ConnectionState.NEW);

        // Mutating the original Connection must NOT affect the snapshot
        conn.setAppType(AppType.YOUTUBE);
        conn.setSni("youtube.com");
        conn.update(500, true);
        conn.setState(ConnectionState.ESTABLISHED);
        conn.block();

        assertThat(snapshot.appType()).isEqualTo(AppType.GOOGLE);
        assertThat(snapshot.sni()).isEqualTo("google.com");
        assertThat(snapshot.getTotalBytes()).isEqualTo(1000);
        assertThat(snapshot.getTotalPackets()).isEqualTo(1);
        assertThat(snapshot.state()).isEqualTo(ConnectionState.NEW);
        assertThat(snapshot.action()).isEqualTo(PacketAction.FORWARD);
    }

    @Test
    void testJsonSerializationMatchesExpectedContract() {
        FiveTuple tuple = new FiveTuple("10.0.0.1", "10.0.0.2", 8080, 80, 6);
        Connection conn = new Connection(tuple);
        conn.setAppType(AppType.HTTP);
        conn.setSni("example.com");
        conn.update(300, true);

        ConnectionSnapshot snapshot = conn.snapshot();
        String json = JsonUtils.snapshotsToJson(List.of(snapshot));

        assertThat(json).contains("\"srcIp\": \"10.0.0.1\"");
        assertThat(json).contains("\"dstIp\": \"10.0.0.2\"");
        assertThat(json).contains("\"srcPort\": 8080");
        assertThat(json).contains("\"dstPort\": 80");
        assertThat(json).contains("\"protocol\": \"TCP\"");
        assertThat(json).contains("\"application\": \"HTTP\"");
        assertThat(json).contains("\"sni\": \"example.com\"");
        assertThat(json).contains("\"packetCount\": 1");
        assertThat(json).contains("\"bytes\": 300");
    }

    @Test
    void testValidation() {
        assertThatThrownBy(() -> new ConnectionSnapshot(
            null, ConnectionState.NEW, AppType.UNKNOWN, "", 0, 0, 0, 0, null, null, PacketAction.FORWARD, false, false, false
        )).isInstanceOf(NullPointerException.class);
    }
}
