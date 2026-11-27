package packetanalyzer.model;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CanonicalFlowKeyTest {

    @Test
    void testForwardAndReverseProduceIdenticalCanonicalKey() {
        FiveTuple forward = new FiveTuple("192.168.1.100", "142.250.190.46", 54321, 443, 6);
        FiveTuple reverse = forward.reverse();

        CanonicalFlowKey forwardKey = CanonicalFlowKey.from(forward);
        CanonicalFlowKey reverseKey = CanonicalFlowKey.from(reverse);

        assertThat(forwardKey).isEqualTo(reverseKey);
        assertThat(reverseKey).isEqualTo(forwardKey);
        assertThat(forwardKey.hashCode()).isEqualTo(reverseKey.hashCode());

        // Endpoints must match canonically
        assertThat(forwardKey.getLowerEndpoint()).isEqualTo(reverseKey.getLowerEndpoint());
        assertThat(forwardKey.getUpperEndpoint()).isEqualTo(reverseKey.getUpperEndpoint());
        assertThat(forwardKey.getProtocol()).isEqualTo(6);

        // Lower endpoint should be 142.250.190.46:443 (lexicographically smaller)
        assertThat(forwardKey.getLowerEndpoint().ip()).isEqualTo("142.250.190.46");
        assertThat(forwardKey.getLowerEndpoint().port()).isEqualTo(443);
        assertThat(forwardKey.getUpperEndpoint().ip()).isEqualTo("192.168.1.100");
        assertThat(forwardKey.getUpperEndpoint().port()).isEqualTo(54321);
    }

    @Test
    void testEndpointOrderingDeterminism() {
        // Endpoints with same IP, different ports
        Endpoint ep1 = new Endpoint("10.0.0.1", 8080);
        Endpoint ep2 = new Endpoint("10.0.0.1", 80);

        CanonicalFlowKey key1 = new CanonicalFlowKey(ep1, ep2, 6);
        CanonicalFlowKey key2 = new CanonicalFlowKey(ep2, ep1, 6);

        assertThat(key1).isEqualTo(key2);
        assertThat(key1.getLowerEndpoint()).isEqualTo(ep2); // Port 80 < 8080
        assertThat(key1.getUpperEndpoint()).isEqualTo(ep1);
    }

    @Test
    void testDifferentProtocolsRemainDistinct() {
        CanonicalFlowKey tcpKey = CanonicalFlowKey.of("10.0.0.1", 53, "8.8.8.8", 53, 6);
        CanonicalFlowKey udpKey = CanonicalFlowKey.of("10.0.0.1", 53, "8.8.8.8", 53, 17);

        assertThat(tcpKey).isNotEqualTo(udpKey);
        assertThat(tcpKey.getProtocol()).isEqualTo(6);
        assertThat(udpKey.getProtocol()).isEqualTo(17);
    }

    @Test
    void testDifferentPortsRemainDistinct() {
        CanonicalFlowKey flowA = CanonicalFlowKey.of("192.168.1.1", 5000, "192.168.1.2", 80, 6);
        CanonicalFlowKey flowB = CanonicalFlowKey.of("192.168.1.1", 5001, "192.168.1.2", 80, 6);

        assertThat(flowA).isNotEqualTo(flowB);
    }

    @Test
    void testDifferentIpsRemainDistinct() {
        CanonicalFlowKey flowA = CanonicalFlowKey.of("192.168.1.10", 443, "10.0.0.1", 50000, 6);
        CanonicalFlowKey flowB = CanonicalFlowKey.of("192.168.1.11", 443, "10.0.0.1", 50000, 6);

        assertThat(flowA).isNotEqualTo(flowB);
    }

    @Test
    void testSameEndpointsSelfTraffic() {
        CanonicalFlowKey self = CanonicalFlowKey.of("127.0.0.1", 8080, "127.0.0.1", 8080, 6);
        assertThat(self.getLowerEndpoint()).isEqualTo(self.getUpperEndpoint());
        assertThat(self.getLowerEndpoint().ip()).isEqualTo("127.0.0.1");
        assertThat(self.getLowerEndpoint().port()).isEqualTo(8080);
    }

    @Test
    void testHashCollisionsDoNotMakeDifferentFlowsEqual() {
        // Construct mock flows with distinct parameters
        CanonicalFlowKey flow1 = CanonicalFlowKey.of("1.1.1.1", 1000, "2.2.2.2", 2000, 6);
        CanonicalFlowKey flow2 = CanonicalFlowKey.of("1.1.1.1", 1001, "2.2.2.2", 2000, 6);

        // Even if hash codes were forced to collide, equals must differentiate
        assertThat(flow1.equals(flow2)).isFalse();
        assertThat(flow2.equals(flow1)).isFalse();
    }

    @Test
    void testIPv4AndIPv6Handling() {
        // IPv6 endpoints with mixed casing
        CanonicalFlowKey ipv6Forward = CanonicalFlowKey.of("2001:0DB8::1", 443, "fe80::215:5dff:fe17", 54321, 6);
        CanonicalFlowKey ipv6Reverse = CanonicalFlowKey.of("FE80::215:5DFF:FE17", 54321, "2001:0db8::1", 443, 6);

        assertThat(ipv6Forward).isEqualTo(ipv6Reverse);
        assertThat(ipv6Forward.hashCode()).isEqualTo(ipv6Reverse.hashCode());

        // IPv4 with whitespace
        CanonicalFlowKey ipv4Trimmed = CanonicalFlowKey.of(" 192.168.1.1 ", 80, " 10.0.0.1 ", 9000, 6);
        CanonicalFlowKey ipv4Clean = CanonicalFlowKey.of("192.168.1.1", 80, "10.0.0.1", 9000, 6);

        assertThat(ipv4Trimmed).isEqualTo(ipv4Clean);
    }

    @Test
    void testEndpointValidation() {
        assertThatThrownBy(() -> new Endpoint(null, 80))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("ip cannot be null");

        assertThatThrownBy(() -> new Endpoint("10.0.0.1", -1))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Port must be between 0 and 65535");

        assertThatThrownBy(() -> new Endpoint("10.0.0.1", 65536))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Port must be between 0 and 65535");
    }

    @Test
    void testFiveTupleToCanonicalMethod() {
        FiveTuple tuple = new FiveTuple("10.1.2.3", "172.16.0.5", 12345, 8080, 6);
        CanonicalFlowKey canonical = tuple.toCanonical();

        assertThat(canonical).isEqualTo(CanonicalFlowKey.from(tuple));
        assertThat(canonical).isEqualTo(tuple.reverse().toCanonical());
    }

    @Test
    void testToFiveTupleConversion() {
        CanonicalFlowKey canonical = CanonicalFlowKey.of("192.168.1.2", 80, "192.168.1.1", 9000, 6);
        FiveTuple tuple = canonical.toFiveTuple();

        assertThat(tuple.getSrcIp()).isEqualTo(canonical.getLowerEndpoint().ip());
        assertThat(tuple.getSrcPort()).isEqualTo(canonical.getLowerEndpoint().port());
        assertThat(tuple.getDstIp()).isEqualTo(canonical.getUpperEndpoint().ip());
        assertThat(tuple.getDstPort()).isEqualTo(canonical.getUpperEndpoint().port());
        assertThat(tuple.getProtocol()).isEqualTo(6);
    }

    @Test
    void testMapAndSetBehavior() {
        CanonicalFlowKey forward = CanonicalFlowKey.of("192.168.1.100", 5000, "10.0.0.1", 80, 6);
        CanonicalFlowKey reverse = CanonicalFlowKey.of("10.0.0.1", 80, "192.168.1.100", 5000, 6);

        Set<CanonicalFlowKey> set = new HashSet<>();
        set.add(forward);
        assertThat(set).contains(reverse);
        assertThat(set).hasSize(1);

        Map<CanonicalFlowKey, String> map = new HashMap<>();
        map.put(forward, "SESSION-1");
        assertThat(map.get(reverse)).isEqualTo("SESSION-1");
    }
}
