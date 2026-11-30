package packetanalyzer.util;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class NetworkUtilsTest {

    @Test
    @DisplayName("formatMac: Standard MAC address formatting")
    void testFormatMacStandard() {
        byte[] mac = new byte[]{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e};
        assertThat(NetworkUtils.formatMac(mac)).isEqualTo("00:1a:2b:3c:4d:5e");
    }

    @Test
    @DisplayName("formatMac: Lowercase hexadecimal formatting")
    void testFormatMacLowercase() {
        byte[] mac = new byte[]{(byte) 0xA1, (byte) 0xB2, (byte) 0xC3, (byte) 0xD4, (byte) 0xE5, (byte) 0xF6};
        assertThat(NetworkUtils.formatMac(mac)).isEqualTo("a1:b2:c3:d4:e5:f6");
    }

    @Test
    @DisplayName("formatMac: Preserves leading zeroes for octets < 16")
    void testFormatMacLeadingZeroes() {
        byte[] mac = new byte[]{0x01, 0x02, 0x03, 0x04, 0x05, 0x09};
        assertThat(NetworkUtils.formatMac(mac)).isEqualTo("01:02:03:04:05:09");
    }

    @Test
    @DisplayName("formatMac: All-zero and all-FF addresses")
    void testFormatMacAllZeroAndAllFF() {
        byte[] allZero = new byte[]{0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        assertThat(NetworkUtils.formatMac(allZero)).isEqualTo("00:00:00:00:00:00");

        byte[] allFF = new byte[]{(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
        assertThat(NetworkUtils.formatMac(allFF)).isEqualTo("ff:ff:ff:ff:ff:ff");
    }

    @Test
    @DisplayName("formatMac: Null and short input fallback to all-zero MAC")
    void testFormatMacFallback() {
        assertThat(NetworkUtils.formatMac(null)).isEqualTo("00:00:00:00:00:00");
        assertThat(NetworkUtils.formatMac(new byte[0])).isEqualTo("00:00:00:00:00:00");
        assertThat(NetworkUtils.formatMac(new byte[]{0x01, 0x02})).isEqualTo("00:00:00:00:00:00");
        assertThat(NetworkUtils.formatMac(new byte[]{0x01, 0x02, 0x03, 0x04, 0x05})).isEqualTo("00:00:00:00:00:00");
    }

    @Test
    @DisplayName("formatMac: Input array with more than 6 bytes formats first 6 bytes")
    void testFormatMacLongerArray() {
        byte[] mac = new byte[]{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, (byte) 0x80};
        assertThat(NetworkUtils.formatMac(mac)).isEqualTo("10:20:30:40:50:60");
    }
}
