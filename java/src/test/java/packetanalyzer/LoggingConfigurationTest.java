package packetanalyzer;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;

class LoggingConfigurationTest {

    @Test
    void testSimpleLoggerPropertiesPresentOnClasspathAndValid() throws IOException {
        Properties props = new Properties();
        try (InputStream is = getClass().getResourceAsStream("/simplelogger.properties")) {
            assertThat(is).as("/simplelogger.properties must exist on classpath").isNotNull();
            props.load(is);
        }

        assertThat(props.getProperty("org.slf4j.simpleLogger.defaultLogLevel")).isEqualTo("info");
        assertThat(props.getProperty("org.slf4j.simpleLogger.showDateTime")).isEqualTo("true");
        assertThat(props.getProperty("org.slf4j.simpleLogger.dateTimeFormat")).isNotBlank();
        assertThat(props.getProperty("org.slf4j.simpleLogger.showThreadName")).isEqualTo("true");
        assertThat(props.getProperty("org.slf4j.simpleLogger.showShortLogName")).isEqualTo("true");
        assertThat(props.getProperty("org.slf4j.simpleLogger.logFile")).isEqualTo("System.err");
    }
}
