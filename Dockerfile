# Stage 1: Build and verify the self-contained shaded JAR
FROM maven:3.9.9-eclipse-temurin-17 AS builder

WORKDIR /workspace

# Cache Maven dependencies before copying source files
COPY java/pom.xml java/pom.xml
RUN mvn -f java/pom.xml -B dependency:go-offline

COPY java/src java/src
COPY test_dpi.pcap test_dpi.pcap

RUN mvn -f java/pom.xml -B clean package

# Stage 2: Minimal Java 17 runtime without Maven or test fixtures
FROM eclipse-temurin:17-jre-jammy

RUN groupadd -r analyzer && useradd -r -g analyzer -d /app analyzer \
    && mkdir -p /app /data \
    && chown -R analyzer:analyzer /app /data

COPY --from=builder --chown=analyzer:analyzer /workspace/java/target/packet-analyzer.jar /app/packet-analyzer.jar

USER analyzer
WORKDIR /data

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "/app/packet-analyzer.jar"]
CMD ["--help"]
