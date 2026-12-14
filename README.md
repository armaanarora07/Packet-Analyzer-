# Packet Analyzer — Java DPI & Traffic Analysis Engine

![Java](https://img.shields.io/badge/Java-17%2B-blue.svg)

A modular Deep Packet Inspection (DPI) and network traffic analysis engine written in Java 17+. The system processes offline PCAP network captures, dissects protocol layers (Ethernet II, IPv4, TCP, UDP), tracks stateful bidirectional conversational flows, performs cleartext Layer-7 application classification (TLS SNI, HTTP Host, DNS queries), and enforces security policies with binary PCAP output generation.

The project features dual execution engines exposed through a unified CLI: a deterministic **sequential baseline engine** (`DpiEngine`) and a **multi-threaded pipeline engine** (`ConcurrentDpiEngine`) with flow-affinity routing, bounded worker queues, global backpressure, and monotonic packet resequencing. It also provides SLF4J Simple operational logging, an embedded HTTP REST API (`/api/stats`, `/api/flows`, `/health`, and Prometheus `/metrics`) with a static web dashboard, a multi-stage non-root Docker image, GitHub Actions CI/CD validation, and a reproducible benchmarking and diagnostics framework.

---

## Table of Contents

- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Core Engineering Concepts](#core-engineering-concepts)
  - [1. Five-Tuple Flow Identification & Bidirectional Symmetry](#1-five-tuple-flow-identification--bidirectional-symmetry)
  - [2. Flow-Affinity Worker Partitioning](#2-flow-affinity-worker-partitioning)
  - [3. Producer-Consumer Pipeline & Context Isolation](#3-producer-consumer-pipeline--context-isolation)
  - [4. Bounded Queues & Backpressure Management](#4-bounded-queues--backpressure-management)
  - [5. Ordered Packet Resequencing](#5-ordered-packet-resequencing)
  - [6. Graceful Termination & Failure Propagation](#6-graceful-termination--failure-propagation)
- [Performance & Diagnostics (Milestone 2)](#performance--diagnostics-milestone-2)
  - [Benchmarking Methodology](#benchmarking-methodology)
  - [100,000-Packet Profiling Run Observations](#100000-packet-profiling-run-observations)
  - [Technical Analysis: Workload Characteristics and Engine Trade-offs](#technical-analysis-workload-characteristics-and-engine-trade-offs)
  - [Latency Measurement & Telemetry](#latency-measurement--telemetry)
  - [Memory Profiling & Allocation Analysis](#memory-profiling--allocation-analysis)
  - [Packet Conservation Diagnostics](#packet-conservation-diagnostics)
  - [JFR-Guided Allocation Optimizations](#jfr-guided-allocation-optimizations)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Building the Project](#building-the-project)
- [CLI Usage and Examples](#cli-usage-and-examples)
  - [CLI Options Reference](#cli-options-reference)
  - [1. Sequential and Concurrent PCAP Inspection](#1-sequential-and-concurrent-pcap-inspection)
  - [2. Rule Enforcement & Filtered PCAP Export](#2-rule-enforcement--filtered-pcap-export)
  - [3. Embedded REST API, Web Dashboard & Prometheus Metrics](#3-embedded-rest-api-web-dashboard--prometheus-metrics)
  - [4. Reproducible Benchmark Execution](#4-reproducible-benchmark-execution)
- [Docker Usage](#docker-usage)
- [Logging, Testing & CI/CD](#logging-testing--cicd)
- [Repository Structure](#repository-structure)
- [Current Scope & Limitations](#current-scope--limitations)
- [Project Roadmap](#project-roadmap)

---

## Key Features

- **Layer-by-Layer Protocol Dissection:** Custom binary decoders for Ethernet II frames, IPv4 headers (IPv4-only; variable IHL, TTL, flags, and fragment offset), TCP segments (sequence/ACK numbers, data offset, flags, window size), and UDP datagrams. Non-IPv4 and non-TCP/UDP frames pass through as uninspected non-flow packets.
- **Stateful Bidirectional Flow Tracking:** Tracks conversation lifecycles (`NEW`, `ESTABLISHED`, `CLASSIFIED`, `BLOCKED`, `CLOSED`) using immutable `FiveTuple` representations, ensuring forward and reverse packets correlate to a single logical session while keeping `BLOCKED` enforced across subsequent FIN/RST packets.
- **Cleartext Deep Packet Inspection (DPI):**
  - **TLS SNI Extraction:** Extracts Server Name Indication (SNI) hostnames from supported TLS Client Hello handshakes without decryption.
  - **HTTP Host Identification:** Extracts cleartext `Host:` headers from HTTP requests; unrecognized cleartext hosts classify as `HTTP` rather than falling back to `HTTPS`.
  - **DNS Query Extraction:** Decodes question sections from port 53 UDP traffic.
  - **Application Classifier:** Maps hostnames and fallback ports to 17 named service categories (`Google`, `YouTube`, `Facebook`, `Instagram`, `Twitter/X`, `Netflix`, `Amazon`, `Microsoft`, `Apple`, `WhatsApp`, `Telegram`, `TikTok`, `Spotify`, `Zoom`, `Discord`, `GitHub`, `Cloudflare`) alongside generic `HTTP`, `HTTPS`, `DNS`, and `TLS`.
- **Rule Enforcement & Policy Filtering:** Blocks traffic by Source IP, Destination Port, Application Type, or Wildcard Domains (e.g. `*.tiktok.com`), loaded via CLI flags or rules files, emitting filtered binary PCAPs of forwarded traffic.
- **Concurrent Processing Engine (`ConcurrentDpiEngine`):**
  - Deterministic flow-affinity dispatching pinning connections to dedicated workers via hash-based flow partitioning.
  - Thread-confined `WorkerContext` avoiding shared flow-table locking through partitioned, worker-local connection state.
  - Bounded input queues per worker with cumulative saturation tracking.
  - Global counting semaphore enforcing in-flight memory boundaries (`maxInFlightPackets()`).
  - Monotonic `PacketResequencer` restoring arrival packet order for PCAP writes.
- **Performance & Diagnostics Suite:** Built-in benchmarking framework (`BenchmarkSuite`), custom logarithmic latency histograms (`LatencyHistogram`), JVM heap & GC allocation profilers (`MemoryProfiler`, `DpiMemorySampler`), and packet conservation diagnostics (`EngineDiagnosticsReport`).
- **Operational Observability & Packaging:** Zero-dependency REST API (`/api/stats`, `/api/flows`, `/health`), Prometheus `0.0.4` `/metrics` exposition, static Web Dashboard, SLF4J Simple operational logging (`simplelogger.properties`), multi-stage non-root Docker image, and two-job GitHub Actions CI.

---

## System Architecture

The following diagram illustrates the complete processing architecture, highlighting both the single-threaded baseline and the multi-threaded pipeline:

```mermaid
flowchart TD
    subgraph Ingestion ["1. Ingestion & Dissection"]
        A["PCAP Source<br/>(PCAP File / Replay Input)"] --> B["DefaultPcapReader<br/>(Header & Endianness)"]
        B --> C["PacketParser<br/>(Ethernet II ➔ IPv4 ➔ TCP/UDP)"]
    end

    subgraph Identification ["2. Flow Identification & Routing"]
        C --> D["FiveTuple & CanonicalFlowKey<br/>(srcIp, dstIp, srcPort, dstPort, protocol)"]
        D --> E{"Execution Engine"}
    end

    subgraph SequentialPath ["Sequential Execution Path (DpiEngine)"]
        E -->|"Sequential Baseline"| F["Single-Threaded DpiProcessor"]
        F --> G["Global ConnectionTracker<br/>(State, Lifecycles, SNI)"]
        G --> H["RuleManager<br/>(IP, Port, App, Domain Filtering)"]
        H --> I["Direct PCAP Writer<br/>(Filtered Output)"]
    end

    subgraph ConcurrentPath ["Concurrent Pipeline Path (ConcurrentDpiEngine)"]
        E -->|"Concurrent Pipeline"| J["PacketDispatcher<br/>(Hash-Based Flow Partitioning)"]
        J --> K["BoundedQueue 0..N<br/>(Worker Ingestion Queues)"]
        K --> L["Worker Threads 0..N<br/>(Thread-Confined WorkerContext)"]
        L --> M["Worker-Local ConnectionTracker & Rules<br/>(Thread-Confined State)"]
        M --> N["PacketResequencer<br/>(Restores Arrival Sequence Order)"]
        N --> O["OrderedPcapWriter<br/>(Dedicated Writer Thread)"]
    end

    subgraph Observability ["3. Observability & Reporting"]
        G --> P["DpiStatistics & REST API / Dashboard<br/>(/api/stats, /api/flows, /health, /metrics)"]
        M --> P
        N --> Q["EngineDiagnosticsReport & Telemetry<br/>(Latency, Memory, Conservation)"]
    end
```

---

## Core Engineering Concepts

The concurrent engine is engineered around flow affinity, thread isolation, and deterministic packet reassembly:

```mermaid
flowchart LR
    subgraph Producer ["Producer Thread (Dispatcher)"]
        PcapIn["PCAP Packets"] --> Dissect["PacketParser"]
        Dissect --> SemCheck{"Global In-Flight Semaphore<br/>(EngineConfig maxInFlightPackets)"}
        SemCheck -->|"Acquire Permit"| Route["WorkerRouter<br/>(hash(FlowKey) % N)"]
        SemCheck -.->|"Limit Reached<br/>Blocks Producer"| Backpressure["Backpressure Saturation"]
    end

    subgraph Queues ["Bounded Worker Queues"]
        Route -->|"Enqueue PacketJob"| Q0["BoundedQueue 0<br/>(Capacity B)"]
        Route -->|"Enqueue PacketJob"| Q1["BoundedQueue 1<br/>(Capacity B)"]
        Route -->|"Enqueue PacketJob"| QN["BoundedQueue N-1<br/>(Capacity B)"]
        Q0 -.->|"Queue Full<br/>Blocks Dispatcher"| Backpressure
    end

    subgraph Workers ["Parallel Worker Threads (Thread-Confined Context)"]
        Q0 -->|"dequeue"| W0["Worker 0<br/>DpiProcessor"]
        Q1 -->|"dequeue"| W1["Worker 1<br/>DpiProcessor"]
        QN -->|"dequeue"| WN["Worker N-1<br/>DpiProcessor"]

        W0 --> W0State["Local FlowTracker<br/>& Rule Evaluator"]
        W1 --> W1State["Local FlowTracker<br/>& Rule Evaluator"]
        WN --> WNState["Local FlowTracker<br/>& Rule Evaluator"]
    end

    subgraph Ordering ["Ordering & Drainage Pipeline"]
        W0State -->|"PacketCompletion"| Reseq["PacketResequencer<br/>(Sequence Buffer: seq 0, 1, 2...)"]
        W1State -->|"PacketCompletion"| Reseq
        WNState -->|"PacketCompletion"| Reseq

        Reseq -->|"Next Contiguous Sequence"| Writer["OrderedPcapWriter<br/>(Single Drainer Thread)"]
        Reseq -->|"Release Permit<br/>(Dropped / Corrupt Packet)"| SemCheck
        Writer -->|"Release Permit<br/>(Written Packet)"| SemCheck
        Writer --> PcapOut["Ordered Output PCAP"]
    end
```

### 1. Five-Tuple Flow Identification & Bidirectional Symmetry
A network flow is uniquely keyed by its 5-tuple: `(Source IP, Destination IP, Source Port, Destination Port, Protocol)`. The `FiveTuple` class is strictly immutable, precomputes its 32-bit hash code during construction, and supports symmetric bidirectional lookup via `FiveTuple.reverse()`. This guarantees that both directions of a TCP/UDP conversation (client $\leftrightarrow$ server) map to the exact same state record.

### 2. Flow-Affinity Worker Partitioning
To avoid shared flow-table locking across threads, the `PacketDispatcher` applies hash-based flow partitioning using modulo arithmetic on the flow's canonical key (`WorkerRouter.route(flowKey)`). All packets belonging to a flow are routed deterministically to the same worker thread. Corrupt or non-flow frames (e.g. ARP) bypass flow tracking and are dispatched via round-robin.

### 3. Producer-Consumer Pipeline & Context Isolation
Each worker thread executes within an isolated `WorkerContext`. Each context owns its private `ConnectionTracker`, rule evaluation cache, and statistics collector. By confining flow-tracking state to individual worker threads, workers update TCP handshakes, inspect payloads, and evaluate rules without contending for shared flow-table locks. (Pipeline handoffs still use standard thread coordination when pulling from bounded queues and submitting completions to the resequencer).

### 4. Bounded Queues & Backpressure Management
Workers consume from dedicated `BoundedQueue<PacketJob>` instances:
- **Two-Tier Backpressure:** If a worker queue fills up, the dispatcher thread blocks on the queue's internal condition. Additionally, a global counting semaphore (`EngineConfig.maxInFlightPackets()`) restricts total unretired packets across the entire system.
- **Accurate Saturation Accounting:** `BoundedQueue` increments saturation counters and tracks cumulative blocked durations strictly when the producer actually waits.

### 5. Ordered Packet Resequencing
Parallel worker execution introduces packet completion reordering due to variable inspection latencies. `PacketResequencer` buffers completed tokens and enforces strictly monotonic advancement ($0, 1, 2, ...$):
- Forwarded packets are handed off in arrival sequence order to a single `OrderedPcapWriter` thread.
- Dropped or corrupt packets advance the sequence counter without disk writes, immediately retiring their in-flight permit.

### 6. Graceful Termination & Failure Propagation
Engine shutdown coordinates poison-pill packet markers across all queues. Worker exceptions (such as parser failures) are captured into an atomic failure slot, tripping an abort latch that immediately drains pending queues and propagates the root exception to the caller.

---

## Performance & Diagnostics (Milestone 2)

### Benchmarking Methodology
The M2 benchmarking framework (`BenchmarkSuite`) provides reproducible performance evaluation:
- **In-Memory Mode:** Pre-allocates synthetic packet buffers to isolate CPU and thread synchronization performance from disk I/O and OS file cache noise.
- **File I/O Mode:** Reads directly from capture files on disk for end-to-end operational measurement.
- **Warmup & Measurement Rounds:** Warmup iterations prime the JVM HotSpot C2 compiler before timed measurement rounds begin.

### 100,000-Packet Profiling Run Observations

The following execution times were recorded during an active JFR profiling session of the completed M2 engine:

| Engine Configuration | Average Execution Time | Baseline Ratio | Observation Notes |
| :--- | :---: | :---: | :--- |
| **Sequential (`DpiEngine`)** | **92.6 ms** | **1.00× (Baseline)** | Single-threaded in-memory processing |
| **Concurrent — 1 Worker** | 335.0 ms | 3.62× | Thread handoff & queue coordination overhead |
| **Concurrent — 2 Workers** | 221.5 ms | 2.39× | Two worker threads sharing dispatched jobs |
| **Concurrent — 4 Workers** | 230.1 ms | 2.48× | Comparable duration to two-worker configuration |
| **Concurrent — 8 Workers** | 533.7 ms | 5.76× | Increased synchronization and resequencer lock contention |

**Profiling Conditions:**
- **Profiling Context:** Captured during an active Java Flight Recorder (JFR) profiling session.
- **Workload:** 100,000 synthetic packets (Mode: `IN_MEMORY`, Baseline scenario, 1,000 unique 5-tuples).
- **Rounds:** 3 warmup iterations, 7 timed measurement iterations.
- **Platform:** Windows 11, Java 23.0.1 (Oracle HotSpot 64-Bit Server VM), 12 logical cores.

### Technical Analysis: Workload Characteristics and Engine Trade-offs
The recorded execution times demonstrate that the sequential engine completes this synthetic workload faster than the concurrent engine. This profile reflects specific architectural trade-offs:

1. **Minimal Per-Packet Workload:** Processing each synthetic packet (header parsing, FiveTuple hash lookup, cleartext TLS SNI slice) requires minimal computational work.
2. **Synchronization and Queue Coordination:** In the concurrent engine, each packet undergoes queue synchronization (`BoundedQueue` locks and conditions), global in-flight semaphore operations, and resequencer buffer insertions. Because the per-packet inspection work is minimal, these coordination costs exceed the parallelization savings.
3. **Producer Ingestion Boundary:** The single dispatcher thread parses and routes each frame sequentially. Profiling indicates that under this workload, the dispatcher thread accounts for the majority of CPU execution samples, pacing downstream worker threads.

> [!NOTE]
> Computationally heavier DPI workloads (such as deep payload regex evaluation, payload decompression, or cryptographic verification) represent a scenario where multi-threaded pipeline concurrency may provide throughput benefits. For the lightweight cleartext packet dissection evaluated in this benchmark, a cache-localized single-threaded pipeline avoids inter-thread handoff overhead and completes faster.

### Latency Measurement & Telemetry
The concurrent engine records per-packet microsecond timing via `WorkerLatencyTracker`:
- **Queue Transit Latency:** Duration spent waiting inside `BoundedQueue` before worker acquisition.
- **Worker Execution Latency:** Time spent actively executing DPI and rule evaluation.
- **Custom Logarithmic Histograms:** `LatencyHistogram` uses a zero-allocation, fixed-memory layout pre-allocating 488 bucket counters (~3.9 KB). It uses 16 sub-buckets per octave ($2^k$) spanning 10 ns to 17 seconds, bounding theoretical quantization error to $\le 3.125\%$ without runtime heap allocations.

### Memory Profiling & Allocation Analysis
`MemoryProfiler` and `DpiMemorySampler` capture allocation behavior during engine execution:
- **Thread-Allocated Bytes:** Uses `ThreadMXBean.getThreadAllocatedBytes()` to record cumulative allocated bytes per worker thread (this reflects thread-level cumulative allocation volume rather than retained heap size or granular per-component allocations).
- **GC Overhead Tracking:** Captures Garbage Collector pause cycles and elapsed pause durations across Young and Old generations.
- **Heap Pool Sampling:** Measures Eden, Survivor, and Tenured pool peaks at configurable millisecond intervals.

### Packet Conservation Diagnostics
`EngineDiagnosticsReport` enforces deterministic packet accounting invariants across all execution paths:
$$\text{Total Input} = \text{Corrupt} + \text{Non-Flow} + \text{Routed}$$
$$\text{Routed} = \text{Worker Processed} + \text{Unprocessed}$$
$$\text{Worker Processed} = \text{Worker Forwarded} + \text{Rule Dropped}$$
$$\text{Global Forwarded} = \text{Worker Forwarded} + \text{Non-Flow Forwarded} = \text{Written to PCAP (when PCAP output is enabled)}$$

### JFR-Guided Allocation Optimizations
Using Java Flight Recorder (`jfr`), hot-path allocation sources were identified and optimized during Milestone 2.5:
- **Optimization A (MAC Address Formatting):** Replaced repeated `String.format("%02x")` calls in `NetworkUtils.formatMac()` with direct hexadecimal character array lookups, eliminating intermediate `Formatter` and `StringBuilder` allocations.
- **Optimization B (Eager FiveTuple Caching):** Initialized `FiveTuple` eagerly once during `ParsedPacket` construction, removing duplicate `FiveTuple` and `Optional` construction along the identified dispatcher and worker access path (without eliminating initial per-packet tuple allocation).
- **Resequencer Profiling Observations:** JFR analysis revealed that `PacketResequencer` currently boxes primitive sequence numbers into `java.lang.Long` keys inside a `ConcurrentHashMap` wrapped by an exclusive `ReentrantLock`. A lock-free ring-buffer redesign was evaluated and deferred as a possible future architectural optimization.

---

## Getting Started

### Prerequisites
- **Java Development Kit (JDK):** Version 17 or higher (tested on OpenJDK 17 / Eclipse Temurin 17 and JDK 23).
- **Maven:** Version 3.8+ (or use the included Maven Wrapper targeting Maven 3.9.9). No system `libpcap` installation is required for offline PCAP processing (`DefaultPcapReader` uses pure Java I/O).
- **Docker (Optional):** Docker 20+ for multi-stage container builds and containerized execution.

### Building the Project
Navigate to the `java` directory and build using the Maven Wrapper:

#### Windows (PowerShell)
```powershell
cd java
.\mvnw.cmd clean verify
```

#### Linux / macOS
```bash
cd java
chmod +x mvnw
./mvnw clean verify
```

The build compiles the code, executes the full JUnit 5 test suite, and packages the self-contained shaded executable JAR:
`java/target/packet-analyzer.jar`

---

## CLI Usage and Examples

Commands below assume the `java` directory as the working directory (or adjust the paths when running from the repository root).

### CLI Options Reference

| Option / Argument | Description |
|---|---|
| `<input.pcap>` | Required source PCAP file to inspect (first positional argument). |
| `[output.pcap \| packet_limit]` | Optional second positional argument: integer sets a packet limit, otherwise treated as output PCAP path. |
| `--engine <sequential\|concurrent>` | Selects execution engine (`sequential` is default). |
| `--workers <n>` | Worker thread count (positive integer; requires `--engine concurrent`). |
| `--queue-capacity <n>` | Bounded queue capacity per worker (positive integer; requires `--engine concurrent`). |
| `--block-ip <ip>` | Blocks packets originating from the specified source IP. |
| `--block-app <app>` | Blocks traffic classified as `<app>` (e.g. `YouTube`, `TikTok`). |
| `--block-domain <pattern>` | Blocks domains matching exact or wildcard pattern (e.g. `*.tiktok.com`). |
| `--block-port <port>` | Blocks destination TCP/UDP port (`1`–`65535`). |
| `--rules <file>` | Loads blocking rules from a rules file. |
| `--limit <n>` | Stops inspection after `n` packets. |
| `--server [port]` (aliases: `--dashboard`, `--serve`) | Starts the embedded HTTP server after batch processing completes (default port: `8080`). |
| `--port <port>`, `-p <port>` | Enables the HTTP server on the specified port (`1`–`65535`). |
| `--verbose`, `-v` | Logs `[BLOCKED]` packet events during processing. |
| `--benchmark` | Runs the M2 reproducible benchmarking suite (`BenchmarkRunner`). |
| `--help`, `-h` | Prints CLI usage and exits with status `0`. |

### 1. Sequential and Concurrent PCAP Inspection
Analyze a PCAP file with the default sequential engine:
```powershell
java -jar target/packet-analyzer.jar ..\test_dpi.pcap
```

Run with the concurrent engine (4 workers, bounded queue capacity 256) and inspect up to 50 packets:
```powershell
java -jar target/packet-analyzer.jar ..\test_dpi.pcap --engine concurrent --workers 4 --queue-capacity 256 --limit 50
```

### 2. Rule Enforcement & Filtered PCAP Export
Block traffic by Application, Wildcard Domain, IP, Port, or rules file and export forwarded packets to an output PCAP:
```powershell
# Block an application and wildcard domain in concurrent mode with verbose block logging
java -jar target/packet-analyzer.jar ..\test_dpi.pcap filtered.pcap --engine concurrent --workers 4 --block-app YouTube --block-domain "*.tiktok.com" --verbose

# Block traffic from a specific source IPv4 address (sequential default)
java -jar target/packet-analyzer.jar ..\test_dpi.pcap filtered.pcap --block-ip 192.168.1.50

# Load rules from file and block a destination TCP/UDP port
java -jar target/packet-analyzer.jar ..\test_dpi.pcap filtered.pcap --rules rules.txt --block-port 445
```

### 3. Embedded REST API, Web Dashboard & Prometheus Metrics
Process a capture file and then start the embedded JDK `HttpServer`:
```powershell
java -jar target/packet-analyzer.jar ..\test_dpi.pcap --engine concurrent --workers 2 --server 8080
```

Because this application executes offline batch processing, PCAP inspection **completes before** the HTTP server binds and starts serving requests (`Press Ctrl+C` or `SIGTERM` triggers clean shutdown).

| Endpoint | Format | What It Exposes |
|---|---|---|
| `GET /` | HTML/CSS/JS | Static web dashboard bundled inside `/dashboard/*`. |
| `GET /health` | `application/json` | Process readiness (`status: "UP"`, `mode: "offline-pcap-api"`, bound `port`, `uptimeSeconds`, completed `processedPackets`, `activeFlows`). |
| `GET /metrics` | `text/plain; version=0.0.4; charset=utf-8` | Prometheus text exposition (zero Prometheus client SDK dependencies). Combines completed-run DPI metrics (`dpi_packets_*`, `dpi_bytes_*`, `dpi_protocol_packets_total`, `dpi_active_flows`, bounded `dpi_app_flows{app="..."}`) with live runtime JVM metrics (`jvm_memory_heap_*`, `jvm_gc_*`, `process_uptime_seconds`). |
| `GET /api/stats` | `application/json` | Aggregated packet/byte counters, application distribution, and domain distribution from the completed run. |
| `GET /api/flows` | `application/json` | Array of tracked `ConnectionSnapshot` records retained in the flow table (5-tuple, protocol, app, SNI/host, counters, state, action). |

### 4. Reproducible Benchmark Execution
Execute the automated M2 benchmarking suite comparing sequential and multi-worker configurations:
```powershell
# Standard benchmark (100k packets, 3 warmup, 7 measurement rounds across 1, 2, 4, 8 workers)
java -jar target/packet-analyzer.jar --benchmark --packets 100000 --warmup 3 --iterations 7

# Benchmark in-memory with JSON export
java -jar target/packet-analyzer.jar --benchmark --packets 100000 --mode IN_MEMORY --json-out benchmark_results.json

# Benchmark with full latency, memory telemetry, and diagnostics
java -jar target/packet-analyzer.jar --benchmark --packets 100000 --workers 1,2,4,8 --track-latency --track-memory --track-diagnostics
```

---

## Docker Usage

The repository root [`Dockerfile`](Dockerfile) builds a two-stage container image:
- **Builder stage (`maven:3.9.9-eclipse-temurin-17`):** Resolves dependencies, copies `java/src` and `test_dpi.pcap`, runs `mvn -f java/pom.xml -B clean package` (executing the Maven test suite), and creates the shaded JAR.
- **Runtime stage (`eclipse-temurin:17-jre-jammy`):** Copies only `/app/packet-analyzer.jar` (excluding Maven, sources, and `test_dpi.pcap`), runs as dedicated non-root user `analyzer` with `WORKDIR /data`, exposes port `8080`, and sets `ENTRYPOINT ["java", "-jar", "/app/packet-analyzer.jar"]` with `CMD ["--help"]`.

Build the image from the repository root:
```powershell
docker build -t packet-analyzer:local .
```

Default CLI help:
```powershell
docker run --rm packet-analyzer:local
```

Sequential and concurrent PCAP processing with bind-mounted `/data` (Windows PowerShell):
```powershell
# Sequential run writing output PCAP to mounted directory
docker run --rm -v "${PWD}:/data" packet-analyzer:local /data/test_dpi.pcap /data/seq_output.pcap --block-app YouTube

# Concurrent run (4 workers) writing output PCAP to mounted directory
docker run --rm -v "${PWD}:/data" packet-analyzer:local /data/test_dpi.pcap /data/conc_output.pcap --engine concurrent --workers 4 --block-app YouTube
```

Start the API server in a container with host port mapping (`8080`) and read-only PCAP mount:
```powershell
docker run -d --name dpi-api -p 8080:8080 -v "${PWD}:/data:ro" packet-analyzer:local /data/test_dpi.pcap --engine concurrent --workers 2 --block-app YouTube --server 8080
curl.exe http://localhost:8080/health
curl.exe http://localhost:8080/metrics
curl.exe http://localhost:8080/api/stats
docker rm -f dpi-api
```

**Container Notes:**
- **Linux host permissions:** Because the container runs as non-root user `analyzer`, writing output PCAPs into a bind-mounted host directory requires write permission on that host directory or passing `--user "$(id -u):$(id -g)"`.
- **Windows Git Bash:** Prefix `docker run` commands with `MSYS_NO_PATHCONV=1` so Git Bash does not rewrite `/data/...` paths.

---

## Logging, Testing & CI/CD

### Operational Logging
Logging uses SLF4J API + SLF4J Simple configured via [`java/src/main/resources/simplelogger.properties`](java/src/main/resources/simplelogger.properties). Operational lifecycle logs, engine selection notices, error stack traces, and concurrent `--verbose` `[BLOCKED]` events are formatted with timestamps, thread names, and bracketed levels on **`stderr`**, keeping **`stdout`** clean for `--help`, statistics tables, and classification reports.

### Running Tests
The Maven suite executes **256 test cases across 38 test classes** (verified via `clean test package` with 0 failures, 0 errors, and 0 skipped tests):

```powershell
cd java

# Run the complete test suite and package the shaded JAR
.\mvnw.cmd clean test package

# Run API health, Prometheus metrics, and CLI tests
.\mvnw.cmd test "-Dtest=ApiServerTest,AppCliTest,LoggingConfigurationTest"

# Run concurrency and backpressure isolation tests
.\mvnw.cmd test "-Dtest=NetworkDiagnosticsTest,ConcurrentDpiEngineTest,BoundedQueueTest"

# Run end-to-end PCAP parsing and rule tests
.\mvnw.cmd test "-Dtest=DpiEngineEndToEndTest,RuleManagerTest,PacketParserTest"
```

### Key Verification Areas
- **Packet Dissection (`PacketParserTest`, `NetworkUtilsTest`):** Layer-2/3/4 decoding, flag extraction, truncated packet rejection, and MAC formatting.
- **Stateful Flow Tracking (`FiveTupleTest`, `ConnectionTrackerTest`, `CanonicalFlowKeyTest`):** Bidirectional symmetry, immutable hash stability, and timeout-based eviction.
- **Deep Packet Inspection (`PayloadExtractorsTest`, `ProtocolAndApplicationTest`):** TLS SNI, HTTP Host, DNS question extraction, and classification mappings.
- **Backpressure & Concurrency (`NetworkDiagnosticsTest`, `BoundedQueueTest`, `WorkerTest`):** Deterministic queue saturation, semaphore permit tracking, thread-confined context isolation, and packet accounting invariants.
- **End-to-End Pipeline, CLI & API (`DpiEngineEndToEndTest`, `AppCliTest`, `ApiServerTest`, `LoggingConfigurationTest`):** Real PCAP parity across sequential/concurrent modes, CLI validation, logging properties, `/health`, `/metrics` locale safety, `/api/stats`, and `/api/flows`.

### CI/CD Pipeline
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs automatically on `push` and `pull_request` targeting `main` with `permissions: contents: read`:
1. **`build` (`Build & Test`):** Sets up Temurin JDK 17 with Maven dependency caching, runs `./mvnw -B clean verify`, and executes a smoke test of the packaged shaded JAR against `test_dpi.pcap`.
2. **`docker` (`Docker Build & Runtime`, `needs: build`):** Builds `packet-analyzer:ci` from `Dockerfile`, verifies `--help`, and runs a concurrent smoke test against read-only mounted `test_dpi.pcap`.

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml     # Two-job CI workflow (Maven verify + Docker smoke tests)
├── .dockerignore                # Excludes build/benchmark artifacts; preserves test_dpi.pcap for tests
├── Dockerfile                   # Multi-stage Maven build -> non-root Java 17 JRE runtime
├── README.md                    # Primary project and operational documentation
├── test_dpi.pcap                # Sample capture fixture used by CLI and integration tests
├── docs/                        # Historical C++ reference and early Java migration notes
└── java/
    ├── pom.xml                  # Maven build configuration (Java 17, JUnit 5, Maven Shade Plugin)
    ├── mvnw / mvnw.cmd          # Maven 3.9.9 wrapper scripts
    └── src/
        ├── main/java/packetanalyzer/
        │   ├── App.java         # CLI entry point & argument parser
        │   ├── api/             # Embedded HttpServer, REST endpoints, /health, /metrics
        │   ├── benchmark/       # BenchmarkSuite, MemoryProfiler, DpiMemorySampler, LatencyHistogram
        │   ├── concurrent/      # ConcurrentDpiEngine, Workers, BoundedQueue, PacketResequencer
        │   ├── dpi/             # DpiEngine, DpiProcessor, extractors, ConnectionTracker
        │   ├── model/           # Immutable packets, headers, FiveTuple, AppType
        │   ├── parser/          # PacketParser (Ethernet II -> IPv4 -> TCP/UDP)
        │   ├── pcap/            # Pure-Java DefaultPcapReader & PcapWriter
        │   ├── routing/         # WorkerRouter flow-affinity hashing
        │   ├── rules/           # RuleManager (IP, port, app, domain filtering)
        │   └── stats/           # DpiStatistics & DpiStatsService
        ├── main/resources/      # simplelogger.properties & static web dashboard assets
        └── test/java/           # 38 JUnit 5 / AssertJ test suites (256 tests)
```

---

## Current Scope & Limitations

- **Offline PCAP Processing Only:** Processes offline PCAP capture files via pure Java I/O (`DefaultPcapReader`). Live NIC packet capture and kernel-bypass drivers (e.g. DPDK/AF_PACKET) are not implemented.
- **IPv4-Only L3 Dissection:** `PacketParser` decodes Ethernet II and IPv4 (`0x0800`). IPv6 (`0x86DD`) and non-IP/non-TCP/UDP frames pass through without flow tracking or L4/L7 inspection.
- **Cleartext Metadata Only / No QUIC Pipeline Inspection:** DPI targets cleartext TLS Client Hello SNI, HTTP `Host`, and DNS queries; encrypted payloads are not decrypted. `QuicSniExtractor` exists as an unreferenced helper class and is not wired into the DPI pipeline.
- **Post-Batch API & Metrics Semantics:** The embedded HTTP server starts only after offline PCAP processing completes. Exposed `dpi_*` metrics and `/api/stats` / `/api/flows` payloads reflect completed batch results rather than live streaming packet-pipeline telemetry. Corrupt L2 frames count toward `totalPackets` and `totalBytes` without incrementing forwarded or dropped counters.
- **Dispatcher Ingestion Ceiling & Resequencer Overhead:** Ingestion and Layer-2/3/4 dissection execute sequentially on the dispatcher thread, and `PacketResequencer` currently uses a `ReentrantLock`-guarded map with boxed `Long` sequence keys.
- **Startup-Static Plain-Text Logging:** Operational logs use `slf4j-simple` plain text configured at JVM startup via `simplelogger.properties` rather than dynamic runtime log-level reloads or JSON log encoding.

---

## Project Roadmap

```text
Milestone 1: Concurrent DPI Engine               [COMPLETED]
├── Worker pool with thread-confined contexts
├── Deterministic flow-affinity routing
├── Bounded queues with saturation tracking
└── Ordered packet resequencing & PCAP writer

Milestone 2: Performance and Diagnostics         [COMPLETED]
├── Reproducible benchmarking framework
├── Custom logarithmic latency histograms (p50, p90, p99, p99.9)
├── Memory profiling & GC telemetry
├── Packet conservation diagnostic invariants
└── JFR-guided hot-path micro-optimizations (A & B)

Milestone 3: Operational Engineering             [COMPLETED]
├── Unified CLI exposure for sequential and concurrent engines
├── SLF4J Simple operational logging configuration (simplelogger.properties)
├── Embedded GET /health and zero-dependency Prometheus 0.0.4 GET /metrics endpoints
├── Multi-stage non-root Docker image (Dockerfile & .dockerignore)
└── GitHub Actions CI/CD build, JAR smoke test, and Docker verification
```
