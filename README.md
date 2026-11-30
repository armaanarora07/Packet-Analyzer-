# Packet Analyzer — Java DPI & Traffic Analysis Engine

![Java](https://img.shields.io/badge/Java-17%2B-blue.svg)

A modular Deep Packet Inspection (DPI) and network traffic analysis engine written in Java 17+. The system operates on PCAP network captures, dissects protocol layers (Ethernet II, IPv4, TCP, UDP), tracks stateful bidirectional conversational flows, performs cleartext Layer-7 application classification (TLS SNI, HTTP Host, DNS queries, QUIC), and enforces security policies with binary PCAP output generation.

The project features dual execution engines: a deterministic **sequential baseline engine** (`DpiEngine`) and a **multi-threaded pipeline engine** (`ConcurrentDpiEngine`) with flow-affinity routing, bounded worker queues, global backpressure, and monotonic packet resequencing. It includes an embedded HTTP REST API and web dashboard, alongside a reproducible benchmarking, latency measurement, and diagnostics framework.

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
  - [1. Basic PCAP Inspection](#1-basic-pcap-inspection)
  - [2. Rule Enforcement & Filtered PCAP Export](#2-rule-enforcement--filtered-pcap-export)
  - [3. Web Dashboard & Embedded REST API](#3-web-dashboard--embedded-rest-api)
  - [4. Reproducible Benchmark Execution](#4-reproducible-benchmark-execution)
- [Testing & Verification](#testing--verification)
- [Current Scope & Limitations](#current-scope--limitations)
- [Project Roadmap](#project-roadmap)

---

## Key Features

- **Layer-by-Layer Protocol Dissection:** Custom binary decoders for Ethernet II frames, IPv4 headers (handling variable IHL, TTL, and flags), TCP segments (sequence/ACK numbers, window size, flags), and UDP datagrams.
- **Stateful Bidirectional Flow Tracking:** Tracks conversation lifecycles (`NEW`, `ESTABLISHED`, `CLASSIFIED`, `CLOSED`) using immutable `FiveTuple` representations, ensuring forward and reverse flows correlate to a single logical session.
- **Cleartext Deep Packet Inspection (DPI):**
  - **TLS SNI Extraction:** Parses TLS 1.2/1.3 Client Hello handshakes to extract Server Name Indication (SNI) hostnames without decryption.
  - **HTTP Host Identification:** Extracts cleartext `Host:` headers from HTTP/1.x requests.
  - **DNS Query Extraction:** Decodes question sections from UDP port 53 packets.
  - **QUIC Handshake Inspection:** Detects QUIC Initial packets and extracts client SNI.
  - **Application Classifier:** Maps hostnames and ports to 17+ service signatures (Google, YouTube, Facebook, Netflix, Amazon, Apple, TikTok, Spotify, Discord, GitHub, Cloudflare, etc.).
- **Rule Enforcement & Policy Filtering:** Blocks traffic based on Source IP, Destination Port, Application Type, or Wildcard Domains (e.g. `*.tiktok.com`), generating filtered binary PCAPs of permitted traffic.
- **Concurrent Processing Engine (`ConcurrentDpiEngine`):**
  - Deterministic flow-affinity dispatching pinning connections to dedicated workers via hash-based flow partitioning.
  - Thread-confined `WorkerContext` avoiding shared flow-table locking through partitioned, worker-local connection state.
  - Bounded input queues per worker with cumulative saturation tracking.
  - Global counting semaphore enforcing in-flight memory boundaries.
  - Monotonic `PacketResequencer` restoring arrival packet order for PCAP writes.
- **Performance & Diagnostics Suite:** Built-in benchmarking framework (`BenchmarkSuite`), custom logarithmic latency histograms (`LatencyHistogram`), JVM heap & GC allocation profilers (`MemoryProfiler`, `DpiMemorySampler`), and packet conservation diagnostics (`EngineDiagnosticsReport`).
- **Zero-Dependency Web UI & API:** Built-in dashboard (HTML5/CSS3/Vanilla JS) and JSON REST API (`/api/stats`, `/api/flows`) powered exclusively by the JDK's embedded `HttpServer`.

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
        G --> P["DpiStatistics & REST API / Dashboard<br/>(/api/stats, /api/flows)"]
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
        Dissect --> SemCheck{"Global In-Flight Semaphore<br/>(EngineConfig inFlightLimit)"}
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
- **Two-Tier Backpressure:** If a worker queue fills up, the dispatcher thread blocks on the queue's internal condition. Additionally, a global counting semaphore (`EngineConfig.inFlightLimit()`) restricts total unretired packets across the entire system.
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
- **Java Development Kit (JDK):** Version 17 or higher (tested on OpenJDK 17 and JDK 23).
- **Maven:** Version 3.8+ (or use the included Maven Wrapper).

### Building the Project
Navigate to the `java` directory and compile using the Maven Wrapper:

#### Windows (PowerShell)
```powershell
cd java
.\mvnw.cmd clean test package
```

#### Linux / macOS
```bash
cd java
chmod +x mvnw
./mvnw clean test package
```

The build executes the automated test suite and produces the standalone executable JAR:
`java/target/packet-analyzer.jar`

---

## CLI Usage and Examples

All CLI commands are executed from the `java` directory.

### 1. Basic PCAP Inspection
Analyze a PCAP file and output traffic summaries and application classifications to standard output:
```bash
java -jar target/packet-analyzer.jar ../test_dpi.pcap
```

Limit analysis to the first 50 packets:
```bash
java -jar target/packet-analyzer.jar ../test_dpi.pcap 50
```

### 2. Rule Enforcement & Filtered PCAP Export
Block traffic by Application, Wildcard Domain, IP, or Port and write permitted traffic to an output PCAP:
```bash
# Block an application and wildcard domain with verbose per-packet logging
java -jar target/packet-analyzer.jar ../test_dpi.pcap filtered.pcap --block-app YouTube --block-domain "*.tiktok.com" --verbose

# Block traffic from a specific source IPv4 address
java -jar target/packet-analyzer.jar ../test_dpi.pcap filtered.pcap --block-ip 192.168.1.50

# Block a specific destination TCP/UDP port
java -jar target/packet-analyzer.jar ../test_dpi.pcap filtered.pcap --block-port 445
```

### 3. Web Dashboard & Embedded REST API
Process a capture file and launch the built-in HTTP server and analytics dashboard:
```bash
java -jar target/packet-analyzer.jar ../test_dpi.pcap --server 8080
```
- **Web Dashboard:** [http://localhost:8080/](http://localhost:8080/)
- **Metrics API:** [http://localhost:8080/api/stats](http://localhost:8080/api/stats)
- **Flows API:** [http://localhost:8080/api/flows](http://localhost:8080/api/flows)

### 4. Reproducible Benchmark Execution
Execute the automated M2 performance benchmarking suite comparing sequential and multi-worker configurations:
```bash
# Standard benchmark (100k packets, 3 warmup, 7 measurement rounds across 1, 2, 4, 8 workers)
java -jar target/packet-analyzer.jar --benchmark --packets 100000 --warmup 3 --iterations 7

# Benchmark in-memory with JSON export
java -jar target/packet-analyzer.jar --benchmark --packets 100000 --mode IN_MEMORY --json-out benchmark_results.json

# Benchmark with full latency, memory telemetry, and network diagnostics
java -jar target/packet-analyzer.jar --benchmark --packets 100000 --workers 1,2,4,8 --track-latency --track-memory --track-diagnostics
```

---

## Testing & Verification

The project test suite comprises **236 executed test cases across 35 test suites** (with 0 failures and 0 errors reported by Maven Surefire), verifying functional correctness, concurrency guarantees, and diagnostic boundaries.

```powershell
# Run the complete test suite
.\mvnw.cmd clean test

# Run concurrency and backpressure isolation tests
.\mvnw.cmd test -Dtest=NetworkDiagnosticsTest,ConcurrentDpiEngineTest,BoundedQueueTest

# Run end-to-end PCAP parsing and rule tests
.\mvnw.cmd test -Dtest=DpiEngineEndToEndTest,RuleManagerTest,PacketParserTest
```

### Key Verification Areas:
- **Packet Dissection (`PacketParserTest`, `NetworkUtilsTest`):** Layer-2/3/4 decoding, flag extraction, truncated packet rejection, and MAC formatting.
- **Stateful Flow Tracking (`FiveTupleTest`, `ConnectionTrackerTest`, `CanonicalFlowKeyTest`):** Bidirectional symmetry, immutable hash stability, and timeout-based eviction.
- **Deep Packet Inspection (`PayloadExtractorsTest`, `ProtocolAndApplicationTest`):** TLS SNI, HTTP Host, DNS question extraction, and classification mappings.
- **Backpressure & Concurrency (`NetworkDiagnosticsTest`, `BoundedQueueTest`, `WorkerTest`):** Deterministic queue saturation, semaphore permit tracking, thread-confined context isolation, and packet accounting invariants.
- **End-to-End Pipeline (`DpiEngineEndToEndTest`):** Real PCAP processing verifying packet counts, drop rates, and binary integrity of generated output PCAPs.

---

## Current Scope & Limitations

- **Dispatcher Ingestion Ceiling:** Ingestion and Layer-2/3/4 dissection are performed sequentially on the dispatcher thread. For lightweight packet workloads, dispatcher throughput caps overall processing speed.
- **Resequencer Synchronization Overhead:** `PacketResequencer` currently utilizes a `ConcurrentHashMap` wrapped by an exclusive `ReentrantLock`. Under high worker concurrency, worker threads experience lock contention when depositing completions.
- **Resequencer Allocation Overhead:** Sequence number tracking creates short-lived boxed `Long` keys and map nodes.
- **Cleartext Metadata Scope:** DPI inspection targets cleartext protocol handshakes (TLS SNI, HTTP Host, DNS). Encrypted transport payloads are **not** decrypted.
- **Capture File Scope:** The engine is designed for offline and replayed PCAP capture files; it does not support real-time network interface (NIC) capture or kernel-bypass drivers (e.g. DPDK/AF_PACKET).

---

## Project Roadmap

```
Milestone 1: Concurrent DPI Engine              [COMPLETED]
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

Milestone 3: Operational Engineering            [PLANNED]
├── Docker containerization and Linux environment verification
├── Structured logging implementation (JSON log format)
├── Application health checks and readiness probes
├── Runtime metrics export (evaluating Prometheus integration where justified)
└── CI/CD pipeline automation enhancements
```
