package packetanalyzer.concurrent;

import packetanalyzer.dpi.CompositeFlowRegistry;
import packetanalyzer.dpi.FlowRegistry;
import packetanalyzer.model.PacketAction;
import packetanalyzer.model.PacketJob;
import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;
import packetanalyzer.pcap.DefaultPcapReader;
import packetanalyzer.pcap.PcapReader;
import packetanalyzer.routing.WorkerRouter;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.stats.DpiStatistics;
import packetanalyzer.stats.DpiStatsService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Concurrent Deep Packet Inspection Engine orchestrating multi-threaded packet processing,
 * in-order packet resequencing, and dedicated single-threaded PCAP output writing.
 *
 * <p>Architecture:
 * <pre>
 * PcapReader (Ingestion Thread) [Controlled by inFlightSemaphore]
 *      |
 *      v
 * PacketDispatcher (Header Parse + CanonicalFlowKey + Symmetric Routing)
 *      |
 *      +---> BoundedQueue[0] ---> Worker[0] (Thread dpi-worker-0, WorkerContext 0)
 *      |
 *      +---> BoundedQueue[1] ---> Worker[1] (Thread dpi-worker-1, WorkerContext 1)
 *      |
 *     ...
 *      |
 *      +---> BoundedQueue[N-1] -> Worker[N-1] (Thread dpi-worker-N-1, WorkerContext N-1)
 *      |
 *      v (Completion outcomes: FORWARDED, DROPPED, NON_FLOW, CORRUPT)
 * PacketResequencer (Buffers out-of-order completions; retires dropped packets in order)
 *      |
 *      v (Contiguous in-order forwarded frames)
 * OrderedPcapWriter (Thread dpi-writer: writes to output .pcap and releases permits)
 * </pre>
 * </p>
 */
public class ConcurrentDpiEngine implements AutoCloseable {

    private static final Logger logger = LoggerFactory.getLogger(ConcurrentDpiEngine.class);

    private final EngineConfig config;
    private final RuleManager ruleManager;
    private final WorkerRouter router;
    private final List<WorkerContext> contexts;
    private final List<BoundedQueue<PacketJob>> workerQueues;
    private final List<Worker> workers;
    private final List<Thread> workerThreads;
    private final PacketDispatcher dispatcher;
    private final CompositeFlowRegistry compositeFlowRegistry;
    private final DpiStatistics nonFlowCorruptStatistics;
    private final Semaphore inFlightSemaphore;

    private final AtomicBoolean started = new AtomicBoolean(false);
    private final AtomicBoolean stopped = new AtomicBoolean(false);
    private final AtomicBoolean permitsReclaimed = new AtomicBoolean(false);
    private final AtomicReference<Throwable> writerFailure = new AtomicReference<>(null);
    private final AtomicReference<Throwable> drainerFailure = new AtomicReference<>(null);
    private final AtomicReference<Thread> activeIngestionThread = new AtomicReference<>(null);

    private PacketResequencer resequencer;
    private OrderedPcapWriter orderedPcapWriter;
    private volatile Thread drainerThread;

    public ConcurrentDpiEngine() {
        this(EngineConfig.defaultConfig(), new RuleManager());
    }

    public ConcurrentDpiEngine(EngineConfig config) {
        this(config, new RuleManager());
    }

    public ConcurrentDpiEngine(EngineConfig config, RuleManager ruleManager) {
        this.config = Objects.requireNonNull(config, "config cannot be null");
        this.ruleManager = ruleManager != null ? ruleManager : new RuleManager();
        this.router = new WorkerRouter(config.workerCount());

        this.contexts = WorkerContext.createPartitionedContexts(
            config.workerCount(),
            config.globalMaxConnections(),
            this.ruleManager
        );

        List<BoundedQueue<PacketJob>> queues = new ArrayList<>(config.workerCount());
        for (int i = 0; i < config.workerCount(); i++) {
            queues.add(new BoundedQueue<>(config.queueCapacity()));
        }
        this.workerQueues = Collections.unmodifiableList(queues);
        this.dispatcher = new PacketDispatcher(router, this.workerQueues);

        List<FlowRegistry> trackers = new ArrayList<>(config.workerCount());
        for (WorkerContext ctx : contexts) {
            trackers.add(ctx.getConnectionTracker());
        }
        this.compositeFlowRegistry = new CompositeFlowRegistry(trackers);
        this.nonFlowCorruptStatistics = new DpiStatistics();
        this.inFlightSemaphore = new Semaphore(config.maxInFlightPackets());

        this.workers = new ArrayList<>(config.workerCount());
        this.workerThreads = new ArrayList<>(config.workerCount());
    }

    public EngineResult processFile(String inputPath) throws IOException, InterruptedException {
        return processFile(inputPath, config.outputPath(), null);
    }

    public EngineResult processFile(String inputPath, Consumer<WorkerResult> resultConsumer) throws IOException, InterruptedException {
        return processFile(inputPath, config.outputPath(), resultConsumer);
    }

    public EngineResult processFile(String inputPath, String outputPath) throws IOException, InterruptedException {
        return processFile(inputPath, outputPath, null);
    }

    public EngineResult processFile(String inputPath, String outputPath, Consumer<WorkerResult> resultConsumer) throws IOException, InterruptedException {
        File inputFile = new File(inputPath);
        if (!inputFile.exists()) {
            throw new IOException("Input PCAP file does not exist: " + inputPath);
        }

        try (PcapReader reader = new DefaultPcapReader()) {
            reader.open(inputFile);
            return process(reader, outputPath, resultConsumer);
        }
    }

    public EngineResult process(PcapReader reader) throws IOException, InterruptedException {
        return process(reader, config.outputPath(), null);
    }

    public EngineResult process(PcapReader reader, Consumer<WorkerResult> resultConsumer) throws IOException, InterruptedException {
        return process(reader, config.outputPath(), resultConsumer);
    }

    /**
     * Core concurrent processing loop reading from {@link PcapReader}, dispatching to workers,
     * resequencing completion outcomes, and emitting in-order output to PCAP.
     *
     * @param reader         Open PCAP reader
     * @param outputPath     Optional output PCAP file path (or null if no file generation requested)
     * @param resultConsumer Optional thread-safe, non-blocking consumer receiving {@link WorkerResult} instances
     * @return Comprehensive {@link EngineResult}
     * @throws IOException              If an I/O error occurs reading or writing packets
     * @throws InterruptedException      If interrupted while dispatching
     * @throws WorkerExecutionException  If an unhandled worker error occurs
     */
    public EngineResult process(PcapReader reader, String outputPath, Consumer<WorkerResult> resultConsumer)
            throws IOException, InterruptedException {
        Objects.requireNonNull(reader, "reader cannot be null");
        if (!started.compareAndSet(false, true)) {
            throw new IllegalStateException("Engine has already been started or executed");
        }

        String effectiveOutputPath = outputPath != null && !outputPath.trim().isEmpty()
            ? outputPath
            : config.outputPath();

        activeIngestionThread.set(Thread.currentThread());
        long startNanos = System.nanoTime();
        this.resequencer = new PacketResequencer();

        // Initialize and start single-threaded OrderedPcapWriter if output file is requested,
        // or a lightweight sequential drainer thread when output writing is disabled
        if (effectiveOutputPath != null && !effectiveOutputPath.trim().isEmpty()) {
            PcapGlobalHeader gh = reader.getGlobalHeader();
            ByteOrder order = reader.getByteOrder();

            this.orderedPcapWriter = new OrderedPcapWriter(
                new File(effectiveOutputPath),
                gh,
                order,
                this.resequencer,
                this::handleWriterFailure
            );
            this.orderedPcapWriter.start();
        } else {
            // Lightweight completion consumer when output writing is disabled:
            // consumes in sequence order, retires completions, and recycles in-flight permits
            this.drainerThread = new Thread(this::runDrainerLoop, "dpi-drainer");
            this.drainerThread.start();
        }

        List<WorkerResult> collectedResults = config.retainResults()
            ? Collections.synchronizedList(new ArrayList<>())
            : null;

        Consumer<WorkerResult> combinedConsumer = result -> {
            if (collectedResults != null) {
                collectedResults.add(result);
            }
            if (resultConsumer != null) {
                resultConsumer.accept(result);
            }

            // Map worker result into completion token and submit to resequencer
            CompletionType type = result.isForwarded() ? CompletionType.FORWARDED : CompletionType.DROPPED;
            PacketCompletion completion = new PacketCompletion(
                result.sequenceNumber(),
                type,
                result.job().rawPacket(),
                result.action(),
                result.blockReason(),
                inFlightSemaphore::release
            );
            resequencer.submit(completion);
        };

        // Instantiate workers and start dedicated worker threads
        for (int i = 0; i < config.workerCount(); i++) {
            Worker worker = new Worker(
                contexts.get(i),
                workerQueues.get(i),
                combinedConsumer,
                dispatcher::close
            );
            workers.add(worker);
            Thread thread = new Thread(worker, "dpi-worker-" + i);
            workerThreads.add(thread);
            thread.start();
        }

        long totalInput = 0;
        long routed = 0;
        long nonFlow = 0;
        long corrupt = 0;

        RawPacket raw;
        boolean aborted = false;

        try {
            while (true) {
                if (stopped.get()) {
                    break;
                }

                checkWorkerFailures();
                checkWriterFailures();
                checkDrainerFailures();

                // Acquire permit from global in-flight window
                inFlightSemaphore.acquire();
                boolean permitTransferred = false;

                try {
                    raw = reader.readNextPacket();
                    if (raw == null) {
                        // Clean EOF reached
                        break;
                    }

                    if (config.packetLimit() > 0 && totalInput >= config.packetLimit()) {
                        if (config.verbose()) {
                            System.out.println("\n(Stopped after reaching packet limit of " + config.packetLimit() + ")");
                        }
                        break;
                    }

                    checkWorkerFailures();
                    checkWriterFailures();
                    checkDrainerFailures();

                    DispatchResult dispatchResult = dispatcher.dispatch(raw);

                    switch (dispatchResult.status()) {
                        case ROUTED -> {
                            permitTransferred = true; // Ownership transferred to Worker/PacketCompletion token
                            totalInput++;
                            routed++;
                        }
                        case SKIPPED_NON_FLOW -> {
                            permitTransferred = true; // Ownership transferred to PacketCompletion token
                            totalInput++;
                            nonFlow++;
                            recordNonFlowPacket(raw, dispatchResult);
                            PacketCompletion completion = new PacketCompletion(
                                dispatchResult.sequenceNumber(),
                                CompletionType.NON_FLOW_FORWARDED,
                                raw,
                                PacketAction.FORWARD,
                                null,
                                inFlightSemaphore::release
                            );
                            resequencer.submit(completion);
                        }
                        case DROPPED_CORRUPT -> {
                            permitTransferred = true; // Ownership transferred to PacketCompletion token
                            totalInput++;
                            corrupt++;
                            nonFlowCorruptStatistics.recordPacket(raw.getLength(), false, false);
                            PacketCompletion completion = new PacketCompletion(
                                dispatchResult.sequenceNumber(),
                                CompletionType.CORRUPT_DROPPED,
                                raw,
                                PacketAction.DROP,
                                null,
                                inFlightSemaphore::release
                            );
                            resequencer.submit(completion);
                        }
                        case REJECTED_CLOSED -> {
                            // Defect 3: Do NOT transfer permit ownership on REJECTED_CLOSED.
                            // permitTransferred remains false, so finally block will release the acquired permit.
                            checkWorkerFailures();
                            checkWriterFailures();
                            checkDrainerFailures();
                            aborted = true;
                        }
                        case TIMED_OUT -> throw new IllegalStateException("Unexpected timeout during blocking dispatch for packet " + dispatchResult.sequenceNumber());
                    }
                } finally {
                    if (!permitTransferred) {
                        inFlightSemaphore.release();
                    }
                }

                if (aborted) {
                    break;
                }
            }
        } catch (Throwable t) {
            aborted = true;
            dispatcher.close();
            resequencer.abort(t);
            if (orderedPcapWriter != null) {
                orderedPcapWriter.stop();
            }
            if (drainerThread != null) {
                drainerThread.interrupt();
            }
            for (Thread thread : workerThreads) {
                thread.interrupt();
            }
            joinWorkers();
            if (drainerThread != null) {
                try {
                    drainerThread.join();
                } catch (InterruptedException ignored) {}
            }

            // Reclaim any in-flight permits from uncompleted/unwritten work
            reclaimUnprocessedWorkPermits();

            // Primary InterruptedException must not be masked by secondary shutdown errors
            if (t instanceof InterruptedException e) {
                attachSecondaryFailures(e);
                Thread.currentThread().interrupt(); // Preserve interruption status
                throw e;
            }

            checkWorkerFailures();
            checkWriterFailures();
            checkDrainerFailures();
            if (t instanceof IOException e) throw e;
            if (t instanceof RuntimeException e) throw e;
            throw new RuntimeException("Error during packet ingestion", t);
        } finally {
            activeIngestionThread.set(null);
            // Signal workers that ingestion has ended and ensure all threads terminate
            dispatcher.close();
            joinWorkers();
            if (aborted || stopped.get()) {
                reclaimUnprocessedWorkPermits();
            }
        }

        checkWorkerFailures();
        checkWriterFailures();
        checkDrainerFailures();

        // Signal resequencer that ingestion completed with totalInput packets
        resequencer.close(totalInput);

        // Wait for ordered writer thread or drainer thread to drain and finish all completions
        if (orderedPcapWriter != null) {
            orderedPcapWriter.join();
            checkWriterFailures();
        } else if (drainerThread != null) {
            drainerThread.join();
            checkDrainerFailures();
        }

        long elapsedMillis = (System.nanoTime() - startNanos) / 1_000_000;

        DpiStatistics aggregated = aggregateStatistics();

        long processedCount = 0;
        for (Worker worker : workers) {
            processedCount += worker.getProcessedCount();
        }

        List<PacketJob> unprocessedJobs = new ArrayList<>();
        for (Worker worker : workers) {
            unprocessedJobs.addAll(worker.drainRemainingJobs());
        }

        long writtenPackets = orderedPcapWriter != null ? orderedPcapWriter.getWrittenCount() : 0;

        return new EngineResult(
            totalInput,
            routed,
            nonFlow,
            corrupt,
            processedCount,
            aggregated.getForwardedPackets(),
            aggregated.getDroppedPackets(),
            writtenPackets,
            elapsedMillis,
            aggregated,
            compositeFlowRegistry,
            collectedResults,
            unprocessedJobs,
            effectiveOutputPath
        );
    }

    private void handleWriterFailure(Throwable t) {
        if (writerFailure.compareAndSet(null, t)) {
            stop();
        }
    }

    private void checkWriterFailures() throws IOException {
        Throwable wf = writerFailure.get();
        if (wf != null) {
            if (wf instanceof IOException e) throw e;
            if (wf instanceof RuntimeException e) throw e;
            throw new RuntimeException("PCAP Writer failed: " + wf.getMessage(), wf);
        }
        if (orderedPcapWriter != null && orderedPcapWriter.hasFailed()) {
            Throwable f = orderedPcapWriter.getFailure();
            if (f instanceof IOException e) throw e;
            if (f instanceof RuntimeException e) throw e;
            throw new RuntimeException("PCAP Writer failed: " + f.getMessage(), f);
        }
    }

    private void runDrainerLoop() {
        try {
            while (!stopped.get()) {
                PacketCompletion completion;
                try {
                    completion = resequencer.takeNextForwarded();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (Throwable t) {
                    if (!stopped.get()) {
                        handleDrainerFailure(t);
                    }
                    break;
                }

                if (completion == null) {
                    // Clean EOF reached
                    break;
                }

                // Forwarded packet retired in sequence order without disk writing
                completion.releasePermit();
            }
        } finally {
            // Clean termination
        }
    }

    private void attachSecondaryFailures(Throwable primary) {
        for (Worker worker : workers) {
            worker.getFailure().ifPresent(primary::addSuppressed);
        }
        Throwable wf = writerFailure.get();
        if (wf != null && wf != primary) {
            primary.addSuppressed(wf);
        }
        Throwable df = drainerFailure.get();
        if (df != null && df != primary) {
            primary.addSuppressed(df);
        }
    }

    private void handleDrainerFailure(Throwable t) {
        if (drainerFailure.compareAndSet(null, t)) {
            stop();
        }
    }

    private void checkDrainerFailures() throws IOException {
        Throwable df = drainerFailure.get();
        if (df != null) {
            if (df instanceof IOException e) throw e;
            if (df instanceof RuntimeException e) throw e;
            throw new RuntimeException("Resequencer drainer failed: " + df.getMessage(), df);
        }
    }

    private void checkWorkerFailures() {
        for (Worker worker : workers) {
            if (worker.hasFailed()) {
                dispatcher.close();
                if (resequencer != null) {
                    resequencer.abort(worker.getFailure().orElse(null));
                }
                if (orderedPcapWriter != null) {
                    orderedPcapWriter.stop();
                }
                if (drainerThread != null) {
                    drainerThread.interrupt();
                }
                for (Thread thread : workerThreads) {
                    thread.interrupt();
                }
                joinWorkers();
                if (drainerThread != null) {
                    try {
                        drainerThread.join();
                    } catch (InterruptedException ignored) {}
                }
                Throwable failure = worker.getFailure().orElse(null);
                PacketJob failedJob = worker.getLastFailedJob().orElse(null);
                long seq = worker.getFailedSequenceNumber();
                int workerId = worker.getWorkerId();
                throw new WorkerExecutionException(
                    "Worker " + workerId + " failed processing sequence " + seq + ": " + (failure != null ? failure.getMessage() : "unknown"),
                    failure,
                    workerId,
                    seq,
                    failedJob
                );
            }
        }
    }

    private void joinWorkers() {
        boolean wasInterrupted = Thread.interrupted();
        try {
            for (Thread thread : workerThreads) {
                while (thread.isAlive()) {
                    try {
                        thread.join();
                    } catch (InterruptedException e) {
                        wasInterrupted = true;
                    }
                }
            }
        } finally {
            if (wasInterrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void recordNonFlowPacket(RawPacket raw, DispatchResult result) {
        ParsedPacket parsed = result.job() != null ? result.job().parsedPacket() : null;
        boolean isTcp = parsed != null && parsed.hasTcp();
        boolean isUdp = parsed != null && parsed.hasUdp();
        nonFlowCorruptStatistics.recordPacket(raw.getLength(), isTcp, isUdp);
        nonFlowCorruptStatistics.recordForwarded();
    }

    public DpiStatistics aggregateStatistics() {
        List<DpiStatistics> allStats = new ArrayList<>(contexts.size() + 1);
        for (WorkerContext ctx : contexts) {
            allStats.add(ctx.getStatistics());
        }
        allStats.add(nonFlowCorruptStatistics);
        return DpiStatistics.aggregate(allStats);
    }

    public DpiStatsService createStatsService() {
        return new DpiStatsService(aggregateStatistics(), compositeFlowRegistry);
    }

    public void stop() {
        stopped.set(true);
        dispatcher.close();
        if (resequencer != null) {
            resequencer.abort(new InterruptedException("Engine stopped"));
        }
        if (orderedPcapWriter != null) {
            orderedPcapWriter.stop();
        }
        if (drainerThread != null) {
            drainerThread.interrupt();
        }
        Thread ingThread = activeIngestionThread.get();
        if (ingThread != null) {
            ingThread.interrupt();
        }
    }

    public void stopNow() {
        stopped.set(true);
        dispatcher.close();
        if (resequencer != null) {
            resequencer.abort(new InterruptedException("Engine stopped immediately"));
        }
        if (orderedPcapWriter != null) {
            orderedPcapWriter.stop();
        }
        if (drainerThread != null) {
            drainerThread.interrupt();
        }
        for (Thread thread : workerThreads) {
            thread.interrupt();
        }
        Thread ingThread = activeIngestionThread.get();
        if (ingThread != null) {
            ingThread.interrupt();
        }
    }

    @Override
    public void close() throws Exception {
        stop();
        joinWorkers();
        if (drainerThread != null) {
            drainerThread.join();
        }
        if (orderedPcapWriter != null) {
            orderedPcapWriter.close();
        }
        reclaimUnprocessedWorkPermits();
    }

    /**
     * Atomically reclaims permits for any uncompleted work:
     * 1. Completions remaining in the resequencer buffer.
     * 2. Queued jobs in worker queues that were dispatched but never completed.
     * Guaranteed to be idempotent and execute at most once.
     */
    public void reclaimUnprocessedWorkPermits() {
        if (!permitsReclaimed.compareAndSet(false, true)) {
            return;
        }
        if (resequencer != null) {
            for (PacketCompletion c : resequencer.drainRemaining()) {
                c.releasePermit();
            }
        }
        for (Worker worker : workers) {
            for (PacketJob job : worker.drainRemainingJobs()) {
                inFlightSemaphore.release();
            }
        }
    }

    public int getInFlightAvailablePermits() {
        return inFlightSemaphore.availablePermits();
    }

    public Thread getDrainerThread() {
        return drainerThread;
    }

    public Throwable getDrainerFailure() {
        return drainerFailure.get();
    }

    public EngineConfig getConfig() {
        return config;
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public WorkerRouter getRouter() {
        return router;
    }

    public List<WorkerContext> getContexts() {
        return contexts;
    }

    public List<BoundedQueue<PacketJob>> getWorkerQueues() {
        return workerQueues;
    }

    public List<Worker> getWorkers() {
        return Collections.unmodifiableList(workers);
    }

    public List<Thread> getWorkerThreads() {
        return Collections.unmodifiableList(workerThreads);
    }

    public PacketDispatcher getDispatcher() {
        return dispatcher;
    }

    public CompositeFlowRegistry getCompositeFlowRegistry() {
        return compositeFlowRegistry;
    }

    public PacketResequencer getResequencer() {
        return resequencer;
    }

    public OrderedPcapWriter getOrderedPcapWriter() {
        return orderedPcapWriter;
    }

    public Semaphore getInFlightSemaphore() {
        return inFlightSemaphore;
    }
}
