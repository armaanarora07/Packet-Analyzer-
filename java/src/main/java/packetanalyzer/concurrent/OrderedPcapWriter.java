package packetanalyzer.concurrent;

import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.pcap.PcapWriter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.ByteOrder;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Single-threaded PCAP writer component coordinating sequential, in-order output packet writing.
 *
 * <p>Key Guarantees:
 * <ul>
 *   <li><b>Single-Writer Invariant:</b> Exactly one dedicated thread ({@code dpi-writer}) interacts
 *       with {@link PcapWriter}. Zero concurrent disk I/O.</li>
 *   <li><b>PCAP Header & Byte Order Preservation:</b> Preserves the input capture's {@link PcapGlobalHeader}
 *       and byte order, ensuring binary compatibility with Wireshark and tcpdump.</li>
 *   <li><b>Exact-Once Permit Release:</b> Releases the global in-flight permit for each packet
 *       strictly after {@link PcapWriter#writePacket} successfully writes the frame to disk.</li>
 *   <li><b>Fast Failure Propagation:</b> On any write or I/O failure, records the failure, marks the
 *       output incomplete, and immediately triggers engine-wide failure notification.</li>
 * </ul>
 * </p>
 */
public class OrderedPcapWriter implements AutoCloseable {

    private static final Logger logger = LoggerFactory.getLogger(OrderedPcapWriter.class);

    private final File outputFile;
    private final PcapGlobalHeader globalHeader;
    private final ByteOrder byteOrder;
    private final PacketResequencer resequencer;
    private final Consumer<Throwable> failureCallback;

    private PcapWriter pcapWriter;
    private Thread writerThread;

    private final AtomicBoolean started = new AtomicBoolean(false);
    private final AtomicBoolean completed = new AtomicBoolean(false);
    private final AtomicBoolean stopped = new AtomicBoolean(false);
    private final AtomicReference<Throwable> failure = new AtomicReference<>(null);
    private final AtomicLong writtenCount = new AtomicLong(0);
    private volatile long finalThreadAllocatedBytes = -1L;

    /**
     * Constructs an OrderedPcapWriter.
     *
     * @param outputFile      Target PCAP output file
     * @param globalHeader    Original global header from reader (or null for defaults)
     * @param byteOrder       Original byte order from reader
     * @param resequencer     Resequencer supplying in-order PacketCompletion tokens
     * @param failureCallback Callback notified immediately on any write failure
     */
    public OrderedPcapWriter(File outputFile,
                             PcapGlobalHeader globalHeader,
                             ByteOrder byteOrder,
                             PacketResequencer resequencer,
                             Consumer<Throwable> failureCallback) {
        this.outputFile = Objects.requireNonNull(outputFile, "outputFile cannot be null");
        this.globalHeader = globalHeader;
        this.byteOrder = byteOrder != null ? byteOrder : ByteOrder.LITTLE_ENDIAN;
        this.resequencer = Objects.requireNonNull(resequencer, "resequencer cannot be null");
        this.failureCallback = failureCallback;
    }

    /**
     * Initializes the underlying {@link PcapWriter}, writes the global header, and starts the writer thread.
     *
     * @throws IOException If file creation or global header writing fails
     */
    public synchronized void start() throws IOException {
        if (!started.compareAndSet(false, true)) {
            throw new IllegalStateException("OrderedPcapWriter has already been started");
        }

        this.pcapWriter = new PcapWriter(outputFile, byteOrder);
        this.pcapWriter.writeGlobalHeader(globalHeader);

        this.writerThread = new Thread(this::runWriterLoop, "dpi-writer");
        this.writerThread.start();
    }

    private void runWriterLoop() {
        try {
            while (!stopped.get()) {
                PacketCompletion completion;
                try {
                    completion = resequencer.takeNextForwarded();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (Throwable t) {
                    handleFailure(t);
                    break;
                }

                if (completion == null) {
                    // Clean end of stream
                    completed.set(true);
                    break;
                }

                try {
                    pcapWriter.writePacket(completion.rawPacket());
                    writtenCount.incrementAndGet();
                    completion.releasePermit(); // Exactly-once release after successful disk write
                } catch (Throwable t) {
                    completion.releasePermit(); // Release permit to avoid semaphore leak during error
                    handleFailure(t);
                    break;
                }
            }
        } finally {
            this.finalThreadAllocatedBytes = packetanalyzer.benchmark.MemoryProfiler.getCurrentThreadAllocatedBytes();
            closePcapWriter();
        }
    }

    private void handleFailure(Throwable t) {
        if (failure.compareAndSet(null, t)) {
            logger.error("OrderedPcapWriter encountered fatal I/O failure: {}", t.getMessage(), t);
            if (failureCallback != null) {
                try {
                    failureCallback.accept(t);
                } catch (Throwable ignored) {
                    // Suppress callback exception
                }
            }
        }
    }

    private synchronized void closePcapWriter() {
        if (pcapWriter != null) {
            try {
                if (failure.get() == null && completed.get()) {
                    pcapWriter.flush();
                }
                pcapWriter.close();
            } catch (IOException e) {
                logger.warn("Error closing output PCAP writer: {}", e.getMessage());
                handleFailure(e);
            }
        }
    }

    /**
     * Waits for the writer thread to terminate.
     *
     * @throws InterruptedException If the calling thread is interrupted
     */
    public void join() throws InterruptedException {
        if (writerThread != null) {
            writerThread.join();
        }
    }

    /**
     * Interrupts the writer thread and stops processing.
     */
    public void stop() {
        stopped.set(true);
        if (writerThread != null) {
            writerThread.interrupt();
        }
    }

    @Override
    public void close() throws Exception {
        stop();
        join();
    }

    public long getWrittenCount() {
        return writtenCount.get();
    }

    public boolean isCompleted() {
        return completed.get() && failure.get() == null;
    }

    public boolean hasFailed() {
        return failure.get() != null;
    }

    public Throwable getFailure() {
        return failure.get();
    }

    public Thread getWriterThread() {
        return writerThread;
    }

    public File getOutputFile() {
        return outputFile;
    }

    public long getFinalThreadAllocatedBytes() {
        return finalThreadAllocatedBytes;
    }
}
