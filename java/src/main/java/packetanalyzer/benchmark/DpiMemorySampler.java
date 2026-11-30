package packetanalyzer.benchmark;

import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Lightweight background daemon thread periodically sampling instantaneous used JVM heap memory
 * to capture empirical peak memory consumption during benchmark execution.
 */
public class DpiMemorySampler implements AutoCloseable {

    public static final int DEFAULT_SAMPLE_INTERVAL_MS = 20;

    private final MemoryMXBean memoryMXBean;
    private final int intervalMs;
    private final AtomicBoolean running;
    private final AtomicLong peakSampledBytes;
    private volatile String terminationStatus;
    private volatile Thread samplerThread;

    public DpiMemorySampler() {
        this(DEFAULT_SAMPLE_INTERVAL_MS);
    }

    public DpiMemorySampler(int intervalMs) {
        if (intervalMs <= 0) {
            throw new IllegalArgumentException("Sampling interval must be positive, got: " + intervalMs);
        }
        this.intervalMs = intervalMs;
        this.memoryMXBean = ManagementFactory.getMemoryMXBean();
        this.running = new AtomicBoolean(false);
        this.peakSampledBytes = new AtomicLong(-1L);
        this.terminationStatus = "NOT_STARTED";
    }

    /**
     * Testing constructor allowing custom or mock MemoryMXBean.
     */
    public DpiMemorySampler(MemoryMXBean memoryMXBean, int intervalMs) {
        this.memoryMXBean = Objects.requireNonNull(memoryMXBean, "memoryMXBean cannot be null");
        this.intervalMs = Math.max(1, intervalMs);
        this.running = new AtomicBoolean(false);
        this.peakSampledBytes = new AtomicLong(-1L);
        this.terminationStatus = "NOT_STARTED";
    }

    /**
     * Starts the periodic sampling daemon thread.
     */
    public void start() {
        if (running.compareAndSet(false, true)) {
            // Immediate sample before spawning thread
            sampleCurrentUsage();

            Thread thread = new Thread(this::runSampleLoop, "dpi-mem-sampler");
            thread.setDaemon(true);
            this.samplerThread = thread;
            this.terminationStatus = "RUNNING";
            thread.start();
        }
    }

    /**
     * Samples the current heap usage directly, updating the peak high-water mark lock-free.
     */
    public void sampleCurrentUsage() {
        try {
            MemoryUsage usage = memoryMXBean.getHeapMemoryUsage();
            if (usage != null) {
                long used = usage.getUsed();
                peakSampledBytes.accumulateAndGet(used, Math::max);
            }
        } catch (Throwable ignored) {}
    }

    private void runSampleLoop() {
        while (running.get()) {
            sampleCurrentUsage();
            try {
                Thread.sleep(intervalMs);
            } catch (InterruptedException e) {
                // Requested to stop
                break;
            }
        }
        // One final sample on exit
        sampleCurrentUsage();
    }

    /**
     * Closes and joins the background sampler thread, recording clean termination status.
     * Preserves caller interrupt status if interrupted.
     */
    @Override
    public void close() {
        if (running.compareAndSet(true, false)) {
            Thread thread = this.samplerThread;
            if (thread != null) {
                thread.interrupt();
                boolean interruptedLocally = false;
                try {
                    thread.join(1000);
                    if (thread.isAlive()) {
                        terminationStatus = "TIMEOUT";
                    } else {
                        terminationStatus = "CLEAN";
                    }
                } catch (InterruptedException e) {
                    interruptedLocally = true;
                    terminationStatus = "INTERRUPTED";
                } finally {
                    if (interruptedLocally) {
                        Thread.currentThread().interrupt();
                    }
                }
            } else {
                terminationStatus = "CLEAN";
            }
        } else if ("NOT_STARTED".equals(terminationStatus)) {
            terminationStatus = "NEVER_STARTED";
        }
    }

    public long getPeakSampledBytes() {
        return peakSampledBytes.get();
    }

    public String getTerminationStatus() {
        return terminationStatus;
    }

    public int getIntervalMs() {
        return intervalMs;
    }
}
