package packetanalyzer.benchmark;

import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
import java.lang.management.MemoryUsage;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Utility accessing standard Java Virtual Machine Management (JMX) facilities
 * to measure heap memory pools, garbage collection dynamics, and thread-allocated memory.
 */
public final class MemoryProfiler {

    private static final com.sun.management.ThreadMXBean sunThreadBean;
    private static final boolean threadAllocSupported;

    static {
        java.lang.management.ThreadMXBean baseBean = ManagementFactory.getThreadMXBean();
        if (baseBean instanceof com.sun.management.ThreadMXBean sb && sb.isThreadAllocatedMemorySupported()) {
            boolean enabled = false;
            try {
                if (!sb.isThreadAllocatedMemoryEnabled()) {
                    sb.setThreadAllocatedMemoryEnabled(true);
                }
                enabled = sb.isThreadAllocatedMemoryEnabled();
            } catch (Throwable ignored) {
                enabled = false;
            }
            sunThreadBean = enabled ? sb : null;
            threadAllocSupported = enabled;
        } else {
            sunThreadBean = null;
            threadAllocSupported = false;
        }
    }

    private MemoryProfiler() {}

    public static boolean isThreadAllocSupported() {
        return threadAllocSupported;
    }

    /**
     * Returns total bytes allocated by the specified thread, or -1 if unsupported or thread terminated.
     */
    public static long getThreadAllocatedBytes(long threadId) {
        if (!threadAllocSupported || sunThreadBean == null) {
            return -1L;
        }
        try {
            return sunThreadBean.getThreadAllocatedBytes(threadId);
        } catch (Throwable ignored) {
            return -1L;
        }
    }

    public static long getCurrentThreadAllocatedBytes() {
        return getThreadAllocatedBytes(Thread.currentThread().getId());
    }

    /**
     * Attempts to reset peak usage for all heap memory pools.
     *
     * @return true if and only if all heap memory pools were successfully reset without exception
     */
    public static boolean resetHeapPoolPeaks() {
        boolean allSuccess = true;
        List<MemoryPoolMXBean> pools = ManagementFactory.getMemoryPoolMXBeans();
        for (MemoryPoolMXBean pool : pools) {
            if (pool.getType() == MemoryType.HEAP) {
                try {
                    pool.resetPeakUsage();
                } catch (Throwable t) {
                    allSuccess = false;
                }
            }
        }
        return allSuccess;
    }

    /**
     * Queries peak memory usage across all heap memory pools.
     */
    public static Map<String, Long> getHeapPoolPeaks() {
        Map<String, Long> peaks = new LinkedHashMap<>();
        List<MemoryPoolMXBean> pools = ManagementFactory.getMemoryPoolMXBeans();
        for (MemoryPoolMXBean pool : pools) {
            if (pool.getType() == MemoryType.HEAP) {
                try {
                    MemoryUsage peakUsage = pool.getPeakUsage();
                    if (peakUsage != null) {
                        peaks.put(pool.getName(), peakUsage.getUsed());
                    }
                } catch (Throwable ignored) {}
            }
        }
        return Collections.unmodifiableMap(peaks);
    }

    /**
     * Calculates the sum of heap pool peaks if all relevant pools were successfully reset for this window.
     * Returns -1 if reset failed or is unsupported, to prevent reporting cumulative lifetime peaks as window bounds.
     */
    public static long calculatePoolPeaksSum(Map<String, Long> poolPeaks, boolean resetSuccess) {
        if (!resetSuccess || poolPeaks == null || poolPeaks.isEmpty()) {
            return -1L;
        }
        long sum = 0;
        for (long val : poolPeaks.values()) {
            if (val > 0) {
                sum += val;
            }
        }
        return sum;
    }

    public static long getUsedHeapBytes() {
        try {
            MemoryMXBean bean = ManagementFactory.getMemoryMXBean();
            MemoryUsage usage = bean.getHeapMemoryUsage();
            return usage != null ? usage.getUsed() : (Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory());
        } catch (Throwable ignored) {
            return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
        }
    }

    public static long getCommittedHeapBytes() {
        try {
            MemoryMXBean bean = ManagementFactory.getMemoryMXBean();
            MemoryUsage usage = bean.getHeapMemoryUsage();
            return usage != null ? usage.getCommitted() : Runtime.getRuntime().totalMemory();
        } catch (Throwable ignored) {
            return Runtime.getRuntime().totalMemory();
        }
    }

    public static long getMaxHeapBytes() {
        try {
            MemoryMXBean bean = ManagementFactory.getMemoryMXBean();
            MemoryUsage usage = bean.getHeapMemoryUsage();
            return usage != null ? usage.getMax() : Runtime.getRuntime().maxMemory();
        } catch (Throwable ignored) {
            return Runtime.getRuntime().maxMemory();
        }
    }

    public record GcSnapshot(
        long youngCollections,
        long youngTimeMs,
        long oldCollections,
        long oldTimeMs
    ) {}

    public record GcDelta(
        long youngCollections,
        long youngTimeMs,
        long oldCollections,
        long oldTimeMs
    ) {}

    /**
     * Captures current cumulative GC collection counts and pause times.
     */
    public static GcSnapshot captureGcSnapshot() {
        long youngCount = 0;
        long youngTime = 0;
        long oldCount = 0;
        long oldTime = 0;

        List<GarbageCollectorMXBean> gcBeans = ManagementFactory.getGarbageCollectorMXBeans();
        for (GarbageCollectorMXBean gc : gcBeans) {
            long count = gc.getCollectionCount();
            long time = gc.getCollectionTime();
            if (count < 0) count = 0;
            if (time < 0) time = 0;

            String name = gc.getName().toLowerCase();
            // Distinguish young vs old generation collectors across standard JVMs (G1, Parallel, ZGC, CMS, Shenandoah)
            if (isOldGenCollector(name)) {
                oldCount += count;
                oldTime += time;
            } else {
                youngCount += count;
                youngTime += time;
            }
        }

        return new GcSnapshot(youngCount, youngTime, oldCount, oldTime);
    }

    public static GcDelta calculateGcDelta(GcSnapshot before, GcSnapshot after) {
        if (before == null || after == null) {
            return new GcDelta(0, 0, 0, 0);
        }
        return new GcDelta(
            Math.max(0, after.youngCollections() - before.youngCollections()),
            Math.max(0, after.youngTimeMs() - before.youngTimeMs()),
            Math.max(0, after.oldCollections() - before.oldCollections()),
            Math.max(0, after.oldTimeMs() - before.oldTimeMs())
        );
    }

    private static boolean isOldGenCollector(String name) {
        return name.contains("old")
            || name.contains("mark")
            || name.contains("tenured")
            || name.contains("full")
            || name.contains("global")
            || name.contains("major");
    }
}
