package packetanalyzer.stats;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DpiStatisticsAggregationTest {

    @Test
    void testMergeTwoStatisticsInstances() {
        DpiStatistics stats1 = new DpiStatistics();
        stats1.recordPacket(500, true, false);
        stats1.recordForwarded(500);
        stats1.setActiveConnections(2);

        DpiStatistics stats2 = new DpiStatistics();
        stats2.recordPacket(700, false, true);
        stats2.recordDropped(700);
        stats2.setActiveConnections(3);

        stats1.merge(stats2);

        assertThat(stats1.getTotalPackets()).isEqualTo(2);
        assertThat(stats1.getTotalBytes()).isEqualTo(1200);
        assertThat(stats1.getTcpPackets()).isEqualTo(1);
        assertThat(stats1.getUdpPackets()).isEqualTo(1);
        assertThat(stats1.getForwardedPackets()).isEqualTo(1);
        assertThat(stats1.getForwardedBytes()).isEqualTo(500);
        assertThat(stats1.getDroppedPackets()).isEqualTo(1);
        assertThat(stats1.getDroppedBytes()).isEqualTo(700);
        assertThat(stats1.getActiveConnections()).isEqualTo(5);
    }

    @Test
    void testAggregateCollection() {
        DpiStatistics w0 = new DpiStatistics();
        w0.recordPacket(100, true, false);
        w0.recordForwarded();

        DpiStatistics w1 = new DpiStatistics();
        w1.recordPacket(200, true, false);
        w1.recordForwarded();

        DpiStatistics w2 = new DpiStatistics();
        w2.recordPacket(300, false, true);
        w2.recordDropped();

        DpiStatistics aggregated = DpiStatistics.aggregate(List.of(w0, w1, w2));

        assertThat(aggregated.getTotalPackets()).isEqualTo(3);
        assertThat(aggregated.getTotalBytes()).isEqualTo(600);
        assertThat(aggregated.getTcpPackets()).isEqualTo(2);
        assertThat(aggregated.getUdpPackets()).isEqualTo(1);
        assertThat(aggregated.getForwardedPackets()).isEqualTo(2);
        assertThat(aggregated.getDroppedPackets()).isEqualTo(1);
    }

    @Test
    void testAggregateNullOrEmpty() {
        DpiStatistics emptyAgg = DpiStatistics.aggregate(null);
        assertThat(emptyAgg.getTotalPackets()).isEqualTo(0);

        DpiStatistics emptyListAgg = DpiStatistics.aggregate(List.of());
        assertThat(emptyListAgg.getTotalPackets()).isEqualTo(0);
    }

    @Test
    void testPostTerminationStatisticsAggregation() throws InterruptedException {
        int workerCount = 4;
        int packetsPerWorker = 250;
        long bytesPerPacket = 100;

        List<DpiStatistics> workerStats = new java.util.ArrayList<>();
        List<Thread> threads = new java.util.ArrayList<>();

        for (int i = 0; i < workerCount; i++) {
            DpiStatistics stats = new DpiStatistics();
            workerStats.add(stats);

            Thread t = new Thread(() -> {
                for (int p = 0; p < packetsPerWorker; p++) {
                    stats.recordPacket(bytesPerPacket, true, false);
                    stats.recordForwarded();
                }
            });
            threads.add(t);
        }

        // Start all worker threads
        for (Thread t : threads) {
            t.start();
        }

        // Wait for all worker threads to terminate (happens-before join)
        for (Thread t : threads) {
            t.join();
        }

        // Post-termination consolidation
        DpiStatistics consolidated = DpiStatistics.aggregate(workerStats);

        long expectedTotalPackets = (long) workerCount * packetsPerWorker;
        long expectedTotalBytes = expectedTotalPackets * bytesPerPacket;

        assertThat(consolidated.getTotalPackets()).isEqualTo(expectedTotalPackets);
        assertThat(consolidated.getTotalBytes()).isEqualTo(expectedTotalBytes);
        assertThat(consolidated.getTcpPackets()).isEqualTo(expectedTotalPackets);
        assertThat(consolidated.getUdpPackets()).isEqualTo(0);
        assertThat(consolidated.getForwardedPackets()).isEqualTo(expectedTotalPackets);
        assertThat(consolidated.getDroppedPackets()).isEqualTo(0);
    }
}
