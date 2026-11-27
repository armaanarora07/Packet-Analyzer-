package packetanalyzer.dpi;

import org.junit.jupiter.api.Test;
import packetanalyzer.model.AppType;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionSnapshot;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.stats.DpiStatistics;
import packetanalyzer.stats.DpiStatsService;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CompositeFlowRegistryTest {

    @Test
    void testCompositeActiveFlowCountAggregation() {
        ConnectionTracker tracker0 = new ConnectionTracker(0, 1000);
        ConnectionTracker tracker1 = new ConnectionTracker(1, 1000);

        tracker0.getOrCreateConnection(new FiveTuple("10.0.0.1", "10.0.0.2", 1000, 80, 6));
        tracker0.getOrCreateConnection(new FiveTuple("10.0.0.1", "10.0.0.3", 1001, 80, 6));

        tracker1.getOrCreateConnection(new FiveTuple("192.168.1.1", "142.250.190.46", 5000, 443, 6));

        CompositeFlowRegistry composite = new CompositeFlowRegistry(List.of(tracker0, tracker1));

        assertThat(composite.getActiveCount()).isEqualTo(3);
        assertThat(composite.getAllSnapshots()).hasSize(3);
        assertThat(composite.getAllConnections()).hasSize(3);
    }

    @Test
    void testSnapshotsReflectAccurateState() {
        ConnectionTracker tracker0 = new ConnectionTracker(0, 1000);
        FiveTuple tuple = new FiveTuple("10.0.0.1", "10.0.0.2", 1000, 443, 6);
        Connection conn = tracker0.getOrCreateConnection(tuple);
        conn.classify(AppType.GOOGLE, "google.com");
        conn.update(500, true);

        CompositeFlowRegistry composite = new CompositeFlowRegistry(List.of(tracker0));
        List<ConnectionSnapshot> snapshots = composite.getAllSnapshots();

        assertThat(snapshots).hasSize(1);
        ConnectionSnapshot snap = snapshots.get(0);
        assertThat(snap.tuple()).isEqualTo(tuple);
        assertThat(snap.appType()).isEqualTo(AppType.GOOGLE);
        assertThat(snap.sni()).isEqualTo("google.com");
        assertThat(snap.getTotalBytes()).isEqualTo(500);
    }

    @Test
    void testDpiStatsServiceWithCompositeFlowRegistry() {
        ConnectionTracker tracker0 = new ConnectionTracker(0, 1000);
        ConnectionTracker tracker1 = new ConnectionTracker(1, 1000);

        Connection conn0 = tracker0.getOrCreateConnection(new FiveTuple("10.0.0.1", "10.0.0.2", 1000, 443, 6));
        conn0.classify(AppType.YOUTUBE, "youtube.com");

        Connection conn1 = tracker1.getOrCreateConnection(new FiveTuple("10.0.0.3", "10.0.0.4", 2000, 80, 6));
        conn1.classify(AppType.GITHUB, "github.com");

        CompositeFlowRegistry composite = new CompositeFlowRegistry(List.of(tracker0, tracker1));

        DpiStatistics stats = new DpiStatistics();
        DpiStatsService statsService = new DpiStatsService(stats, composite);

        Map<AppType, Long> appDist = statsService.getApplicationDistribution();
        assertThat(appDist)
            .containsEntry(AppType.YOUTUBE, 1L)
            .containsEntry(AppType.GITHUB, 1L)
            .hasSize(2);

        Map<String, Long> domainDist = statsService.getDomainDistribution();
        assertThat(domainDist)
            .containsEntry("youtube.com", 1L)
            .containsEntry("github.com", 1L)
            .hasSize(2);

        assertThat(statsService.getActiveConnections()).hasSize(2);
        assertThat(statsService.getActiveConnectionSnapshots()).hasSize(2);
        assertThat(statsService.generateSummaryReport()).contains("Active Flows:                  2");
    }

    @Test
    void testParityBetweenSingleAndCompositeRegistries() {
        // Tracker with all flows
        ConnectionTracker singleTracker = new ConnectionTracker(0, 1000);
        FiveTuple t1 = new FiveTuple("1.1.1.1", "2.2.2.2", 10, 80, 6);
        FiveTuple t2 = new FiveTuple("3.3.3.3", "4.4.4.4", 20, 443, 6);

        Connection c1 = singleTracker.getOrCreateConnection(t1);
        c1.classify(AppType.HTTP, "example.com");
        Connection c2 = singleTracker.getOrCreateConnection(t2);
        c2.classify(AppType.YOUTUBE, "youtube.com");

        // Split across two worker trackers
        ConnectionTracker workerA = new ConnectionTracker(0, 1000);
        ConnectionTracker workerB = new ConnectionTracker(1, 1000);

        Connection cA = workerA.getOrCreateConnection(t1);
        cA.classify(AppType.HTTP, "example.com");
        Connection cB = workerB.getOrCreateConnection(t2);
        cB.classify(AppType.YOUTUBE, "youtube.com");

        CompositeFlowRegistry composite = new CompositeFlowRegistry(List.of(workerA, workerB));

        DpiStatsService serviceSingle = new DpiStatsService(new DpiStatistics(), singleTracker);
        DpiStatsService serviceComposite = new DpiStatsService(new DpiStatistics(), composite);

        assertThat(serviceComposite.getApplicationDistribution())
            .isEqualTo(serviceSingle.getApplicationDistribution());
        assertThat(serviceComposite.getDomainDistribution())
            .isEqualTo(serviceSingle.getDomainDistribution());
        assertThat(serviceComposite.getActiveConnections()).hasSize(serviceSingle.getActiveConnections().size());
    }

    @Test
    void testValidation() {
        assertThatThrownBy(() -> new CompositeFlowRegistry(null))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("registries cannot be null");
    }
}
