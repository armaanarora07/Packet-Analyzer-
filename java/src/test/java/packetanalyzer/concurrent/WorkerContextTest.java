package packetanalyzer.concurrent;

import org.junit.jupiter.api.Test;
import packetanalyzer.dpi.CompositeFlowRegistry;
import packetanalyzer.dpi.ConnectionTracker;
import packetanalyzer.model.AppType;
import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionSnapshot;
import packetanalyzer.model.ConnectionState;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.rules.RuleManager;
import packetanalyzer.stats.DpiStatistics;
import packetanalyzer.stats.DpiStatsService;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WorkerContextTest {

    @Test
    void testWorkerContextInitialization() {
        RuleManager ruleManager = new RuleManager();
        WorkerContext context = new WorkerContext(0, 50_000, ruleManager);

        assertThat(context.getWorkerId()).isEqualTo(0);
        assertThat(context.getConnectionTracker()).isNotNull();
        assertThat(context.getStatistics()).isNotNull();
        assertThat(context.getRuleManager()).isSameAs(ruleManager);
        assertThat(context.getConnectionTracker().getActiveCount()).isEqualTo(0);
        assertThat(context.getStatistics().getTotalPackets()).isEqualTo(0);
    }

    @Test
    void testIndependentConnectionTrackerInstances() {
        RuleManager ruleManager = new RuleManager();
        WorkerContext worker0 = new WorkerContext(0, ruleManager);
        WorkerContext worker1 = new WorkerContext(1, ruleManager);

        assertThat(worker0.getConnectionTracker()).isNotSameAs(worker1.getConnectionTracker());

        FiveTuple tuple = new FiveTuple("192.168.1.1", "10.0.0.1", 1234, 80, 6);
        worker0.getConnectionTracker().getOrCreateConnection(tuple);

        assertThat(worker0.getConnectionTracker().getActiveCount()).isEqualTo(1);
        assertThat(worker1.getConnectionTracker().getActiveCount()).isEqualTo(0);
        assertThat(worker1.getConnectionTracker().getConnection(tuple)).isNull();
    }

    @Test
    void testNoSharedConnectionObjectsBetweenContexts() {
        RuleManager ruleManager = new RuleManager();
        WorkerContext worker0 = new WorkerContext(0, ruleManager);
        WorkerContext worker1 = new WorkerContext(1, ruleManager);

        FiveTuple tuple = new FiveTuple("192.168.1.100", "142.250.190.46", 50000, 443, 6);

        Connection conn0 = worker0.getConnectionTracker().getOrCreateConnection(tuple);
        Connection conn1 = worker1.getConnectionTracker().getOrCreateConnection(tuple);

        // Crucial invariant: Even with the identical tuple, Connection objects are distinct instances
        assertThat(conn0).isNotSameAs(conn1);

        // Mutating connection in worker 0 must not affect worker 1
        conn0.setAppType(AppType.YOUTUBE);
        conn0.setSni("youtube.com");
        conn0.setState(ConnectionState.CLASSIFIED);
        conn0.update(1500, true);

        assertThat(conn1.getAppType()).isEqualTo(AppType.UNKNOWN);
        assertThat(conn1.getSni()).isEmpty();
        assertThat(conn1.getState()).isEqualTo(ConnectionState.NEW);
        assertThat(conn1.getTotalPackets()).isEqualTo(0);
        assertThat(conn1.getTotalBytes()).isEqualTo(0);
    }

    @Test
    void testIndependentWorkerLocalStatistics() {
        RuleManager ruleManager = new RuleManager();
        WorkerContext worker0 = new WorkerContext(0, ruleManager);
        WorkerContext worker1 = new WorkerContext(1, ruleManager);

        worker0.getStatistics().recordPacket(1000, true, false);
        worker0.getStatistics().recordForwarded();

        assertThat(worker0.getStatistics().getTotalPackets()).isEqualTo(1);
        assertThat(worker0.getStatistics().getTotalBytes()).isEqualTo(1000);
        assertThat(worker0.getStatistics().getForwardedPackets()).isEqualTo(1);

        assertThat(worker1.getStatistics().getTotalPackets()).isEqualTo(0);
        assertThat(worker1.getStatistics().getTotalBytes()).isEqualTo(0);
        assertThat(worker1.getStatistics().getForwardedPackets()).isEqualTo(0);
    }

    @Test
    void testSharedRuleManagerReference() {
        RuleManager sharedRules = new RuleManager();
        WorkerContext worker0 = new WorkerContext(0, sharedRules);
        WorkerContext worker1 = new WorkerContext(1, sharedRules);

        // Both contexts must point to the identical RuleManager instance
        assertThat(worker0.getRuleManager()).isSameAs(worker1.getRuleManager());
        assertThat(worker0.getRuleManager()).isSameAs(sharedRules);

        // A rule added globally is immediately visible across all worker contexts
        sharedRules.blockIp("192.168.1.99");
        assertThat(worker0.getRuleManager().isIpBlocked("192.168.1.99")).isTrue();
        assertThat(worker1.getRuleManager().isIpBlocked("192.168.1.99")).isTrue();
    }

    @Test
    void testValidationOnConstruction() {
        RuleManager rules = new RuleManager();

        assertThatThrownBy(() -> new WorkerContext(-1, rules))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("workerId must be non-negative");

        assertThatThrownBy(() -> new WorkerContext(0, null, new DpiStatistics(), rules))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("connectionTracker cannot be null");

        assertThatThrownBy(() -> new WorkerContext(0, new ConnectionTracker(), null, rules))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("statistics cannot be null");

        assertThatThrownBy(() -> new WorkerContext(0, new ConnectionTracker(), new DpiStatistics(), null))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("ruleManager cannot be null");
    }

    @Test
    void testToStringFormatting() {
        WorkerContext context = new WorkerContext(3, new RuleManager());
        assertThat(context.toString()).contains("WorkerContext[id=3, activeFlows=0, totalPackets=0]");
    }

    @Test
    void testCalculateWorkerCapacityForStandardWorkerCounts() {
        int global = WorkerContext.DEFAULT_GLOBAL_MAX_CONNECTIONS; // 100,000

        // 1 worker: full 100,000
        assertThat(WorkerContext.calculateWorkerCapacity(global, 1, 0)).isEqualTo(100_000);

        // 2 workers: 50,000 each
        assertThat(WorkerContext.calculateWorkerCapacity(global, 2, 0)).isEqualTo(50_000);
        assertThat(WorkerContext.calculateWorkerCapacity(global, 2, 1)).isEqualTo(50_000);

        // 4 workers: 25,000 each
        for (int i = 0; i < 4; i++) {
            assertThat(WorkerContext.calculateWorkerCapacity(global, 4, i)).isEqualTo(25_000);
        }

        // 8 workers: 12,500 each
        for (int i = 0; i < 8; i++) {
            assertThat(WorkerContext.calculateWorkerCapacity(global, 8, i)).isEqualTo(12_500);
        }
    }

    @Test
    void testCapacityPartitioningSumEqualsGlobalCapacityAcrossOddWorkerCounts() {
        int global = 100_000;
        int[] testWorkerCounts = {1, 2, 3, 4, 5, 6, 7, 8, 12, 16};

        for (int workerCount : testWorkerCounts) {
            int sum = 0;
            for (int i = 0; i < workerCount; i++) {
                int cap = WorkerContext.calculateWorkerCapacity(global, workerCount, i);
                assertThat(cap).isGreaterThan(0);
                sum += cap;
            }
            assertThat(sum)
                .as("Sum of partitioned capacities for %d workers must exactly equal global capacity", workerCount)
                .isEqualTo(global);
        }
    }

    @Test
    void testCalculateWorkerCapacityValidation() {
        assertThatThrownBy(() -> WorkerContext.calculateWorkerCapacity(0, 4, 0))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("globalCapacity must be positive");

        assertThatThrownBy(() -> WorkerContext.calculateWorkerCapacity(-50, 4, 0))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("globalCapacity must be positive");

        assertThatThrownBy(() -> WorkerContext.calculateWorkerCapacity(100_000, 0, 0))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("workerCount must be positive");

        assertThatThrownBy(() -> WorkerContext.calculateWorkerCapacity(100_000, -2, 0))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("workerCount must be positive");

        assertThatThrownBy(() -> WorkerContext.calculateWorkerCapacity(100_000, 4, -1))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("workerIndex out of range");

        assertThatThrownBy(() -> WorkerContext.calculateWorkerCapacity(100_000, 4, 4))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("workerIndex out of range");
    }

    @Test
    void testCreatePartitionedContextsFactory() {
        RuleManager ruleManager = new RuleManager();
        List<WorkerContext> contexts = WorkerContext.createPartitionedContexts(4, 100_000, ruleManager);

        assertThat(contexts).hasSize(4);
        for (int i = 0; i < contexts.size(); i++) {
            WorkerContext ctx = contexts.get(i);
            assertThat(ctx.getWorkerId()).isEqualTo(i);
            assertThat(ctx.getConnectionTracker().getMaxConnections()).isEqualTo(25_000);
            assertThat(ctx.getRuleManager()).isSameAs(ruleManager);
        }

        // Contexts must have distinct ConnectionTracker and DpiStatistics instances
        assertThat(contexts.get(0).getConnectionTracker()).isNotSameAs(contexts.get(1).getConnectionTracker());
        assertThat(contexts.get(0).getStatistics()).isNotSameAs(contexts.get(1).getStatistics());

        // Test invalid factory parameters
        assertThatThrownBy(() -> WorkerContext.createPartitionedContexts(0, 100_000, ruleManager))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> WorkerContext.createPartitionedContexts(4, 0, ruleManager))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> WorkerContext.createPartitionedContexts(4, 100_000, null))
            .isInstanceOf(NullPointerException.class);
    }

    @Test
    void testReportingExposesConnectionSnapshotsRatherThanMutableConnections() {
        RuleManager ruleManager = new RuleManager();
        List<WorkerContext> contexts = WorkerContext.createPartitionedContexts(2, ruleManager);

        WorkerContext w0 = contexts.get(0);
        FiveTuple tuple = new FiveTuple("192.168.1.10", "10.0.0.1", 54321, 80, 6);
        Connection conn = w0.getConnectionTracker().getOrCreateConnection(tuple);
        conn.setAppType(AppType.HTTP);
        conn.update(500, true);

        // Build composite flow registry over both workers
        CompositeFlowRegistry compositeRegistry = new CompositeFlowRegistry(
            List.of(contexts.get(0).getConnectionTracker(), contexts.get(1).getConnectionTracker())
        );

        DpiStatsService statsService = new DpiStatsService(new DpiStatistics(), compositeRegistry);

        // Safe reporting API returns immutable ConnectionSnapshot objects
        List<ConnectionSnapshot> snapshots = statsService.getActiveConnectionSnapshots();
        assertThat(snapshots).hasSize(1);

        ConnectionSnapshot snap = snapshots.get(0);
        assertThat(snap.tuple()).isEqualTo(tuple);
        assertThat(snap.appType()).isEqualTo(AppType.HTTP);
        assertThat(snap.getTotalPackets()).isEqualTo(1);
        assertThat(snap.getTotalBytes()).isEqualTo(500);

        // Mutating the active connection in the worker does NOT mutate the already captured snapshot
        conn.setAppType(AppType.TLS);
        conn.update(1000, false);

        assertThat(snap.appType()).isEqualTo(AppType.HTTP);
        assertThat(snap.getTotalPackets()).isEqualTo(1);
        assertThat(snap.getTotalBytes()).isEqualTo(500);
    }
}
