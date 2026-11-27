package packetanalyzer.routing;

import packetanalyzer.model.CanonicalFlowKey;
import packetanalyzer.model.Endpoint;
import packetanalyzer.model.FiveTuple;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WorkerRouterTest {

    @ParameterizedTest
    @ValueSource(ints = {1, 2, 3, 4, 7, 8, 12, 16, 32})
    void testForwardAndReversePacketsMapToSameWorker(int workerCount) {
        WorkerRouter router = new WorkerRouter(workerCount);

        FiveTuple forward = new FiveTuple("192.168.1.100", "142.250.190.46", 54321, 443, 6);
        FiveTuple reverse = forward.reverse();

        int workerForward = router.getWorkerIndex(forward);
        int workerReverse = router.getWorkerIndex(reverse);

        assertThat(workerForward).isEqualTo(workerReverse);
        assertThat(workerForward).isBetween(0, workerCount - 1);

        // Verify with CanonicalFlowKey directly
        int canonicalForward = router.getWorkerIndex(forward.toCanonical());
        int canonicalReverse = router.getWorkerIndex(reverse.toCanonical());

        assertThat(canonicalForward).isEqualTo(workerForward);
        assertThat(canonicalReverse).isEqualTo(workerReverse);
    }

    @Test
    void testRoutingIsDeterministic() {
        WorkerRouter router = new WorkerRouter(8);
        CanonicalFlowKey key = CanonicalFlowKey.of("10.0.0.1", 1234, "10.0.0.2", 80, 6);

        int initial = router.getWorkerIndex(key);
        for (int i = 0; i < 1000; i++) {
            assertThat(router.getWorkerIndex(key)).isEqualTo(initial);
            assertThat(WorkerRouter.route(key, 8)).isEqualTo(initial);
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 2, 4, 8, 16, 64})
    void testWorkerIndicesWithinValidBounds(int workerCount) {
        WorkerRouter router = new WorkerRouter(workerCount);

        // Generate 1000 diverse flows
        for (int i = 0; i < 1000; i++) {
            CanonicalFlowKey key = CanonicalFlowKey.of(
                "10.0." + (i / 256) + "." + (i % 256),
                1024 + (i % 50000),
                "172.16.0.1",
                80,
                (i % 2 == 0) ? 6 : 17
            );

            int worker = router.getWorkerIndex(key);
            assertThat(worker).isGreaterThanOrEqualTo(0);
            assertThat(worker).isLessThan(workerCount);
        }
    }

    @Test
    void testNegativeHashHandling() {
        // Test edge-case hash values directly with Math.floorMod arithmetic
        int[] extremeHashes = new int[] {
            Integer.MIN_VALUE,
            Integer.MIN_VALUE + 1,
            -1,
            -2,
            -1234567,
            0,
            1,
            1234567,
            Integer.MAX_VALUE - 1,
            Integer.MAX_VALUE
        };

        for (int workerCount : new int[] {1, 2, 3, 4, 8, 16}) {
            for (int hash : extremeHashes) {
                int mixed = hash ^ (hash >>> 16);
                int index = Math.floorMod(mixed, workerCount);
                assertThat(index).isBetween(0, workerCount - 1);
            }
        }
    }

    @Test
    void testInvalidWorkerCountThrowsException() {
        assertThatThrownBy(() -> new WorkerRouter(0))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Worker count must be positive");

        assertThatThrownBy(() -> new WorkerRouter(-1))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Worker count must be positive");

        CanonicalFlowKey key = CanonicalFlowKey.of("10.0.0.1", 1234, "10.0.0.2", 80, 6);
        assertThatThrownBy(() -> WorkerRouter.route(key, 0))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Worker count must be positive");

        assertThatThrownBy(() -> WorkerRouter.route(key, -5))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Worker count must be positive");
    }

    @Test
    void testNullArgumentsThrowException() {
        WorkerRouter router = new WorkerRouter(4);

        assertThatThrownBy(() -> router.getWorkerIndex((CanonicalFlowKey) null))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("flowKey cannot be null");

        assertThatThrownBy(() -> router.getWorkerIndex((FiveTuple) null))
            .isInstanceOf(NullPointerException.class)
            .hasMessageContaining("tuple cannot be null");

        assertThatThrownBy(() -> WorkerRouter.route((CanonicalFlowKey) null, 4))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("flowKey cannot be null");

        assertThatThrownBy(() -> WorkerRouter.route((FiveTuple) null, 4))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("tuple cannot be null");
    }

    @Test
    void testFlowDistributionAcrossWorkers() {
        int workerCount = 4;
        WorkerRouter router = new WorkerRouter(workerCount);
        Set<Integer> assignedWorkers = new HashSet<>();

        // Route 100 distinct flows; expect all 4 workers to receive work
        for (int i = 0; i < 100; i++) {
            FiveTuple tuple = new FiveTuple("192.168.1." + i, "10.0.0." + i, 1000 + i, 80, 6);
            assignedWorkers.add(router.getWorkerIndex(tuple));
        }

        // All 4 workers should have received flows
        assertThat(assignedWorkers).containsExactlyInAnyOrder(0, 1, 2, 3);
    }

    @Test
    void testInstanceAndStaticMethodsProduceIdenticalResults() {
        int workerCount = 8;
        WorkerRouter router = new WorkerRouter(workerCount);

        FiveTuple tuple = new FiveTuple("1.2.3.4", "5.6.7.8", 1111, 2222, 6);
        CanonicalFlowKey canonical = tuple.toCanonical();

        int instanceWithKey = router.getWorkerIndex(canonical);
        int instanceWithTuple = router.getWorkerIndex(tuple);
        int staticWithKey = WorkerRouter.route(canonical, workerCount);
        int staticWithTuple = WorkerRouter.route(tuple, workerCount);

        assertThat(instanceWithKey)
            .isEqualTo(instanceWithTuple)
            .isEqualTo(staticWithKey)
            .isEqualTo(staticWithTuple);
    }
}
