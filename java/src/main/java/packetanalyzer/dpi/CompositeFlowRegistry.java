package packetanalyzer.dpi;

import packetanalyzer.model.Connection;
import packetanalyzer.model.ConnectionSnapshot;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Composite read-only view aggregating multiple independent {@link FlowRegistry} instances
 * (such as those independently owned by worker contexts).
 *
 * <p>Preserves full compatibility with reporting and REST APIs while ensuring
 * workers maintain isolated, thread-confined flow tables without cross-worker locking.</p>
 */
public class CompositeFlowRegistry implements FlowRegistry {

    private final List<FlowRegistry> registries;

    public CompositeFlowRegistry(List<? extends FlowRegistry> registries) {
        Objects.requireNonNull(registries, "registries cannot be null");
        this.registries = Collections.unmodifiableList(new ArrayList<>(registries));
    }

    public List<FlowRegistry> getRegistries() {
        return registries;
    }

    @Override
    public int getActiveCount() {
        int total = 0;
        for (FlowRegistry registry : registries) {
            total += registry.getActiveCount();
        }
        return total;
    }

    public int getActiveTcpCount() {
        int total = 0;
        for (FlowRegistry registry : registries) {
            if (registry instanceof ConnectionTracker ct) {
                total += ct.getActiveTcpCount();
            }
        }
        return total;
    }

    public int getActiveUdpCount() {
        int total = 0;
        for (FlowRegistry registry : registries) {
            if (registry instanceof ConnectionTracker ct) {
                total += ct.getActiveUdpCount();
            }
        }
        return total;
    }

    public int getActiveClassifiedCount() {
        int total = 0;
        for (FlowRegistry registry : registries) {
            if (registry instanceof ConnectionTracker ct) {
                total += ct.getActiveClassifiedCount();
            }
        }
        return total;
    }

    public int getActiveUnclassifiedCount() {
        int total = 0;
        for (FlowRegistry registry : registries) {
            if (registry instanceof ConnectionTracker ct) {
                total += ct.getActiveUnclassifiedCount();
            }
        }
        return total;
    }

    @Override
    public List<ConnectionSnapshot> getAllSnapshots() {
        List<ConnectionSnapshot> all = new ArrayList<>();
        for (FlowRegistry registry : registries) {
            all.addAll(registry.getAllSnapshots());
        }
        return Collections.unmodifiableList(all);
    }

    @Override
    public void forEachSnapshot(Consumer<ConnectionSnapshot> consumer) {
        Objects.requireNonNull(consumer, "consumer cannot be null");
        for (FlowRegistry registry : registries) {
            registry.forEachSnapshot(consumer);
        }
    }

    @Override
    public List<Connection> getAllConnections() {
        List<Connection> all = new ArrayList<>();
        for (FlowRegistry registry : registries) {
            all.addAll(registry.getAllConnections());
        }
        return Collections.unmodifiableList(all);
    }

    @Override
    public void forEach(Consumer<Connection> consumer) {
        Objects.requireNonNull(consumer, "consumer cannot be null");
        for (FlowRegistry registry : registries) {
            registry.forEach(consumer);
        }
    }
}
