package packetanalyzer.benchmark;

import java.util.Arrays;
import java.util.Collection;

/**
 * Statistical metric summary containing mean, median, min, max, standard deviation, and relative spread.
 */
public record BenchmarkMetric(
    double mean,
    double median,
    double min,
    double max,
    double stddev
) {

    public static BenchmarkMetric fromValues(Collection<? extends Number> numbers) {
        if (numbers == null || numbers.isEmpty()) {
            return new BenchmarkMetric(0, 0, 0, 0, 0);
        }
        double[] array = numbers.stream().mapToDouble(Number::doubleValue).toArray();
        return fromArray(array);
    }

    public static BenchmarkMetric fromArray(double[] values) {
        if (values == null || values.length == 0) {
            return new BenchmarkMetric(0, 0, 0, 0, 0);
        }

        int n = values.length;
        double sum = 0.0;
        double min = Double.MAX_VALUE;
        double max = -Double.MAX_VALUE;

        for (double v : values) {
            sum += v;
            if (v < min) min = v;
            if (v > max) max = v;
        }

        double mean = sum / n;

        // Calculate median
        double[] sorted = Arrays.copyOf(values, n);
        Arrays.sort(sorted);
        double median = (n % 2 == 1)
            ? sorted[n / 2]
            : (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0;

        // Calculate sample standard deviation
        double varianceSum = 0.0;
        if (n > 1) {
            for (double v : values) {
                double diff = v - mean;
                varianceSum += diff * diff;
            }
        }
        double stddev = n > 1 ? Math.sqrt(varianceSum / (n - 1)) : 0.0;

        return new BenchmarkMetric(mean, median, min, max, stddev);
    }

    public double getRelativeStddevPercent() {
        return mean > 0 ? (stddev / mean) * 100.0 : 0.0;
    }
}
