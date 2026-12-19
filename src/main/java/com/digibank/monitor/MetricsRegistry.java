package com.digibank.monitor;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * In-memory metrics used by the live monitoring GUI (Deliverable D2): per-action latency and
 * throughput, plus a global intrusion-alert counter. Kept dependency-free so it runs anywhere.
 */
public final class MetricsRegistry {

    public static final class Stat {
        final AtomicLong count = new AtomicLong();
        final AtomicLong totalNanos = new AtomicLong();
        final AtomicLong maxNanos = new AtomicLong();

        void record(long nanos) {
            count.incrementAndGet();
            totalNanos.addAndGet(nanos);
            maxNanos.accumulateAndGet(nanos, Math::max);
        }
        public long count()       { return count.get(); }
        public double avgMillis()  { long c = count.get(); return c == 0 ? 0 : totalNanos.get() / 1e6 / c; }
        public double maxMillis()  { return maxNanos.get() / 1e6; }
    }

    private final Map<String, Stat> perAction = new ConcurrentHashMap<>();
    private final AtomicLong totalRequests = new AtomicLong();
    private final AtomicLong deniedRequests = new AtomicLong();
    private final AtomicLong intrusionAlerts = new AtomicLong();
    private final long startedAtMs = System.currentTimeMillis();

    public void recordLatency(String action, long nanos) {
        perAction.computeIfAbsent(action, a -> new Stat()).record(nanos);
        totalRequests.incrementAndGet();
    }
    public void recordDenied()    { deniedRequests.incrementAndGet(); }
    public void recordIntrusion() { intrusionAlerts.incrementAndGet(); }

    public Map<String, Stat> perAction() { return perAction; }
    public long totalRequests()   { return totalRequests.get(); }
    public long deniedRequests()  { return deniedRequests.get(); }
    public long intrusionAlerts() { return intrusionAlerts.get(); }

    /** Throughput in requests/second since start — the D2 "throughput" metric. */
    public double throughputPerSec() {
        double secs = Math.max(1, (System.currentTimeMillis() - startedAtMs) / 1000.0);
        return totalRequests.get() / secs;
    }

    /** Availability proxy: fraction of requests that were served (not rate-limit denied). */
    public double availabilityPct() {
        long total = totalRequests.get() + deniedRequests.get();
        if (total == 0) return 100.0;
        return 100.0 * totalRequests.get() / total;
    }
}
