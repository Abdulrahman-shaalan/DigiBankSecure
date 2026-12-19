package com.digibank.observer;

import com.digibank.monitor.MetricsRegistry;

/**
 * Concrete Observer that records latency/throughput for successful operations into the
 * {@link MetricsRegistry} consumed by the live dashboard (D2).
 */
public final class MetricsObserver implements SecurityObserver {

    private final MetricsRegistry metrics;

    public MetricsObserver(MetricsRegistry metrics) {
        this.metrics = metrics;
    }

    @Override
    public void onEvent(SecurityEvent e) {
        if (e.type() == SecurityEvent.Type.OPERATION_SUCCESS && e.latencyNanos() > 0) {
            metrics.recordLatency(e.action(), e.latencyNanos());
        }
        if (e.type() == SecurityEvent.Type.RATE_LIMIT_EXCEEDED) {
            metrics.recordDenied();
        }
    }
}
