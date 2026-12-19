package com.digibank.observer;

import com.digibank.monitor.MetricsRegistry;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Concrete Observer that raises a real-time intrusion alert whenever a non-success security
 * event occurs (denied authorization, replay, bad signature, rate-limit, validation failure).
 * Feeds both the alert feed shown in the D2 dashboard and the intrusion counter in metrics.
 */
public final class IntrusionAlertObserver implements SecurityObserver {

    private final MetricsRegistry metrics;
    private final List<String> alerts = new CopyOnWriteArrayList<>();

    public IntrusionAlertObserver(MetricsRegistry metrics) {
        this.metrics = metrics;
    }

    @Override
    public void onEvent(SecurityEvent e) {
        if (e.isIntrusion()) {
            metrics.recordIntrusion();
            String alert = "[ALERT] " + e.at() + " " + e.type()
                    + " subject=" + e.subject() + " action=" + e.action() + " :: " + e.detail();
            alerts.add(alert);
            System.out.println(alert);
        }
    }

    public List<String> alerts() { return alerts; }
}
