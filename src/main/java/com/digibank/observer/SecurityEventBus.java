package com.digibank.observer;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Subject of the <b>Observer</b> pattern: a publish/subscribe bus for {@link SecurityEvent}s.
 *
 * <p>The security pipeline publishes events here without knowing who consumes them. Observers
 * such as live intrusion alerting, metrics collection, and the bonus real-time e-mail/file
 * exporter subscribe independently. This decoupling lets new monitoring be added without
 * touching the core (open/closed principle) and underpins Deliverable D2's live dashboard.</p>
 */
public final class SecurityEventBus {

    private static final SecurityEventBus INSTANCE = new SecurityEventBus();
    public static SecurityEventBus getInstance() { return INSTANCE; }

    private final List<SecurityObserver> observers = new CopyOnWriteArrayList<>();

    private SecurityEventBus() {}

    public void subscribe(SecurityObserver o)   { observers.add(o); }
    public void unsubscribe(SecurityObserver o) { observers.remove(o); }

    public void publish(SecurityEvent event) {
        for (SecurityObserver o : observers) {
            try {
                o.onEvent(event);
            } catch (RuntimeException ex) {
                // An observer must never break the banking pipeline.
                System.err.println("[observer error] " + ex.getMessage());
            }
        }
    }

    /** For a clean demo run. */
    public void clear() { observers.clear(); }
}
