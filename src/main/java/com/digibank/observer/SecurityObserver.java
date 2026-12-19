package com.digibank.observer;

/** Observer interface — implemented by anything that reacts to {@link SecurityEvent}s. */
@FunctionalInterface
public interface SecurityObserver {
    void onEvent(SecurityEvent event);
}
