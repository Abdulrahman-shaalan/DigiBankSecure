package com.digibank.observer;

import java.time.Instant;

/**
 * An immutable security/operational event published on the {@link SecurityEventBus}.
 *
 * @param type     event category
 * @param subject  the acting principal (or ANONYMOUS)
 * @param action   the command/action name
 * @param detail   human-readable detail
 * @param at       server timestamp
 * @param latencyNanos end-to-end processing time (0 for non-timed events)
 */
public record SecurityEvent(Type type, String subject, String action,
                            String detail, Instant at, long latencyNanos) {

    public enum Type {
        OPERATION_SUCCESS,
        AUTH_FAILURE,
        AUTHORIZATION_DENIED,
        REPLAY_DETECTED,
        SIGNATURE_INVALID,
        RATE_LIMIT_EXCEEDED,
        VALIDATION_FAILURE
    }

    public boolean isIntrusion() {
        return type != Type.OPERATION_SUCCESS;
    }
}
