package com.digibank.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tracks already-seen command nonces to defeat <b>replay attacks</b>. Every signed command
 * carries a unique nonce; once consumed it is remembered until its freshness window expires,
 * so an attacker who captures a valid signed command (e.g. via Wireshark) cannot resubmit it.
 *
 * <p>Combined with HMAC signing, this enforces the brief's requirement that state-changing
 * commands be "resistant to replay attacks."</p>
 */
public final class NonceRegistry {

    private static final Duration WINDOW = Duration.ofMinutes(5);
    private final Map<String, Instant> seen = new ConcurrentHashMap<>();

    /** @return {@code true} if the nonce is fresh (first use within the window); else replay. */
    public boolean consume(String nonce, Instant commandTime) {
        Instant now = Instant.now();
        if (commandTime.isBefore(now.minus(WINDOW)) || commandTime.isAfter(now.plus(WINDOW))) {
            return false; // stale or future-dated -> reject
        }
        evictExpired(now);
        return seen.putIfAbsent(nonce, commandTime) == null;
    }

    private void evictExpired(Instant now) {
        seen.entrySet().removeIf(e -> e.getValue().isBefore(now.minus(WINDOW)));
    }
}
