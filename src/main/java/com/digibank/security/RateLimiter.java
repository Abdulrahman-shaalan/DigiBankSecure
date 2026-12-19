package com.digibank.security;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Per-subject token-bucket rate limiter — the project's <b>DoS / Survivability</b> control.
 *
 * <p>Each subject gets a bucket that refills at a steady rate. Public resident traffic is
 * capped so a volumetric flood against the public portal exhausts only the attacker's own
 * buckets, while <b>critical lanes</b> (Emergency Dispatch, grid telemetry) are given a
 * separate, generous capacity and are never throttled by resident traffic. This directly
 * supports the constraint that critical internal services remain responsive and maintain
 * ≥ 99.5 % availability during an active flood.</p>
 */
public final class RateLimiter {

    private static final class Bucket {
        double tokens;
        final double capacity;
        final double refillPerMs;
        long lastRefillMs;

        Bucket(double capacity, double refillPerSecond) {
            this.capacity = capacity;
            this.tokens = capacity;
            this.refillPerMs = refillPerSecond / 1000.0;
            this.lastRefillMs = System.currentTimeMillis();
        }

        synchronized boolean tryConsume() {
            long now = System.currentTimeMillis();
            tokens = Math.min(capacity, tokens + (now - lastRefillMs) * refillPerMs);
            lastRefillMs = now;
            if (tokens >= 1.0) {
                tokens -= 1.0;
                return true;
            }
            return false;
        }
    }

    // Normal (public) lane: modest burst, steady refill.
    private final double normalCapacity;
    private final double normalRefill;
    // Priority (emergency/critical) lane: large capacity so it survives floods.
    private final double priorityCapacity;
    private final double priorityRefill;

    private final Map<String, Bucket> normal = new ConcurrentHashMap<>();
    private final Map<String, Bucket> priority = new ConcurrentHashMap<>();

    public RateLimiter(double normalCapacity, double normalRefill,
                       double priorityCapacity, double priorityRefill) {
        this.normalCapacity = normalCapacity;
        this.normalRefill = normalRefill;
        this.priorityCapacity = priorityCapacity;
        this.priorityRefill = priorityRefill;
    }

    /** Sensible defaults for the demo: residents 5 req/s (burst 10); emergency 1000 req/s. */
    public static RateLimiter defaults() {
        return new RateLimiter(10, 5, 2000, 1000);
    }

    /** Baseline for the before/after DoS experiment: practically no limit (no DoS defence). */
    public static RateLimiter disabled() {
        return new RateLimiter(1e12, 1e12, 1e12, 1e12);
    }

    /** @param critical true for emergency/grid lanes (priority bucket). */
    public boolean allow(String subject, boolean critical) {
        if (critical) {
            return priority.computeIfAbsent(subject, s -> new Bucket(priorityCapacity, priorityRefill))
                    .tryConsume();
        }
        return normal.computeIfAbsent(subject, s -> new Bucket(normalCapacity, normalRefill))
                .tryConsume();
    }
}
