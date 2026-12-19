package com.digibank.template;

import com.digibank.command.Command;
import com.digibank.command.CommandRequest;
import com.digibank.core.Capability;
import com.digibank.observer.SecurityEvent;
import com.digibank.observer.SecurityEventBus;
import com.digibank.security.AccessDeniedException;
import com.digibank.security.CommandSigner;
import com.digibank.security.InputValidator;
import com.digibank.security.SecurityGateway;

import java.time.Instant;

/**
 * <b>Template Method</b> pattern: {@link #handle(CommandRequest)} is {@code final} and defines
 * the fixed, mandatory security pipeline that <i>every</i> state-changing command must pass
 * through, in order:
 *
 * <pre>
 *   rate-limit  →  validate  →  authorize  →  verify-signature  →  check-nonce
 *               →  execute   →  audit      →  publish events
 * </pre>
 *
 * <p>Concrete commands only fill in the variable steps ({@link #requiredCapability()},
 * {@link #validate}, {@link #canonicalParams}, {@link #doExecute}, {@link #critical()}). They
 * <b>cannot</b> skip or reorder a security step — the template guarantees uniform enforcement
 * and is the backbone of the "standardized security verification routines" the brief requires.</p>
 *
 * @param <R> command result type
 */
public abstract class AbstractSecureCommand<R> implements Command<R> {

    private final SecurityGateway gw = SecurityGateway.getInstance();
    private final SecurityEventBus bus = SecurityEventBus.getInstance();

    // ---- variable steps implemented by concrete commands ----
    public abstract String action();
    protected abstract Capability requiredCapability();
    protected abstract boolean critical();                 // true -> emergency/priority lane
    protected abstract void validate(CommandRequest req);  // whitelist validation (injection defence)
    protected abstract String canonicalParams(CommandRequest req); // what gets signed
    protected abstract R doExecute(CommandRequest req);    // the actual effect

    /** THE TEMPLATE METHOD — final so the security order can never be altered. */
    @Override
    public final R handle(CommandRequest req) {
        String subject = req.token() == null ? "ANONYMOUS" : req.token().subject();
        long t0 = System.nanoTime();

        // STEP 1 — Rate limiting (DoS / availability). Emergency lane is separate.
        if (!gw.rateLimiter().allow(subject, critical())) {
            fail(SecurityEvent.Type.RATE_LIMIT_EXCEEDED, subject, "rate limit exceeded", "DENIED_RATE_LIMIT");
            throw new AccessDeniedException("Rate limit exceeded for " + subject);
        }

        // STEP 2 — Input validation (Injection defence). Fail-closed.
        try {
            // FIX (found by FuzzRunner): requests with missing params, nonce, timestamp or
            // signature caused a NullPointerException. They are now rejected here cleanly.
            if (req.params() == null || req.nonce() == null || req.issuedAt() == null
                    || req.signature() == null) {
                throw new InputValidator.ValidationException("Incomplete request envelope");
            }
            validate(req);
        } catch (InputValidator.ValidationException | IllegalArgumentException ve) {
            fail(SecurityEvent.Type.VALIDATION_FAILURE, subject, ve.getMessage(), "DENIED_VALIDATION");
            throw ve;
        }

        // STEP 3 — Authorization (RBAC / capability). Blocks priv-esc + Confused Deputy.
        try {
            gw.authorize(req.token(), requiredCapability());
        } catch (AccessDeniedException ae) {
            // gateway already wrote the audit entry; we add the observable event.
            bus.publish(new SecurityEvent(SecurityEvent.Type.AUTHORIZATION_DENIED, subject,
                    action(), ae.getMessage(), Instant.now(), 0));
            throw ae;
        }

        // STEP 4 — Authenticity (HMAC signature over canonical form).
        String canonical = CommandSigner.canonical(subject, action(),
                canonicalParams(req), req.nonce(), req.issuedAt());
        if (!gw.verifyClientSignature(req.token(), canonical, req.signature())) {
            fail(SecurityEvent.Type.SIGNATURE_INVALID, subject, "bad HMAC signature", "DENIED_BAD_SIGNATURE");
            throw new AccessDeniedException("Invalid command signature");
        }

        // STEP 5 — Replay protection (nonce freshness).
        if (!gw.nonces().consume(req.nonce(), req.issuedAt())) {
            fail(SecurityEvent.Type.REPLAY_DETECTED, subject, "nonce reused/stale: " + req.nonce(), "DENIED_REPLAY");
            throw new AccessDeniedException("Replay detected");
        }

        // STEP 6 — Execute the actual effect.
        R result = doExecute(req);

        // STEP 7 + 8 — Audit (non-repudiation) and publish success (metrics/observers).
        long latency = System.nanoTime() - t0;
        gw.auditLog().append(subject, action(), canonicalParams(req), "OK");
        bus.publish(new SecurityEvent(SecurityEvent.Type.OPERATION_SUCCESS, subject,
                action(), canonicalParams(req), Instant.now(), latency));
        return result;
    }

    private void fail(SecurityEvent.Type type, String subject, String detail, String outcome) {
        gw.auditLog().append(subject, action(), detail, outcome);
        bus.publish(new SecurityEvent(type, subject, action(), detail, Instant.now(), 0));
    }
}
