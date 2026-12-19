package com.digibank.security;

import com.digibank.core.Capability;
import com.digibank.core.Role;
import com.digibank.core.User;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;

/**
 * Central <b>Security Gateway</b> implemented as a thread-safe <b>Singleton</b>.
 *
 * <p>This is the single, centralised enforcement point the brief calls for ("Singleton /
 * Security Gateway for centralized RBAC/capability enforcement"). Every authentication,
 * authorization, replay check, rate-limit check and audit entry flows through this one
 * object, so there is exactly one place where the security policy lives — no component can
 * bypass it by holding its own copy of the policy.</p>
 *
 * <p>It coordinates the other controls:
 * {@link AuthenticationService} (who you are),
 * capability checks on {@link CapabilityToken} (what you may do),
 * {@link NonceRegistry} + {@link CommandSigner} (authentic, non-replayable commands),
 * {@link RateLimiter} (availability under DoS), and
 * {@link AuditLog} (non-repudiation).</p>
 */
public final class SecurityGateway {

    private static volatile SecurityGateway instance;

    private final AuthenticationService auth = new AuthenticationService();
    private final AuditLog auditLog = new AuditLog();
    private final NonceRegistry nonces = new NonceRegistry();
    private volatile RateLimiter rateLimiter = RateLimiter.defaults();
    private final SecureRandom rng = new SecureRandom();

    private static final Duration SESSION_TTL = Duration.ofMinutes(30);

    private SecurityGateway() {}

    /** Double-checked locking Singleton accessor. */
    public static SecurityGateway getInstance() {
        SecurityGateway local = instance;
        if (local == null) {
            synchronized (SecurityGateway.class) {
                local = instance;
                if (local == null) {
                    instance = local = new SecurityGateway();
                }
            }
        }
        return local;
    }

    // ---- Identity -------------------------------------------------------------------------

    public User register(String rawUserId, char[] password, Role role) {
        String userId = InputValidator.userId(rawUserId);
        User u = auth.register(userId, password, role);
        auditLog.append("SYSTEM", "REGISTER_USER", userId + " role=" + role, "OK");
        return u;
    }

    /** Authenticates and mints a capability token, or throws on bad credentials. */
    public CapabilityToken login(String rawUserId, char[] password) {
        String userId = InputValidator.userId(rawUserId);
        User user = auth.authenticate(userId, password);
        if (user == null) {
            auditLog.append(userId, "LOGIN", "", "DENIED_BAD_CREDENTIALS");
            throw new AccessDeniedException("Invalid credentials");
        }
        byte[] sessionKey = new byte[32];
        rng.nextBytes(sessionKey);
        CapabilityToken token = new CapabilityToken(
                user.userId(), user.role(), user.role().capabilities(),
                Instant.now().plus(SESSION_TTL), sessionKey);
        auditLog.append(userId, "LOGIN", "role=" + user.role(), "OK");
        return token;
    }

    // ---- Authorization (RBAC / capability) ------------------------------------------------

    /**
     * Confirms the token is valid and actually holds {@code required}. This single check is
     * what stops both <b>privilege escalation</b> (a RESIDENT token never holds an OT/admin
     * capability) and the <b>Confused Deputy</b> (authority must be presented, not ambient).
     */
    public void authorize(CapabilityToken token, Capability required) {
        if (token == null || token.isExpired()) {
            auditLog.append(subjectOf(token), "AUTHORIZE", "cap=" + required, "DENIED_EXPIRED");
            throw new AccessDeniedException("Session invalid or expired");
        }
        if (!token.holds(required)) {
            auditLog.append(token.subject(), "AUTHORIZE",
                    "cap=" + required + " role=" + token.role(), "DENIED_NO_CAPABILITY");
            throw new AccessDeniedException(
                    token.role() + " is not authorized for " + required);
        }
    }

    private static String subjectOf(CapabilityToken t) {
        return t == null ? "ANONYMOUS" : t.subject();
    }

    // ---- Shared controls (used by the command invoker in the next stage) -------------------

    public AuditLog auditLog()         { return auditLog; }
    public NonceRegistry nonces()      { return nonces; }
    public RateLimiter rateLimiter()   { return rateLimiter; }

    /** Experiment only: replace the limiter (e.g. to measure the system with no DoS defence). */
    public void useRateLimiterForExperiment(RateLimiter limiter) { this.rateLimiter = limiter; }
    public AuthenticationService auth(){ return auth; }

    /** Verifies a command's HMAC against the token's session key (used by the secure pipeline). */
    public boolean verifyClientSignature(CapabilityToken token, String canonical, String signature) {
        return token != null && CommandSigner.verify(token.sessionKey(), canonical, signature);
    }

    /** Public signing helper for a client that holds the token (demo/GUI acts as the client). */
    public String signAsClient(CapabilityToken token, String canonical) {
        return CommandSigner.sign(token.sessionKey(), canonical);
    }

    /** Test/demo only: resets the Singleton so each demo run starts clean. */
    public static void resetForDemo() {
        synchronized (SecurityGateway.class) { instance = null; }
    }
}
