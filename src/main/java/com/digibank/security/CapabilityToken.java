package com.digibank.security;

import com.digibank.core.Capability;
import com.digibank.core.Role;

import java.time.Instant;
import java.util.Set;

/**
 * An unforgeable session capability token minted by the {@link SecurityGateway} at login.
 *
 * <p>It carries the authenticated subject, its role, the exact set of granted capabilities
 * (a snapshot of the role's static grants), an expiry, and a random session key used to
 * HMAC-sign commands. Because a caller must <i>hold</i> the token to act, and the token only
 * contains capabilities its role was granted, this design defeats the <b>Confused Deputy</b>
 * pattern — authority is explicit and travels with the request, never ambient.</p>
 *
 * <p>The token is package-private-constructed (only the gateway mints it) and immutable.</p>
 */
public final class CapabilityToken {

    private final String subject;
    private final Role role;
    private final Set<Capability> capabilities;
    private final Instant expiresAt;
    private final byte[] sessionKey;   // secret, used for per-command HMAC signing

    CapabilityToken(String subject, Role role, Set<Capability> capabilities,
                    Instant expiresAt, byte[] sessionKey) {
        this.subject = subject;
        this.role = role;
        this.capabilities = Set.copyOf(capabilities);
        this.expiresAt = expiresAt;
        this.sessionKey = sessionKey.clone();
    }

    public String subject() { return subject; }
    public Role role()      { return role; }

    public boolean holds(Capability capability) {
        return capabilities.contains(capability);
    }

    public boolean isExpired() {
        return Instant.now().isAfter(expiresAt);
    }

    byte[] sessionKey() { return sessionKey; }   // package-private: only signer/gateway use it
}
