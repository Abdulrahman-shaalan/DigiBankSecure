package com.digibank.security;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;

/**
 * Produces and verifies HMAC-SHA256 signatures over command payloads using the per-session
 * key from a {@link CapabilityToken}.
 *
 * <p>A symmetric HMAC is chosen deliberately over an asymmetric signature on the hot path:
 * HMAC-SHA256 costs microseconds, keeping the end-to-end verification well inside the
 * <b>≤ 250 ms latency constraint</b>, whereas RSA/ECDSA verification per request would add
 * significant overhead. The design trade-off (symmetric speed vs. asymmetric non-repudiation
 * across trust domains) is documented in the engineering report.</p>
 */
public final class CommandSigner {

    private static final SecureRandom RNG = new SecureRandom();

    /** Canonical string that is signed — any change to any field invalidates the signature. */
    public static String canonical(String subject, String action, String params,
                                   String nonce, Instant issuedAt) {
        return subject + "\n" + action + "\n" + params + "\n" + nonce + "\n" + issuedAt;
    }

    public static String newNonce() {
        byte[] b = new byte[16];
        RNG.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    public static String sign(byte[] sessionKey, String canonical) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(sessionKey, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC unavailable", e);
        }
    }

    /** Constant-time verification to avoid leaking signature bytes via timing. */
    public static boolean verify(byte[] sessionKey, String canonical, String signature) {
        String expected = sign(sessionKey, canonical);
        byte[] a = expected.getBytes(StandardCharsets.UTF_8);
        byte[] b = signature == null ? new byte[0] : signature.getBytes(StandardCharsets.UTF_8);
        if (a.length != b.length) return false;
        int r = 0;
        for (int i = 0; i < a.length; i++) r |= a[i] ^ b[i];
        return r == 0;
    }
}
