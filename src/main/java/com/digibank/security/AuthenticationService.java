package com.digibank.security;

import com.digibank.core.Role;
import com.digibank.core.User;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Password authentication using PBKDF2-HMAC-SHA256 with a per-user random salt and a high
 * iteration count. The legacy app had no authentication at all; here, plaintext passwords
 * are never stored and verification is constant-time to resist timing attacks.
 */
public final class AuthenticationService {

    private static final int ITERATIONS = 120_000;
    private static final int KEY_BITS = 256;
    private static final SecureRandom RNG = new SecureRandom();

    private final Map<String, User> users = new ConcurrentHashMap<>();

    /** Registers a new user with a hashed password. */
    public User register(String userId, char[] password, Role role) {
        byte[] salt = new byte[16];
        RNG.nextBytes(salt);
        byte[] hash = pbkdf2(password, salt);
        Arrays.fill(password, '\0');
        User user = new User(userId, role, salt, hash);
        users.put(userId, user);
        return user;
    }

    /** @return the authenticated {@link User}, or {@code null} if credentials are invalid. */
    public User authenticate(String userId, char[] password) {
        User user = users.get(userId);
        if (user == null) {
            // Still compute a hash to keep timing uniform (defends user-enumeration).
            pbkdf2(password, new byte[16]);
            Arrays.fill(password, '\0');
            return null;
        }
        byte[] candidate = pbkdf2(password, user.salt());
        Arrays.fill(password, '\0');
        return constantTimeEquals(candidate, user.passwordHash()) ? user : null;
    }

    public User find(String userId) {
        return users.get(userId);
    }

    private static byte[] pbkdf2(char[] password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, KEY_BITS);
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return f.generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("PBKDF2 unavailable", e);
        }
    }

    private static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a.length != b.length) return false;
        int r = 0;
        for (int i = 0; i < a.length; i++) r |= a[i] ^ b[i];
        return r == 0;
    }
}
