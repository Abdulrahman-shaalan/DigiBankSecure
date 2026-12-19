package com.digibank.core;

/**
 * An authenticated principal. The password is never stored; only a PBKDF2 salted hash is
 * kept (see {@code AuthenticationService}). A user has exactly one {@link Role}, assigned at
 * registration and immutable thereafter, so authorization decisions cannot be escalated by
 * mutating the principal.
 */
public final class User {

    private final String userId;
    private final Role role;
    private final byte[] salt;
    private final byte[] passwordHash;

    public User(String userId, Role role, byte[] salt, byte[] passwordHash) {
        this.userId = userId;
        this.role = role;
        this.salt = salt.clone();
        this.passwordHash = passwordHash.clone();
    }

    public String userId() { return userId; }
    public Role role()     { return role; }
    public byte[] salt()   { return salt.clone(); }
    public byte[] passwordHash() { return passwordHash.clone(); }
}
