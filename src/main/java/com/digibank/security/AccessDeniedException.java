package com.digibank.security;

/** Thrown when authorization fails (expired token, missing capability, replay, rate limit). */
public class AccessDeniedException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    public AccessDeniedException(String message) {
        super(message);
    }
}
