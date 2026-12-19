package com.digibank.command;

import com.digibank.security.CapabilityToken;

import java.time.Instant;
import java.util.Map;

/**
 * A client request to execute a command. It bundles the caller's capability token, the
 * operation parameters, and the anti-replay/authenticity envelope (nonce, timestamp, HMAC
 * signature) that the secure pipeline verifies before anything happens.
 */
public record CommandRequest(
        CapabilityToken token,
        Map<String, String> params,
        String nonce,
        Instant issuedAt,
        String signature) {

    public String param(String key) {
        return params.get(key);
    }
}
