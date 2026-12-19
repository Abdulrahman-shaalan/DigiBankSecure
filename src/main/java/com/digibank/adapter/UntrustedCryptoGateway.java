package com.digibank.adapter;

import java.math.BigDecimal;

/**
 * Simulated <b>third-party cryptocurrency gateway</b> — an external, untrusted module (the
 * brief explicitly names the "external cryptocurrency adapter" as a compromise risk). Its
 * native API is foreign and it is assumed to be potentially malicious or buggy: it echoes
 * whatever it is given and performs no validation of its own.
 *
 * <p>DigiBank must NEVER call this directly; all access goes through {@link SandboxedCryptoAdapter},
 * which is the trust boundary that contains a compromise here so it cannot reach city actuators.</p>
 */
public final class UntrustedCryptoGateway {

    /** Foreign protocol: a single string "asset|amount|address|callback" returning a raw ref. */
    public String rawSettle(String foreignRequest) {
        // Pretend external service. It does NOT sanitise anything — danger lives here.
        return "EXT-REF-" + Integer.toHexString(foreignRequest.hashCode());
    }
}
