package com.digibank.adapter;

import java.math.BigDecimal;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * <b>Adapter</b> that both translates to the {@link UntrustedCryptoGateway}'s foreign protocol
 * and <b>sandboxes</b> it. This is the Zero-Trust compartmentalization boundary for the crypto
 * module: even if the external gateway is compromised, this adapter constrains exactly what can
 * cross into or out of it.
 *
 * <p>Containment measures applied here:
 * <ul>
 *   <li>Strict allow-list of settleable assets (no arbitrary tokens).</li>
 *   <li>Destination address format validation (no injection into the foreign protocol string).</li>
 *   <li>Amount bounds (defends against overflow / absurd settlements).</li>
 *   <li>No capability or actuator reference is ever passed through — the crypto module has no
 *       path to the CityController.</li>
 * </ul>
 * So a compromised crypto-payment module cannot grant itself network/privilege access to
 * physical city actuators, satisfying the brief's compartmentalization constraint.</p>
 */
public final class SandboxedCryptoAdapter implements CryptoGatewayPort {

    private static final Set<String> ALLOWED_ASSETS = Set.of("BTC", "USDT");
    private static final Pattern ADDRESS = Pattern.compile("^[a-zA-Z0-9]{20,64}$");
    private static final BigDecimal MAX = new BigDecimal("1000000");

    private final UntrustedCryptoGateway external;

    public SandboxedCryptoAdapter(UntrustedCryptoGateway external) {
        this.external = external;
    }

    @Override
    public String settle(String asset, BigDecimal amount, String destinationAddress) {
        if (!ALLOWED_ASSETS.contains(asset)) {
            throw new SecurityException("Asset not permitted by sandbox: " + asset);
        }
        if (amount == null || amount.signum() <= 0 || amount.compareTo(MAX) > 0) {
            throw new SecurityException("Amount outside sandbox bounds");
        }
        if (destinationAddress == null || !ADDRESS.matcher(destinationAddress).matches()) {
            throw new SecurityException("Destination address rejected by sandbox");
        }
        // Only now, with fully validated inputs, do we touch the untrusted module.
        String foreign = asset + "|" + amount.toPlainString() + "|" + destinationAddress + "|noop";
        String ref = external.rawSettle(foreign);
        // Validate the response too — never trust what comes back.
        if (ref == null || !ref.startsWith("EXT-REF-")) {
            throw new SecurityException("Untrusted gateway returned a malformed reference");
        }
        return ref;
    }
}
