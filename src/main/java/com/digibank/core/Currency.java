package com.digibank.core;

/**
 * Supported currencies. DigiBank is a hybrid platform supporting both fiat and
 * cryptocurrency, mirroring the original demo's {@code PARA} (money) field while adding
 * explicit, validated currency typing (the legacy app accepted free-text currency units).
 */
public enum Currency {
    TRY("Turkish Lira", false),
    USD("US Dollar", false),
    EUR("Euro", false),
    BTC("Bitcoin", true),
    USDT("Tether (stablecoin)", true);

    private final String displayName;
    private final boolean crypto;

    Currency(String displayName, boolean crypto) {
        this.displayName = displayName;
        this.crypto = crypto;
    }

    public String displayName() {
        return displayName;
    }

    /** Crypto currencies are routed through the sandboxed {@code SandboxedCryptoAdapter}. */
    public boolean isCrypto() {
        return crypto;
    }
}
