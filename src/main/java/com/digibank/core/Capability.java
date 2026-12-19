package com.digibank.core;

/**
 * Fine-grained, unforgeable capabilities.
 *
 * <p>DigiBank uses <b>capability-based authorization</b> instead of ambient authority.
 * This is the core defence against the <b>Confused Deputy</b> attack: a command is only
 * executed if the caller presents a {@code CapabilityToken} proving it was explicitly
 * granted the exact capability the command requires. A privileged component (the "deputy")
 * can therefore never be tricked into exercising an authority on behalf of a caller that
 * does not itself hold that authority.</p>
 */
public enum Capability {
    // --- Banking (IT side) ---
    VIEW_OWN_ACCOUNT,
    VIEW_ANY_ACCOUNT,
    DEPOSIT,
    WITHDRAW,
    TRANSFER,
    PAY_UTILITY,
    MANAGE_CUSTOMERS,

    // --- City actuation (OT side) - strictly isolated from RESIDENT ---
    UNLOCK_EV_CHARGER,
    THROTTLE_SMART_METER,
    EMERGENCY_OVERRIDE,

    // --- Audit ---
    READ_AUDIT_LOG
}
