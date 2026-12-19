package com.digibank.core;

import java.util.Set;

/**
 * Role-Based Access Control (RBAC) roles for DigiBank.
 *
 * <p>Each role is granted a fixed, least-privilege {@link Capability} set. This is the
 * primary defence against <b>Privilege Escalation</b>: a subject can never obtain a
 * capability that its role was not statically granted, and roles are assigned at
 * authentication time only (never mutated by a command).</p>
 *
 * <p>The separation between {@code RESIDENT} (public, high attack-surface) and
 * {@code EMERGENCY_SERVICE}/{@code OT_OPERATOR} (critical physical actuation) enforces the
 * project's Zero-Trust compartmentalization constraint: the public web/mobile API role
 * holds no capability that can reach city actuators.</p>
 */
public enum Role {

    /** Public resident using the web/mobile banking API. Highest attack surface, least privilege. */
    RESIDENT(Set.of(
            Capability.VIEW_OWN_ACCOUNT,
            Capability.DEPOSIT,
            Capability.WITHDRAW,
            Capability.TRANSFER,
            Capability.PAY_UTILITY)),

    /** Operational-Technology operator: may command non-critical city actuators (EV chargers). */
    OT_OPERATOR(Set.of(
            Capability.VIEW_OWN_ACCOUNT,
            Capability.UNLOCK_EV_CHARGER,
            Capability.THROTTLE_SMART_METER)),

    /** Emergency services: priority lane for life-safety overrides. Cannot touch bank ledgers. */
    EMERGENCY_SERVICE(Set.of(
            Capability.EMERGENCY_OVERRIDE)),

    /** Bank administrator / auditor. May read the audit trail and manage customer records. */
    ADMIN(Set.of(
            Capability.VIEW_ANY_ACCOUNT,
            Capability.MANAGE_CUSTOMERS,
            Capability.READ_AUDIT_LOG));

    private final Set<Capability> capabilities;

    Role(Set<Capability> capabilities) {
        this.capabilities = capabilities;
    }

    public Set<Capability> capabilities() {
        return capabilities;
    }

    public boolean grants(Capability capability) {
        return capabilities.contains(capability);
    }
}
