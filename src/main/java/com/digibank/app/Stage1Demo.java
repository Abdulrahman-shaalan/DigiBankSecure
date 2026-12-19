package com.digibank.app;

import com.digibank.core.Capability;
import com.digibank.core.Role;
import com.digibank.security.AccessDeniedException;
import com.digibank.security.AuditLog;
import com.digibank.security.CapabilityToken;
import com.digibank.security.SecurityGateway;

/**
 * Milestone 1 demo: proves the security core works.
 *  1. Singleton gateway identity
 *  2. PBKDF2 login (good + bad credentials)
 *  3. RBAC blocks privilege escalation (RESIDENT cannot actuate city hardware)
 *  4. Hash-chained audit trail integrity + tamper detection
 */
public final class Stage1Demo {

    public static void main(String[] args) {
        SecurityGateway.resetForDemo();
        SecurityGateway gw = SecurityGateway.getInstance();

        line("1) SINGLETON");
        SecurityGateway again = SecurityGateway.getInstance();
        System.out.println("   same instance for every caller? " + (gw == again));

        line("2) REGISTER + LOGIN (PBKDF2)");
        gw.register("resident_ali", "S3cure!pass".toCharArray(), Role.RESIDENT);
        gw.register("ot_operator",  "Grid#Op2026".toCharArray(), Role.OT_OPERATOR);

        CapabilityToken aliToken = gw.login("resident_ali", "S3cure!pass".toCharArray());
        System.out.println("   resident_ali logged in as role: " + aliToken.role());
        try {
            gw.login("resident_ali", "wrong-password".toCharArray());
        } catch (AccessDeniedException e) {
            System.out.println("   bad password correctly rejected: " + e.getMessage());
        }

        line("3) RBAC — PRIVILEGE ESCALATION BLOCKED");
        // Allowed: a resident may transfer money.
        gw.authorize(aliToken, Capability.TRANSFER);
        System.out.println("   RESIDENT allowed TRANSFER .......... OK");
        // Denied: a resident must NOT be able to command a physical city actuator.
        try {
            gw.authorize(aliToken, Capability.UNLOCK_EV_CHARGER);
            System.out.println("   !! RESIDENT reached city actuator (SECURITY FAILURE)");
        } catch (AccessDeniedException e) {
            System.out.println("   RESIDENT denied UNLOCK_EV_CHARGER .. BLOCKED (" + e.getMessage() + ")");
        }

        line("4) TAMPER-EVIDENT AUDIT TRAIL");
        AuditLog log = gw.auditLog();
        System.out.println("   entries recorded: " + log.entries().size());
        System.out.println("   chain integrity verified? " + log.verifyIntegrity());
        System.out.println("   (every action above is in the immutable, hash-chained log)");

        line("AUDIT TRAIL CONTENTS");
        for (AuditLog.Entry e : log.entries()) {
            System.out.printf("   #%d  %-16s %-18s %-22s %s%n",
                    e.index(), e.subject(), e.action(), e.outcome(),
                    e.hash().substring(0, 12) + "...");
        }
    }

    private static void line(String title) {
        System.out.println();
        System.out.println("== " + title + " ==");
    }
}
