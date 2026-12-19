package com.digibank.app;

import com.digibank.adapter.CityControllerAdapter;
import com.digibank.adapter.CityControllerPort;
import com.digibank.adapter.LegacyOtInterface;
import com.digibank.command.CommandRequest;
import com.digibank.command.TransferCommand;
import com.digibank.command.UnlockEvChargerCommand;
import com.digibank.core.BankService;
import com.digibank.core.Currency;
import com.digibank.core.Role;
import com.digibank.monitor.MetricsRegistry;
import com.digibank.observer.IntrusionAlertObserver;
import com.digibank.observer.MetricsObserver;
import com.digibank.observer.SecurityEventBus;
import com.digibank.security.AccessDeniedException;
import com.digibank.security.CapabilityToken;
import com.digibank.security.CommandSigner;
import com.digibank.security.SecurityGateway;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;

/**
 * Milestone 2 demo: the signed-command pipeline (Command + Template Method + Observer + Adapter).
 * Proves defences against Confused Deputy / privilege escalation, replay, forged signatures,
 * and injection — each flowing through the single secure pipeline.
 */
public final class Stage2Demo {

    public static void main(String[] args) {
        SecurityGateway.resetForDemo();
        SecurityGateway gw = SecurityGateway.getInstance();

        // Live monitoring via Observer pattern
        MetricsRegistry metrics = new MetricsRegistry();
        SecurityEventBus.getInstance().clear();
        IntrusionAlertObserver alerts = new IntrusionAlertObserver(metrics);
        SecurityEventBus.getInstance().subscribe(alerts);
        SecurityEventBus.getInstance().subscribe(new MetricsObserver(metrics));

        // Domain + OT adapter
        BankService bank = new BankService();
        CityControllerPort city = new CityControllerAdapter(new LegacyOtInterface());

        gw.register("resident_ali", "S3cure!pass".toCharArray(), Role.RESIDENT);
        gw.register("ot_operator",  "Grid#Op2026".toCharArray(), Role.OT_OPERATOR);
        bank.openAccount("ALICE01", "resident_ali", Currency.TRY, new BigDecimal("1000.00"));
        bank.openAccount("BOB02",   "resident_bob", Currency.TRY, new BigDecimal("500.00"));

        CapabilityToken ali = gw.login("resident_ali", "S3cure!pass".toCharArray());
        CapabilityToken op  = gw.login("ot_operator",  "Grid#Op2026".toCharArray());

        TransferCommand transfer = new TransferCommand(bank);
        UnlockEvChargerCommand unlock = new UnlockEvChargerCommand(city);

        line("1) LEGITIMATE SIGNED TRANSFER (100 TRY ALICE01 -> BOB02)");
        CommandRequest tReq = signedTransfer(gw, ali, "ALICE01", "BOB02", "100.00");
        transfer.handle(tReq);
        System.out.println("   ALICE01 balance = " + bank.get("ALICE01").balance());
        System.out.println("   BOB02   balance = " + bank.get("BOB02").balance());

        line("2) REPLAY ATTACK (resend the exact same signed request)");
        try {
            transfer.handle(tReq);  // identical nonce -> must be rejected
        } catch (AccessDeniedException e) {
            System.out.println("   second submission rejected: " + e.getMessage());
            System.out.println("   ALICE01 still = " + bank.get("ALICE01").balance() + " (no double spend)");
        }

        line("3) CONFUSED DEPUTY / PRIVILEGE ESCALATION (resident tries to unlock a charger)");
        CommandRequest badCap = signedUnlock(gw, ali, "CHARGER01"); // validly signed by resident
        try {
            unlock.handle(badCap);
        } catch (AccessDeniedException e) {
            System.out.println("   resident BLOCKED from city actuator: " + e.getMessage());
        }

        line("4) AUTHORIZED OT OPERATOR UNLOCKS CHARGER");
        System.out.println("   " + unlock.handle(signedUnlock(gw, op, "CHARGER01")));

        line("5) FORGED SIGNATURE (tampered HMAC)");
        CommandRequest forged = new CommandRequest(ali,
                Map.of("from", "ALICE01", "to", "BOB02", "amount", "50.00"),
                CommandSigner.newNonce(), Instant.now(), "deadbeef_not_a_real_signature");
        try {
            transfer.handle(forged);
        } catch (AccessDeniedException e) {
            System.out.println("   forged request rejected: " + e.getMessage());
        }

        line("6) INJECTION ATTEMPT (account code 'BOB02;DROP')");
        CommandRequest inj = signedTransfer(gw, ali, "ALICE01", "BOB02;DROP", "10.00");
        try {
            transfer.handle(inj);
        } catch (RuntimeException e) {
            System.out.println("   malicious input rejected: " + e.getMessage());
        }

        line("LIVE METRICS (Deliverable D2 source)");
        System.out.printf("   total ops served   : %d%n", metrics.totalRequests());
        System.out.printf("   intrusion alerts   : %d%n", metrics.intrusionAlerts());
        System.out.printf("   avg TRANSFER latency: %.3f ms (constraint <= 250 ms)%n",
                metrics.perAction().getOrDefault("TRANSFER", new MetricsRegistry.Stat()).avgMillis());
        System.out.println("   audit chain intact : " + gw.auditLog().verifyIntegrity());
    }

    // --- tiny client SDK: build a properly signed request ---
    private static CommandRequest signedTransfer(SecurityGateway gw, CapabilityToken t,
                                                 String from, String to, String amount) {
        String canonicalParams = "from=" + from + ";to=" + to + ";amount=" + amount;
        return sign(gw, t, TransferCommand.ACTION, canonicalParams,
                Map.of("from", from, "to", to, "amount", amount));
    }

    private static CommandRequest signedUnlock(SecurityGateway gw, CapabilityToken t, String chargerId) {
        return sign(gw, t, UnlockEvChargerCommand.ACTION, "chargerId=" + chargerId,
                Map.of("chargerId", chargerId));
    }

    private static CommandRequest sign(SecurityGateway gw, CapabilityToken t, String action,
                                       String canonicalParams, Map<String, String> params) {
        String nonce = CommandSigner.newNonce();
        Instant now = Instant.now();
        String canonical = CommandSigner.canonical(t.subject(), action, canonicalParams, nonce, now);
        String sig = gw.signAsClient(t, canonical);
        return new CommandRequest(t, params, nonce, now, sig);
    }

    private static void line(String s) {
        System.out.println();
        System.out.println("== " + s + " ==");
    }
}
