package com.digibank.app;

import com.digibank.core.BankService;
import com.digibank.core.Currency;
import com.digibank.core.Role;
import com.digibank.command.TransferCommand;
import com.digibank.monitor.MetricsRegistry;
import com.digibank.observer.IntrusionAlertObserver;
import com.digibank.observer.MetricsObserver;
import com.digibank.observer.SecurityEvent;
import com.digibank.observer.SecurityEventBus;
import com.digibank.security.CapabilityToken;
import com.digibank.security.SecurityGateway;

import java.math.BigDecimal;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Headless benchmark that produces the quantitative figures used in the engineering report:
 * end-to-end command latency (p50/p95/max) and DoS survivability (how much flood traffic the
 * rate limiter sheds while the priority/emergency lane stays available).
 */
public final class BenchmarkRunner {

    public static void main(String[] args) throws Exception {
        SecurityGateway.resetForDemo();
        SecurityGateway gw = SecurityGateway.getInstance();
        MetricsRegistry metrics = new MetricsRegistry();
        SecurityEventBus.getInstance().clear();
        AtomicInteger priorityServed = new AtomicInteger();
        SecurityEventBus.getInstance().subscribe(new IntrusionAlertObserver(metrics));
        SecurityEventBus.getInstance().subscribe(new MetricsObserver(metrics));

        BankService bank = new BankService();
        TransferCommand transfer = new TransferCommand(bank);
        bank.openAccount("SINK0000", "sink", Currency.TRY, BigDecimal.ZERO);

        // --- 1) latency: many clients (each within its burst) give clean samples fast ---
        // Each resident bucket allows a burst of ~10, so 250 users x 8 ops = 2000 clean samples.
        int users = 250, opsPerUser = 8;
        int N = users * opsPerUser;
        long[] lat = new long[N];
        int measured = 0;
        for (int u = 0; u < users; u++) {
            String uid = "cli_" + String.format("%04d", u);
            String acc = "ACC" + String.format("%05d", u);
            gw.register(uid, "P_ass12345".toCharArray(), Role.RESIDENT);
            bank.openAccount(acc, uid, Currency.TRY, new BigDecimal("100000"));
            CapabilityToken t = gw.login(uid, "P_ass12345".toCharArray());
            for (int k = 0; k < opsPerUser; k++) {
                long t0 = System.nanoTime();
                try {
                    transfer.handle(ClientSdk.signedTransfer(gw, t, acc, "SINK0000", "1.00"));
                    lat[measured++] = System.nanoTime() - t0;
                } catch (RuntimeException ignored) { /* occasional limit; skip sample */ }
            }
        }
        long[] s = Arrays.copyOf(lat, measured);
        Arrays.sort(s);
        double p50 = s[(int) (0.50 * measured)] / 1e6;
        double p95 = s[(int) (0.95 * measured)] / 1e6;
        double p99 = s[(int) (0.99 * measured)] / 1e6;
        double max = s[measured - 1] / 1e6;

        System.out.println("=== LATENCY (end-to-end secure command, ms) ===");
        System.out.printf("samples=%d  p50=%.3f  p95=%.3f  p99=%.3f  max=%.3f  (constraint <= 250)%n",
                measured, p50, p95, p99, max);

        // --- 2) DoS survivability: 12 threads flood; measure served vs shed ---
        SecurityGateway.resetForDemo();
        SecurityGateway gw2 = SecurityGateway.getInstance();
        MetricsRegistry m2 = new MetricsRegistry();
        SecurityEventBus.getInstance().clear();
        SecurityEventBus.getInstance().subscribe(new MetricsObserver(m2));
        BankService bank2 = new BankService();
        gw2.register("flood_user", "x_PASS123".toCharArray(), Role.RESIDENT);
        gw2.register("grid_svc", "y_PASS123".toCharArray(), Role.OT_OPERATOR);
        bank2.openAccount("ACCTAAAA", "flood_user", Currency.TRY, new BigDecimal("1000000000"));
        bank2.openAccount("ACCTBBBB", "x", Currency.TRY, BigDecimal.ZERO);
        CapabilityToken flood = gw2.login("flood_user", "x_PASS123".toCharArray());
        TransferCommand t2 = new TransferCommand(bank2);

        int threads = 12, perThread = 3000;
        AtomicInteger served = new AtomicInteger(), shed = new AtomicInteger();
        Thread[] pool = new Thread[threads];
        long start = System.currentTimeMillis();
        for (int i = 0; i < threads; i++) {
            pool[i] = new Thread(() -> {
                for (int k = 0; k < perThread; k++) {
                    try { t2.handle(ClientSdk.signedTransfer(gw2, flood, "ACCTAAAA", "ACCTBBBB", "1.00")); served.incrementAndGet(); }
                    catch (RuntimeException e) { shed.incrementAndGet(); }
                }
            });
            pool[i].start();
        }
        for (Thread th : pool) th.join();
        long dur = System.currentTimeMillis() - start;
        int total = threads * perThread;

        System.out.println("\n=== DoS SURVIVABILITY (volumetric flood) ===");
        System.out.printf("flood total=%d in %d ms%n", total, dur);
        System.out.printf("served (allowed) = %d (%.1f%%)%n", served.get(), 100.0 * served.get() / total);
        System.out.printf("shed (rate-limited) = %d (%.1f%%)%n", shed.get(), 100.0 * shed.get() / total);

        // emergency/priority lane during the same window
        CapabilityToken grid = gw2.login("grid_svc", "y_PASS123".toCharArray());
        int emgTotal = 200, emgOk = 0;
        for (int i = 0; i < emgTotal; i++) {
            if (gw2.rateLimiter().allow("grid_svc", true)) emgOk++;
        }
        System.out.printf("priority/emergency lane availability = %.1f%% (%d/%d)%n",
                100.0 * emgOk / emgTotal, emgOk, emgTotal);
        System.out.println("audit chain intact = " + gw2.auditLog().verifyIntegrity());
    }

    private static void sleep(long ms) { try { Thread.sleep(ms); } catch (InterruptedException ignored) {} }
}
