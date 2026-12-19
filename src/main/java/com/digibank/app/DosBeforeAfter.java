package com.digibank.app;

import com.digibank.command.CommandRequest;
import com.digibank.command.TransferCommand;
import com.digibank.core.BankService;
import com.digibank.core.Currency;
import com.digibank.core.Role;
import com.digibank.observer.SecurityEventBus;
import com.digibank.security.CapabilityToken;
import com.digibank.security.RateLimiter;
import com.digibank.security.SecurityGateway;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * DoS stress test, run twice: BEFORE (no rate limiter) and AFTER (rate limiter on).
 * 4 bot accounts flood transfers for a fixed time while 5 real residents make
 * normal payments (4 per second each). For both runs it prints throughput,
 * error rate and p95 latency, as asked in Task 2 of the project.
 */
public final class DosBeforeAfter {

    static final int BOTS = 4;
    static final int RESIDENTS = 5;
    static final long FLOOD_MS = 3000;
    static final int PRESIGNED_PER_BOT = 40000;

    public static void main(String[] args) throws Exception {
        System.out.println("DoS stress test: " + BOTS + " bots flood for " + FLOOD_MS
                + " ms, " + RESIDENTS + " real residents pay 4 times per second.\n");
        Result before = run(false);
        Result after = run(true);

        System.out.printf("%-34s %14s %14s%n", "", "BEFORE", "AFTER");
        System.out.printf("%-34s %14d %14d%n", "attack requests sent", before.attackSent, after.attackSent);
        System.out.printf("%-34s %14d %14d%n", "attack requests accepted", before.attackOk, after.attackOk);
        System.out.printf("%-34s %13.1f%% %13.1f%%%n", "attack requests rejected",
                pct(before.attackSent - before.attackOk, before.attackSent),
                pct(after.attackSent - after.attackOk, after.attackSent));
        System.out.printf("%-34s %14.0f %14.0f%n", "accepted attack throughput (req/s)",
                before.attackOk / (FLOOD_MS / 1000.0), after.attackOk / (FLOOD_MS / 1000.0));
        System.out.printf("%-34s %14d %14d%n", "resident requests sent", before.resSent, after.resSent);
        System.out.printf("%-34s %13.1f%% %13.1f%%%n", "resident error rate",
                pct(before.resSent - before.resOk, before.resSent),
                pct(after.resSent - after.resOk, after.resSent));
        System.out.printf("%-34s %14.3f %14.3f%n", "resident p50 latency (ms)", before.p50, after.p50);
        System.out.printf("%-34s %14.3f %14.3f%n", "resident p95 latency (ms)", before.p95, after.p95);
        System.out.printf("%-34s %14s %14s%n", "audit chain intact", before.auditOk, after.auditOk);
    }

    static final class Result {
        int attackSent, attackOk, resSent, resOk;
        double p50, p95;
        boolean auditOk;
    }

    static Result run(boolean defended) throws Exception {
        SecurityGateway.resetForDemo();
        SecurityGateway gw = SecurityGateway.getInstance();
        if (!defended) gw.useRateLimiterForExperiment(RateLimiter.disabled());
        SecurityEventBus.getInstance().clear();

        BankService bank = new BankService();
        TransferCommand transfer = new TransferCommand(bank);
        bank.openAccount("SINK0000", "sink", Currency.TRY, BigDecimal.ZERO);

        // Bots: each has its own account and a pool of pre-signed requests
        // (in a real attack the bots sign on their own machines).
        List<List<CommandRequest>> botPools = new ArrayList<>();
        for (int b = 0; b < BOTS; b++) {
            String id = "bot_" + b, acc = "BOTACC0" + b;
            gw.register(id, "Bot_pass123".toCharArray(), Role.RESIDENT);
            bank.openAccount(acc, id, Currency.TRY, new BigDecimal("100000000"));
            CapabilityToken t = gw.login(id, "Bot_pass123".toCharArray());
            List<CommandRequest> pool = new ArrayList<>(PRESIGNED_PER_BOT);
            for (int i = 0; i < PRESIGNED_PER_BOT; i++) {
                pool.add(ClientSdk.signedTransfer(gw, t, acc, "SINK0000", "1.00"));
            }
            botPools.add(pool);
        }

        List<CapabilityToken> residents = new ArrayList<>();
        for (int r = 0; r < RESIDENTS; r++) {
            String id = "resident_" + r, acc = "RESACC0" + r;
            gw.register(id, "Res_pass123".toCharArray(), Role.RESIDENT);
            bank.openAccount(acc, id, Currency.TRY, new BigDecimal("100000"));
            residents.add(gw.login(id, "Res_pass123".toCharArray()));
        }

        AtomicInteger attackSent = new AtomicInteger(), attackOk = new AtomicInteger();
        AtomicInteger resSent = new AtomicInteger(), resOk = new AtomicInteger();
        List<Long> latencies = Collections.synchronizedList(new ArrayList<>());
        long end = System.currentTimeMillis() + FLOOD_MS;

        List<Thread> threads = new ArrayList<>();
        for (List<CommandRequest> pool : botPools) {
            threads.add(new Thread(() -> {
                for (CommandRequest req : pool) {
                    if (System.currentTimeMillis() > end) break;
                    attackSent.incrementAndGet();
                    try { transfer.handle(req); attackOk.incrementAndGet(); }
                    catch (RuntimeException ignored) { }
                }
            }));
        }
        for (int r = 0; r < RESIDENTS; r++) {
            CapabilityToken t = residents.get(r);
            String acc = "RESACC0" + r;
            threads.add(new Thread(() -> {
                while (System.currentTimeMillis() < end) {
                    CommandRequest req = ClientSdk.signedTransfer(gw, t, acc, "SINK0000", "1.00");
                    resSent.incrementAndGet();
                    long t0 = System.nanoTime();
                    try { transfer.handle(req); resOk.incrementAndGet(); }
                    catch (RuntimeException ignored) { }
                    latencies.add(System.nanoTime() - t0);
                    try { Thread.sleep(250); } catch (InterruptedException e) { return; }
                }
            }));
        }
        for (Thread th : threads) th.start();
        for (Thread th : threads) th.join();

        Result res = new Result();
        res.attackSent = attackSent.get();
        res.attackOk = attackOk.get();
        res.resSent = resSent.get();
        res.resOk = resOk.get();
        List<Long> sorted = new ArrayList<>(latencies);
        Collections.sort(sorted);
        res.p50 = sorted.get((int) (0.50 * (sorted.size() - 1))) / 1e6;
        res.p95 = sorted.get((int) (0.95 * (sorted.size() - 1))) / 1e6;
        res.auditOk = gw.auditLog().verifyIntegrity();
        return res;
    }

    static double pct(int part, int whole) {
        return whole == 0 ? 0 : 100.0 * part / whole;
    }
}
