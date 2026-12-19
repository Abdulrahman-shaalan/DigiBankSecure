package com.digibank.app;

import com.digibank.command.CommandRequest;
import com.digibank.command.TransferCommand;
import com.digibank.core.BankService;
import com.digibank.core.Currency;
import com.digibank.core.CustomerRecord;
import com.digibank.core.InsufficientFundsException;
import com.digibank.core.Role;
import com.digibank.observer.SecurityEventBus;
import com.digibank.security.AccessDeniedException;
import com.digibank.security.CapabilityToken;
import com.digibank.security.InputValidator;
import com.digibank.security.RateLimiter;
import com.digibank.security.SecurityGateway;
import com.digibank.storage.EncryptedRepository;

import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;

/**
 * Simple random fuzzer for Task 2 (static analysis / fuzzing).
 *
 * Part A sends random customer records through EncryptedRepository (save then load).
 * A record must either be rejected cleanly on save, or come back exactly the same.
 *
 * Part B sends random and broken command requests through the secure pipeline.
 * The only allowed results are success or a security/validation rejection.
 * Any other exception (for example NullPointerException) is counted as a bug.
 *
 * A fixed seed is used so the same inputs are produced on every run.
 */
public final class FuzzRunner {

    private static final Random RND = new Random(416);
    private static final String CHARS =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ,.-'"
            + "\u001F\n\r\t|;<>\"$&\u00E7\u011F\u0131\u00F6\u015F\u00FC\u0627\u0644";

    public static void main(String[] args) throws Exception {
        System.out.println("=== Fuzzing DigiBank (seed 416) ===\n");
        Map<String, Integer> a = fuzzStorage(2000);
        Map<String, Integer> b = fuzzPipeline(3000);
        int bugs = a.getOrDefault("BUG", 0) + b.getOrDefault("BUG", 0);
        System.out.println("\nTOTAL BUGS FOUND: " + bugs);
    }

    // ---------------- Part A: storage save/load round trip ----------------
    static Map<String, Integer> fuzzStorage(int n) throws Exception {
        Map<String, Integer> out = new TreeMap<>();
        Map<String, String> examples = new TreeMap<>();
        Path dir = Files.createTempDirectory("fuzz");
        for (int i = 0; i < n; i++) {
            Path f = dir.resolve("vault" + i + ".enc");
            EncryptedRepository repo = new EncryptedRepository(f);
            CustomerRecord in = new CustomerRecord("ACC" + (1000 + i), rnd(1, 12), rnd(1, 12),
                    rnd(1, 20), Currency.TRY, Instant.parse("2026-12-19T10:00:00Z"));
            String result;
            try {
                repo.save(in);
            } catch (RuntimeException e) {
                count(out, "rejected on save (ok)");
                continue;
            }
            try {
                List<CustomerRecord> back = repo.loadAll();
                result = (back.size() == 1 && back.get(0).equals(in)) ? "round trip ok" : "BUG";
                if (result.equals("BUG")) examples.putIfAbsent("BUG", "data changed after load: " + show(in.firstName()));
            } catch (RuntimeException e) {
                result = "BUG";
                examples.putIfAbsent("BUG", "load failed: " + e.getMessage() + " for name " + show(in.firstName()));
            }
            count(out, result);
            Files.deleteIfExists(f);
        }
        print("Part A - storage (" + n + " records)", out, examples);
        return out;
    }

    // ---------------- Part B: command pipeline ----------------
    static Map<String, Integer> fuzzPipeline(int n) {
        SecurityGateway.resetForDemo();
        SecurityGateway gw = SecurityGateway.getInstance();
        gw.useRateLimiterForExperiment(RateLimiter.disabled()); // reach the deeper checks
        SecurityEventBus.getInstance().clear();
        BankService bank = new BankService();
        bank.openAccount("ALICE01", "fuzz_user", Currency.TRY, new BigDecimal("1000000"));
        bank.openAccount("BOB02", "bob", Currency.TRY, BigDecimal.ZERO);
        gw.register("fuzz_user", "Fuzz_pass1".toCharArray(), Role.RESIDENT);
        CapabilityToken token = gw.login("fuzz_user", "Fuzz_pass1".toCharArray());
        TransferCommand transfer = new TransferCommand(bank);

        Map<String, Integer> out = new TreeMap<>();
        Map<String, String> examples = new TreeMap<>();
        for (int i = 0; i < n; i++) {
            CommandRequest req = randomRequest(gw, token);
            try {
                transfer.handle(req);
                count(out, "accepted");
            } catch (AccessDeniedException | InputValidator.ValidationException
                     | IllegalArgumentException | InsufficientFundsException e) {
                count(out, "rejected cleanly (ok)");
            } catch (RuntimeException e) {
                count(out, "BUG");
                examples.putIfAbsent("BUG", e.getClass().getSimpleName() + " (" + describe(req) + ")");
            }
        }
        print("Part B - command pipeline (" + n + " requests)", out, examples);
        return out;
    }

    static CommandRequest randomRequest(SecurityGateway gw, CapabilityToken token) {
        int kind = RND.nextInt(6);
        if (kind == 0) { // a correct signed request with random amounts/accounts
            return ClientSdk.signedTransfer(gw, token, "ALICE01", pick("BOB02", "ALICE01", rnd(1, 8)),
                    pick("1.00", "0", "-5", rnd(1, 6), "99999999999999"));
        }
        Map<String, String> params = null;
        if (RND.nextInt(5) != 0) {
            params = new HashMap<>();
            if (RND.nextBoolean()) params.put("from", pick("ALICE01", rnd(0, 10)));
            if (RND.nextBoolean()) params.put("to", pick("BOB02", rnd(0, 10)));
            if (RND.nextBoolean()) params.put("amount", pick("1.00", rnd(0, 6)));
        }
        String nonce = RND.nextInt(4) == 0 ? null : rnd(1, 32);
        Instant at = switch (RND.nextInt(4)) {
            case 0 -> null;
            case 1 -> Instant.now().minusSeconds(3600);
            default -> Instant.now();
        };
        String sig = RND.nextInt(4) == 0 ? null : rnd(0, 64);
        return new CommandRequest(RND.nextInt(5) == 0 ? null : token, params, nonce, at, sig);
    }

    // ---------------- helpers ----------------
    static String rnd(int min, int max) {
        int len = min + RND.nextInt(max - min + 1);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len; i++) sb.append(CHARS.charAt(RND.nextInt(CHARS.length())));
        return sb.toString();
    }

    static String pick(String... options) { return options[RND.nextInt(options.length)]; }

    static void count(Map<String, Integer> m, String k) { m.merge(k, 1, Integer::sum); }

    static String show(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (char c : s.toCharArray()) sb.append(c < 32 ? String.format("\\u%04X", (int) c) : String.valueOf(c));
        return sb.append('"').toString();
    }

    static String describe(CommandRequest r) {
        return "params=" + (r.params() == null ? "null" : "set") + ", nonce=" + (r.nonce() == null ? "null" : "set")
                + ", issuedAt=" + (r.issuedAt() == null ? "null" : "set")
                + ", signature=" + (r.signature() == null ? "null" : "set");
    }

    static void print(String title, Map<String, Integer> out, Map<String, String> examples) {
        System.out.println("--- " + title + " ---");
        out.forEach((k, v) -> System.out.printf("  %-24s %5d%n", k, v));
        examples.forEach((k, v) -> System.out.println("  first " + k + ": " + v));
        System.out.println();
    }
}
