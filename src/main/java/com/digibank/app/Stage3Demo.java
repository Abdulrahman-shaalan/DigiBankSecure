package com.digibank.app;

import com.digibank.adapter.CryptoGatewayPort;
import com.digibank.adapter.SandboxedCryptoAdapter;
import com.digibank.adapter.UntrustedCryptoGateway;
import com.digibank.core.Currency;
import com.digibank.core.CustomerRecord;
import com.digibank.monitor.MetricsRegistry;
import com.digibank.observer.EmailNotifierObserver;
import com.digibank.observer.FileExportObserver;
import com.digibank.observer.IntrusionAlertObserver;
import com.digibank.observer.SecurityEvent;
import com.digibank.observer.SecurityEventBus;
import com.digibank.storage.EncryptedRepository;

import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

/**
 * Milestone 3 demo: encrypted storage (replacing C:\BANKA.TXT), tamper detection, the
 * sandboxed crypto adapter, and the bonus real-time txt export + e-mail observers.
 */
public final class Stage3Demo {

    public static void main(String[] args) throws Exception {
        Path runtime = Path.of("docs", "runtime");
        Files.createDirectories(runtime);
        Path db = runtime.resolve("vault.enc");
        Files.deleteIfExists(db);

        line("1) ENCRYPTED STORAGE (AES-256-GCM) replaces plaintext C:\\BANKA.TXT");
        EncryptedRepository repo = new EncryptedRepository(db);
        repo.save(new CustomerRecord("ALICE01", "Alice", "Yilmaz", "Ankara, Cankaya", Currency.TRY, Instant.now()));
        repo.save(new CustomerRecord("BOB02",   "Bob",   "Kaya",   "Ankara, Kecioren", Currency.USD, Instant.now()));
        System.out.println("   saved 2 records; on-disk bytes are ciphertext:");
        String firstLine = Files.readAllLines(db).get(0);
        System.out.println("   raw disk line = " + firstLine.substring(0, Math.min(56, firstLine.length())) + "...");
        List<CustomerRecord> back = repo.loadAll();
        System.out.println("   decrypted back: " + back.get(0).fullName() + " / " + back.get(1).fullName());

        line("2) TAMPER DETECTION (flip a byte on disk)");
        byte[] bytes = Files.readAllBytes(db);
        int pos = bytes.length / 2;
        bytes[pos] = (byte) (bytes[pos] ^ 0x01);
        Files.write(db, bytes);
        try {
            repo.loadAll();
            System.out.println("   !! tampering NOT detected (FAILURE)");
        } catch (IllegalStateException e) {
            System.out.println("   " + e.getMessage());
        }

        line("3) SANDBOXED CRYPTO ADAPTER (contains an untrusted payment module)");
        CryptoGatewayPort crypto = new SandboxedCryptoAdapter(new UntrustedCryptoGateway());
        System.out.println("   valid BTC settlement -> " +
                crypto.settle("BTC", new BigDecimal("0.05"), "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"));
        for (Object[] bad : new Object[][]{
                {"DOGE", "0.05", "addr00000000000000000000"},     // asset not allowed
                {"BTC",  "0.05", "bad;addr$(rm)"},                 // address injection
                {"BTC",  "-1",   "addr00000000000000000000"}}) {  // bad amount
            try {
                crypto.settle((String) bad[0], new BigDecimal((String) bad[1]), (String) bad[2]);
                System.out.println("   !! sandbox let a bad request through (FAILURE)");
            } catch (SecurityException e) {
                System.out.println("   sandbox blocked: " + e.getMessage());
            }
        }

        line("4) BONUS: real-time txt export + e-mail observers");
        Path txt = runtime.resolve("digibank_export.txt");
        Path outbox = runtime.resolve("outbox");
        MetricsRegistry metrics = new MetricsRegistry();
        SecurityEventBus bus = SecurityEventBus.getInstance();
        bus.clear();
        bus.subscribe(new IntrusionAlertObserver(metrics));
        FileExportObserver exporter = new FileExportObserver(txt);
        EmailNotifierObserver emailer = new EmailNotifierObserver(
                "aldahmi90@gmail.com", txt, outbox, 3);
        bus.subscribe(exporter);
        bus.subscribe(emailer);

        // Simulate a few registered users / operations flowing through the system.
        for (String u : new String[]{"ali", "bob", "ceren", "deniz", "emre", "fatma"}) {
            bus.publish(new SecurityEvent(SecurityEvent.Type.OPERATION_SUCCESS,
                    u, "REGISTER/OP", "user active", Instant.now(), 1));
        }
        emailer.deliver(); // final flush

        System.out.println("   exported txt : " + txt.toAbsolutePath());
        System.out.println("   txt preview  :");
        Files.readAllLines(txt).forEach(l -> System.out.println("      " + l));
        System.out.println("   emails (.eml) in outbox: " +
                (Files.exists(outbox) ? Files.list(outbox).count() : 0));
    }

    private static void line(String s) {
        System.out.println();
        System.out.println("== " + s + " ==");
    }
}
