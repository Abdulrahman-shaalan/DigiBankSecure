package com.digibank.storage;

import com.digibank.core.CustomerRecord;
import com.digibank.core.Currency;
import com.digibank.security.InputValidator;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Encrypted, integrity-protected replacement for the legacy plaintext {@code C:\BANKA.TXT}.
 *
 * <p>Each customer record is serialised and encrypted with <b>AES-256-GCM</b>, an authenticated
 * cipher: it provides both confidentiality (Information Disclosure defence) and integrity —
 * any bit flipped on disk makes decryption throw {@code AEADBadTagException} (Tampering
 * defence). A fresh random 96-bit IV is used per record, never reused.</p>
 *
 * <p>In production the key would come from a KMS/HSM; here it is generated per run for the demo.
 * The file is stored as base64 lines of {@code IV || ciphertext || tag}.</p>
 */
public final class EncryptedRepository {

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RNG = new SecureRandom();
    private static final String SEP = "\u001F"; // unit separator, not allowed in validated fields

    private final SecretKey key;
    private final Path file;

    public EncryptedRepository(Path file) {
        this.file = file;
        this.key = generateKey();
    }

    private static SecretKey generateKey() {
        try {
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(256);
            return kg.generateKey();
        } catch (Exception e) {
            throw new IllegalStateException("AES key generation failed", e);
        }
    }

    public synchronized void save(CustomerRecord r) {
        // FIX (found by FuzzRunner): a field that contained the separator character or other
        // control characters broke the record format, and the record could not be loaded again.
        // Every field is now checked with the whitelist validator before it is written.
        InputValidator.accountCode(r.accountCode());
        InputValidator.name(r.firstName());
        InputValidator.name(r.lastName());
        InputValidator.address(r.address());
        String plain = String.join(SEP,
                r.accountCode(), r.firstName(), r.lastName(), r.address(),
                r.currency().name(), r.createdAt().toString());
        try {
            byte[] iv = new byte[IV_BYTES];
            RNG.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            byte[] blob = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, blob, 0, iv.length);
            System.arraycopy(ct, 0, blob, iv.length, ct.length);
            Files.writeString(file,
                    Base64.getEncoder().encodeToString(blob) + System.lineSeparator(),
                    StandardCharsets.UTF_8,
                    java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        } catch (Exception e) {
            throw new IllegalStateException("Encrypt/save failed", e);
        }
    }

    public synchronized List<CustomerRecord> loadAll() {
        List<CustomerRecord> out = new ArrayList<>();
        try {
            if (!Files.exists(file)) return out;
            for (String b64 : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                if (b64.isBlank()) continue;
                byte[] blob = Base64.getDecoder().decode(b64);
                byte[] iv = new byte[IV_BYTES];
                System.arraycopy(blob, 0, iv, 0, IV_BYTES);
                byte[] ct = new byte[blob.length - IV_BYTES];
                System.arraycopy(blob, IV_BYTES, ct, 0, ct.length);
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
                String plain = new String(c.doFinal(ct), StandardCharsets.UTF_8); // throws if tampered
                String[] f = plain.split(SEP, -1);
                out.add(new CustomerRecord(f[0], f[1], f[2], f[3],
                        Currency.valueOf(f[4]), Instant.parse(f[5])));
            }
        } catch (javax.crypto.AEADBadTagException tag) {
            throw new IllegalStateException("TAMPERING DETECTED: record failed AES-GCM integrity check", tag);
        } catch (Exception e) {
            throw new IllegalStateException("Decrypt/load failed", e);
        }
        return out;
    }

    public Path file() { return file; }
}
