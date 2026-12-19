package com.digibank.security;

import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;

/**
 * Tamper-evident, append-only audit trail — the project's <b>Non-Repudiation &amp;
 * Auditability</b> control.
 *
 * <p>Each entry stores the SHA-256 hash of the previous entry, forming a hash chain (a
 * miniature blockchain). If any historical entry is altered or removed, every subsequent
 * hash fails to match and {@link #verifyIntegrity()} returns {@code false}. This gives the
 * immutable audit trail the brief requires, without trusting the storage medium.</p>
 *
 * <p>The legacy demo kept no record of who did what; here every state-changing command is
 * logged with subject, action, outcome and a trusted server timestamp.</p>
 */
public final class AuditLog {

    public record Entry(long index, Instant at, String subject, String action,
                        String detail, String outcome, String prevHash, String hash) {}

    private static final String GENESIS = "0".repeat(64);
    private final List<Entry> entries = new ArrayList<>();

    public synchronized Entry append(String subject, String action, String detail, String outcome) {
        long index = entries.size();
        String prev = entries.isEmpty() ? GENESIS : entries.get(entries.size() - 1).hash();
        Instant at = Instant.now();
        // Audit fields are themselves scrubbed so a crafted value cannot forge a log line.
        String safeDetail = scrub(detail);
        String payload = index + "|" + at + "|" + subject + "|" + action + "|"
                + safeDetail + "|" + outcome + "|" + prev;
        String hash = sha256(payload);
        Entry e = new Entry(index, at, subject, action, safeDetail, outcome, prev, hash);
        entries.add(e);
        return e;
    }

    /** Recomputes the whole chain and confirms no entry was tampered with. */
    public synchronized boolean verifyIntegrity() {
        String prev = GENESIS;
        for (Entry e : entries) {
            String payload = e.index() + "|" + e.at() + "|" + e.subject() + "|" + e.action()
                    + "|" + e.detail() + "|" + e.outcome() + "|" + prev;
            if (!sha256(payload).equals(e.hash()) || !e.prevHash().equals(prev)) {
                return false;
            }
            prev = e.hash();
        }
        return true;
    }

    public synchronized List<Entry> entries() {
        return Collections.unmodifiableList(new ArrayList<>(entries));
    }

    private static String scrub(String v) {
        return v == null ? "" : v.replaceAll("[\\p{Cntrl}|]", "?");
    }

    private static String sha256(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
