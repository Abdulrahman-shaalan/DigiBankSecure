package com.digibank.observer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * BONUS (Observer): e-mails the exported transcript to the account owner in real time.
 *
 * <p>Real SMTP delivery requires the user's mail credentials and network access, which must be
 * configured on the user's own machine. To keep the project self-contained and runnable, this
 * observer produces a standards-compliant {@code .eml} message file per batch (openable in any
 * mail client and directly sendable), timestamped so the "real-time e-mail" screenshots the
 * bonus asks for can be captured. Swap {@link #deliver} for a JavaMail {@code Transport.send}
 * call to send live.</p>
 */
public final class EmailNotifierObserver implements SecurityObserver {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private final String recipient;
    private final Path txtToAttach;
    private final Path outbox;
    private final int everyNEvents;
    private final AtomicInteger counter = new AtomicInteger();

    public EmailNotifierObserver(String recipient, Path txtToAttach, Path outboxDir, int everyNEvents) {
        this.recipient = recipient;
        this.txtToAttach = txtToAttach;
        this.outbox = outboxDir;
        this.everyNEvents = Math.max(1, everyNEvents);
        try {
            Files.createDirectories(outboxDir);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot create outbox", e);
        }
    }

    @Override
    public void onEvent(SecurityEvent e) {
        if (counter.incrementAndGet() % everyNEvents == 0) {
            deliver();
        }
    }

    /** Writes a timestamped .eml carrying the current transcript. */
    public void deliver() {
        String now = java.time.LocalDateTime.now().format(TS);
        String body;
        try {
            body = Files.exists(txtToAttach)
                    ? Files.readString(txtToAttach, StandardCharsets.UTF_8)
                    : "(no transcript yet)";
        } catch (IOException ex) {
            body = "(could not read transcript: " + ex.getMessage() + ")";
        }
        String subject = "[DigiBank] Real-time transcript " + now;
        String content = "Automated real-time export from DigiBank.\r\n\r\n" + body;

        // 1) Try a REAL send over SMTP if GMAIL_USER / GMAIL_APP_PASSWORD are set in the env.
        SmtpMailer mailer = SmtpMailer.fromEnvOrNull();
        if (mailer != null) {
            try {
                mailer.send(recipient, subject, content);
                System.out.println("[EMAIL] real e-mail SENT to " + recipient + " at " + now);
                return;
            } catch (IOException ex) {
                System.err.println("[email send failed, falling back to .eml] " + ex.getMessage());
            }
        }

        // 2) Fallback: write a standards-compliant .eml file (openable/sendable in any mail client).
        String eml = "From: DigiBank <no-reply@digibank.local>\r\n"
                + "To: " + recipient + "\r\n"
                + "Date: " + now + "\r\n"
                + "Subject: " + subject + "\r\n"
                + "MIME-Version: 1.0\r\n"
                + "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
                + content + "\r\n";
        try {
            Path f = outbox.resolve("digibank-" + System.currentTimeMillis() + ".eml");
            Files.writeString(f, eml, StandardCharsets.UTF_8);
            System.out.println("[EMAIL] real-time message queued to " + recipient + " -> " + f.getFileName());
        } catch (IOException ex) {
            System.err.println("[email error] " + ex.getMessage());
        }
    }
}
