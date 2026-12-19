package com.digibank.observer;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Minimal, dependency-free SMTP client (SMTP + STARTTLS + AUTH LOGIN) implemented with the
 * pure JDK. It lets {@link EmailNotifierObserver} send the exported transcript as a real
 * e-mail, satisfying the bonus requirement to e-mail the {@code ./txt} export in real time.
 *
 * <p>Credentials are never hard-coded: the username and an app-specific password are read from
 * the environment ({@code GMAIL_USER}, {@code GMAIL_APP_PASSWORD}) by the caller and passed in,
 * so no secret is stored in source or logs.</p>
 *
 * <p>Defaults target Gmail ({@code smtp.gmail.com:587}); any STARTTLS SMTP server works.</p>
 */
public final class SmtpMailer {

    private final String host;
    private final int port;
    private final String user;
    private final String appPassword;

    public SmtpMailer(String host, int port, String user, String appPassword) {
        this.host = host;
        this.port = port;
        this.user = user;
        this.appPassword = appPassword;
    }

    /** Builds a Gmail mailer from environment variables, or returns null if they are unset. */
    public static SmtpMailer fromEnvOrNull() {
        String u = System.getenv("GMAIL_USER");
        String p = System.getenv("GMAIL_APP_PASSWORD");
        if (u == null || p == null || u.isBlank() || p.isBlank()) return null;
        return new SmtpMailer("smtp.gmail.com", 587, u, p);
    }

    public void send(String to, String subject, String body) throws IOException {
        try (Socket plain = new Socket(host, port)) {
            plain.setSoTimeout(15000);
            BufferedReader in = new BufferedReader(new InputStreamReader(plain.getInputStream(), StandardCharsets.UTF_8));
            OutputStream rawOut = plain.getOutputStream();
            read(in, 220);
            write(rawOut, "EHLO digibank.local"); readMulti(in, 250);
            write(rawOut, "STARTTLS"); read(in, 220);

            // Upgrade the plaintext connection to TLS.
            SSLSocket tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                    .createSocket(plain, host, port, true);
            tls.startHandshake();
            BufferedReader tin = new BufferedReader(new InputStreamReader(tls.getInputStream(), StandardCharsets.UTF_8));
            OutputStream tout = tls.getOutputStream();

            write(tout, "EHLO digibank.local"); readMulti(tin, 250);
            write(tout, "AUTH LOGIN"); read(tin, 334);
            write(tout, b64(user)); read(tin, 334);
            write(tout, b64(appPassword)); read(tin, 235);   // password never logged

            write(tout, "MAIL FROM:<" + user + ">"); read(tin, 250);
            write(tout, "RCPT TO:<" + to + ">"); read(tin, 250);
            write(tout, "DATA"); read(tin, 354);

            String message = "From: DigiBank <" + user + ">\r\n"
                    + "To: " + to + "\r\n"
                    + "Subject: " + subject + "\r\n"
                    + "MIME-Version: 1.0\r\n"
                    + "Content-Type: text/plain; charset=UTF-8\r\n\r\n"
                    + body.replace("\r\n", "\n").replace("\n", "\r\n")
                    + "\r\n.";
            write(tout, message); read(tin, 250);
            write(tout, "QUIT");
            tls.close();
        }
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static void write(OutputStream out, String line) throws IOException {
        out.write((line + "\r\n").getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    private static void read(BufferedReader in, int expected) throws IOException {
        String line = in.readLine();
        if (line == null || !line.startsWith(String.valueOf(expected))) {
            throw new IOException("SMTP expected " + expected + " but got: " + line);
        }
    }

    /** Reads a multi-line SMTP reply (lines like "250-..." then a final "250 ..."). */
    private static void readMulti(BufferedReader in, int expected) throws IOException {
        String line;
        do {
            line = in.readLine();
            if (line == null) throw new IOException("SMTP connection closed unexpectedly");
            if (!line.startsWith(String.valueOf(expected))) {
                throw new IOException("SMTP expected " + expected + " but got: " + line);
            }
        } while (line.length() > 3 && line.charAt(3) == '-');
    }
}
