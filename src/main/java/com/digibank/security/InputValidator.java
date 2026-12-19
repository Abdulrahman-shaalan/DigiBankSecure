package com.digibank.security;

import java.math.BigDecimal;
import java.util.regex.Pattern;

/**
 * Whitelist input validation — the primary defence against <b>Injection</b> attacks
 * (SQL/command/log injection). The legacy app only enforced a 10-character limit and wrote
 * raw user input straight into {@code C:\BANKA.TXT}; here every externally supplied value is
 * validated against a strict allow-list pattern before it is allowed to enter the system.
 *
 * <p>All validators reject rather than sanitize, following the fail-closed principle.</p>
 */
public final class InputValidator {

    private static final Pattern NAME      = Pattern.compile("^[\\p{L} .'-]{1,40}$");
    private static final Pattern ACCOUNT   = Pattern.compile("^[A-Z0-9]{4,16}$");
    private static final Pattern USER_ID   = Pattern.compile("^[a-zA-Z0-9_]{3,24}$");
    private static final Pattern ADDRESS   = Pattern.compile("^[\\p{L}\\p{N} ,./#-]{1,80}$");
    // Characters commonly used to break out of a query/command/log context.
    private static final Pattern INJECTION = Pattern.compile(".*[;'\"`\\\\<>|&$\\n\\r\\x00].*");

    private InputValidator() {}

    public static String name(String v) {
        return require(v, NAME, "name");
    }

    public static String accountCode(String v) {
        return require(v == null ? null : v.toUpperCase(), ACCOUNT, "account code");
    }

    public static String userId(String v) {
        return require(v, USER_ID, "user id");
    }

    public static String address(String v) {
        return require(v, ADDRESS, "address");
    }

    /** Amount must be a positive decimal with at most 2..8 fraction digits. */
    public static BigDecimal amount(String v) {
        if (v == null || !v.matches("^\\d{1,12}(\\.\\d{1,8})?$")) {
            throw new ValidationException("Invalid amount: " + safe(v));
        }
        BigDecimal d = new BigDecimal(v);
        if (d.signum() <= 0) throw new ValidationException("Amount must be positive");
        return d;
    }

    /** Defence-in-depth scan used by the audit logger before any value is written. */
    public static boolean looksMalicious(String v) {
        return v != null && INJECTION.matcher(v).matches();
    }

    private static String require(String v, Pattern p, String field) {
        if (v == null || !p.matcher(v).matches()) {
            throw new ValidationException("Invalid " + field + ": " + safe(v));
        }
        return v;
    }

    /** Neutralises control characters so a rejected value cannot inject into the log line. */
    private static String safe(String v) {
        if (v == null) return "<null>";
        return v.replaceAll("[\\p{Cntrl}]", "?");
    }

    public static final class ValidationException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        public ValidationException(String m) { super(m); }
    }
}
