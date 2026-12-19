package com.digibank.core;

import java.math.BigDecimal;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A bank account. Balances use {@link BigDecimal} (never floating point) to avoid rounding
 * errors in financial arithmetic. All mutations are guarded by a per-account lock so that
 * concurrent commands (e.g. simultaneous transfers during a DoS flood) cannot corrupt the
 * balance or produce a negative balance via a race.
 */
public final class Account {

    private final String accountCode;   // legacy "KOD"
    private final String ownerUserId;
    private final Currency currency;
    private BigDecimal balance;
    private final ReentrantLock lock = new ReentrantLock();

    public Account(String accountCode, String ownerUserId, Currency currency, BigDecimal opening) {
        this.accountCode = accountCode;
        this.ownerUserId = ownerUserId;
        this.currency = currency;
        this.balance = opening == null ? BigDecimal.ZERO : opening;
    }

    public String accountCode() { return accountCode; }
    public String ownerUserId() { return ownerUserId; }
    public Currency currency()  { return currency; }

    public BigDecimal balance() {
        lock.lock();
        try { return balance; } finally { lock.unlock(); }
    }

    public void credit(BigDecimal amount) {
        requirePositive(amount);
        lock.lock();
        try { balance = balance.add(amount); } finally { lock.unlock(); }
    }

    /** @throws InsufficientFundsException if the debit would overdraw the account. */
    public void debit(BigDecimal amount) {
        requirePositive(amount);
        lock.lock();
        try {
            if (balance.compareTo(amount) < 0) {
                throw new InsufficientFundsException(accountCode, balance, amount);
            }
            balance = balance.subtract(amount);
        } finally {
            lock.unlock();
        }
    }

    private static void requirePositive(BigDecimal amount) {
        if (amount == null || amount.signum() <= 0) {
            throw new IllegalArgumentException("Amount must be strictly positive");
        }
    }

    /** Lock exposed so a transfer can atomically lock both sides in a fixed global order. */
    public ReentrantLock lock() { return lock; }
}
