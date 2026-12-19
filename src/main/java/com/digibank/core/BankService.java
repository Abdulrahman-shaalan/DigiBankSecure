package com.digibank.core;

import java.math.BigDecimal;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * In-memory banking domain service. Holds accounts and performs the actual money movements
 * and city-actuation effects. Security is enforced <i>before</i> any method here is reached
 * (by the secure command pipeline), so this class focuses purely on correct domain logic:
 * positive amounts, no overdraft, and deadlock-free atomic transfers.
 */
public final class BankService {

    private final Map<String, Account> accounts = new ConcurrentHashMap<>();

    public Account openAccount(String accountCode, String ownerUserId, Currency currency, BigDecimal opening) {
        Account a = new Account(accountCode, ownerUserId, currency, opening);
        accounts.put(accountCode, a);
        return a;
    }

    public Account get(String accountCode) {
        Account a = accounts.get(accountCode);
        if (a == null) throw new IllegalArgumentException("No such account: " + accountCode);
        return a;
    }

    public void deposit(String accountCode, BigDecimal amount) {
        get(accountCode).credit(amount);
    }

    public void withdraw(String accountCode, BigDecimal amount) {
        get(accountCode).debit(amount);
    }

    /**
     * Atomic transfer. Both account locks are taken in a fixed global order (by account code)
     * to make deadlock impossible even under a concurrent transfer flood.
     */
    public void transfer(String fromCode, String toCode, BigDecimal amount) {
        if (fromCode.equals(toCode)) throw new IllegalArgumentException("Cannot transfer to same account");
        Account from = get(fromCode);
        Account to = get(toCode);

        Account first = fromCode.compareTo(toCode) < 0 ? from : to;
        Account second = first == from ? to : from;

        ReentrantLock l1 = first.lock();
        ReentrantLock l2 = second.lock();
        l1.lock();
        try {
            l2.lock();
            try {
                from.debit(amount);   // throws InsufficientFundsException if overdraw
                to.credit(amount);
            } finally {
                l2.unlock();
            }
        } finally {
            l1.unlock();
        }
    }

    public int accountCount() { return accounts.size(); }
}
