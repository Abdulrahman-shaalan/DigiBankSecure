package com.digibank.core;

import java.math.BigDecimal;

/** Thrown when a debit/withdrawal/transfer would overdraw an account. */
public class InsufficientFundsException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    public InsufficientFundsException(String accountCode, BigDecimal balance, BigDecimal requested) {
        super("Insufficient funds on account " + accountCode
                + " (balance=" + balance + ", requested=" + requested + ")");
    }
}
