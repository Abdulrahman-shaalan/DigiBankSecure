package com.digibank.command;

import com.digibank.core.BankService;
import com.digibank.core.Capability;
import com.digibank.security.InputValidator;
import com.digibank.template.AbstractSecureCommand;

import java.math.BigDecimal;

/**
 * Transfers money between two accounts. Concrete {@link AbstractSecureCommand}: it only
 * supplies the variable steps; the fixed security pipeline (rate-limit → validate → authorize
 * → verify-signature → nonce → execute → audit) is inherited and cannot be bypassed.
 *
 * <p>Required capability {@code TRANSFER} is held by RESIDENT but never grants any city-actuator
 * authority, keeping the IT/OT trust boundary intact.</p>
 */
public final class TransferCommand extends AbstractSecureCommand<Void> {

    public static final String ACTION = "TRANSFER";
    private final BankService bank;

    public TransferCommand(BankService bank) { this.bank = bank; }

    @Override public String action() { return ACTION; }
    @Override protected Capability requiredCapability() { return Capability.TRANSFER; }
    @Override protected boolean critical() { return false; }

    @Override
    protected void validate(CommandRequest req) {
        InputValidator.accountCode(req.param("from"));
        InputValidator.accountCode(req.param("to"));
        InputValidator.amount(req.param("amount"));
    }

    @Override
    protected String canonicalParams(CommandRequest req) {
        return "from=" + req.param("from") + ";to=" + req.param("to") + ";amount=" + req.param("amount");
    }

    @Override
    protected Void doExecute(CommandRequest req) {
        bank.transfer(req.param("from"), req.param("to"), new BigDecimal(req.param("amount")));
        return null;
    }
}
