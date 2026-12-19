package com.digibank.command;

/**
 * The <b>Command</b> pattern interface. Every state-changing operation in DigiBank is
 * reified as a Command object, which lets the system uniformly sign, authorize, log, queue
 * and replay-protect any action through one pipeline.
 *
 * @param <R> the command's result type
 */
public interface Command<R> {

    /** Stable action name, part of the signed canonical form and the audit record. */
    String action();

    /** Runs the command through the secure pipeline (see {@code AbstractSecureCommand}). */
    R handle(CommandRequest request);
}
