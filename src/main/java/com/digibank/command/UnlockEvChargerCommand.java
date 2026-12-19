package com.digibank.command;

import com.digibank.adapter.CityControllerPort;
import com.digibank.core.Capability;
import com.digibank.security.InputValidator;
import com.digibank.template.AbstractSecureCommand;

/**
 * Commands the CityController to unlock an EV charger after a settled payment. This is an
 * <b>OT (physical actuation)</b> command: its required capability {@code UNLOCK_EV_CHARGER} is
 * granted only to {@code OT_OPERATOR}, so a public RESIDENT token can never trigger it — the
 * Zero-Trust compartmentalization boundary.
 */
public final class UnlockEvChargerCommand extends AbstractSecureCommand<String> {

    public static final String ACTION = "UNLOCK_EV_CHARGER";
    private final CityControllerPort city;

    public UnlockEvChargerCommand(CityControllerPort city) { this.city = city; }

    @Override public String action() { return ACTION; }
    @Override protected Capability requiredCapability() { return Capability.UNLOCK_EV_CHARGER; }
    @Override protected boolean critical() { return false; }

    @Override
    protected void validate(CommandRequest req) {
        InputValidator.accountCode(req.param("chargerId")); // reuse strict [A-Z0-9]{4,16}
    }

    @Override
    protected String canonicalParams(CommandRequest req) {
        return "chargerId=" + req.param("chargerId");
    }

    @Override
    protected String doExecute(CommandRequest req) {
        return city.unlockEvCharger(req.param("chargerId"));
    }
}
