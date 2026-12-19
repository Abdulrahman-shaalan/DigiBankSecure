package com.digibank.adapter;

/**
 * <b>Adapter</b>: converts DigiBank's clean {@link CityControllerPort} calls into the raw
 * opcode/payload protocol of the {@link LegacyOtInterface}, and translates raw status codes
 * back into meaningful results/exceptions.
 *
 * <p>Beyond interface translation, the adapter is a <b>security boundary</b>: it is the single
 * choke point between the banking domain and physical actuators, so OT access can be audited
 * and constrained in exactly one place (supporting Zero-Trust compartmentalization).</p>
 */
public final class CityControllerAdapter implements CityControllerPort {

    private static final int OP_UNLOCK = 0x10;
    private static final int OP_THROTTLE = 0x20;

    private final LegacyOtInterface device;

    public CityControllerAdapter(LegacyOtInterface device) {
        this.device = device;
    }

    @Override
    public String unlockEvCharger(String chargerId) {
        int status = device.sendRawCommand(OP_UNLOCK, chargerId);
        if (status != 0) throw new IllegalStateException("CityController rejected unlock for " + chargerId);
        return "EV charger " + chargerId + " unlocked";
    }

    @Override
    public String throttleSmartMeter(String meterId, int percent) {
        if (percent < 0 || percent > 100) throw new IllegalArgumentException("percent out of range");
        int status = device.sendRawCommand(OP_THROTTLE, meterId + ":" + percent);
        if (status != 0) throw new IllegalStateException("CityController rejected throttle for " + meterId);
        return "Smart meter " + meterId + " throttled to " + percent + "%";
    }
}
