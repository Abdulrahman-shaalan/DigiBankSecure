package com.digibank.adapter;

/**
 * The clean, bank-facing interface for city actuation (the "port" in a ports-and-adapters
 * design). DigiBank code depends only on this abstraction, never on the concrete OT protocol.
 */
public interface CityControllerPort {

    /** @return a confirmation string from the CityController. */
    String unlockEvCharger(String chargerId);

    String throttleSmartMeter(String meterId, int percent);
}
