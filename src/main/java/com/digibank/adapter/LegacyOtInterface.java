package com.digibank.adapter;

/**
 * Simulated <b>legacy OT device</b> exposing a raw, incompatible, byte-oriented protocol
 * (as real industrial CityController/SCADA gear often does). Its API is deliberately awkward
 * and untyped — exactly the kind of foreign interface the <b>Adapter</b> pattern exists to wrap.
 */
public final class LegacyOtInterface {

    /** Raw command: opcode + raw payload, returns a raw status code. */
    public int sendRawCommand(int opcode, String rawPayload) {
        // 0x10 = unlock charger, 0x20 = throttle meter. Returns 0 on success.
        if (opcode == 0x10 && rawPayload != null && !rawPayload.isBlank()) return 0;
        if (opcode == 0x20 && rawPayload != null && rawPayload.contains(":")) return 0;
        return -1;
    }
}
