package com.digibank.app;

import com.digibank.command.CommandRequest;
import com.digibank.command.TransferCommand;
import com.digibank.command.UnlockEvChargerCommand;
import com.digibank.security.CapabilityToken;
import com.digibank.security.CommandSigner;
import com.digibank.security.SecurityGateway;

import java.time.Instant;
import java.util.Map;

/**
 * Minimal client-side SDK: it builds a correctly signed {@link CommandRequest} (nonce +
 * timestamp + HMAC over the canonical form) exactly as a real DigiBank mobile/web client
 * would before sending a command to the secure pipeline. Used by both the demos and the GUI.
 */
public final class ClientSdk {

    private ClientSdk() {}

    public static CommandRequest signedTransfer(SecurityGateway gw, CapabilityToken t,
                                                String from, String to, String amount) {
        return sign(gw, t, TransferCommand.ACTION,
                "from=" + from + ";to=" + to + ";amount=" + amount,
                Map.of("from", from, "to", to, "amount", amount));
    }

    public static CommandRequest signedUnlock(SecurityGateway gw, CapabilityToken t, String chargerId) {
        return sign(gw, t, UnlockEvChargerCommand.ACTION, "chargerId=" + chargerId,
                Map.of("chargerId", chargerId));
    }

    public static CommandRequest sign(SecurityGateway gw, CapabilityToken t, String action,
                                      String canonicalParams, Map<String, String> params) {
        String nonce = CommandSigner.newNonce();
        Instant now = Instant.now();
        String canonical = CommandSigner.canonical(t.subject(), action, canonicalParams, nonce, now);
        String sig = gw.signAsClient(t, canonical);
        return new CommandRequest(t, params, nonce, now, sig);
    }
}
