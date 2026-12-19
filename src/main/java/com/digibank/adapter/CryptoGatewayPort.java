package com.digibank.adapter;

import java.math.BigDecimal;

/** Clean bank-facing port for crypto settlement. The core depends only on this abstraction. */
public interface CryptoGatewayPort {

    /** @return settlement reference id. @throws SecurityException if the request is unsafe. */
    String settle(String asset, BigDecimal amount, String destinationAddress);
}
