package com.digibank.core;

import java.time.Instant;

/**
 * Secure replacement for the legacy {@code BANKA} record (fields AD, SOYAD, PARA, KOD,
 * ADRES stored as plaintext in {@code C:\BANKA.TXT}).
 *
 * <p>In this redesign the record is an immutable value object; it is persisted only through
 * the {@code EncryptedRepository} (AES-GCM) and every field passes {@code InputValidator}
 * before construction, closing the legacy app's injection and tampering gaps.</p>
 *
 * @param accountCode legacy KOD
 * @param firstName   legacy AD
 * @param lastName    legacy SOYAD
 * @param address     legacy ADRES
 * @param currency    legacy PARA (typed)
 * @param createdAt   legacy KAYT (record date), now a trusted server timestamp
 */
public record CustomerRecord(
        String accountCode,
        String firstName,
        String lastName,
        String address,
        Currency currency,
        Instant createdAt) {

    public String fullName() {
        return firstName + " " + lastName;
    }
}
