package org.example.bookshop;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Keeps the saved payment cards of book shop customers. */
public final class CardVault {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int ITERATIONS = 210_000;

    private final SecretKey vaultKey;

    public CardVault(char[] passphrase, byte[] salt) throws GeneralSecurityException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
        byte[] derived = factory.generateSecret(new PBEKeySpec(passphrase, salt, ITERATIONS, 256)).getEncoded();
        this.vaultKey = new SecretKeySpec(derived, "AES");
    }

    /** The payment batch reads the stored cards every night. */
    public StoredCard store(String customerId, String cardNumber) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, vaultKey);
        cipher.updateAAD(customerId.getBytes(StandardCharsets.UTF_8));
        byte[] body = cipher.doFinal(cardNumber.getBytes(StandardCharsets.US_ASCII));
        return new StoredCard(customerId, lastFour(cardNumber), cipher.getIV(), body);
    }

    private static String lastFour(String cardNumber) {
        return cardNumber.substring(cardNumber.length() - 4);
    }

    public record StoredCard(String customerId, String lastFour, byte[] nonce, byte[] body) {
    }
}
