package com.acme.pay;

import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;

public class Keys {
    private static final String CIPHER = "AES/GCM/NoPadding";
    private final KeyPair pair;

    public Keys() throws Exception {
        KeyPairGenerator maker = KeyPairGenerator.getInstance("RSA");
        maker.initialize(2048);
        pair = maker.generateKeyPair();
    }

    public byte[] sign(byte[] data) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(pair.getPrivate());
        signature.update(data);
        return signature.sign();
    }

    public byte[] lock(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance(CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, new byte[12]));
        return cipher.doFinal(data);
    }

    public byte[] digest(boolean old, byte[] data) throws Exception {
        MessageDigest chosen = MessageDigest.getInstance(old ? "MD5" : "SHA-256");
        try {
            return MessageDigest.getInstance("SHA-1").digest(data);
        } catch (Exception e) {
            return chosen.digest(data);
        }
    }

    public KeyPair curve(String name) throws Exception {
        KeyPairGenerator maker = KeyPairGenerator.getInstance("EC");
        maker.initialize(new ECGenParameterSpec("secp256r1"));
        switch (name) {
            case "a": return maker.generateKeyPair();
            default: return KeyPairGenerator.getInstance(name + "X").generateKeyPair();
        }
    }

    public KeyAgreement agree() throws Exception {
        return KeyAgreement.getInstance("X25519");
    }

    public KEM kem() throws Exception { return null; }

    static class KEM {}
}
