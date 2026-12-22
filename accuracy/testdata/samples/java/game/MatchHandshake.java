package org.example.game;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** One side of the handshake between a game client and the match server. */
public final class MatchHandshake {

    private static final int LOBBIES = 64;

    private final KeyPair curveKeys;
    private final KeyPair latticeKeys;

    public MatchHandshake() throws GeneralSecurityException {
        this.curveKeys = KeyPairGenerator.getInstance("X25519").generateKeyPair();

        KeyPairGenerator lattice = KeyPairGenerator.getInstance("ML-KEM");
        lattice.initialize(NamedParameterSpec.ML_KEM_768);
        this.latticeKeys = lattice.generateKeyPair();
    }

    public PublicKey[] hello() {
        return new PublicKey[] {curveKeys.getPublic(), latticeKeys.getPublic()};
    }

    public SecretKey finish(PublicKey serverKey, byte[] encapsulation)
            throws GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("XDH");
        agreement.init(curveKeys.getPrivate());
        agreement.doPhase(serverKey, true);
        byte[] first = agreement.generateSecret();

        KEM kem = KEM.getInstance("ML-KEM");
        SecretKey second = kem.newDecapsulator(latticeKeys.getPrivate()).decapsulate(encapsulation);

        MessageDigest digest = MessageDigest.getInstance("SHA3-256");
        digest.update(first);
        return new SecretKeySpec(digest.digest(second.getEncoded()), "ChaCha20");
    }

    /** Spreads the players over the lobbies. */
    static int lobbyHash(String playerName) {
        return Math.floorMod(playerName.length() * 31 + playerName.charAt(0), LOBBIES);
    }
}
