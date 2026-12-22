package org.example.parcel;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.Blake2bDigest;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;

/** Seals the proof of delivery for the ten years that the law asks for. */
public class ArchiveSealer {

    // The provider is registered when the archive service starts.
    private static final String PROVIDER = "BC";

    private final KeyPair sealKeys;

    public ArchiveSealer() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA", PROVIDER);
        generator.initialize(MLDSAParameterSpec.ml_dsa_65);
        this.sealKeys = generator.generateKeyPair();
    }

    public byte[] seal(byte[] proof) throws GeneralSecurityException {
        Signature signer = Signature.getInstance("ML-DSA", PROVIDER);
        signer.initSign(sealKeys.getPrivate());
        signer.update(checksum(proof));
        return signer.sign();
    }

    static byte[] checksum(byte[] proof) {
        Blake2bDigest digest = new Blake2bDigest(256);
        digest.update(proof, 0, proof.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
    }

    static byte[] encrypt(byte[] proof, byte[] parcelKey, byte[] nonce)
            throws InvalidCipherTextException {
        ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
        cipher.init(true, new AEADParameters(new KeyParameter(parcelKey), 128, nonce));
        byte[] out = new byte[cipher.getOutputSize(proof.length)];
        int written = cipher.processBytes(proof, 0, proof.length, out, 0);
        cipher.doFinal(out, written);
        return out;
    }
}
