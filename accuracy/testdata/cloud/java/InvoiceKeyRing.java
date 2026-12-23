package com.example.northquay.invoices;

import com.google.cloud.kms.v1.AsymmetricSignResponse;
import com.google.cloud.kms.v1.CryptoKey;
import com.google.cloud.kms.v1.CryptoKey.CryptoKeyPurpose;
import com.google.cloud.kms.v1.CryptoKeyName;
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm;
import com.google.cloud.kms.v1.CryptoKeyVersionName;
import com.google.cloud.kms.v1.CryptoKeyVersionTemplate;
import com.google.cloud.kms.v1.Digest;
import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.cloud.kms.v1.KeyRingName;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.EnumSet;
import java.util.Properties;
import java.util.Set;

public class InvoiceKeyRing implements AutoCloseable {

    private static final Set<CryptoKeyVersionAlgorithm> ALLOWED = EnumSet.of(
            CryptoKeyVersionAlgorithm.EC_SIGN_P384_SHA384,
            CryptoKeyVersionAlgorithm.RSA_SIGN_PSS_4096_SHA512,
            CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65);

    private final KeyManagementServiceClient client;
    private final KeyRingName ring;
    private final Properties settings;

    public InvoiceKeyRing(KeyRingName ring, Properties settings) throws IOException {
        this.client = KeyManagementServiceClient.create();
        this.ring = ring;
        this.settings = settings;
    }

    public CryptoKey createSigningKey(String id) {
        CryptoKeyVersionAlgorithm algorithm =
                CryptoKeyVersionAlgorithm.valueOf(settings.getProperty("invoices.signing.algorithm"));
        if (!ALLOWED.contains(algorithm)) {
            throw new IllegalArgumentException("not allowed for invoices: " + algorithm);
        }
        CryptoKey key = CryptoKey.newBuilder()
                .setPurpose(CryptoKeyPurpose.ASYMMETRIC_SIGN)
                .setVersionTemplate(CryptoKeyVersionTemplate.newBuilder().setAlgorithm(algorithm))
                .build();
        return client.createCryptoKey(ring, id, key);
    }

    public CryptoKey createUploadKey() {
        CryptoKeyVersionTemplate template = CryptoKeyVersionTemplate.newBuilder()
                .setAlgorithm(CryptoKeyVersionAlgorithm.RSA_DECRYPT_OAEP_3072_SHA256)
                .build();
        CryptoKey key = CryptoKey.newBuilder()
                .setPurpose(CryptoKeyPurpose.ASYMMETRIC_DECRYPT)
                .setVersionTemplate(template)
                .putLabels("flow", "upload")
                .build();
        return client.createCryptoKey(ring, "uploads", key);
    }

    public byte[] sign(CryptoKeyVersionName version, byte[] invoice) throws NoSuchAlgorithmException {
        byte[] hash = MessageDigest.getInstance("SHA-384").digest(invoice);
        Digest digest = Digest.newBuilder().setSha384(ByteString.copyFrom(hash)).build();
        AsymmetricSignResponse response = client.asymmetricSign(version, digest);
        return response.getSignature().toByteArray();
    }

    public byte[] openUpload(CryptoKeyVersionName version, byte[] upload) {
        return client.asymmetricDecrypt(version, ByteString.copyFrom(upload)).getPlaintext().toByteArray();
    }

    public byte[] protectIban(CryptoKeyName name, String iban) {
        return client.encrypt(name, ByteString.copyFromUtf8(iban)).getCiphertext().toByteArray();
    }

    @Override
    public void close() {
        client.close();
    }
}
