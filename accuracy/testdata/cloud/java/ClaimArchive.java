package com.example.northquay.claims;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.CreateKeyRequest;
import software.amazon.awssdk.services.kms.model.DataKeySpec;
import software.amazon.awssdk.services.kms.model.DecryptRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyResponse;
import software.amazon.awssdk.services.kms.model.KeySpec;
import software.amazon.awssdk.services.kms.model.KeyUsageType;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

public class ClaimArchive {

    private static final int IV_LENGTH = 12;

    private final KmsClient kms;
    private final SecureRandom random = new SecureRandom();

    public ClaimArchive(KmsClient kms) {
        this.kms = kms;
    }

    public String createArchiveKey() {
        return kms.createKey(r -> r.description("Claims archive").multiRegion(true)).keyMetadata().arn();
    }

    public String createSealKey() {
        CreateKeyRequest request = CreateKeyRequest.builder()
                .description("Seals closed claims")
                .keyUsage(KeyUsageType.SIGN_VERIFY)
                .keySpec(KeySpec.ML_DSA_87)
                .build();
        String keyId = kms.createKey(request).keyMetadata().keyId();
        kms.createAlias(a -> a.aliasName("alias/claim-seals").targetKeyId(keyId));
        return keyId;
    }

    public byte[] encrypt(String keyArn, String claimId, byte[] claim) throws GeneralSecurityException {
        GenerateDataKeyRequest request = GenerateDataKeyRequest.builder()
                .keyId(keyArn)
                .keySpec(DataKeySpec.AES_256)
                .encryptionContext(Map.of("claim", claimId))
                .build();
        GenerateDataKeyResponse dataKey = kms.generateDataKey(request);

        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key(dataKey.plaintext()), new GCMParameterSpec(128, iv));
        byte[] body = cipher.doFinal(claim);
        byte[] wrapped = dataKey.ciphertextBlob().asByteArray();
        return ByteBuffer.allocate(4 + wrapped.length + iv.length + body.length)
                .putInt(wrapped.length).put(wrapped).put(iv).put(body).array();
    }

    public SecretKeySpec openDataKey(byte[] wrapped, String claimId) {
        DecryptRequest request = DecryptRequest.builder()
                .ciphertextBlob(SdkBytes.fromByteArray(wrapped))
                .encryptionContext(Map.of("claim", claimId))
                .build();
        return key(kms.decrypt(request).plaintext());
    }

    public byte[] seal(byte[] digest) {
        return kms.sign(s -> s.keyId("alias/claim-seals")
                .message(SdkBytes.fromByteArray(digest))
                .signingAlgorithm(SigningAlgorithmSpec.ML_DSA_SHAKE_256)).signature().asByteArray();
    }

    private static SecretKeySpec key(SdkBytes plaintext) {
        return new SecretKeySpec(plaintext.asByteArray(), "AES");
    }
}
