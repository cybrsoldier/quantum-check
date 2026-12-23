package com.example.northquay.partners;

import com.amazonaws.services.kms.AWSKMS;
import com.amazonaws.services.kms.AWSKMSClientBuilder;
import com.amazonaws.services.kms.model.CreateGrantRequest;
import com.amazonaws.services.kms.model.CreateKeyRequest;
import com.amazonaws.services.kms.model.CreateKeyResult;
import com.amazonaws.services.kms.model.GetPublicKeyRequest;
import com.amazonaws.services.kms.model.GrantOperation;
import com.amazonaws.services.kms.model.KeyMetadata;
import com.amazonaws.services.kms.model.KeyUsageType;
import com.amazonaws.services.kms.model.ListKeysRequest;
import com.amazonaws.services.kms.model.MessageType;
import com.amazonaws.services.kms.model.PutKeyPolicyRequest;
import com.amazonaws.services.kms.model.ReEncryptRequest;
import com.amazonaws.services.kms.model.SignRequest;
import com.amazonaws.services.kms.model.SigningAlgorithmSpec;
import com.amazonaws.services.kms.model.VerifyRequest;
import java.nio.ByteBuffer;

public class PartnerKeyManager {

    private static final String POLICY = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
            + "\"Principal\":{\"AWS\":\"arn:aws:iam::111122223333:root\"},"
            + "\"Action\":[\"kms:Sign\",\"kms:Verify\"],\"Resource\":\"*\"}]}";

    private final AWSKMS kms;

    public PartnerKeyManager(String region) {
        this.kms = AWSKMSClientBuilder.standard().withRegion(region).build();
    }

    public KeyMetadata createPartnerKey(String partner, String keySpec) {
        CreateKeyRequest request = new CreateKeyRequest()
                .withDescription("Orders of " + partner)
                .withKeySpec(keySpec)
                .withKeyUsage(KeyUsageType.SIGN_VERIFY);
        CreateKeyResult result = kms.createKey(request);
        kms.putKeyPolicy(new PutKeyPolicyRequest()
                .withKeyId(result.getKeyMetadata().getKeyId()).withPolicyName("default").withPolicy(POLICY));
        return result.getKeyMetadata();
    }

    public void createDefaults() {
        createPartnerKey("harbour", "RSA_4096");
        createPartnerKey("rail", "ECC_NIST_P384");
    }

    public ByteBuffer signOrder(String keyId, ByteBuffer digest) {
        SignRequest request = new SignRequest();
        request.setKeyId(keyId);
        request.setMessage(digest);
        request.setMessageType(MessageType.DIGEST.toString());
        request.setSigningAlgorithm(SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_512.toString());
        return kms.sign(request).getSignature();
    }

    public boolean isOrder(String keyId, ByteBuffer digest, ByteBuffer signature) {
        return kms.verify(new VerifyRequest().withKeyId(keyId).withMessage(digest).withMessageType(MessageType.DIGEST)
                .withSignature(signature)
                .withSigningAlgorithm(SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_512)).isSignatureValid();
    }

    public ByteBuffer publicKey(String keyId) {
        return kms.getPublicKey(new GetPublicKeyRequest().withKeyId(keyId)).getPublicKey();
    }

    public ByteBuffer moveToNewKey(ByteBuffer sealed, String newKeyId) {
        ReEncryptRequest request = new ReEncryptRequest().withCiphertextBlob(sealed).withDestinationKeyId(newKeyId);
        return kms.reEncrypt(request).getCiphertextBlob();
    }

    public void allowSigning(String keyId, String roleArn) {
        kms.createGrant(new CreateGrantRequest()
                .withKeyId(keyId).withGranteePrincipal(roleArn).withOperations(GrantOperation.Sign));
    }

    public int countKeys() {
        return kms.listKeys(new ListKeysRequest().withLimit(1000)).getKeys().size();
    }
}
