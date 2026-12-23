package com.example.northquay.payroll;

import com.azure.core.credential.TokenCredential;
import com.azure.identity.DefaultAzureCredentialBuilder;
import com.azure.security.keyvault.keys.KeyClient;
import com.azure.security.keyvault.keys.KeyClientBuilder;
import com.azure.security.keyvault.keys.cryptography.CryptographyClient;
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder;
import com.azure.security.keyvault.keys.cryptography.models.EncryptionAlgorithm;
import com.azure.security.keyvault.keys.cryptography.models.SignatureAlgorithm;
import com.azure.security.keyvault.keys.models.CreateEcKeyOptions;
import com.azure.security.keyvault.keys.models.CreateRsaKeyOptions;
import com.azure.security.keyvault.keys.models.KeyCurveName;
import com.azure.security.keyvault.keys.models.KeyProperties;
import com.azure.security.keyvault.keys.models.KeyType;
import com.azure.security.keyvault.keys.models.KeyVaultKey;
import java.time.OffsetDateTime;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class PayrollVault {

    private static final Logger LOG = LoggerFactory.getLogger(PayrollVault.class);
    private static final SignatureAlgorithm PAYSLIP_SIGNATURE = SignatureAlgorithm.PS256;

    private final TokenCredential credential = new DefaultAzureCredentialBuilder().build();
    private final KeyClient keys;

    public PayrollVault(String vaultUrl) {
        this.keys = new KeyClientBuilder().vaultUrl(vaultUrl).credential(credential).buildClient();
    }

    public KeyVaultKey createPayslipKey() {
        CreateRsaKeyOptions options = new CreateRsaKeyOptions("payslips")
                .setKeySize(4096)
                .setExpiresOn(OffsetDateTime.now().plusYears(2));
        return keys.createRsaKey(options);
    }

    public KeyVaultKey createApprovalKey() {
        return keys.createEcKey(new CreateEcKeyOptions("approvals").setCurveName(KeyCurveName.P_521));
    }

    public KeyVaultKey createBankKey() {
        return keys.createKey("bank-files", KeyType.RSA_HSM);
    }

    public byte[] signPayslip(byte[] payslip) {
        return cryptoFor("payslips").signData(PAYSLIP_SIGNATURE, payslip).getSignature();
    }

    public boolean isApproval(byte[] digest, byte[] signature) {
        CryptographyClient approvals = cryptoFor("approvals");
        return approvals.verify(SignatureAlgorithm.ES512, digest, signature).isValid();
    }

    public byte[] encryptForBank(byte[] payment) {
        return cryptoFor("bank-files")
                .encrypt(EncryptionAlgorithm.RSA_OAEP_256, payment)
                .getCipherText();
    }

    public void reportWeakKeys() {
        for (KeyProperties properties : keys.listPropertiesOfKeys()) {
            KeyVaultKey key = keys.getKey(properties.getName());
            if (KeyType.RSA.equals(key.getKeyType()) && key.getKey().getN().length < 384) {
                LOG.warn("{} is smaller than RSA_3072, plan a new one", properties.getName());
            }
        }
    }

    private CryptographyClient cryptoFor(String name) {
        String id = keys.getKey(name).getId();
        return new CryptographyClientBuilder().keyIdentifier(id).credential(credential).buildClient();
    }
}
