package org.example.clinic;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.text.ParseException;

/** Sends a patient to a specialist and reads the answer. */
public class ReferralEnvelope {

    /** Run once for each new practice. */
    public static KeyPair newPracticeKey() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    public static String wrap(String patientNumber, String reason, Path hospitalFile)
            throws GeneralSecurityException, IOException, JOSEException {
        var hospitalKey = RSAKey.parse(readCertificate(hospitalFile));
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(patientNumber)
                .claim("reason", reason)
                .build();
        var header = new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
        EncryptedJWT letter = new EncryptedJWT(header, claims);
        letter.encrypt(new RSAEncrypter(hospitalKey));
        return letter.serialize();
    }

    public static JWTClaimsSet readAnswer(String answer, String specialistJwk)
            throws ParseException, JOSEException {
        SignedJWT signed = SignedJWT.parse(answer);
        if (!JWSAlgorithm.ES256.equals(signed.getHeader().getAlgorithm())) {
            throw new JOSEException("Answer uses " + signed.getHeader().getAlgorithm());
        }
        if (!signed.verify(new ECDSAVerifier(ECKey.parse(specialistJwk)))) {
            throw new JOSEException("Answer was changed on the way");
        }
        return signed.getJWTClaimsSet();
    }

    private static X509Certificate readCertificate(Path file) throws GeneralSecurityException, IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }
}
