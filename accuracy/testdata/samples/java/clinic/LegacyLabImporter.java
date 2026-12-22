package org.example.clinic;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESedeKeySpec;
import javax.crypto.spec.IvParameterSpec;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.codec.digest.HmacAlgorithms;
import org.apache.commons.codec.digest.HmacUtils;

/** Reads the nightly export of the laboratory analyser. */
public class LegacyLabImporter {

    private static final String REPORT_TITLE = "Analyses des patients";
    private static final int BLOCK = 8;

    private final byte[] sharedKey;

    public LegacyLabImporter(byte[] sharedKey) {
        this.sharedKey = sharedKey.clone();
    }

    public List<String> readExport(Path file) throws IOException, GeneralSecurityException {
        byte[] raw = Files.readAllBytes(file);
        return new String(open(raw), StandardCharsets.ISO_8859_1)
                .lines()
                .filter(line -> !line.startsWith(REPORT_TITLE))
                .toList();
    }

    private byte[] open(byte[] raw) throws GeneralSecurityException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("DESede");
        SecretKey key = factory.generateSecret(new DESedeKeySpec(sharedKey));
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(Arrays.copyOf(raw, BLOCK)));
        return cipher.doFinal(raw, BLOCK, raw.length - BLOCK);
    }

    /** The analyser knows a patient only by this value. */
    String patientReference(String surname, LocalDate birthday) {
        return DigestUtils.md5Hex(surname.toUpperCase() + birthday);
    }

    String resultId(String line) {
        return new HmacUtils(HmacAlgorithms.HMAC_SHA_256, sharedKey).hmacHex(line);
    }
}
