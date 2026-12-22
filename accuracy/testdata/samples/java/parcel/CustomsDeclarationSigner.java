package org.example.parcel;

import java.awt.Point;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;
import java.util.logging.Logger;

public class CustomsDeclarationSigner {

    private static final Logger LOG = Logger.getLogger(CustomsDeclarationSigner.class.getName());

    private final Properties settings;
    private final PrivateKey officeKey;

    public CustomsDeclarationSigner(Properties settings, PrivateKey officeKey) {
        this.settings = settings;
        this.officeKey = officeKey;
    }

    public byte[] sign(Path declaration) throws GeneralSecurityException, IOException {
        String algorithm = settings.getProperty("customs.signature.algorithm");
        if (algorithm.startsWith("SHA1")) {
            LOG.warning("The customs office refuses " + algorithm + " from next June");
        }
        Signature signature = Signature.getInstance(algorithm);
        signature.initSign(officeKey);
        signature.update(Files.readAllBytes(declaration));
        return signature.sign();
    }

    /** Printed under the bar code, so that the depot can compare the manifest. */
    public String manifestFingerprint(Path manifest) throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance(settings.getProperty("manifest.digest", "SHA-256"));
        byte[] value = digest.digest(Files.readAllBytes(manifest));
        return HexFormat.ofDelimiter(":").formatHex(value);
    }

    /** What the recipient draws with a finger on the driver's tablet. */
    public record RecipientSignature(String parcelId, List<Point> strokes) {

        public boolean isEmpty() {
            return strokes.size() < 3;
        }
    }
}
