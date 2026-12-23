package com.example.parcel.driver

import android.graphics.Bitmap
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.github.gcacace.signaturepad.views.SignaturePad
import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature as JcaSignature
import java.security.spec.ECGenParameterSpec
import java.time.Instant

private const val PROOF_KEY = "delivery-proof"

private val DEPOTS = mapOf(
    "OMA" to "Omaha",
    "DSM" to "Des Moines",
    "MCI" to "Kansas City",
)

class DeliveryProof(val parcelId: String, depot: String, val drawing: ByteArray) {
    val deliveredAt: Instant = Instant.now()
    val depotName = DEPOTS[depot] ?: depot

    fun toBytes(): ByteArray =
        "$parcelId|$depotName|${deliveredAt.epochSecond}|".encodeToByteArray() + drawing
}

/** What the customer drew on the screen. */
fun SignaturePad.toPng(): ByteArray = ByteArrayOutputStream().use { out ->
    signatureBitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
    out.toByteArray()
}

class ProofSigner(private val hasStrongBox: Boolean) {

    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** Called once when a driver gets a new phone. */
    fun enroll(): PublicKey {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        generator.initialize(
            KeyGenParameterSpec.Builder(PROOF_KEY, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setIsStrongBoxBacked(hasStrongBox)
                .build(),
        )
        return generator.generateKeyPair().public
    }

    fun sign(proof: DeliveryProof): ByteArray {
        val key = keyStore.getKey(PROOF_KEY, null) as PrivateKey
        val signature = JcaSignature.getInstance("SHA256withECDSA").apply { initSign(key) }
        signature.update(proof.toBytes())
        return signature.sign()
    }
}
