package com.example.parcel.carrier

import java.io.StringReader
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse.BodyHandlers
import java.security.PublicKey
import java.security.Signature
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.openssl.PEMParser
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter

private const val LABEL_MAC = "HmacSHA256"

private val NORTHLINE_KEY = """
    -----BEGIN PUBLIC KEY-----
    MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn4IXgP6UejViUGs7FBFk
    QitMDfAyzqkM9AnpN8G7PprbHL7aWAkGMsnfBy+tSn4K83dp/xSjsop7zHqPtXZL
    7UzHkhRvDRC9iZqMvnQ8Q+H1XK2tEmbvcsaNdg9hfzoX4tUcmhC6yli8vQO2sBpp
    7wUYwtiH+Q6q2Mae4ddOBSTK98SlclxMQFInRRNKha9V0diq/t1mVbsjxnqaEhzU
    8lT7mcUSIg5Clbdqa6oK9eaQ/QmO0HEdEGPe9NVWhnXq9xAvVChn050jFgl5x7Ut
    98ln/QvxTZ/S3vlDC36q/ttBTHUzye13IvxEFlxtYRMTJ96zK3j891DN2BK/PjDm
    5wIDAQAB
    -----END PUBLIC KEY-----
""".trimIndent()

class StatusMessage(val version: Int, val body: ByteArray, val signature: ByteArray)

class NorthlineGateway(
    keyManagers: Array<KeyManager>,
    private val baseUrl: String = "https://partners.northline.example.com",
) {
    private val tls = SSLContext.getInstance("TLSv1.3").apply { init(keyManagers, null, null) }

    private val http: HttpClient = HttpClient.newBuilder()
        .sslContext(tls)
        .sslParameters(
            SSLParameters().apply {
                protocols = arrayOf("TLSv1.3", "TLSv1.2")
                namedGroups = arrayOf("X25519MLKEM768", "x25519", "secp256r1")
            },
        )
        .build()

    private val northlineKey: PublicKey by lazy {
        PEMParser(StringReader(NORTHLINE_KEY)).use { pem ->
            JcaPEMKeyConverter().getPublicKey(pem.readObject() as SubjectPublicKeyInfo)
        }
    }

    fun track(parcelId: String): String {
        val request = HttpRequest.newBuilder(URI("$baseUrl/parcels/$parcelId")).build()
        return http.send(request, BodyHandlers.ofString()).body()
    }

    /** Messages up to version 2 come from depots that still run the software of 2011. */
    fun isGenuine(message: StatusMessage): Boolean {
        val algorithm = if (message.version > 2) "SHA256withRSA" else "SHA1withRSA"
        val verifier = Signature.getInstance(algorithm).apply { initVerify(northlineKey) }
        verifier.update(message.body)
        return verifier.verify(message.signature)
    }
}

/** The last characters under the bar code, so that typing errors and made up labels stand out. */
fun labelCode(parcelId: String, key: ByteArray): String {
    val mac = Mac.getInstance(LABEL_MAC).apply { init(SecretKeySpec(key, LABEL_MAC)) }
    return mac.doFinal(parcelId.encodeToByteArray()).toHexString().take(12)
}
