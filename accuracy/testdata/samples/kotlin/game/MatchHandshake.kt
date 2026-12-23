package com.example.reef.match

import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters

/** The lobby has already checked who the players are and passes on their hello messages. */
class MatchHandshake(private val matchId: String, private val player: Int) {

    private val ephemeral: KeyPair = KeyPairGenerator.getInstance("X25519").generateKeyPair()

    val hello: ByteArray get() = ephemeral.public.encoded

    suspend fun join(peerHello: ByteArray): PacketCipher = withContext(Dispatchers.Default) {
        val peer = KeyFactory.getInstance("X25519").generatePublic(X509EncodedKeySpec(peerHello))
        val agreement = KeyAgreement.getInstance("X25519").apply { init(ephemeral.private) }
        agreement.doPhase(peer, true)
        PacketCipher(expand(agreement.generateSecret(), info = "reef/match/$matchId/$player"))
    }
}

internal fun expand(secret: ByteArray, info: String, size: Int = 32): ByteArray {
    val generator = HKDFBytesGenerator(SHA256Digest())
    generator.init(HKDFParameters(secret, null, info.encodeToByteArray()))
    return ByteArray(size).also { generator.generateBytes(it, 0, size) }
}

class PacketCipher(key: ByteArray) {

    private val key = SecretKeySpec(key, "ChaCha20")
    private var counter = 0L

    fun seal(packet: ByteArray): ByteArray = Cipher.getInstance("ChaCha20-Poly1305").run {
        init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(nonce(counter++)))
        doFinal(packet)
    }

    private fun nonce(number: Long): ByteArray =
        ByteBuffer.allocate(12).putInt(0).putLong(number).array()
}
