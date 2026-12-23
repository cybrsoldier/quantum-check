package com.example.clinic.records

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.example.clinic.R
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

class SealedRecord(val iv: ByteArray, val body: ByteArray)

class PatientRecordVault(private val activity: FragmentActivity) {

    private val keyStore by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    suspend fun seal(record: ByteArray): SealedRecord? {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, recordKey())
        return unlock(cipher)?.let { SealedRecord(iv = it.iv, body = it.doFinal(record)) }
    }

    suspend fun open(entry: SealedRecord): ByteArray? {
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, recordKey(), GCMParameterSpec(128, entry.iv))
        }
        return unlock(cipher)?.doFinal(entry.body)
    }

    private fun recordKey(): SecretKey = keyStore.getKey(KEY_ALIAS, null) as? SecretKey ?: createKey()

    private fun createKey(): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, purposes)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        return generator.apply { init(spec) }.generateKey()
    }

    private suspend fun unlock(cipher: Cipher): Cipher? = suspendCancellableCoroutine { continuation ->
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) =
                continuation.resume(result.cryptoObject?.cipher)

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) =
                continuation.resume(null)
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(activity.getString(R.string.unlock_title))
            .setDescription(activity.getString(R.string.unlock_description))
            .setNegativeButtonText(activity.getString(android.R.string.cancel))
            .build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
            .authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private companion object {
        const val KEY_ALIAS = "patient-records"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
