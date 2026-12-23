package com.example.bookshop.accounts

import java.security.MessageDigest
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.crypto.password.DelegatingPasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder

interface AccountStore {
    suspend fun findHash(accountId: Long): String?
    suspend fun findImported(accountId: Long): ImportedHash?
    suspend fun saveHash(accountId: Long, hash: String)
}

/** Accounts of the two shops we took over, until their next login. */
class ImportedHash(val shop: String, val salt: ByteArray, val value: ByteArray)

class AccountPasswords(private val store: AccountStore) {

    private val encoder: PasswordEncoder = DelegatingPasswordEncoder(
        "argon2",
        mapOf(
            "argon2" to Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(),
            "scrypt" to SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8(),
            "bcrypt" to BCryptPasswordEncoder(12),
        ),
    )

    suspend fun change(accountId: Long, password: String) = withContext(Dispatchers.Default) {
        store.saveHash(accountId, checkNotNull(encoder.encode(password)))
    }

    suspend fun login(accountId: Long, password: String): Boolean = withContext(Dispatchers.Default) {
        val stored = store.findHash(accountId)
        val known = when {
            stored != null -> encoder.matches(password, stored)
            else -> store.findImported(accountId)?.matches(password) ?: false
        }
        if (known && stored?.startsWith("{argon2}") != true) change(accountId, password)
        known
    }
}

private fun ImportedHash.matches(password: String): Boolean {
    val actual = when (shop) {
        "leafandpage" -> MessageDigest.getInstance("MD5").digest(salt + password.toByteArray())
        "readmore" -> SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")
            .generateSecret(PBEKeySpec(password.toCharArray(), salt, 20_000, 160))
            .encoded
        else -> return false
    }
    return MessageDigest.isEqual(actual, value)
}
