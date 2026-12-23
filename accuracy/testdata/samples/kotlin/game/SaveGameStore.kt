package com.example.reef.storage

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.integration.android.AndroidKeysetManager
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

enum class Boss(val title: String) {
    KRAKEN("The Kraken"),
    BLOWFISH("Old Blowfish"),
    MORAY("Queen Moray"),
}

@Serializable
data class SaveGame(val level: Int, val pearls: Int, val defeated: Set<Boss> = emptySet())

class SaveGameStore(private val context: Context) {

    private val aead: Aead by lazy {
        AeadConfig.register()
        AndroidKeysetManager.Builder()
            .withSharedPref(context, "save_keyset", "save_keyset_store")
            .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
            .withMasterKeyUri("android-keystore://reef_save_games")
            .build()
            .keysetHandle
            .getPrimitive(RegistryConfiguration.get(), Aead::class.java)
    }

    suspend fun save(slot: Int, game: SaveGame) = withContext(Dispatchers.IO) {
        val plain = Json.encodeToString(game).encodeToByteArray()
        file(slot).writeBytes(aead.encrypt(plain, label(slot)))
    }

    suspend fun load(slot: Int): SaveGame? = withContext(Dispatchers.IO) {
        file(slot).takeIf { it.exists() }
            ?.let { aead.decrypt(it.readBytes(), label(slot)) }
            ?.let { Json.decodeFromString<SaveGame>(it.decodeToString()) }
    }

    /** Version 1 kept the friend code in its own preferences. */
    @Suppress("DEPRECATION")
    fun moveFriendCode(target: SharedPreferences) {
        val old = EncryptedSharedPreferences.create(
            context,
            "player_session",
            MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
        old.getString("friend_code", null)?.let { code ->
            target.edit { putString("friend_code", code) }
        }
        context.deleteSharedPreferences("player_session")
    }

    private fun file(slot: Int) = File(context.filesDir, "save-$slot.bin")

    private fun label(slot: Int) = "slot:$slot".encodeToByteArray()
}
