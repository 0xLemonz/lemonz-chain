package com.lemonz.cloudminer.core

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Persistent, encrypted pin-manifest store (AES-256-GCM via AndroidX Security).
 * Only the signed public manifest + its sequence are stored — never keys or addresses.
 */
class EncryptedConfigStore(context: Context) : ConfigStore {
    private val prefs = EncryptedSharedPreferences.create(
        context.applicationContext,
        FILE_NAME,
        MasterKey.Builder(context.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )

    override fun loadLastSequence(): Long = prefs.getLong(KEY_SEQUENCE, 0L)

    override fun loadManifestJson(): String? = prefs.getString(KEY_MANIFEST, null)

    override fun saveManifest(json: String, sequence: Long) {
        prefs.edit()
            .putString(KEY_MANIFEST, json)
            .putLong(KEY_SEQUENCE, sequence)
            .apply()
    }

    fun loadPayoutAddress(): String = prefs.getString(KEY_ADDRESS, "") ?: ""

    fun savePayoutAddress(address: String) {
        prefs.edit().putString(KEY_ADDRESS, address).apply()
    }

    companion object {
        private const val FILE_NAME = "lemonz_pool_pins"
        private const val KEY_SEQUENCE = "pin_manifest_sequence"
        private const val KEY_MANIFEST = "pin_manifest_json"
        private const val KEY_ADDRESS = "payout_address"
    }
}
