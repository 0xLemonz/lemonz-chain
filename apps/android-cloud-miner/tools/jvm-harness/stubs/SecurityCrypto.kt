// JVM compile-time stub (never compiled into the Android app).
package androidx.security.crypto

import android.content.Context

class MasterKey private constructor() {
    enum class KeyScheme { AES256_GCM }

    class Builder(private val context: Context) {
        fun setKeyScheme(scheme: KeyScheme): Builder = this
        fun build(): MasterKey = MasterKey()
    }
}

class StubPrefsEditor internal constructor(private val map: MutableMap<String, Any>) {
    fun putString(key: String, value: String?): StubPrefsEditor {
        if (value != null) map[key] = value
        return this
    }

    fun putLong(key: String, value: Long): StubPrefsEditor {
        map[key] = value
        return this
    }

    fun apply() = Unit
}

class StubPrefs internal constructor(private val map: MutableMap<String, Any> = mutableMapOf()) {
    fun getLong(key: String, defValue: Long): Long = (map[key] as? Long) ?: defValue
    fun getString(key: String, defValue: String?): String? = (map[key] as? String) ?: defValue
    fun edit(): StubPrefsEditor = StubPrefsEditor(map)
}

object EncryptedSharedPreferences {
    enum class PrefKeyEncryptionScheme { AES256_SIV }
    enum class PrefValueEncryptionScheme { AES256_GCM }

    @JvmStatic
    fun create(
        context: Context,
        fileName: String,
        masterKey: MasterKey,
        prefKeyEncryptionScheme: PrefKeyEncryptionScheme,
        prefValueEncryptionScheme: PrefValueEncryptionScheme,
    ): StubPrefs = StubPrefs()
}
