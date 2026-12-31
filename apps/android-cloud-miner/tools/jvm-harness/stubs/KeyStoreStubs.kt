// JVM compile-time stub (never compiled into the Android app).
package android.security.keystore

import java.security.spec.AlgorithmParameterSpec

object KeyProperties {
    const val KEY_ALGORITHM_EC: String = "EC"
    const val KEY_ALGORITHM_AES: String = "AES"
    const val PURPOSE_SIGN: Int = 1
    const val PURPOSE_VERIFY: Int = 2
    const val PURPOSE_ENCRYPT: Int = 4
    const val PURPOSE_DECRYPT: Int = 8
    const val DIGEST_SHA256: String = "SHA-256"
    const val BLOCK_MODE_GCM: String = "GCM"
    const val ENCRYPTION_PADDING_NONE: String = "NoPadding"
    const val SECURITY_LEVEL_SOFTWARE: Int = 1
    const val SECURITY_LEVEL_STRONGBOX: Int = 3
}

class KeyGenParameterSpec private constructor() : AlgorithmParameterSpec {
    class Builder(private val alias: String, private val purposes: Int) {
        fun setAlgorithmParameterSpec(spec: AlgorithmParameterSpec): Builder = this
        fun setDigests(vararg digests: String): Builder = this
        fun setBlockModes(vararg modes: String): Builder = this
        fun setEncryptionPaddings(vararg paddings: String): Builder = this
        fun setRandomizedEncryptionRequired(required: Boolean): Builder = this
        fun setUserAuthenticationRequired(required: Boolean): Builder = this
        fun setKeySize(size: Int): Builder = this
        fun setIsStrongBoxBacked(backed: Boolean): Builder = this
        fun setUnlockedDeviceRequired(required: Boolean): Builder = this
        fun build(): KeyGenParameterSpec = KeyGenParameterSpec()
    }
}

class KeyInfo : java.security.spec.KeySpec {
    var securityLevel: Int = KeyProperties.SECURITY_LEVEL_SOFTWARE
    @Deprecated("stub")
    var isInsideSecureHardware: Boolean = false
}
