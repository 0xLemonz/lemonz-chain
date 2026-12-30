# Lemonz Cloud Miner — R8 keep rules (control-plane only, zero local PoW).

# Keep Kotlin metadata for ViewModel/Compose reflection-free usage.
-keepattributes *Annotation*, InnerClasses, Signature, Exceptions

# Never log or keep secret-shaped fields.
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
}

# Do not warn about missing optional Conscrypt classes.
-dontwarn org.conscrypt.**
