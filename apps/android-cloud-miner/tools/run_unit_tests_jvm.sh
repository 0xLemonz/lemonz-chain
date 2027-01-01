#!/usr/bin/env bash
# Run the real Kotlin JUnit suite on a plain JVM (no Android SDK / Gradle needed).
#
# Every pure-JVM core source file (crypto digests, JSON, shielded address codec,
# DualPinningClient, PoolApiClient, EdgeHeaders, NodeUrlPolicy, TextSanitizer,
# LeaseStateMachine, LogScrubber, models) and every unit test is compiled with the
# pinned Kotlin 2.1.21 compiler and executed with JUnit 4.13.2.
#
# Compose UI sources (feature/*Screen.kt, ui/*) require the Android Compose plugin and
# are NOT part of this harness — they are checked structurally by tools/verify_static.mjs
# and compiled by Gradle/AGP in CI (.github/workflows/release.yml android-apk job).
#
# Usage: tools/run_unit_tests_jvm.sh   (from apps/android-cloud-miner)
# Env:   JAVA_HOME / KOTLINC / JUNIT_CP may be overridden.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAINS="${TOOLCHAINS:-/workspace/.toolchains}"
JAVA_HOME="${JAVA_HOME:-$TOOLCHAINS/jvm17}"
KOTLINC="${KOTLINC:-$TOOLCHAINS/kotlinc/kotlinc/bin/kotlinc}"
JUNIT_CP="${JUNIT_CP:-$TOOLCHAINS/libs/junit-4.13.2.jar:$TOOLCHAINS/libs/hamcrest-core-1.3.jar}"

export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"

OUT="$ROOT/build/jvm-harness"
rm -rf "$OUT"
mkdir -p "$OUT/classes"

SRC=(
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/Blake3.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/BidiDisplay.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/BidiSanitizer.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/DualPinningClient.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/EdgeHeaders.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/EncryptedConfigStore.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/Json.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/KeystoreManager.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/LeaseStateMachine.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/LecHash.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/LogScrubber.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/NodeUrlPolicy.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/PaymentUriGuard.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/PinnedConfig.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/PoolApiClient.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/PoolModels.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/ShieldedAddressValidator.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/HostTrust.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/Transport.kt"
  # Cloud-LEC Phase 7 (core/cloud)
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudModels.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudNavModel.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/RegistryProbeGate.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/OnboardingStateMachine.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudApiTransport.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/MultipartWriter.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudflareApi.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/SupabaseApi.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/KeystoreSecretBox.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/TokenStore.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/DeploySeedStore.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/OneTapBundles.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/DeployService.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudMonitor.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/PayoutAddressRules.kt"
  "$ROOT/app/src/main/java/com/lemonz/cloudminer/core/cloud/ReconnectRules.kt"
)
STUBS=(
  "$ROOT/tools/jvm-harness/stubs/Context.kt"
  "$ROOT/tools/jvm-harness/stubs/PackageManager.kt"
  "$ROOT/tools/jvm-harness/stubs/Build.kt"
  "$ROOT/tools/jvm-harness/stubs/KeyStoreStubs.kt"
  "$ROOT/tools/jvm-harness/stubs/SecurityCrypto.kt"
  "$ROOT/tools/jvm-harness/stubs/X509TrustManagerExtensions.kt"
)
TESTS=(
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/Hex.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/Blake3Test.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/BidiDisplayTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/BidiSanitizerTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/CloudNavModelTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/DualPinningClientTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/OrbMoodTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/PinnedTlsTrustTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/RegistryProbeGateTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/EdgeHeadersTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/KeystoreManagerTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/LecHashTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/LeaseStateMachineTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/LogScrubberTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/NodeUrlPolicyTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/PaymentUriGuardTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/PoolApiClientTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/PoolModelsTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/ShieldedAddressValidatorTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/CloudTestSupport.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/OnboardingStateMachineTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/CloudApiTransportTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/CloudflareApiTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/SupabaseApiTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/KeystoreSecretBoxTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/TokenStoreTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/DeploySeedStoreTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/OneTapBundlesTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/DeployServiceTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/CloudMonitorTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/PayoutAddressRulesTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/ReconnectRulesTest.kt"
  "$ROOT/app/src/test/java/com/lemonz/cloudminer/PeerSyncUiTest.kt"
)

echo "== kotlinc: compiling ${#SRC[@]} core sources + stubs + ${#TESTS[@]} test files =="
"$KOTLINC" -nowarn -jvm-target 17 -d "$OUT/classes" "${STUBS[@]}" "${SRC[@]}" "${TESTS[@]}" -cp "$JUNIT_CP"

CLASSES=(
  com.lemonz.cloudminer.Blake3Test
  com.lemonz.cloudminer.BidiDisplayTest
  com.lemonz.cloudminer.BidiSanitizerTest
  com.lemonz.cloudminer.CloudNavModelTest
  com.lemonz.cloudminer.DualPinningClientTest
  com.lemonz.cloudminer.OrbMoodTest
  com.lemonz.cloudminer.PinnedTlsTrustTest
  com.lemonz.cloudminer.RegistryProbeGateTest
  com.lemonz.cloudminer.EdgeHeadersTest
  com.lemonz.cloudminer.KeystoreManagerTest
  com.lemonz.cloudminer.LecHashTest
  com.lemonz.cloudminer.LeaseStateMachineTest
  com.lemonz.cloudminer.LogScrubberTest
  com.lemonz.cloudminer.NodeUrlPolicyTest
  com.lemonz.cloudminer.PaymentUriGuardTest
  com.lemonz.cloudminer.PoolApiClientTest
  com.lemonz.cloudminer.PoolModelsTest
  com.lemonz.cloudminer.ShieldedAddressValidatorTest
  com.lemonz.cloudminer.OnboardingStateMachineTest
  com.lemonz.cloudminer.CloudApiTransportTest
  com.lemonz.cloudminer.CloudflareApiTest
  com.lemonz.cloudminer.SupabaseApiTest
  com.lemonz.cloudminer.KeystoreSecretBoxTest
  com.lemonz.cloudminer.TokenStoreTest
  com.lemonz.cloudminer.DeploySeedStoreTest
  com.lemonz.cloudminer.OneTapBundlesTest
  com.lemonz.cloudminer.DeployServiceTest
  com.lemonz.cloudminer.CloudMonitorTest
  com.lemonz.cloudminer.PayoutAddressRulesTest
  com.lemonz.cloudminer.ReconnectRulesTest
  com.lemonz.cloudminer.PeerSyncUiTest
)

echo "== JUnit: running ${#CLASSES[@]} test classes =="
"$JAVA_HOME/bin/java" -cp "$OUT/classes:$JUNIT_CP:$(ls "$TOOLCHAINS/kotlinc/kotlinc/lib/kotlin-stdlib.jar")" \
  org.junit.runner.JUnitCore "${CLASSES[@]}" | tee "$OUT/junit.log"
