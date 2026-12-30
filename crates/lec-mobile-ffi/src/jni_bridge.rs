//! JNI bridge for `com.lemonz.cloudminer.core.MobileFfi` (Android Cloud Miner).
//!
//! Kotlin declarations (see `apps/android-cloud-miner/.../Transport.kt`):
//! ```kotlin
//! @JvmStatic private external fun nativeSealOhttpRequest(
//!     encodedConfigListHex: String, bucket: Int, method: String, authority: String,
//!     path: String, contentType: String, payload: ByteArray): ByteArray?
//! @JvmStatic private external fun nativeOpenOhttpResponse(sealedResponse: ByteArray): ByteArray?
//! ```
//! `@JvmStatic` in a Kotlin `object` compiles to static methods on
//! `com/lemonz/cloudminer/core/MobileFfi`; failures return `null` (fail-closed).

#![cfg(feature = "jni")]

use crate::ohttp_ffi;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::jbyteArray;
use jni::{Env, EnvUnowned};

#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_lemonz_cloudminer_core_MobileFfi_nativeSealOhttpRequest<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    encoded_config_list_hex: JString<'caller>,
    bucket: jni::sys::jint,
    method: JString<'caller>,
    authority: JString<'caller>,
    path: JString<'caller>,
    content_type: JString<'caller>,
    payload: JByteArray<'caller>,
) -> jbyteArray {
    let outcome = unowned_env.with_env(|env: &mut Env| -> Result<jbyteArray, jni::errors::Error> {
        let hex_s = encoded_config_list_hex.to_string();
        let method_s = method.to_string();
        let authority_s = authority.to_string();
        let path_s = path.to_string();
        let ct_s = content_type.to_string();
        let payload_bytes = env.convert_byte_array(&payload)?;
        let config_list = match ohttp_ffi::decode_config_list_hex(&hex_s) {
            Ok(c) => c,
            Err(_) => return Ok(std::ptr::null_mut()),
        };
        let sealed = match ohttp_ffi::seal_ohttp_request(
            &config_list,
            bucket as usize,
            &method_s,
            &authority_s,
            &path_s,
            &ct_s,
            &payload_bytes,
        ) {
            Ok(s) => s,
            Err(_) => return Ok(std::ptr::null_mut()),
        };
        let arr = env.byte_array_from_slice(&sealed)?;
        Ok(arr.into_raw() as jbyteArray)
    });
    outcome.resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_lemonz_cloudminer_core_MobileFfi_nativeOpenOhttpResponse<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    sealed_response: JByteArray<'caller>,
) -> jbyteArray {
    let outcome = unowned_env.with_env(|env: &mut Env| -> Result<jbyteArray, jni::errors::Error> {
        let resp = env.convert_byte_array(&sealed_response)?;
        let plain = match ohttp_ffi::open_ohttp_response(&resp) {
            Ok(p) => p,
            Err(_) => return Ok(std::ptr::null_mut()),
        };
        let arr = env.byte_array_from_slice(&plain)?;
        Ok(arr.into_raw() as jbyteArray)
    });
    outcome.resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_lemonz_cloudminer_core_MobileFfi_nativeAbortOhttpRequest<
    'caller,
>(
    _env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> jni::sys::jboolean {
    if ohttp_ffi::abort_ohttp_request() {
        jni::sys::JNI_TRUE
    } else {
        jni::sys::JNI_FALSE
    }
}
