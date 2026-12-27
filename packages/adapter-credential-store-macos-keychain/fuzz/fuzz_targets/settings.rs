//! Coverage-guided fuzz target for `adapter_credential_store_macos_keychain::settings`.
//!
//! Configuration: `-max_len=16384 -runs=100000 -max_total_time=60`.
//! Seeded from `malformed_macos_keychain_settings_seed_corpus()`.

#![no_main]

use adapter_credential_store_macos_keychain::settings::{
    AdmitMacosKeychainSettingsBytesDeps, AdmitMacosKeychainSettingsBytesParams,
    MacosKeychainAccessibilityPolicy, MacosKeychainSettingsField,
    MacosKeychainSettingsSchemaVersion, admit_macos_keychain_settings_bytes,
};
use libfuzzer_sys::fuzz_target;

/// Maximum fuzz input byte length (`16_384`, strictly greater than `MAX_SETTINGS_JSON_BYTES = 8_192`).
const MAX_FUZZ_INPUT_BYTES: usize = 16_384;

fuzz_target!(|data: &[u8]| {
    let bounded = if data.len() > MAX_FUZZ_INPUT_BYTES {
        &data[..MAX_FUZZ_INPUT_BYTES]
    } else {
        data
    };

    if let Err(err) = admit_macos_keychain_settings_bytes(
        &AdmitMacosKeychainSettingsBytesDeps {},
        AdmitMacosKeychainSettingsBytesParams {},
        bounded,
    ) {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
    }

    if let Some(&first_byte) = bounded.first() {
        if let Err(err) = MacosKeychainSettingsSchemaVersion::try_from_wire_code(first_byte) {
            assert!(!err.to_string().is_empty());
        }
        if let Err(err) = MacosKeychainAccessibilityPolicy::try_from_wire_code(first_byte) {
            assert!(!err.to_string().is_empty());
        }
        if let Err(err) = MacosKeychainSettingsField::try_from_wire_code(first_byte) {
            assert!(!err.to_string().is_empty());
        }
    }

    if let Ok(text) = std::str::from_utf8(bounded) {
        if let Err(err) = MacosKeychainSettingsSchemaVersion::try_from_name(text) {
            assert!(!err.to_string().is_empty());
        }
        if let Err(err) = MacosKeychainAccessibilityPolicy::try_from_name(text) {
            assert!(!err.to_string().is_empty());
        }
        if let Err(err) = MacosKeychainSettingsField::try_from_name(text) {
            assert!(!err.to_string().is_empty());
        }
    }
});
