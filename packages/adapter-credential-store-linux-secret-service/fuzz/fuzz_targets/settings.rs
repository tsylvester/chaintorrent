//! Coverage-guided fuzz target for `adapter-credential-store-linux-secret-service/settings`.
//!
//! Bounded execution budget:
//! `cargo +nightly fuzz run settings -- -max_len=16384 -runs=100000 -max_total_time=60`

#![no_main]

use adapter_credential_store_linux_secret_service::settings::{
    AdmitLinuxSecretServiceSettingsDeps, AdmitLinuxSecretServiceSettingsParams,
    LinuxSecretServiceBackendMode, LinuxSecretServiceSettingsField,
    LinuxSecretServiceSettingsSchemaVersion, MAX_SETTINGS_JSON_BYTES,
    admit_linux_secret_service_settings, admit_linux_secret_service_settings_bytes,
};
use libfuzzer_sys::fuzz_target;

/// Maximum fuzz input byte length (`16 KiB`), strictly exceeding `MAX_SETTINGS_JSON_BYTES` (`8 KiB`).
const MAX_FUZZ_INPUT_BYTES: usize = 16_384;

const _: () = assert!(MAX_FUZZ_INPUT_BYTES > MAX_SETTINGS_JSON_BYTES);

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_FUZZ_INPUT_BYTES {
        return;
    }

    let deps = AdmitLinuxSecretServiceSettingsDeps {};
    let params = AdmitLinuxSecretServiceSettingsParams {};

    let first_bytes = admit_linux_secret_service_settings_bytes(&deps, params, data);
    let second_bytes = admit_linux_secret_service_settings_bytes(&deps, params, data);
    assert_eq!(first_bytes, second_bytes);
    if let Err(err) = first_bytes {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let first_value = admit_linux_secret_service_settings(&deps, params, value.clone());
        let second_value = admit_linux_secret_service_settings(&deps, params, value);
        assert_eq!(first_value, second_value);
        if data.len() <= MAX_SETTINGS_JSON_BYTES {
            assert_eq!(first_bytes, first_value);
        }
        if let Err(err) = first_value {
            assert!(!err.to_string().is_empty());
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Some(version) = LinuxSecretServiceSettingsSchemaVersion::try_from_name(text) {
            assert_eq!(version.name(), text);
            assert_eq!(
                LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code(version.wire_code()),
                Some(version)
            );
        }
        if let Some(mode) = LinuxSecretServiceBackendMode::try_from_name(text) {
            assert_eq!(mode.name(), text);
            assert_eq!(
                LinuxSecretServiceBackendMode::try_from_wire_code(mode.wire_code()),
                Some(mode)
            );
        }
        if let Some(field) = LinuxSecretServiceSettingsField::try_from_name(text) {
            assert_eq!(field.name(), text);
            assert_eq!(
                LinuxSecretServiceSettingsField::try_from_wire_code(field.wire_code()),
                Some(field)
            );
        }
    }

    if let Some(&first_byte) = data.first() {
        let _ = LinuxSecretServiceBackendMode::try_from_wire_code(first_byte);
        let _ = LinuxSecretServiceSettingsField::try_from_wire_code(first_byte);
    }
    if data.len() >= 2 {
        let code = u16::from_le_bytes([data[0], data[1]]);
        let _ = LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code(code);
    }
});
