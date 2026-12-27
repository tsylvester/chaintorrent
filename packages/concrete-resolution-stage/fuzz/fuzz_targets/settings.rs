//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_resolution_stage::settings` (`XA-01`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length and explicit run/time ceiling).

#![no_main]

use concrete_resolution_stage::settings::{
    ExpectedJsonValueKind, MAX_SETTINGS_JSON_BYTES, ResolutionSettingsDomain,
    ResolutionSettingsField, SETTINGS_SCHEMA_VERSION_V1, Settings,
};
use libfuzzer_sys::fuzz_target;
use resolution_stage_port::declaration::{ResolutionOperatingMode, ResolutionStageIdentifier};

fuzz_target!(|data: &[u8]| {
    let bytes_outcome = Settings::admit_json_bytes(data);
    if let Ok(settings) = &bytes_outcome {
        assert_eq!(settings.schema_version(), SETTINGS_SCHEMA_VERSION_V1);
        assert_eq!(
            settings.member_id(),
            ResolutionStageIdentifier::HedgedResolution
        );
        match settings.operating_mode() {
            ResolutionOperatingMode::DefaultHedged => {
                assert!(settings.permits_chain_relayer_or_swarm_traffic());
                assert!(settings.grant_batch_policy().is_some());
                assert!(settings.prefetch_policy().is_some());
            }
            ResolutionOperatingMode::CacheOnly => {
                assert!(!settings.permits_chain_relayer_or_swarm_traffic());
                assert!(settings.grant_batch_policy().is_none());
                assert!(settings.prefetch_policy().is_none());
            }
        }
    }

    if !data.is_empty() && data.len() <= MAX_SETTINGS_JSON_BYTES {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
            let value_outcome = Settings::admit_json_value(&value);
            assert_eq!(bytes_outcome, value_outcome);
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(domain) = ResolutionSettingsDomain::try_from_name(text) {
            assert_eq!(
                ResolutionSettingsDomain::try_from_wire_code(domain.wire_code()),
                Ok(domain)
            );
        }
        if let Ok(field) = ResolutionSettingsField::try_from_name(text) {
            assert_eq!(
                ResolutionSettingsField::try_from_wire_code(field.wire_code()),
                Ok(field)
            );
        }
        if let Ok(kind) = ExpectedJsonValueKind::try_from_name(text) {
            assert_eq!(
                ExpectedJsonValueKind::try_from_wire_code(kind.wire_code()),
                Ok(kind)
            );
        }
    }

    if let Some(&wire_code) = data.first() {
        if let Ok(domain) = ResolutionSettingsDomain::try_from_wire_code(wire_code) {
            assert_eq!(
                ResolutionSettingsDomain::try_from_name(domain.name()),
                Ok(domain)
            );
        }
        if let Ok(field) = ResolutionSettingsField::try_from_wire_code(wire_code) {
            assert_eq!(
                ResolutionSettingsField::try_from_name(field.name()),
                Ok(field)
            );
        }
        if let Ok(kind) = ExpectedJsonValueKind::try_from_wire_code(wire_code) {
            assert_eq!(
                ExpectedJsonValueKind::try_from_name(kind.name()),
                Ok(kind)
            );
        }
    }
});
