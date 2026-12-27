//! Coverage-guided `libfuzzer-sys` fuzz target for `adapter_package_host_npm::settings` untrusted JSON settings admission, constructor bounds, and closed-set identifier admissions (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60` (bounded per-input length and run duration).

#![no_main]

use adapter_package_host_npm::settings::{
    AdmitNpmPackageHostSettingsDeps, AdmitNpmPackageHostSettingsParams, NpmPackageHostSettings,
    NpmPackageHostSettingsConstructorParams, NpmPackageHostSettingsDomain,
    NpmPackageHostSettingsField, NpmPackageHostSettingsSchemaVersion,
    admit_npm_package_host_settings, arb_malformed_npm_package_host_settings_json,
};
use libfuzzer_sys::fuzz_target;
use package_host_port::declaration::AliasEvidencePolicy;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5B_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn exercise_closed_identifiers(data: &[u8]) {
    for &byte in data.iter().take(16) {
        if let Ok(variant) = NpmPackageHostSettingsDomain::try_from_wire_code(byte) {
            assert_eq!(variant.wire_code(), byte);
            assert_eq!(NpmPackageHostSettingsDomain::try_from(byte), Ok(variant));
        }
        if let Ok(variant) = NpmPackageHostSettingsSchemaVersion::try_from_wire_code(byte) {
            assert_eq!(variant.wire_code(), byte);
            assert_eq!(
                NpmPackageHostSettingsSchemaVersion::try_from(byte),
                Ok(variant)
            );
        }
        if let Ok(variant) = NpmPackageHostSettingsField::try_from_wire_code(byte) {
            assert_eq!(variant.wire_code(), byte);
            assert_eq!(NpmPackageHostSettingsField::try_from(byte), Ok(variant));
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(variant) = NpmPackageHostSettingsDomain::try_from_name(text) {
            assert_eq!(variant.name(), text);
            assert_eq!(NpmPackageHostSettingsDomain::try_from(text), Ok(variant));
        }
        if let Ok(variant) = NpmPackageHostSettingsSchemaVersion::try_from_name(text) {
            assert_eq!(variant.name(), text);
            assert_eq!(
                NpmPackageHostSettingsSchemaVersion::try_from(text),
                Ok(variant)
            );
        }
        if let Ok(variant) = NpmPackageHostSettingsField::try_from_name(text) {
            assert_eq!(variant.name(), text);
            assert_eq!(NpmPackageHostSettingsField::try_from(text), Ok(variant));
        }

        let port = u16::from_le_bytes([
            data.first().copied().unwrap_or(0),
            data.get(1).copied().unwrap_or(0),
        ]);
        let ceiling = u32::from_le_bytes([
            data.get(2).copied().unwrap_or(0),
            data.get(3).copied().unwrap_or(0),
            data.get(4).copied().unwrap_or(0),
            data.get(5).copied().unwrap_or(0),
        ]);
        let deadline = u32::from_le_bytes([
            data.get(6).copied().unwrap_or(0),
            data.get(7).copied().unwrap_or(0),
            data.get(8).copied().unwrap_or(0),
            data.get(9).copied().unwrap_or(0),
        ]);
        let concurrency = u16::from_le_bytes([
            data.get(10).copied().unwrap_or(0),
            data.get(11).copied().unwrap_or(0),
        ]);
        let policy = if data.get(12).copied().unwrap_or(0) & 1 == 0 {
            AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity
        } else {
            AliasEvidencePolicy::SignedStatementOnly
        };
        let _ = NpmPackageHostSettings::try_new(NpmPackageHostSettingsConstructorParams {
            schema_version: NpmPackageHostSettingsSchemaVersion::V1,
            loopback_bind_port: port,
            pre_parse_request_ceiling_bytes: ceiling,
            canonical_registry_host: text.to_owned(),
            alias_evidence_policy: policy,
            call_deadline_millis: deadline,
            max_concurrent_loopback_requests: concurrency,
        });
    }
}

fn exercise_settings_admission(data: &[u8], seed: &[u8; 32]) {
    let deps = AdmitNpmPackageHostSettingsDeps {};
    let params = AdmitNpmPackageHostSettingsParams {};

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = admit_npm_package_host_settings(&deps, params, value);
    }

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_malformed_npm_package_host_settings_json().new_tree(&mut runner) {
        assert!(admit_npm_package_host_settings(&deps, params, tree.current()).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_closed_identifiers(bounded);
    exercise_settings_admission(bounded, &seed);
});
