//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_lifecycle_launchd::settings` across `admit_launchd_settings_bytes`, `admit_launchd_settings_value`, and closed-set `try_from_name` / `try_from_wire_code` admission (`XA-01`).
//!
//! Configuration: `-max_len=32768 -runs=100000 -max_total_time=60` (maximum input length strictly exceeds `MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES = 16_384` so oversized-document refusals are exercised; seeded from `arb_malformed_launchd_settings_json_bytes`, `arb_malformed_launchd_settings_json_value`, and `LAUNCHD_SETTINGS_REGRESSION_CASES`).

#![no_main]

use std::sync::Once;

use adapter_lifecycle_launchd::settings::{
    AdmitLaunchdSettingsBytesDepsOverrides, AdmitLaunchdSettingsBytesParamsOverrides,
    AdmitLaunchdSettingsValueDepsOverrides, AdmitLaunchdSettingsValueParamsOverrides,
    LAUNCHD_HOST_PLATFORM, LAUNCHD_MEMBER_IDENTIFIER, LAUNCHD_SETTINGS_REGRESSION_CASES,
    LaunchdDomainTarget, LaunchdRetryBackoffMode, LaunchdSettingField, LaunchdSettingsDomain,
    LaunchdSettingsSchemaVersion, admit_launchd_settings_bytes, admit_launchd_settings_value,
    arb_malformed_launchd_settings_json_bytes, arb_malformed_launchd_settings_json_value,
    build_admit_launchd_settings_bytes_deps, build_admit_launchd_settings_bytes_params,
    build_admit_launchd_settings_value_deps, build_admit_launchd_settings_value_params,
};
use libfuzzer_sys::fuzz_target;
use proptest::test_runner::{Config, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 32_768;
const SEED_PROPTEST_CASES: u32 = 32;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let b_deps = build_admit_launchd_settings_bytes_deps(
            AdmitLaunchdSettingsBytesDepsOverrides::default(),
        );
        let b_params = build_admit_launchd_settings_bytes_params(
            AdmitLaunchdSettingsBytesParamsOverrides::default(),
        );
        let v_deps = build_admit_launchd_settings_value_deps(
            AdmitLaunchdSettingsValueDepsOverrides::default(),
        );
        let v_params = build_admit_launchd_settings_value_params(
            AdmitLaunchdSettingsValueParamsOverrides::default(),
        );

        for case in LAUNCHD_SETTINGS_REGRESSION_CASES {
            let res = admit_launchd_settings_bytes(&b_deps, b_params, case.raw_bytes);
            assert!(res.is_err());
            if let Err(err) = res {
                assert!(!err.to_string().is_empty());
            }
        }

        let mut runner = TestRunner::new(Config {
            cases: SEED_PROPTEST_CASES,
            ..Config::default()
        });
        let bytes_replay = runner.run(&arb_malformed_launchd_settings_json_bytes(), |bytes| {
            let res = admit_launchd_settings_bytes(&b_deps, b_params, &bytes);
            assert!(res.is_err());
            if let Err(err) = res {
                assert!(!err.to_string().is_empty());
            }
            Ok(())
        });
        assert!(bytes_replay.is_ok());

        let value_replay = runner.run(&arb_malformed_launchd_settings_json_value(), |val| {
            let res = admit_launchd_settings_value(&v_deps, v_params, val);
            assert!(res.is_err());
            if let Err(err) = res {
                assert!(!err.to_string().is_empty());
            }
            Ok(())
        });
        assert!(value_replay.is_ok());
    });
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();

    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);

    let b_deps =
        build_admit_launchd_settings_bytes_deps(AdmitLaunchdSettingsBytesDepsOverrides::default());
    let b_params = build_admit_launchd_settings_bytes_params(
        AdmitLaunchdSettingsBytesParamsOverrides::default(),
    );
    match admit_launchd_settings_bytes(&b_deps, b_params, bounded) {
        Ok(settings) => {
            assert_eq!(settings.member_identifier(), LAUNCHD_MEMBER_IDENTIFIER);
            assert_eq!(settings.host_platform(), LAUNCHD_HOST_PLATFORM);
        }
        Err(err) => {
            assert!(!err.to_string().is_empty());
        }
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bounded) {
        let v_deps = build_admit_launchd_settings_value_deps(
            AdmitLaunchdSettingsValueDepsOverrides::default(),
        );
        let v_params = build_admit_launchd_settings_value_params(
            AdmitLaunchdSettingsValueParamsOverrides::default(),
        );
        match admit_launchd_settings_value(&v_deps, v_params, value) {
            Ok(settings) => {
                assert_eq!(settings.member_identifier(), LAUNCHD_MEMBER_IDENTIFIER);
                assert_eq!(settings.host_platform(), LAUNCHD_HOST_PLATFORM);
            }
            Err(err) => {
                assert!(!err.to_string().is_empty());
            }
        }
    }

    if let Some(&first_byte) = bounded.first() {
        let _ = LaunchdSettingsDomain::try_from_wire_code(first_byte);
        let _ = LaunchdSettingsSchemaVersion::try_from_wire_code(first_byte);
        let _ = LaunchdDomainTarget::try_from_wire_code(first_byte);
        let _ = LaunchdRetryBackoffMode::try_from_wire_code(first_byte);
        let _ = LaunchdSettingField::try_from_wire_code(first_byte);
    }

    if let Ok(text) = std::str::from_utf8(bounded) {
        let _ = LaunchdSettingsDomain::try_from_name(text);
        let _ = LaunchdSettingsSchemaVersion::try_from_name(text);
        let _ = LaunchdDomainTarget::try_from_name(text);
        let _ = LaunchdRetryBackoffMode::try_from_name(text);
        let _ = LaunchdSettingField::try_from_name(text);
    }
});
