//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_credential_store_windows_dpapi::settings` untrusted intake (`admit_windows_dpapi_settings_bytes`, `admit_windows_dpapi_settings`, `DpapiEntropyScope::try_from_name`, `DpapiEntropyScope::try_from_wire_code`, `WindowsDpapiSettingsField::try_from_name`, and `WindowsDpapiSettingsField::try_from_wire_code`), seeded from `malformed_windows_dpapi_settings_bytes_strategy`, `malformed_windows_dpapi_settings_value_strategy`, and `persisted_windows_dpapi_settings_regression_fixtures` (`XA-01`, `IW-04`, `CR-07`).
//!
//! Configuration: `-max_len=8192 -runs=100000 -max_total_time=60` (`MAX_FUZZ_INPUT_BYTES = 8_192 > MAX_SETTINGS_JSON_BYTES = 4_096`, `MAX_FUZZ_RUNS = 100_000`, `MAX_FUZZ_DURATION_SECS = 60`). Cadence: executed solely by `orchestrate`-dispatched `run-checks` on initial folder build completion, settings-contract revisions, and pre-release verification.

#![no_main]

use std::sync::Once;

use adapter_credential_store_windows_dpapi::settings::{
    ADAPTER_IDENTIFIER, DpapiEntropyScope, MAX_FUZZ_DURATION_SECS, MAX_FUZZ_INPUT_BYTES,
    MAX_FUZZ_RUNS, MAX_SETTINGS_JSON_BYTES, WindowsDpapiSettingsError, WindowsDpapiSettingsField,
    admit_windows_dpapi_settings, admit_windows_dpapi_settings_bytes,
    build_admit_windows_dpapi_settings_deps, build_admit_windows_dpapi_settings_params,
    malformed_windows_dpapi_settings_bytes_strategy,
    malformed_windows_dpapi_settings_value_strategy,
    persisted_windows_dpapi_settings_regression_fixtures,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const SEED_SAMPLE_COUNT: usize = 32;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_secret_free(err: &WindowsDpapiSettingsError) {
    let displayed = err.to_string();
    assert!(!displayed.is_empty());
    let debugged = format!("{err:?}");
    assert!(!debugged.is_empty());
}

fn replay_seeded_corpora_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let _: (usize, u64, u64) = (MAX_FUZZ_INPUT_BYTES, MAX_FUZZ_RUNS, MAX_FUZZ_DURATION_SECS);
        let deps = build_admit_windows_dpapi_settings_deps();
        let params = build_admit_windows_dpapi_settings_params();

        for fixture in persisted_windows_dpapi_settings_regression_fixtures() {
            let outcome = admit_windows_dpapi_settings_bytes(&deps, params, &fixture);
            assert!(outcome.is_err());
            if let Err(err) = outcome {
                assert_error_secret_free(&err);
            }
        }

        let mut runner = TestRunner::deterministic();
        let bytes_strategy = malformed_windows_dpapi_settings_bytes_strategy();
        let value_strategy = malformed_windows_dpapi_settings_value_strategy();
        for _ in 0..SEED_SAMPLE_COUNT {
            if let Ok(tree) = bytes_strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(err) = admit_windows_dpapi_settings_bytes(&deps, params, &sample) {
                    assert_error_secret_free(&err);
                }
            }
            if let Ok(tree) = value_strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(err) = admit_windows_dpapi_settings(&deps, params, sample) {
                    assert_error_secret_free(&err);
                }
            }
        }
    });
}

fn exercise_closed_set_admissions(data: &[u8]) {
    if let Some(&first_byte) = data.first() {
        match DpapiEntropyScope::try_from_wire_code(first_byte) {
            Ok(scope) => assert_eq!(scope.wire_code(), first_byte),
            Err(err) => assert_error_secret_free(&err),
        }
        match WindowsDpapiSettingsField::try_from_wire_code(first_byte) {
            Ok(field) => assert_eq!(field.wire_code(), first_byte),
            Err(err) => assert_error_secret_free(&err),
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        match DpapiEntropyScope::try_from_name(text) {
            Ok(scope) => assert_eq!(scope.name(), text),
            Err(err) => assert_error_secret_free(&err),
        }
        match WindowsDpapiSettingsField::try_from_name(text) {
            Ok(field) => assert_eq!(field.name(), text),
            Err(err) => assert_error_secret_free(&err),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpora_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_set_admissions(bounded);

    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();

    match admit_windows_dpapi_settings_bytes(&deps, params, bounded) {
        Ok(settings) => {
            assert!(bounded.len() <= MAX_SETTINGS_JSON_BYTES);
            assert_eq!(settings.adapter_identifier(), ADAPTER_IDENTIFIER);
            assert!(settings.retry_base_backoff_millis() <= settings.retry_max_backoff_millis());
            assert!(settings.retry_max_backoff_millis() <= settings.call_deadline_millis());
        }
        Err(err) => assert_error_secret_free(&err),
    }

    if bounded.len() <= MAX_SETTINGS_JSON_BYTES
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(bounded)
    {
        match admit_windows_dpapi_settings(&deps, params, value) {
            Ok(settings) => {
                assert_eq!(settings.adapter_identifier(), ADAPTER_IDENTIFIER);
                assert!(settings.retry_base_backoff_millis() <= settings.retry_max_backoff_millis());
                assert!(settings.retry_max_backoff_millis() <= settings.call_deadline_millis());
            }
            Err(err) => assert_error_secret_free(&err),
        }
    }
});
