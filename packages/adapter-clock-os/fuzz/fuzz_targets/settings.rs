//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_clock_os::settings` public and `test-support` boundary intakes (`admit_os_clock_settings`, `OsClockSettingsPayload::try_from`, and `OsClockSettingKey::from_name`), seeded from `generate_malformed_os_clock_settings_documents` and `generate_valid_os_clock_settings_documents`.
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length and run/duration budget; reduced failing cases are persisted as unit-test regression fixtures in `src/settings/mock_generators.rs`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_clock_os::settings::{
    AdmitOsClockSettingsDepsOverrides, AdmitOsClockSettingsParamsOverrides,
    DEFAULT_CALL_DEADLINE_MILLIS, MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS,
    OsClockConfigurationRefusal, OsClockSettingKey, OsClockSettingsPayload,
    admit_os_clock_settings, build_admit_os_clock_settings_deps,
    build_admit_os_clock_settings_params, generate_malformed_os_clock_settings_documents,
    generate_valid_os_clock_settings_documents,
};
use clock_port::declaration::{ClockAuthorityScope, ClockDeclarationError};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;
const SEED_VALID_CORPUS: u64 = 0xC10C_F022_0001;
const SEED_MALFORMED_CORPUS: u64 = 0xC10C_F022_0002;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn replay_seeded_corpora_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
        for valid in generate_valid_os_clock_settings_documents(SEED_VALID_CORPUS) {
            let narrowed = OsClockSettingsPayload::try_from(valid.payload.clone())
                .expect("seeded valid settings document narrows cleanly");
            let admitted = admit_os_clock_settings(&deps, valid.params, valid.payload)
                .expect("seeded valid settings document admits cleanly");
            assert_eq!(admitted.authority_scope(), narrowed.authority_scope);
            assert_eq!(
                admitted.call_deadline_millis(),
                narrowed
                    .call_deadline_millis
                    .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS)
            );
        }
        for malformed in generate_malformed_os_clock_settings_documents(SEED_MALFORMED_CORPUS) {
            let refused = admit_os_clock_settings(&deps, malformed.params, malformed.payload);
            assert!(refused.is_err());
            if let Err(refusal) = refused {
                let _formatted = refusal.to_string();
            }
        }
    });
}

fn select_ceiling(selector: u8) -> ClockAuthorityScope {
    let idx = usize::from(selector)
        .checked_rem(ClockAuthorityScope::ALL.len())
        .unwrap_or(0);
    ClockAuthorityScope::ALL
        .get(idx)
        .copied()
        .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadAndWait)
}

fn exercise_setting_key_boundary(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        match OsClockSettingKey::from_name(text) {
            Ok(key) => {
                assert_eq!(key.name(), text);
            }
            Err(refusal) => {
                assert_eq!(refusal, OsClockConfigurationRefusal::UnknownSettingKey);
            }
        }
    }
}

fn exercise_json_settings_admission(ceiling: ClockAuthorityScope, raw_json: &[u8]) {
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(raw_json) else {
        return;
    };
    let deps = build_admit_os_clock_settings_deps(AdmitOsClockSettingsDepsOverrides::default());
    let params = build_admit_os_clock_settings_params(AdmitOsClockSettingsParamsOverrides {
        holder_scope_ceiling: Some(ceiling),
    });

    let payload_result = OsClockSettingsPayload::try_from(document.clone());
    let admit_result = admit_os_clock_settings(&deps, params, document);

    match (payload_result, admit_result) {
        (Err(payload_err), Err(admit_err)) => {
            assert_eq!(payload_err, admit_err);
            let _formatted = admit_err.to_string();
            if let OsClockConfigurationRefusal::ClockDeclaration(expected) = admit_err {
                let recovered = admit_err
                    .source()
                    .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
                    .copied();
                assert_eq!(recovered, Some(expected));
            }
        }
        (Ok(payload), Ok(settings)) => {
            assert!(ceiling.permits_scope(payload.authority_scope));
            assert_eq!(settings.authority_scope(), payload.authority_scope);
            let expected_deadline = payload
                .call_deadline_millis
                .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS);
            assert!(
                (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).contains(&expected_deadline)
            );
            assert_eq!(settings.call_deadline_millis(), expected_deadline);
        }
        (Ok(payload), Err(admit_err)) => {
            let _formatted = admit_err.to_string();
            if !ceiling.permits_scope(payload.authority_scope) {
                assert_eq!(
                    admit_err,
                    OsClockConfigurationRefusal::AuthorityScopeExceedsHolderCeiling {
                        holder_scope_ceiling: ceiling,
                        requested_scope: payload.authority_scope,
                    }
                );
            } else {
                let actual_millis = payload
                    .call_deadline_millis
                    .expect("omitted deadline uses valid default");
                assert_eq!(
                    admit_err,
                    OsClockConfigurationRefusal::CallDeadlineOutOfBounds {
                        actual_millis,
                        min_millis: MIN_CALL_DEADLINE_MILLIS,
                        max_millis: MAX_CALL_DEADLINE_MILLIS,
                    }
                );
            }
        }
        (Err(_), Ok(_)) => {
            unreachable!("admit_os_clock_settings must never admit a refused payload");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpora_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_setting_key_boundary(bounded);
    let Some((&selector, json_bytes)) = bounded.split_first() else {
        return;
    };
    let ceiling = select_ceiling(selector);
    exercise_json_settings_admission(ceiling, json_bytes);
});
