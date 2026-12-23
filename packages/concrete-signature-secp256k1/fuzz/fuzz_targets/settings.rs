//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_signature_secp256k1::settings` exercising `admit_secp256k1_settings` and `Secp256k1SettingsDocument::try_from` over untrusted JSON bytes through the public and `test-support` surface alone, seeded from `arb_malformed_secp256k1_settings` (`CR-03`, `X33`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length of `4_096` bytes and explicit run/duration ceiling; any reduced failing input is persisted as a `Secp256k1SettingsFuzzRegressionCase` fixture replayed by `src/settings/test.rs`).

#![no_main]

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::Once;

use concrete_signature_secp256k1::settings::{
    AdmitSecp256k1SettingsDepsOverrides, AdmitSecp256k1SettingsParamsOverrides,
    MAX_REPORTED_EXTRA_KEY_BYTES, MAX_REPORTED_EXTRA_KEYS, Secp256k1SettingsDocument,
    Secp256k1SettingsDocumentCorruptions, Secp256k1SettingsError,
    Secp256k1SettingsFuzzRegressionCaseOverrides, Secp256k1SettingsNonObjectKind,
    admit_secp256k1_settings, arb_malformed_secp256k1_settings,
    build_admit_secp256k1_settings_deps, build_admit_secp256k1_settings_params,
    build_secp256k1_settings_fuzz_regression_case, invalidate_secp256k1_settings_document,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use signature_port::declaration::{SignatureCollaboratorSet, SignatureIdentifier};

const MAX_SETTINGS_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x25_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn truncate_extra_key(key: &str) -> String {
    if key.len() <= MAX_REPORTED_EXTRA_KEY_BYTES {
        return key.to_owned();
    }
    let boundary = key.floor_char_boundary(MAX_REPORTED_EXTRA_KEY_BYTES);
    key.get(..boundary).unwrap_or("").to_owned()
}

fn verify_settings_value(value: serde_json::Value) {
    let deps = build_admit_secp256k1_settings_deps(AdmitSecp256k1SettingsDepsOverrides::default());
    let params =
        build_admit_secp256k1_settings_params(AdmitSecp256k1SettingsParamsOverrides::default());

    let expected_error = match &value {
        serde_json::Value::Null => Some(Secp256k1SettingsError::NonObjectDocument {
            member_identifier: SignatureIdentifier::Secp256k1,
            actual_kind: Secp256k1SettingsNonObjectKind::Null,
        }),
        serde_json::Value::Bool(_) => Some(Secp256k1SettingsError::NonObjectDocument {
            member_identifier: SignatureIdentifier::Secp256k1,
            actual_kind: Secp256k1SettingsNonObjectKind::Bool,
        }),
        serde_json::Value::Number(_) => Some(Secp256k1SettingsError::NonObjectDocument {
            member_identifier: SignatureIdentifier::Secp256k1,
            actual_kind: Secp256k1SettingsNonObjectKind::Number,
        }),
        serde_json::Value::String(_) => Some(Secp256k1SettingsError::NonObjectDocument {
            member_identifier: SignatureIdentifier::Secp256k1,
            actual_kind: Secp256k1SettingsNonObjectKind::String,
        }),
        serde_json::Value::Array(_) => Some(Secp256k1SettingsError::NonObjectDocument {
            member_identifier: SignatureIdentifier::Secp256k1,
            actual_kind: Secp256k1SettingsNonObjectKind::Array,
        }),
        serde_json::Value::Object(map) => match NonZeroUsize::new(map.len()) {
            None => None,
            Some(extra_key_count) => {
                let bounded_all: BTreeSet<String> =
                    map.keys().map(|key| truncate_extra_key(key)).collect();
                let reported_keys: BTreeSet<String> = bounded_all
                    .into_iter()
                    .take(MAX_REPORTED_EXTRA_KEYS)
                    .collect();
                Some(Secp256k1SettingsError::UnexpectedKeys {
                    member_identifier: SignatureIdentifier::Secp256k1,
                    extra_key_count,
                    reported_keys,
                })
            }
        },
    };

    let doc_outcome = Secp256k1SettingsDocument::try_from(value.clone());
    let admit_outcome = admit_secp256k1_settings(&deps, params, value);

    match (expected_error, doc_outcome, admit_outcome) {
        (None, Ok(_), Ok(admitted)) => {
            assert_eq!(
                admitted.settings.member_identifier(),
                SignatureIdentifier::Secp256k1,
            );
            assert_eq!(
                admitted.settings.collaborator_set(),
                SignatureCollaboratorSet::None,
            );
        }
        (Some(expected), Err(doc_err), Err(admit_err)) => {
            assert_eq!(doc_err, expected);
            assert_eq!(admit_err, expected);
            let _rendered = admit_err.to_string();
            if let Secp256k1SettingsError::UnexpectedKeys { reported_keys, .. } = &admit_err {
                assert!(reported_keys.len() <= MAX_REPORTED_EXTRA_KEYS);
                assert!(
                    reported_keys
                        .iter()
                        .all(|key| key.len() <= MAX_REPORTED_EXTRA_KEY_BYTES),
                );
            }
        }
        (None, Ok(_), Err(_))
        | (None, Err(_), Ok(_))
        | (None, Err(_), Err(_))
        | (Some(_), Ok(_), Ok(_))
        | (Some(_), Ok(_), Err(_))
        | (Some(_), Err(_), Ok(_)) => {
            unreachable!(
                "Secp256k1SettingsDocument::try_from and admit_secp256k1_settings must match zero-setting contract"
            );
        }
    }
}

fn verify_persisted_regressions_once() {
    REGRESSION_CHECK.call_once(|| {
        let baseline =
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions::default());
        verify_settings_value(baseline);

        let regression_case = build_secp256k1_settings_fuzz_regression_case(
            Secp256k1SettingsFuzzRegressionCaseOverrides::default(),
        );
        if let Ok(parsed) =
            serde_json::from_slice::<serde_json::Value>(&regression_case.raw_json_bytes)
        {
            verify_settings_value(parsed);
        }
    });
}

fn exercise_seeded_malformed_settings(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let strategy = arb_malformed_secp256k1_settings();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(!matches!(&malformed, serde_json::Value::Object(map) if map.is_empty()));
        verify_settings_value(malformed);
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let bounded = data.get(..MAX_SETTINGS_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_settings(&seed);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bounded) {
        verify_settings_value(parsed);
    }
});
