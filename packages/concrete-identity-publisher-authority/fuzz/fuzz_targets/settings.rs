//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_identity_publisher_authority::settings` exercising `PublisherAuthorityIdentitySettings::try_from_json_bytes`, `admit_publisher_authority_identity_settings`, and `persisted_publisher_authority_identity_settings_regression_cases` over untrusted JSON bytes and `serde_json::Value` documents through the public and `test-support` surface alone, seeded from `arb_malformed_settings_json_bytes` and `arb_malformed_settings_json_value` (`XA-01`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length of `4_096` bytes matching `MAX_SETTINGS_DOCUMENT_BYTES` and explicit run/time ceiling; any reduced failing input is persisted as a `PublisherAuthorityIdentitySettingsRegressionCase` fixture replayed by `src/settings/test.rs`).

#![no_main]

use std::collections::BTreeSet;
use std::sync::Once;

use concrete_identity_publisher_authority::settings::{
    MAX_SETTINGS_DOCUMENT_BYTES, PublisherAuthorityIdentitySettings,
    PublisherAuthorityIdentitySettingsDepsOverrides, PublisherAuthorityIdentitySettingsError,
    PublisherAuthorityIdentitySettingsParamsOverrides, SettingsJsonValueKind,
    admit_publisher_authority_identity_settings, arb_malformed_settings_json_bytes,
    arb_malformed_settings_json_value, build_publisher_authority_identity_settings_deps,
    build_publisher_authority_identity_settings_params,
    persisted_publisher_authority_identity_settings_regression_cases,
};
use identity_port::declaration::IdentityIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_SETTINGS_FUZZ_INPUT_BYTES: usize = MAX_SETTINGS_DOCUMENT_BYTES;

static REGRESSION_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x50_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn verify_settings_value(member_identifier: IdentityIdentifier, value: serde_json::Value) {
    let deps = build_publisher_authority_identity_settings_deps(
        PublisherAuthorityIdentitySettingsDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_settings_params(
        PublisherAuthorityIdentitySettingsParamsOverrides {
            member_identifier: Some(member_identifier),
        },
    );

    let outcome = admit_publisher_authority_identity_settings(&deps, params, value.clone());

    match member_identifier {
        IdentityIdentifier::Escrow => {
            let expected = PublisherAuthorityIdentitySettingsError::UnexpectedMemberIdentifier {
                expected: IdentityIdentifier::PublisherAuthority,
                actual: IdentityIdentifier::Escrow,
            };
            assert_eq!(outcome, Err(expected.clone()));
            let _rendered = expected.to_string();
        }
        IdentityIdentifier::PublisherAuthority => {
            let serialized_exceeds_max = serde_json::to_vec(&value)
                .map(|bytes| bytes.len() > MAX_SETTINGS_DOCUMENT_BYTES)
                .unwrap_or(false);

            if serialized_exceeds_max {
                match outcome {
                    Err(
                        ref err @ PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
                            actual_bytes,
                            max_bytes,
                        },
                    ) => {
                        assert!(actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES);
                        assert_eq!(max_bytes, MAX_SETTINGS_DOCUMENT_BYTES);
                        let _rendered = err.to_string();
                    }
                    _ => unreachable!(
                        "oversized serde_json::Value must fail with SettingsDocumentExceedsMaxBytes"
                    ),
                }
                return;
            }

            match &value {
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_)
                | serde_json::Value::String(_)
                | serde_json::Value::Array(_) => {
                    let expected =
                        PublisherAuthorityIdentitySettingsError::NonObjectSettingsDocument {
                            actual_kind: SettingsJsonValueKind::from_json_value(&value),
                        };
                    assert_eq!(outcome, Err(expected.clone()));
                    let _rendered = expected.to_string();
                }
                serde_json::Value::Object(map) => {
                    if map.is_empty() {
                        match outcome {
                            Ok(admitted) => {
                                assert_eq!(
                                    admitted.member_identifier(),
                                    IdentityIdentifier::PublisherAuthority
                                );
                                assert_eq!(admitted.protocol_principal_forms().len(), 2);
                            }
                            Err(_) => unreachable!(
                                "empty JSON object for PublisherAuthority must be admitted"
                            ),
                        }
                    } else {
                        let unexpected_keys: BTreeSet<String> = map.keys().cloned().collect();
                        let expected =
                            PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys {
                                unexpected_keys,
                            };
                        assert_eq!(outcome, Err(expected.clone()));
                        let _rendered = expected.to_string();
                    }
                }
            }
        }
    }
}

fn verify_raw_json_bytes(raw_bytes: &[u8]) {
    let outcome = PublisherAuthorityIdentitySettings::try_from_json_bytes(raw_bytes);

    if raw_bytes.len() > MAX_SETTINGS_DOCUMENT_BYTES {
        let expected = PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
            actual_bytes: raw_bytes.len(),
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        };
        assert_eq!(outcome, Err(expected.clone()));
        let _rendered = expected.to_string();
        return;
    }

    match serde_json::from_slice::<serde_json::Value>(raw_bytes) {
        Err(_) => {
            assert_eq!(
                outcome,
                Err(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson)
            );
            let _rendered =
                PublisherAuthorityIdentitySettingsError::InvalidSettingsJson.to_string();
        }
        Ok(parsed) => {
            let deps = build_publisher_authority_identity_settings_deps(
                PublisherAuthorityIdentitySettingsDepsOverrides::default(),
            );
            let params = build_publisher_authority_identity_settings_params(
                PublisherAuthorityIdentitySettingsParamsOverrides::default(),
            );
            let delegated = admit_publisher_authority_identity_settings(&deps, params, parsed);
            assert_eq!(outcome, delegated);
        }
    }
}

fn verify_persisted_regressions_once() {
    REGRESSION_CHECK.call_once(|| {
        let cases = persisted_publisher_authority_identity_settings_regression_cases();
        assert!(!cases.is_empty());
        for case in cases {
            let outcome =
                PublisherAuthorityIdentitySettings::try_from_json_bytes(&case.raw_json_bytes);
            assert_eq!(outcome, Err(case.expected_error));
        }
    });
}

fn exercise_seeded_malformed_settings(seed: &[u8; 32]) {
    let mut bytes_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let bytes_strategy = arb_malformed_settings_json_bytes();
    if let Ok(tree) = bytes_strategy.new_tree(&mut bytes_runner) {
        let malformed_bytes = tree.current();
        assert!(PublisherAuthorityIdentitySettings::try_from_json_bytes(&malformed_bytes).is_err());
        verify_raw_json_bytes(&malformed_bytes);
    }

    let mut value_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let value_strategy = arb_malformed_settings_json_value();
    if let Ok(tree) = value_strategy.new_tree(&mut value_runner) {
        let malformed_value = tree.current();
        assert!(!matches!(&malformed_value, serde_json::Value::Object(map) if map.is_empty()));
        verify_settings_value(IdentityIdentifier::PublisherAuthority, malformed_value);
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    verify_raw_json_bytes(data);
    let bounded = data.get(..MAX_SETTINGS_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_settings(&seed);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bounded) {
        verify_settings_value(IdentityIdentifier::PublisherAuthority, parsed.clone());
        verify_settings_value(IdentityIdentifier::Escrow, parsed);
    }
});
