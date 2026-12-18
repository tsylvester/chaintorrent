//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_hashing_ct_merkle::settings` exercising
//! `admit_ct_merkle_settings`, `CtMerkleSettings::try_new`, and `CtMerkleNonObjectJsonKind::try_from_name` through the
//! public and `test-support` surface alone, seeded from `arb_malformed_ct_merkle_settings_json` (`CR-02`).

#![no_main]

use std::collections::BTreeSet;

use concrete_hashing_ct_merkle::settings::{
    AdmitCtMerkleSettingsDepsOverrides, AdmitCtMerkleSettingsParamsOverrides,
    CT_MERKLE_MEMBER_IDENTIFIER, CtMerkleNonObjectJsonKind, CtMerkleSettings,
    CtMerkleSettingsConfigurationRefusal, CtMerkleSettingsConstructorParamsOverrides,
    MAX_REPORTED_UNEXPECTED_SETTING_KEYS, admit_ct_merkle_settings,
    arb_malformed_ct_merkle_settings_json, build_admit_ct_merkle_settings_deps,
    build_admit_ct_merkle_settings_params, build_ct_merkle_settings_constructor_params,
};
use hashing_port::declaration::HashingIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xC7_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn exercise_json_kind_boundary(raw: &[u8]) {
    for kind in CtMerkleNonObjectJsonKind::ALL {
        assert_eq!(
            CtMerkleNonObjectJsonKind::try_from_name(kind.name()),
            Ok(kind)
        );
        assert_eq!(CtMerkleNonObjectJsonKind::try_from(kind.name()), Ok(kind));
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let via_method = CtMerkleNonObjectJsonKind::try_from_name(text);
        let via_trait = CtMerkleNonObjectJsonKind::try_from(text);
        assert_eq!(via_method, via_trait);
        match via_method {
            Ok(admitted) => {
                assert_eq!(admitted.name(), text);
            }
            Err(err) => {
                assert_eq!(err.unrecognized_name(), text);
                assert!(err.to_string().contains(text));
            }
        }
    }
}

fn verify_settings_payload(payload: serde_json::Value) {
    let deps = build_admit_ct_merkle_settings_deps(AdmitCtMerkleSettingsDepsOverrides::default());
    let ct_params =
        build_admit_ct_merkle_settings_params(AdmitCtMerkleSettingsParamsOverrides::default());
    let mismatch_params =
        build_admit_ct_merkle_settings_params(AdmitCtMerkleSettingsParamsOverrides {
            member_identifier: Some(HashingIdentifier::Blake3Bao),
        });

    let mismatch_outcome = admit_ct_merkle_settings(&deps, mismatch_params, payload.clone());
    assert_eq!(
        mismatch_outcome,
        Err(
            CtMerkleSettingsConfigurationRefusal::MemberIdentifierMismatch {
                expected: CT_MERKLE_MEMBER_IDENTIFIER,
                actual: HashingIdentifier::Blake3Bao,
            }
        )
    );

    let try_new_outcome = CtMerkleSettings::try_new(build_ct_merkle_settings_constructor_params(
        CtMerkleSettingsConstructorParamsOverrides {
            raw_settings: Some(payload.clone()),
        },
    ));
    let admit_outcome = admit_ct_merkle_settings(&deps, ct_params, payload.clone());

    let is_empty_object = matches!(&payload, serde_json::Value::Object(map) if map.is_empty());
    assert_eq!(try_new_outcome.is_ok(), is_empty_object);
    assert_eq!(admit_outcome.is_ok(), is_empty_object);

    match (try_new_outcome, admit_outcome) {
        (Ok(settings), Ok(admitted)) => {
            assert_eq!(settings, admitted.settings);
            assert_eq!(settings.member_identifier(), HashingIdentifier::CtMerkle);
        }
        (Err(try_new_err), Err(admit_err)) => {
            assert_eq!(try_new_err, admit_err);
            assert_eq!(try_new_err.member_identifier(), HashingIdentifier::CtMerkle);
            let _rendered = try_new_err.to_string();
            if let (
                serde_json::Value::Object(map),
                CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                    total_unexpected_key_count,
                    unexpected_keys,
                },
            ) = (&payload, &try_new_err)
            {
                assert_eq!(*total_unexpected_key_count, map.len());
                let expected_retained = map.len().min(MAX_REPORTED_UNEXPECTED_SETTING_KEYS);
                assert_eq!(unexpected_keys.len(), expected_retained);
                let all_sorted: BTreeSet<String> = map.keys().cloned().collect();
                let expected_keys: BTreeSet<String> =
                    all_sorted.into_iter().take(expected_retained).collect();
                assert_eq!(unexpected_keys, &expected_keys);
            }
        }
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
            unreachable!("CtMerkleSettings::try_new and admit_ct_merkle_settings must agree");
        }
    }
}

fn exercise_seeded_malformed_proptest(seed: [u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let strategy = arb_malformed_ct_merkle_settings_json();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(!matches!(&malformed, serde_json::Value::Object(map) if map.is_empty()));
        verify_settings_payload(malformed);
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_seeded_malformed_proptest(seed);
    exercise_json_kind_boundary(data);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(data) {
        verify_settings_payload(parsed);
    }
});
