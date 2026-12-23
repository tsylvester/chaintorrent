//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_at_rest_cipher_aes_gcm::settings` public and `test-support` boundary intakes (`admit_aes_256_gcm_at_rest_settings` and closed identifier `try_from_name` / `try_from_version_number`), bounded to `MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES` (`4_096`) and seeded from `arb_malformed_aes_256_gcm_settings_document` (`CR-07`, `IW-05`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length matching `MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES` and bounded run/duration budget; reduced failing inputs are persisted into `AES_256_GCM_SETTINGS_REGRESSION_CASES`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_at_rest_cipher_aes_gcm::settings::{
    AES_256_GCM_SETTINGS_REGRESSION_CASES, AdmitAes256GcmAtRestSettingsDepsOverrides,
    AdmitAes256GcmAtRestSettingsParamsOverrides, AdmitAes256GcmAtRestSettingsPayloadOverrides,
    Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsJsonType,
    Aes256GcmAtRestSettingsSchemaVersion, MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
    MAX_AES_256_GCM_MANAGED_KEY_SLOTS, MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES,
    MIN_AES_256_GCM_CALL_DEADLINE_MILLIS, MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
    admit_aes_256_gcm_at_rest_settings, arb_malformed_aes_256_gcm_settings_document,
    build_admit_aes_256_gcm_at_rest_settings_deps, build_admit_aes_256_gcm_at_rest_settings_params,
    build_valid_aes_256_gcm_settings_json,
};
use at_rest_cipher_port::declaration::{
    AtRestCipherDeclarationError, AtRestCipherIdentifier, MAX_AT_REST_PLAINTEXT_BYTES,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
            AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
        );
        let params = build_admit_aes_256_gcm_at_rest_settings_params(
            AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
        );
        let baseline = build_valid_aes_256_gcm_settings_json(
            AdmitAes256GcmAtRestSettingsPayloadOverrides::default(),
        );
        assert!(admit_aes_256_gcm_at_rest_settings(&deps, params, baseline).is_ok());

        for case in AES_256_GCM_SETTINGS_REGRESSION_CASES {
            assert!(case.raw_json.len() <= MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES);
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(case.raw_json) {
                let outcome = admit_aes_256_gcm_at_rest_settings(&deps, params, parsed);
                assert!(outcome.is_err());
            }
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6C_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn exercise_seeded_malformed_document(seed: &[u8; 32]) {
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let strategy = arb_malformed_aes_256_gcm_settings_document();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        let outcome = admit_aes_256_gcm_at_rest_settings(&deps, params, malformed);
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            let _formatted = refusal.to_string();
        }
    }
}

fn exercise_closed_identifiers(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        assert_eq!(
            Aes256GcmAtRestSettingsSchemaVersion::try_from_name(text),
            Aes256GcmAtRestSettingsSchemaVersion::try_from(text),
        );
        assert_eq!(
            Aes256GcmAtRestSettingsField::try_from_name(text),
            Aes256GcmAtRestSettingsField::try_from(text),
        );
        assert_eq!(
            Aes256GcmAtRestSettingsJsonType::try_from_name(text),
            Aes256GcmAtRestSettingsJsonType::try_from(text),
        );
    }
    if let Some((&[b0, b1, b2, b3], _)) = data.split_first_chunk::<4>() {
        let version_number = u32::from_le_bytes([b0, b1, b2, b3]);
        let direct = Aes256GcmAtRestSettingsSchemaVersion::try_from_version_number(version_number);
        let via_trait = Aes256GcmAtRestSettingsSchemaVersion::try_from(version_number);
        assert_eq!(direct, via_trait);
        if version_number == 1_u32 {
            assert_eq!(direct, Ok(Aes256GcmAtRestSettingsSchemaVersion::V1));
        } else {
            assert_eq!(
                direct,
                Err(
                    Aes256GcmAtRestSettingsError::UnsupportedSchemaVersionNumber { version_number }
                )
            );
        }
    }
}

fn exercise_raw_json_document(data: &[u8]) {
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    match admit_aes_256_gcm_at_rest_settings(&deps, params, parsed) {
        Ok(admitted) => {
            let settings = admitted.settings;
            assert_eq!(
                settings.member_identifier(),
                AtRestCipherIdentifier::Aes256Gcm
            );
            assert!(!settings.allowed_purposes().is_empty());
            assert!(!settings.allowed_operations().is_empty());
            assert!(!settings.admitted_context_forms().is_empty());
            assert!(
                (MIN_AES_256_GCM_CALL_DEADLINE_MILLIS..=MAX_AES_256_GCM_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline_millis())
            );
            assert!(settings.max_plaintext_bytes() <= MAX_AT_REST_PLAINTEXT_BYTES);
            if settings.has_holder_managed_slot_purpose() {
                assert!(
                    (MIN_AES_256_GCM_MANAGED_KEY_SLOTS..=MAX_AES_256_GCM_MANAGED_KEY_SLOTS)
                        .contains(&settings.max_managed_key_slots())
                );
            } else {
                assert_eq!(settings.max_managed_key_slots(), 0);
            }
        }
        Err(refusal) => {
            let _formatted = refusal.to_string();
            if let Aes256GcmAtRestSettingsError::DeclarationIdentifierRefusal {
                ref source, ..
            } = refusal
            {
                let recovered = refusal
                    .source()
                    .and_then(|err| err.downcast_ref::<AtRestCipherDeclarationError>());
                assert_eq!(recovered, Some(source));
            } else {
                assert!(refusal.source().is_none());
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data
        .get(..MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES)
        .unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_document(&seed);
    exercise_closed_identifiers(bounded);
    exercise_raw_json_document(bounded);
});
