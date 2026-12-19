//! Coverage-guided fuzz target exercising `concrete_kem_c12_mp_cat5::settings` over raw untrusted JSON bytes and seeded `malformed_c12_mp_cat5_settings_document_strategy` samples.

#![no_main]
#![forbid(unsafe_code)]

use concrete_kem_c12_mp_cat5::settings::{
    AdmitC12MpCat5SettingsDepsOverrides, AdmitC12MpCat5SettingsParamsOverrides,
    C12_MP_CAT5_DECLARED_SETTING_COUNT, C12_MP_CAT5_MEMBER_IDENTIFIER, C12MpCat5Settings,
    C12MpCat5SettingsConfigurationError, C12MpCat5SettingsConstructorParamsOverrides,
    C12MpCat5SettingsDomain, C12MpCat5SettingsJsonValueKind, MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS,
    admit_c12_mp_cat5_settings, build_admit_c12_mp_cat5_settings_deps,
    build_admit_c12_mp_cat5_settings_params, build_c12_mp_cat5_settings_constructor_params,
    malformed_c12_mp_cat5_settings_document_strategy,
};
use kem_port::declaration::KemIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_chacha_seed(data: &[u8]) -> [u8; 32] {
    let mut seed = [0_u8; 32];
    for (index, byte) in data.iter().copied().enumerate() {
        let slot = index & 31;
        seed[slot] ^= byte.wrapping_add(u8::try_from(slot).unwrap_or(0_u8));
    }
    seed
}

fn verify_admission_invariants(expected_member: KemIdentifier, document: serde_json::Value) {
    let is_empty_object = match &document {
        serde_json::Value::Object(entries) => entries.is_empty(),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Array(_) => false,
    };
    let deps =
        build_admit_c12_mp_cat5_settings_deps(AdmitC12MpCat5SettingsDepsOverrides::default());
    let params = build_admit_c12_mp_cat5_settings_params(AdmitC12MpCat5SettingsParamsOverrides {
        expected_member: Some(expected_member),
    });
    let constructor_params = build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides {
            expected_member: Some(expected_member),
            raw_document: Some(document.clone()),
        },
    );

    let try_new_outcome = C12MpCat5Settings::try_new(constructor_params);
    let admit_outcome = admit_c12_mp_cat5_settings(&deps, params, document);

    match (try_new_outcome, admit_outcome) {
        (Ok(constructed), Ok(admitted)) => {
            assert_eq!(expected_member, C12_MP_CAT5_MEMBER_IDENTIFIER);
            assert!(is_empty_object);
            assert_eq!(constructed, admitted.settings);
            assert_eq!(
                constructed.member_identifier(),
                C12_MP_CAT5_MEMBER_IDENTIFIER
            );
            assert_eq!(
                constructed.declared_setting_count(),
                C12_MP_CAT5_DECLARED_SETTING_COUNT
            );
            assert_eq!(
                constructed.to_canonical_json_object(),
                serde_json::Value::Object(serde_json::Map::new())
            );
        }
        (Err(constructed_err), Err(admitted_err)) => {
            assert!(expected_member != C12_MP_CAT5_MEMBER_IDENTIFIER || !is_empty_object);
            assert_eq!(constructed_err, admitted_err);
            let formatted = constructed_err.to_string();
            assert!(!formatted.is_empty());
            if let C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys {
                unexpected_key_count,
                reported_keys,
                ..
            } = constructed_err
            {
                assert!(unexpected_key_count >= 1);
                assert!(reported_keys.len() <= MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS);
                assert!(reported_keys.len() <= unexpected_key_count);
            }
        }
        (left, right) => {
            panic!("try_new ({left:?}) and admit_c12_mp_cat5_settings ({right:?}) diverged");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Some(&first_byte) = data.first() {
        let _ = C12MpCat5SettingsDomain::try_from_wire_code(first_byte);
        let _ = C12MpCat5SettingsJsonValueKind::try_from_wire_code(first_byte);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = C12MpCat5SettingsDomain::try_from_name(text);
        let _ = C12MpCat5SettingsJsonValueKind::try_from_name(text);
    }

    let candidate_member = data
        .first()
        .and_then(|&code| KemIdentifier::try_from_wire_code(code).ok())
        .unwrap_or(C12_MP_CAT5_MEMBER_IDENTIFIER);

    if let Ok(parsed_value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = C12MpCat5SettingsJsonValueKind::from_json_value(&parsed_value);
        verify_admission_invariants(C12_MP_CAT5_MEMBER_IDENTIFIER, parsed_value.clone());
        verify_admission_invariants(candidate_member, parsed_value);
    }

    let seed = derive_chacha_seed(data);
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let strategy = malformed_c12_mp_cat5_settings_document_strategy();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed_document = tree.current();
        verify_admission_invariants(C12_MP_CAT5_MEMBER_IDENTIFIER, malformed_document);
    }
});
