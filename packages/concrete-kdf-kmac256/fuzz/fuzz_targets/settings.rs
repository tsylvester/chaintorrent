//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_kdf_kmac256::settings` untrusted JSON and identifier boundary intakes (`CR-05`).

#![no_main]

use std::sync::Once;

use concrete_kdf_kmac256::settings::{
    AdmitKmac256SettingsDepsOverrides, AdmitKmac256SettingsParamsOverrides,
    AdmitKmac256SettingsPayload, AdmitKmac256SettingsPayloadConstructorParams, Kmac256Settings,
    Kmac256SettingsConfigurationRefusal, Kmac256SettingsConstructorParams,
    Kmac256SettingsJsonKind, admit_kmac256_settings, arb_malformed_json_kind_name,
    arb_malformed_json_kind_wire_code, arb_malformed_kmac256_settings_json,
    build_admit_kmac256_settings_deps, build_admit_kmac256_settings_params,
    malformed_json_kind_name_regression_fixtures,
    malformed_json_kind_wire_code_regression_fixtures,
    malformed_kmac256_settings_json_regression_fixtures,
};
use kdf_port::declaration::KdfIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_regression_fixtures_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
        let params =
            build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides::default());
        for raw_doc in malformed_kmac256_settings_json_regression_fixtures() {
            assert!(
                AdmitKmac256SettingsPayload::try_new(
                    AdmitKmac256SettingsPayloadConstructorParams {
                        document: raw_doc.clone(),
                    }
                )
                .is_err()
            );
            assert!(
                Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
                    document: raw_doc.clone(),
                })
                .is_err()
            );
            assert!(admit_kmac256_settings(&deps, params, raw_doc.clone()).is_err());
        }
        for &bad_name in malformed_json_kind_name_regression_fixtures() {
            assert!(Kmac256SettingsJsonKind::try_from_name(bad_name).is_err());
        }
        for &bad_code in malformed_json_kind_wire_code_regression_fixtures() {
            assert!(Kmac256SettingsJsonKind::try_from_wire_code(bad_code).is_err());
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x9B_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_member(selector: u8) -> KdfIdentifier {
    let idx = usize::from(selector)
        .checked_rem(KdfIdentifier::ALL.len())
        .unwrap_or(0);
    KdfIdentifier::ALL
        .get(idx)
        .copied()
        .unwrap_or(KdfIdentifier::Kmac256)
}

fn exercise_raw_bytes_and_json_intakes(data: &[u8]) {
    for &byte in data.iter().take(16) {
        if let Ok(kind) = Kmac256SettingsJsonKind::try_from_wire_code(byte) {
            assert_eq!(kind.wire_code(), byte);
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(kind) = Kmac256SettingsJsonKind::try_from_name(text) {
            assert_eq!(kind.name(), text);
        }
    }

    if let Ok(parsed_json) = serde_json::from_slice::<serde_json::Value>(data) {
        let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
        let member = select_member(data.first().copied().unwrap_or(0));
        let params = build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides {
            member: Some(member),
        });
        let is_empty_object = matches!(
            &parsed_json,
            serde_json::Value::Object(map) if map.is_empty()
        );
        let outcome = admit_kmac256_settings(&deps, params, parsed_json);
        match (is_empty_object, member) {
            (true, KdfIdentifier::Kmac256) => {
                let admitted = outcome.expect("empty JSON object for Kmac256 must be admitted");
                assert_eq!(admitted.settings.member(), KdfIdentifier::Kmac256);
                assert_eq!(admitted.settings.declared_setting_count(), 0_usize);
            }
            (true, KdfIdentifier::Blake3Keyed) => {
                assert_eq!(
                    outcome,
                    Err(Kmac256SettingsConfigurationRefusal::MemberMismatch {
                        expected_member: KdfIdentifier::Kmac256,
                        actual_member: KdfIdentifier::Blake3Keyed,
                    })
                );
            }
            (false, KdfIdentifier::Kmac256 | KdfIdentifier::Blake3Keyed) => {
                assert!(outcome.is_err());
            }
        }
    }
}

fn exercise_seeded_malformed_intakes(data: &[u8], seed: &[u8; 32]) {
    let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let member = select_member(data.first().copied().unwrap_or(0));
    let params = build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides {
        member: Some(member),
    });
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    if let Ok(tree) = arb_malformed_kmac256_settings_json().new_tree(&mut runner) {
        let doc = tree.current();
        assert!(
            AdmitKmac256SettingsPayload::try_new(AdmitKmac256SettingsPayloadConstructorParams {
                document: doc.clone(),
            })
            .is_err()
        );
        assert!(
            Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
                document: doc.clone(),
            })
            .is_err()
        );
        assert!(admit_kmac256_settings(&deps, params, doc).is_err());
    }
    if let Ok(tree) = arb_malformed_json_kind_name().new_tree(&mut runner) {
        assert!(Kmac256SettingsJsonKind::try_from_name(&tree.current()).is_err());
    }
    if let Ok(tree) = arb_malformed_json_kind_wire_code().new_tree(&mut runner) {
        assert!(Kmac256SettingsJsonKind::try_from_wire_code(tree.current()).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    verify_regression_fixtures_once();
    let seed = derive_seed_32(data);
    exercise_raw_bytes_and_json_intakes(data);
    exercise_seeded_malformed_intakes(data, &seed);
});
