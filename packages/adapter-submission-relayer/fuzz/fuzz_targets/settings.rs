//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_submission_relayer::settings` public and `test-support` untrusted JSON, URL, and closed-identifier admissions (`XA-01`, `LC-10`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
//!
//! Configuration: `-max_len=16384 -max_total_time=60 -runs=100000` (seeded from `arb_malformed_relayer_settings_json_bytes`, with reduced failing inputs persisted as `RelayerSettingsFuzzRegressionCase` fixtures replayed by unit tests).

#![no_main]

use std::sync::Once;

use adapter_submission_relayer::settings::{
    MAX_RELAYER_RESPONSE_BODY_BYTES, MAX_RELAYER_RETRY_ATTEMPTS, MAX_RELAYER_SETTINGS_JSON_BYTES,
    MIN_RELAYER_RESPONSE_BODY_BYTES, RelayerEndpointUrl,
    RelayerEndpointUrlConstructorParamsOverrides, RelayerSettingsAdmissionDepsOverrides,
    RelayerSettingsAdmissionParamsOverrides, RelayerSettingsAdmissionPayloadOverrides,
    RelayerSettingsDomain, RelayerSettingsField, RelayerSettingsJsonValueType,
    RelayerSettingsRawBytesPayloadOverrides, RelayerSettingsSchemaVersion,
    admit_relayer_submission_settings, admit_relayer_submission_settings_bytes,
    arb_malformed_relayer_settings_json_bytes, arb_relayer_submission_settings_json_bytes,
    build_relayer_endpoint_url_constructor_params, build_relayer_settings_admission_deps,
    build_relayer_settings_admission_params, build_relayer_settings_admission_payload,
    build_relayer_settings_raw_bytes_payload, relayer_settings_fuzz_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use submission_port::declaration::{SubmissionFundingMode, SubmissionPaymentClassForm};

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let deps = build_relayer_settings_admission_deps(RelayerSettingsAdmissionDepsOverrides {});
        let params = build_relayer_settings_admission_params(
            RelayerSettingsAdmissionParamsOverrides::default(),
        );
        for case in relayer_settings_fuzz_regression_cases() {
            assert!(
                admit_relayer_submission_settings_bytes(
                    &deps,
                    params,
                    build_relayer_settings_raw_bytes_payload(
                        &case.raw_input,
                        RelayerSettingsRawBytesPayloadOverrides::default(),
                    ),
                )
                .is_err()
            );
        }
    });
}

fn exercise_closed_identifiers_and_url(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            RelayerSettingsDomain::try_from_name(text),
            RelayerSettingsDomain::try_from(text),
        );
        assert_eq!(
            RelayerSettingsSchemaVersion::try_from_name(text),
            RelayerSettingsSchemaVersion::try_from(text),
        );
        assert_eq!(
            RelayerSettingsField::try_from_name(text),
            RelayerSettingsField::try_from(text),
        );
        assert_eq!(
            RelayerSettingsJsonValueType::try_from_name(text),
            RelayerSettingsJsonValueType::try_from(text),
        );
        if let Ok(url) = RelayerEndpointUrl::try_new(build_relayer_endpoint_url_constructor_params(
            RelayerEndpointUrlConstructorParamsOverrides {
                raw_url: Some(text.to_owned()),
            },
        )) {
            assert!(url.as_str().starts_with("https://"));
            assert!(!url.host().is_empty());
        }
    }
    if let Some(&first_byte) = raw.first() {
        assert_eq!(
            RelayerSettingsDomain::try_from_wire_code(first_byte),
            RelayerSettingsDomain::try_from(first_byte),
        );
        assert_eq!(
            RelayerSettingsSchemaVersion::try_from_wire_code(first_byte),
            RelayerSettingsSchemaVersion::try_from(first_byte),
        );
        assert_eq!(
            RelayerSettingsField::try_from_wire_code(first_byte),
            RelayerSettingsField::try_from(first_byte),
        );
        assert_eq!(
            RelayerSettingsJsonValueType::try_from_wire_code(first_byte),
            RelayerSettingsJsonValueType::try_from(first_byte),
        );
    }
}

fn exercise_raw_and_value_admission(raw: &[u8]) {
    let deps = build_relayer_settings_admission_deps(RelayerSettingsAdmissionDepsOverrides {});
    let params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides::default());
    match admit_relayer_submission_settings_bytes(
        &deps,
        params,
        build_relayer_settings_raw_bytes_payload(
            raw,
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    ) {
        Ok(settings) => {
            assert_eq!(settings.schema_version(), RelayerSettingsSchemaVersion::V1);
            assert_eq!(settings.funding_mode(), SubmissionFundingMode::Sponsored);
            assert_eq!(
                settings.payment_class(),
                SubmissionPaymentClassForm::ZeroPricedFreePath
            );
            assert!(settings.retry_backoff().max_retry_attempts() <= MAX_RELAYER_RETRY_ATTEMPTS);
            assert!(
                (MIN_RELAYER_RESPONSE_BODY_BYTES..=MAX_RELAYER_RESPONSE_BODY_BYTES)
                    .contains(&settings.max_response_body_bytes())
            );
        }
        Err(refusal) => {
            assert!(!refusal.to_string().is_empty());
        }
    }
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(raw) {
        let _ = admit_relayer_submission_settings(
            &deps,
            params,
            build_relayer_settings_admission_payload(
                &value,
                RelayerSettingsAdmissionPayloadOverrides::default(),
            ),
        );
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let deps = build_relayer_settings_admission_deps(RelayerSettingsAdmissionDepsOverrides {});
    let params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides::default());
    if let Ok(tree) = arb_malformed_relayer_settings_json_bytes().new_tree(&mut runner) {
        let bytes = tree.current();
        assert!(
            admit_relayer_submission_settings_bytes(
                &deps,
                params,
                build_relayer_settings_raw_bytes_payload(
                    &bytes,
                    RelayerSettingsRawBytesPayloadOverrides::default(),
                ),
            )
            .is_err()
        );
    }
    if let Ok(tree) = arb_relayer_submission_settings_json_bytes().new_tree(&mut runner) {
        let bytes = tree.current();
        assert!(
            admit_relayer_submission_settings_bytes(
                &deps,
                params,
                build_relayer_settings_raw_bytes_payload(
                    &bytes,
                    RelayerSettingsRawBytesPayloadOverrides::default(),
                ),
            )
            .is_ok()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_RELAYER_SETTINGS_JSON_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
    exercise_closed_identifiers_and_url(bounded);
    exercise_raw_and_value_admission(bounded);
});
