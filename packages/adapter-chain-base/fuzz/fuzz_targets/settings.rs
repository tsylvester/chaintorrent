//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_chain_base::settings` public and `test-support` untrusted JSON, closed-set, and operational-bound admissions (`XA-01@v2`, `LC-03`, `XA-10@v3`, `XA-11@v2`, `R-14`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000` (bounded per-input length and run/duration budget; seeded from `arb_malformed_base_settings_json_bytes`, with reduced failing inputs persisted as `BaseSettingsFuzzRegressionCase` fixtures replayed by unit tests).

#![no_main]

use std::sync::Once;

use adapter_chain_base::settings::{
    BaseEndpointRole, BaseNumericBoundField, BaseSettingKey, BaseSettingsAdmissionDepsOverrides,
    BaseSettingsAdmissionParams, BaseSettingsAdmissionPayload, BaseSettingsDomain,
    BaseSettingsSchemaVersion, MAX_ARCHIVE_ENDPOINTS, MAX_CALL_DEADLINE_MILLIS,
    MAX_FEE_HISTORY_BLOCKS, MAX_GAS_FEE_MULTIPLIER_BPS, MAX_L1_DATA_FEE_BUFFER_BPS,
    MAX_MAX_FEE_PER_GAS_WEI, MAX_PRIORITY_FEE_WEI, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BASE_BACKOFF_MILLIS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_RPC_ENDPOINTS,
    MAX_SETTINGS_DOCUMENT_BYTES, MIN_ARCHIVE_ENDPOINTS, MIN_CALL_DEADLINE_MILLIS,
    MIN_FEE_HISTORY_BLOCKS, MIN_GAS_FEE_MULTIPLIER_BPS, MIN_L1_DATA_FEE_BUFFER_BPS,
    MIN_MAX_FEE_PER_GAS_WEI, MIN_PRIORITY_FEE_WEI, MIN_RETRY_BASE_BACKOFF_MILLIS,
    MIN_RETRY_MAX_BACKOFF_MILLIS, MIN_RPC_ENDPOINTS, admit_base_chain_settings,
    arb_malformed_base_settings_json_bytes, arb_valid_base_settings_json_bytes,
    base_settings_fuzz_regression_cases, build_base_settings_admission_deps,
};
use chain_port::ledger_views::ChainIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5B_u8; 32];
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
        let deps =
            build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
        let params = BaseSettingsAdmissionParams::standard_ceilings();
        for case in base_settings_fuzz_regression_cases() {
            assert!(
                admit_base_chain_settings(
                    &deps,
                    params,
                    BaseSettingsAdmissionPayload::RawJsonBytes(case.raw_input),
                )
                .is_err()
            );
        }
    });
}

fn exercise_closed_identifiers(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            BaseSettingsDomain::try_from_name(text),
            BaseSettingsDomain::try_from(text),
        );
        assert_eq!(
            BaseSettingsSchemaVersion::try_from_name(text),
            BaseSettingsSchemaVersion::try_from(text),
        );
        assert_eq!(
            BaseSettingKey::try_from_name(text),
            BaseSettingKey::try_from(text),
        );
        assert_eq!(
            BaseEndpointRole::try_from_name(text),
            BaseEndpointRole::try_from(text),
        );
        assert_eq!(
            BaseNumericBoundField::try_from_name(text),
            BaseNumericBoundField::try_from(text),
        );
    }
    if let Some(&first_byte) = raw.first() {
        assert_eq!(
            BaseSettingsDomain::try_from_wire_code(first_byte),
            BaseSettingsDomain::try_from(first_byte),
        );
        assert_eq!(
            BaseSettingKey::try_from_wire_code(first_byte),
            BaseSettingKey::try_from(first_byte),
        );
    }
}

fn exercise_raw_bytes_admission(raw: &[u8]) {
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();
    match admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::RawJsonBytes(raw.to_vec()),
    ) {
        Ok(settings) => {
            assert_eq!(settings.chain_identifier(), ChainIdentifier::Base);
            assert_eq!(settings.schema_version(), BaseSettingsSchemaVersion::V1);
            assert!(
                (MIN_RPC_ENDPOINTS..=MAX_RPC_ENDPOINTS)
                    .contains(&settings.rpc_endpoints().endpoints().len())
            );
            assert!(
                (MIN_ARCHIVE_ENDPOINTS..=MAX_ARCHIVE_ENDPOINTS)
                    .contains(&settings.archive_endpoints().endpoints().len())
            );
            assert!(
                (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
                    .contains(&settings.retry_and_deadline().call_deadline_millis())
            );
            assert!(settings.retry_and_deadline().max_retry_attempts() <= MAX_RETRY_ATTEMPTS);
            assert!(
                (MIN_RETRY_BASE_BACKOFF_MILLIS..=MAX_RETRY_BASE_BACKOFF_MILLIS)
                    .contains(&settings.retry_and_deadline().retry_base_backoff_millis())
            );
            assert!(
                (MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS)
                    .contains(&settings.retry_and_deadline().retry_max_backoff_millis())
            );
            assert!(
                (MIN_GAS_FEE_MULTIPLIER_BPS..=MAX_GAS_FEE_MULTIPLIER_BPS)
                    .contains(&settings.gas_oracle().gas_fee_multiplier_bps())
            );
            assert!(
                (MIN_PRIORITY_FEE_WEI..=MAX_PRIORITY_FEE_WEI)
                    .contains(&settings.gas_oracle().max_priority_fee_per_gas_wei())
            );
            assert!(
                (MIN_MAX_FEE_PER_GAS_WEI..=MAX_MAX_FEE_PER_GAS_WEI)
                    .contains(&settings.gas_oracle().max_fee_per_gas_wei())
            );
            assert!(
                (MIN_L1_DATA_FEE_BUFFER_BPS..=MAX_L1_DATA_FEE_BUFFER_BPS)
                    .contains(&settings.gas_oracle().l1_data_fee_buffer_bps())
            );
            assert!(
                (MIN_FEE_HISTORY_BLOCKS..=MAX_FEE_HISTORY_BLOCKS)
                    .contains(&settings.gas_oracle().fee_history_blocks())
            );
        }
        Err(refusal) => {
            assert!(!refusal.to_string().is_empty());
        }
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
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();
    if let Ok(tree) = arb_malformed_base_settings_json_bytes().new_tree(&mut runner) {
        assert!(
            admit_base_chain_settings(
                &deps,
                params,
                BaseSettingsAdmissionPayload::RawJsonBytes(tree.current()),
            )
            .is_err()
        );
    }
    if let Ok(tree) = arb_valid_base_settings_json_bytes().new_tree(&mut runner) {
        assert!(
            admit_base_chain_settings(
                &deps,
                params,
                BaseSettingsAdmissionPayload::RawJsonBytes(tree.current()),
            )
            .is_ok()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_SETTINGS_DOCUMENT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
    exercise_closed_identifiers(bounded);
    exercise_raw_bytes_admission(bounded);
});
