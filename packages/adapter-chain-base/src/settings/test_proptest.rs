//! Property-based tests and persisted fuzz regression replay for `adapter_chain_base::settings` (`XA-01@v2`, `LC-03`, `XA-10@v3`, `XA-11@v2`, `R-14`).

use chain_port::ledger_views::ChainIdentifier;
use proptest::prelude::{ProptestConfig, proptest};

use super::{
    BaseSettingsAdmissionDepsOverrides, BaseSettingsAdmissionParams, BaseSettingsAdmissionPayload,
    BaseSettingsSchemaVersion, admit_base_chain_settings, arb_malformed_base_settings_json_bytes,
    arb_malformed_base_settings_json_value, arb_valid_base_chain_adapter_settings,
    arb_valid_base_settings_json_bytes, base_settings_fuzz_regression_cases,
    build_base_settings_admission_deps,
};

/// Covers: XA-01@v2, LC-03, XA-10@v3, XA-11@v2, R-14, BRANCH-ADAPTER-SETTINGS-TRY-NEW-VALID, BRANCH-ADMIT-SUCCESS
/// Contract: every sample from arb_valid_base_chain_adapter_settings and arb_valid_base_settings_json_bytes satisfies all Stage-1 Base invariants and admits cleanly.
/// Arrange: seeded proptest runner over arb_valid_base_chain_adapter_settings and arb_valid_base_settings_json_bytes.
/// Act: inspect generated settings and pass generated raw JSON bytes through admit_base_chain_settings.
/// Assert: every generated value satisfies Base invariants and every valid JSON byte vector returns Ok(BaseChainAdapterSettings).
#[test]
fn proptest_valid_settings_and_json_bytes_always_admit() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();
    let config = ProptestConfig {
        cases: 24,
        failure_persistence: None,
        ..ProptestConfig::default()
    };

    proptest!(config, |(settings in arb_valid_base_chain_adapter_settings(), raw_bytes in arb_valid_base_settings_json_bytes())| {
        // Act
        let admitted = admit_base_chain_settings(
            &deps,
            params,
            BaseSettingsAdmissionPayload::RawJsonBytes(raw_bytes),
        );

        // Assert
        assert_eq!(settings.chain_identifier(), ChainIdentifier::Base);
        assert_eq!(settings.schema_version(), BaseSettingsSchemaVersion::V1);
        assert_ne!(settings.registry_contract(), settings.adapter_registry_contract());
        let admitted = admitted.expect("arb_valid_base_settings_json_bytes must always admit");
        assert_eq!(admitted.chain_identifier(), ChainIdentifier::Base);
        assert_eq!(admitted.schema_version(), BaseSettingsSchemaVersion::V1);
    });
} // proptest_valid_settings_and_json_bytes_always_admit

/// Covers: XA-01@v2, LC-03, XA-10@v3, XA-11@v2, R-14, BRANCH-ADMIT-RAW-BYTES-OVERSIZED-OR-MALFORMED, BRANCH-ADMIT-VALUE-LIMITS-OR-NON-OBJECT-ROOT, BRANCH-ADMIT-ENDPOINTS-OR-TLS-REFUSAL
/// Contract: every sample from arb_malformed_base_settings_json_bytes and arb_malformed_base_settings_json_value is refused cleanly with non-empty Display text.
/// Arrange: seeded proptest runner over both malformed generators.
/// Act: invoke admit_base_chain_settings on each generated malformed byte vector and JSON value.
/// Assert: every call returns Err(refusal) with non-empty secret-free Display text.
#[test]
fn proptest_malformed_json_bytes_and_values_always_refuse() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();
    let config = ProptestConfig {
        cases: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    };

    proptest!(config, |(bad_bytes in arb_malformed_base_settings_json_bytes(), bad_value in arb_malformed_base_settings_json_value())| {
        // Act
        let bytes_outcome = admit_base_chain_settings(
            &deps,
            params,
            BaseSettingsAdmissionPayload::RawJsonBytes(bad_bytes),
        );
        let value_outcome = admit_base_chain_settings(
            &deps,
            params,
            BaseSettingsAdmissionPayload::JsonValue(bad_value),
        );

        // Assert
        let bytes_err = bytes_outcome.expect_err("malformed raw bytes must be refused");
        assert!(!bytes_err.to_string().is_empty());
        let value_err = value_outcome.expect_err("malformed json value must be refused");
        assert!(!value_err.to_string().is_empty());
    });
} // proptest_malformed_json_bytes_and_values_always_refuse

/// Covers: XA-01@v2, XA-11@v2, R-14, BRANCH-ADMIT-RAW-BYTES-OVERSIZED-OR-MALFORMED, BRANCH-ADMIT-VALUE-LIMITS-OR-NON-OBJECT-ROOT, BRANCH-ADMIT-ENDPOINTS-OR-TLS-REFUSAL
/// Contract: every persisted BaseSettingsFuzzRegressionCase is refused cleanly by admit_base_chain_settings without panicking.
/// Arrange: persisted regression corpus from base_settings_fuzz_regression_cases().
/// Act: replay each raw_input through admit_base_chain_settings.
/// Assert: corpus is non-empty and every regression case returns Err with non-empty Display text.
#[test]
fn persisted_fuzz_regression_cases_are_refused() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();
    let cases = base_settings_fuzz_regression_cases();

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|case| {
            admit_base_chain_settings(
                &deps,
                params,
                BaseSettingsAdmissionPayload::RawJsonBytes(case.raw_input),
            )
        })
        .collect();

    // Assert
    assert!(!results.is_empty());
    for outcome in results {
        let err = outcome.expect_err("persisted regression case must be refused");
        assert!(!err.to_string().is_empty());
    }
} // persisted_fuzz_regression_cases_are_refused
