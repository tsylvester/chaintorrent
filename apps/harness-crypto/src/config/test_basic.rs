#![allow(clippy::expect_used)]

use core::num::NonZeroU32;

use super::admit_generate::provides::build_admitted_generate;
use super::admit_output::provides::build_admitted_output;
use super::admit_selections::provides::build_admitted_selections;
use super::admit_statements::provides::{
    build_admit_statements_success_return, build_admitted_identities, build_admitted_statements,
};
use super::config;
use super::mock::{
    build_config_deps, build_config_params, build_config_payload, build_measurement_settings,
    build_report_settings,
};
use pairing::PairingCurve;

/// Contract: Computed → the selections, typed deployment records,
///   statements, identities, generate selection, and output are the values
///   the mocked functions returned.
/// Arrange: the default deps, params, and payload.
/// Act:     `config`, once.
/// Assert:  the result is `Ok`; its `selections` equals
///   `build_admitted_selections(Default::default())`, its `deployment_records`
///   equals `build_admit_statements_success_return(Default::default()).deployment_records`,
///   its `identities` equals `build_admitted_identities(Default::default())`,
///   its `generate` equals `build_admitted_generate(Default::default())`,
///   its `output` equals `build_admitted_output(Default::default())`, and
///   its statements' contexts equal those of
///   `build_admitted_statements(Default::default())` with purposes' codes
///   `1` and `2`.
#[test]
fn config_returns_the_values_the_composed_functions_returned() {
    // Arrange
    let expected_selections = build_admitted_selections(Default::default());
    let expected_deployment_records =
        build_admit_statements_success_return(Default::default()).deployment_records;
    let expected_identities = build_admitted_identities(Default::default());
    let expected_generate = build_admitted_generate(Default::default());
    let expected_output = build_admitted_output(Default::default());
    let expected_statements = build_admitted_statements(Default::default());
    // Act
    let configuration = config(
        &build_config_deps(Default::default()),
        build_config_params(Default::default()),
        build_config_payload(Default::default()),
    )
    .expect("the configuration succeeds")
    .configuration;
    // Assert
    assert_eq!(configuration.selections, expected_selections);
    assert_eq!(
        configuration.deployment_records,
        expected_deployment_records
    );
    assert_eq!(configuration.identities, expected_identities);
    assert_eq!(configuration.generate, expected_generate);
    assert_eq!(configuration.output, expected_output);
    assert_eq!(configuration.statements.mint, expected_statements.mint);
    assert_eq!(configuration.statements.mint_purpose.code(), 1);
    assert_eq!(
        configuration.statements.transfer,
        expected_statements.transfer
    );
    assert_eq!(configuration.statements.transfer_purpose.code(), 2);
    // config_returns_the_values_the_composed_functions_returned
}

/// Contract: Benchmark iterations and Measurement → the counts are
///   `NonZeroU32` over the document's values.
/// Arrange: the default deps, params, and payload.
/// Act:     `config`, once.
/// Assert:  `benchmark_iterations` equals `NonZeroU32::MIN` and `measurement`
///   equals `build_measurement_settings(Default::default())`.
#[test]
fn config_admits_the_counts_the_document_holds() {
    // Arrange
    let expected = build_measurement_settings(Default::default());
    // Act
    let configuration = config(
        &build_config_deps(Default::default()),
        build_config_params(Default::default()),
        build_config_payload(Default::default()),
    )
    .expect("the configuration succeeds")
    .configuration;
    // Assert
    assert_eq!(configuration.benchmark_iterations, NonZeroU32::MIN);
    assert_eq!(configuration.measurement, expected);
    // config_admits_the_counts_the_document_holds
}

/// Contract: Report defaults and Report adjustment → the defaults carry the
///   admitted piece-group size and typed `PairingCurve`, and an absent
///   adjustment stays absent.
/// Arrange: the default deps, params, and payload.
/// Act:     `config`, once.
/// Assert:  `report` equals `build_report_settings(Default::default())` with
///   `primary_curve` `PairingCurve::Bls12381` and `adjustment` `None`.
#[test]
fn config_admits_the_report_defaults_and_an_absent_adjustment() {
    // Arrange
    let expected = build_report_settings(Default::default());
    // Act
    let configuration = config(
        &build_config_deps(Default::default()),
        build_config_params(Default::default()),
        build_config_payload(Default::default()),
    )
    .expect("the configuration succeeds")
    .configuration;
    // Assert
    assert_eq!(configuration.report, expected);
    assert_eq!(
        configuration.report.defaults.primary_curve,
        PairingCurve::Bls12381
    );
    assert!(configuration.report.adjustment.is_none());
    // config_admits_the_report_defaults_and_an_absent_adjustment
}

/// Contract: Selections carried → `selections.verifier` is the
///   `AdmittedVerifier` `admit_selections` returned and `deployment_records`
///   is the typed map `admit_statements` returned, with no verifiers, curve
///   labels, or network-profile field.
/// Arrange: the default deps, params, and payload.
/// Act:     `config`, once.
/// Assert:  `selections.verifier` equals
///   `build_admitted_selections(Default::default()).verifier` and
///   `deployment_records` equals
///   `build_admit_statements_success_return(Default::default()).deployment_records`.
#[test]
fn config_carries_the_verifier_selection_and_the_record_map_the_functions_returned() {
    // Arrange
    let expected_verifier = build_admitted_selections(Default::default()).verifier;
    let expected_deployment_records =
        build_admit_statements_success_return(Default::default()).deployment_records;
    // Act
    let configuration = config(
        &build_config_deps(Default::default()),
        build_config_params(Default::default()),
        build_config_payload(Default::default()),
    )
    .expect("the configuration succeeds")
    .configuration;
    // Assert
    assert_eq!(configuration.selections.verifier, expected_verifier);
    assert_eq!(
        configuration.deployment_records,
        expected_deployment_records
    );
    // config_carries_the_verifier_selection_and_the_record_map_the_functions_returned
}
