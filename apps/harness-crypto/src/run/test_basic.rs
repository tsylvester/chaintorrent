#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chain::{build_mock_i_create_chain_adapter, build_mock_i_lookup_chain_declaration_adapter};
use chain_forms::build_mock_i_create_chain_forms_adapter;
use core::num::NonZeroU32;
use encoding::{EncodingConcrete, build_mock_i_create_encoding_adapter};
use envelope::{
    build_mock_i_create_key_agreement_adapter, build_mock_i_lookup_envelope_declaration_adapter,
};
use hash_to_scalar::build_mock_i_create_hash_to_scalar_adapter;
use kem::build_mock_i_create_kem_adapter;
use pairing::{
    MockIPairingAdapterFailureMode, PairingConcrete, PairingCurve, TargetGroupEncodingIdentifier,
    build_mock_i_create_pairing_adapter, build_mock_i_lookup_pairing_declaration_adapter,
};
use proof::build_mock_i_create_delivery_proof_adapter;
use random::build_mock_i_create_random_source_adapter;
use std::path::PathBuf;

use super::interface::{CellOutcome, PairOutcome};
use super::mock::{
    RunDepsOverrides, RunParamsOverrides, RunPayloadOverrides, build_run_deps, build_run_params,
    build_run_payload,
};
use super::run;
use crate::delivery::provides::{build_mock_i_mint_adapter, build_mock_i_transfer_adapter};
use crate::generate::provides::{
    EmittedFileOverrides, VectorKind, build_emitted_file,
    build_mock_i_admit_generate_composition_adapter, build_mock_i_create_generate_adapter,
    build_mock_i_lookup_generate_declaration_adapter,
};
use crate::measure::provides::build_mock_i_measure_adapter;
use crate::report::provides::{
    MockIReportAdapterOverrides, ReportDefaultsOverrides, ReportSuccessReturnOverrides,
    ReportTextConstructorParamsOverrides, build_mock_i_report_adapter, build_report_defaults,
    build_report_success_return, build_report_text,
};
use crate::run::provides::build_mock_i_admit_contexts_adapter;
use crate::verifier::provides::{
    build_mock_i_admit_verifier_composition_adapter, build_mock_i_create_verifier_adapter,
    build_mock_i_lookup_verifier_declaration_adapter,
};

#[test]
fn run_returns_the_measurement_of_each_pair() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.benchmark_iterations = NonZeroU32::new(3).unwrap();

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let success = result.expect("the run composes the mock concretes");
    let [PairOutcome::Completed(outcome)] = success.benchmarks.as_slice() else {
        panic!("one completed benchmark outcome is returned");
    };
    assert_eq!(
        outcome.concrete,
        PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds)
    );
    assert_eq!(
        outcome.target_group_encoding,
        TargetGroupEncodingIdentifier::Bn254V1
    );
    assert_eq!(outcome.measurement.iterations.get(), 3);
    // run_returns_the_measurement_of_each_pair
}

#[test]
fn run_returns_each_cells_members_and_measurement_in_iteration_order() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.measurement.iterations = NonZeroU32::new(5).unwrap();

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let success = result.expect("the run composes the mock concretes");
    let [CellOutcome::Completed(outcome)] = success.cells.as_slice() else {
        panic!("one completed cell outcome is returned");
    };
    assert_eq!(
        outcome.concrete,
        PairingConcrete::Mock(MockIPairingAdapterFailureMode::Succeeds)
    );
    assert_eq!(
        outcome.target_group_encoding,
        TargetGroupEncodingIdentifier::Bn254V1
    );
    assert_eq!(outcome.encoding.concrete, EncodingConcrete::Mock);
    assert_eq!(outcome.measurement.iterations.get(), 5);
    // run_returns_each_cells_members_and_measurement_in_iteration_order
}

#[test]
fn run_reports_each_completed_cell_to_the_configured_destination_with_its_names() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(MockIReportAdapterOverrides::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let mut payload = build_run_payload(Default::default());
    payload.configuration.measurement.conditions =
        build_report_text(ReportTextConstructorParamsOverrides {
            text: Some("conditions-a".to_string()),
        });
    payload.configuration.report.defaults = build_report_defaults(ReportDefaultsOverrides {
        piece_group_size: NonZeroU32::new(16_384),
        primary_curve: Some(PairingCurve::Bn254),
    });

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let success = result.expect("the run composes the mock concretes");
    let [CellOutcome::Completed(outcome)] = success.cells.as_slice() else {
        panic!("one completed cell outcome is returned");
    };
    assert_eq!(
        outcome.report,
        build_report_success_return(ReportSuccessReturnOverrides::default())
    );
    // run_reports_each_completed_cell_to_the_configured_destination_with_its_names
}

#[test]
fn run_returns_the_files_each_cells_consumer_returned() {
    // Arrange
    let create_random_source = build_mock_i_create_random_source_adapter(Default::default());
    let lookup_chain_declaration =
        build_mock_i_lookup_chain_declaration_adapter(Default::default());
    let lookup_pairing_declaration =
        build_mock_i_lookup_pairing_declaration_adapter(Default::default());
    let create_pairing = build_mock_i_create_pairing_adapter(Default::default());
    let report = build_mock_i_report_adapter(Default::default());
    let mint_adapter = build_mock_i_mint_adapter(Default::default());
    let transfer_adapter = build_mock_i_transfer_adapter(Default::default());
    let measure = build_mock_i_measure_adapter(Default::default());
    let lookup_generate_declaration =
        build_mock_i_lookup_generate_declaration_adapter(Default::default());
    let admit_verifier_composition =
        build_mock_i_admit_verifier_composition_adapter(Default::default());
    let admit_generate_composition =
        build_mock_i_admit_generate_composition_adapter(Default::default());
    let create_generate = build_mock_i_create_generate_adapter(Default::default());
    let create_verifier = build_mock_i_create_verifier_adapter(Default::default());
    let lookup_envelope_declaration =
        build_mock_i_lookup_envelope_declaration_adapter(Default::default());
    let create_delivery_proof = build_mock_i_create_delivery_proof_adapter(Default::default());
    let create_key_agreement = build_mock_i_create_key_agreement_adapter(Default::default());
    let admit_contexts = build_mock_i_admit_contexts_adapter(Default::default());
    let create_kem = build_mock_i_create_kem_adapter(Default::default());
    let create_chain = build_mock_i_create_chain_adapter(Default::default());
    let create_chain_forms = build_mock_i_create_chain_forms_adapter(Default::default());
    let create_hash_to_scalar = build_mock_i_create_hash_to_scalar_adapter(Default::default());
    let lookup_verifier_declaration =
        build_mock_i_lookup_verifier_declaration_adapter(Default::default());
    let create_encoding = build_mock_i_create_encoding_adapter(Default::default());
    let deps = build_run_deps(
        &create_random_source,
        &lookup_chain_declaration,
        &lookup_pairing_declaration,
        &create_pairing,
        &report,
        &mint_adapter,
        &transfer_adapter,
        &measure,
        &lookup_generate_declaration,
        &admit_verifier_composition,
        &admit_generate_composition,
        &create_generate,
        &create_verifier,
        &lookup_envelope_declaration,
        &create_delivery_proof,
        &create_key_agreement,
        &admit_contexts,
        &create_kem,
        &create_chain,
        &create_chain_forms,
        &create_hash_to_scalar,
        &lookup_verifier_declaration,
        &create_encoding,
        RunDepsOverrides,
    );
    let payload = build_run_payload(RunPayloadOverrides::default());
    let expected_files = vec![
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1Addition)),
            path: Some(PathBuf::from("G1Addition")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::G1MultiScalarMultiplication)),
            path: Some(PathBuf::from("G1MultiScalarMultiplication")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::HashToScalar)),
            path: Some(PathBuf::from("HashToScalar")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::DecodeRejection)),
            path: Some(PathBuf::from("DecodeRejection")),
            purposes: Some(Vec::new()),
        }),
        build_emitted_file(EmittedFileOverrides {
            kind: Some(Some(VectorKind::IdentityMapping)),
            path: Some(PathBuf::from("IdentityMapping")),
            purposes: Some(Vec::new()),
        }),
    ];

    // Act
    let result = run(&deps, build_run_params(RunParamsOverrides), payload);

    // Assert
    let success = result.expect("the run composes the mock concretes");
    let [CellOutcome::Completed(outcome)] = success.cells.as_slice() else {
        panic!("one completed cell outcome is returned");
    };
    assert_eq!(outcome.files, expected_files);
    // run_returns_the_files_each_cells_consumer_returned
}
