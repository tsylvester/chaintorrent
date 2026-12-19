//! Unit tests verifying `mock_call_idempotency_store`, contract-runner mocks, builders, `IdempotencyStoreContractViolation` formatting/source recovery, and end-to-end [`super::run_idempotency_store_producer_contract`] and [`super::run_idempotency_store_consumer_contract`] execution.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::sync::Arc;

use crate::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotFormsOverrides,
    accept_idempotency_store_forms, build_idempotency_store_operation_slot_forms,
};
use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    build_idempotency_store_declaration,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
};

use super::interface::{
    IIdempotencyStoreContractSubjectFactory, IdempotencyStoreContractKind,
    IdempotencyStoreContractViolation, PrepareRegisteredMemberParams,
    PrepareRegisteredMemberPayload, PrepareRegisteredMemberReturn,
};
use super::mock::{
    IdempotencyStoreCallPayloadOverrides, IdempotencyStoreContractRunnerDepsOverrides,
    IdempotencyStoreContractRunnerParamsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_call_payload,
    build_idempotency_store_contract_runner_deps, build_idempotency_store_contract_runner_params,
    build_idempotency_store_contract_runner_payload, mock_call_idempotency_store,
    mock_run_idempotency_store_consumer_contract, mock_run_idempotency_store_producer_contract,
    run_idempotency_store_consumer_contract, run_idempotency_store_producer_contract,
};
use super::mock_contract_types::{block_on_future, verify_emitted_output_conformance};
use super::test_reference_store::ReferenceSubjectFactory;

struct FailingSubjectFactory;

impl IIdempotencyStoreContractSubjectFactory for FailingSubjectFactory {
    fn prepare_registered_member(
        &self,
        _params: PrepareRegisteredMemberParams,
        _payload: PrepareRegisteredMemberPayload,
    ) -> PrepareRegisteredMemberReturn {
        Err(IdempotencyStoreError::from_pre_custody_refusal(
            PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            },
        ))
    }
}

/// Covers: XA-03, BRANCH-DISPATCH-AND-OUTPUT-CONFORMANT
/// Contract: mock_call_idempotency_store emits valid conformant IdempotencyStoreOutput responses aligned with (namespace, &input_form) across all eight operations, and contract-runner mocks return their respective suite reports.
/// Arrange: default call deps/params, payloads across all eight IdempotencyStoreOperationKind variants, and contract-runner deps/params/payload.
/// Act: invoke mock_call_idempotency_store on each operation, invoke mock_run_idempotency_store_producer_contract and mock_run_idempotency_store_consumer_contract, and format runner_deps via Debug.
/// Assert: every mock_call_idempotency_store output passes verify_emitted_output_conformance against accept_idempotency_store_forms, producer and consumer runner mocks return Producer and Consumer reports, and runner_deps Debug contains "IdempotencyStoreContractRunnerDeps".
#[test]
fn function_mocks_and_builders_produce_aligned_outputs_and_reports_across_all_operations() {
    // Arrange
    let deps = build_idempotency_store_call_deps(Default::default());
    let params = build_idempotency_store_call_params(Default::default());
    let declaration = build_idempotency_store_declaration(Default::default());
    let runner_deps = build_idempotency_store_contract_runner_deps(
        Arc::new(ReferenceSubjectFactory),
        IdempotencyStoreContractRunnerDepsOverrides,
    );
    let runner_params = build_idempotency_store_contract_runner_params(Default::default());
    let runner_payload = build_idempotency_store_contract_runner_payload(Default::default());

    for op in IdempotencyStoreOperationKind::ALL {
        let slots = build_idempotency_store_operation_slot_forms(
            IdempotencyStoreOperationSlotFormsOverrides {
                operation_kind: Some(op),
                table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                slot_forms: None,
            },
        );
        let expected_output_form = accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            IdempotencyStoreAcceptanceParams {
                declaration: declaration.clone(),
                plan_params: params.plan_params.clone(),
            },
            IdempotencyStoreAcceptancePayload {
                input_form: slots.to_input_form(),
                operation_slots: slots.clone(),
            },
        )
        .expect("default built operation slots are accepted");
        let payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: None,
            operation_slots: Some(slots),
            store_payload: None,
        });

        // Act
        let output = block_on_future(mock_call_idempotency_store(&deps, params.clone(), payload))
            .expect("mock_call_idempotency_store returns Ok");

        // Assert
        verify_emitted_output_conformance(&expected_output_form, &output)
            .expect("mock_call_idempotency_store output conforms to accepted output_form");
    }

    // Act
    let prod_mock_report =
        mock_run_idempotency_store_producer_contract(&runner_deps, runner_params, runner_payload)
            .expect("mock producer runner returns Ok");
    let cons_mock_report =
        mock_run_idempotency_store_consumer_contract(&runner_deps, runner_params, runner_payload)
            .expect("mock consumer runner returns Ok");
    let runner_deps_debug = format!("{runner_deps:?}");

    // Assert
    assert_eq!(
        prod_mock_report.contract_kind,
        IdempotencyStoreContractKind::Producer
    );
    assert_eq!(
        cons_mock_report.contract_kind,
        IdempotencyStoreContractKind::Consumer
    );
    assert!(runner_deps_debug.contains("IdempotencyStoreContractRunnerDeps"));
} // function_mocks_and_builders_produce_aligned_outputs_and_reports_across_all_operations

/// Covers: XA-03, BRANCH-DISPATCH-AND-OUTPUT-CONFORMANT, BRANCH-PRE-DISPATCH-INPUT-ENVELOPE-MISMATCH, BRANCH-PORT-ERROR-PROPAGATED-INTACT
/// Contract: run_idempotency_store_producer_contract and run_idempotency_store_consumer_contract succeed over a conformant stateful IIdempotencyStorePort subject while rejecting zero-case configurations and surfacing SubjectPreparation errors via Error::source.
/// Arrange: ReferenceSubjectFactory and FailingSubjectFactory contract-runner deps with generated_cases_per_operation = 2 and generated_cases_per_operation = 0.
/// Act: execute run_idempotency_store_producer_contract and run_idempotency_store_consumer_contract on valid, zero-case, and failing-factory configurations.
/// Assert: valid producer and consumer runs return Redb reports with verified_case_count > 10 and > 20 respectively, zero-case runs equal ZeroGeneratedCasesConfigured with descriptive Display and no source, and failing-factory runs equal the whole expected SubjectPreparation error with descriptive Display and exact IdempotencyStoreError downcast via std::error::Error::source.
#[test]
fn producer_and_consumer_contract_runners_verify_reference_store_and_detect_faults() {
    // Arrange
    let runner_deps = build_idempotency_store_contract_runner_deps(
        Arc::new(ReferenceSubjectFactory),
        Default::default(),
    );
    let failing_deps = build_idempotency_store_contract_runner_deps(
        Arc::new(FailingSubjectFactory),
        Default::default(),
    );
    let valid_params = build_idempotency_store_contract_runner_params(
        IdempotencyStoreContractRunnerParamsOverrides {
            seed: Some([0x77_u8; 32]),
            generated_cases_per_operation: Some(2),
        },
    );
    let zero_params = build_idempotency_store_contract_runner_params(
        IdempotencyStoreContractRunnerParamsOverrides {
            seed: None,
            generated_cases_per_operation: Some(0),
        },
    );
    let payload = build_idempotency_store_contract_runner_payload(Default::default());
    let expected_prep_source =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_prep_err = IdempotencyStoreContractViolation::SubjectPreparation {
        contract_kind: IdempotencyStoreContractKind::Producer,
        source: Box::new(IdempotencyStoreError::from_pre_custody_refusal(
            PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            },
        )),
    };

    // Act
    let producer_report =
        run_idempotency_store_producer_contract(&runner_deps, valid_params, payload)
            .expect("reference store passes producer contract");
    let consumer_report =
        run_idempotency_store_consumer_contract(&runner_deps, valid_params, payload)
            .expect("reference store passes consumer contract");
    let zero_prod_err = run_idempotency_store_producer_contract(&runner_deps, zero_params, payload)
        .expect_err("0 generated cases must refuse");
    let zero_cons_err = run_idempotency_store_consumer_contract(&runner_deps, zero_params, payload)
        .expect_err("0 generated cases must refuse");
    let prep_err = run_idempotency_store_producer_contract(&failing_deps, valid_params, payload)
        .expect_err("failing subject factory must surface SubjectPreparation");

    // Assert
    assert_eq!(
        producer_report.contract_kind,
        IdempotencyStoreContractKind::Producer
    );
    assert_eq!(
        producer_report.member_identifier,
        IdempotencyStoreIdentifier::Redb
    );
    assert!(producer_report.verified_case_count > 10);

    assert_eq!(
        consumer_report.contract_kind,
        IdempotencyStoreContractKind::Consumer
    );
    assert_eq!(
        consumer_report.member_identifier,
        IdempotencyStoreIdentifier::Redb
    );
    assert!(consumer_report.verified_case_count > 20);

    assert_eq!(
        zero_prod_err,
        IdempotencyStoreContractViolation::ZeroGeneratedCasesConfigured
    );
    assert_eq!(
        zero_cons_err,
        IdempotencyStoreContractViolation::ZeroGeneratedCasesConfigured
    );
    assert!(
        zero_prod_err
            .to_string()
            .contains("generated_cases_per_operation")
    );
    assert!(zero_prod_err.source().is_none());

    assert_eq!(prep_err, expected_prep_err);
    assert!(prep_err.to_string().contains("subject preparation failed"));
    assert_eq!(
        prep_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>()),
        Some(&expected_prep_source)
    );
} // producer_and_consumer_contract_runners_verify_reference_store_and_detect_faults
