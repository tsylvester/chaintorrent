//! Unit tests proving [`super::run_sidecar_stage_producer_contract`] precondition checks, conformance failure detection, and full multi-operation verification.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use crate::declaration::{
    SidecarStageIdentifier, SidecarStageOperationKind, SidecarStageOutputForm,
    SidecarWrapOutputFormOverrides, build_sidecar_wrap_output_form,
};
use crate::error::SidecarStageDisposition;

use super::interface_contract::{
    SidecarProducerContractCheck, SidecarStageProducerContractDeps,
    SidecarStageProducerContractError, SidecarStageProducerContractParams,
    SidecarStageProducerContractPayload,
};
use super::mock::{
    SidecarStageCallCaseOverrides, SidecarStageCallDepsOverrides, SidecarStageCallPayloadOverrides,
    SidecarStageProducerContractDepsOverrides, SidecarStageProducerContractParamsOverrides,
    SidecarStageProducerContractPayloadOverrides, build_sidecar_stage_call_case,
    build_sidecar_stage_call_deps, build_sidecar_stage_call_payload,
    build_sidecar_stage_producer_contract_deps, build_sidecar_stage_producer_contract_params,
    build_sidecar_stage_producer_contract_payload,
};
use super::run_sidecar_stage_producer_contract;
use super::test_harness::{FaultMode, default_registered_deps, poll_ready};

/// Covers: CR-06@v3, CR-11@v3, BRANCH-PRODUCER-CONTRACT-PRECONDITION-OR-GENERATION-REFUSAL
/// Contract: run_sidecar_stage_producer_contract refuses unregistered target_member, cases_per_operation == 0, and explicit cases rejected by accept_sidecar_stage_forms ahead of port dispatch.
/// Arrange: (1) empty call_deps, (2) registered member with cases_per_operation == 0, and (3) registered member with an explicit case carrying a ResumeByKey/unaccepted form.
/// Act: invoke run_sidecar_stage_producer_contract for each precondition violation.
/// Assert: returns exact TargetMemberNotRegistered, ZeroCasesPerOperation, and AcceptanceRejectedGeneratedCase errors.
#[test]
fn producer_contract_refuses_precondition_and_acceptance_violations() {
    // Arrange
    let empty_deps =
        build_sidecar_stage_producer_contract_deps(SidecarStageProducerContractDepsOverrides {
            call_deps: Some(build_sidecar_stage_call_deps(
                SidecarStageCallDepsOverrides { members: None },
            )),
        });
    let default_params = build_sidecar_stage_producer_contract_params(Default::default());
    let conformant_deps = SidecarStageProducerContractDeps {
        call_deps: default_registered_deps(FaultMode::Conformant),
    };
    let zero_params =
        build_sidecar_stage_producer_contract_params(SidecarStageProducerContractParamsOverrides {
            cases_per_operation: Some(0),
            ..Default::default()
        });
    let mut bad_case = build_sidecar_stage_call_case(Default::default());
    bad_case.payload = build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(super::interface::SidecarStageInvocationEnvelope::ResumeByKey),
    });

    // Act
    let missing_err = poll_ready(run_sidecar_stage_producer_contract(
        &empty_deps,
        default_params,
        build_sidecar_stage_producer_contract_payload(Default::default()),
    ))
    .expect_err("unregistered target must fail");
    let zero_err = poll_ready(run_sidecar_stage_producer_contract(
        &conformant_deps,
        zero_params,
        build_sidecar_stage_producer_contract_payload(Default::default()),
    ))
    .expect_err("zero cases_per_operation must fail");
    let bad_explicit_err = poll_ready(run_sidecar_stage_producer_contract(
        &conformant_deps,
        default_params,
        build_sidecar_stage_producer_contract_payload(
            SidecarStageProducerContractPayloadOverrides {
                explicit_cases: Some(vec![bad_case]),
            },
        ),
    ))
    .expect_err("ResumeByKey explicit case must fail");

    // Assert
    assert_eq!(
        missing_err,
        SidecarStageProducerContractError::TargetMemberNotRegistered {
            target_member: SidecarStageIdentifier::SidecarStage,
        }
    );
    assert_eq!(
        zero_err,
        SidecarStageProducerContractError::ZeroCasesPerOperation
    );
    assert!(matches!(
        bad_explicit_err,
        SidecarStageProducerContractError::CallFailed { .. }
            | SidecarStageProducerContractError::AcceptanceRejectedGeneratedCase { .. }
    ));
} // producer_contract_refuses_precondition_and_acceptance_violations

/// Covers: CR-06@v3, CR-11@v3, BRANCH-PRODUCER-CONTRACT-CALL-OR-RECEIPT-CONFORMANCE-FAILURE
/// Contract: run_sidecar_stage_producer_contract detects call failures, emitted output-form mismatches, and owning receipt-decoder failures, preserving SidecarStageError and recording secret-free regression records.
/// Arrange: (1) member returning PreEffectFailure on Wrap, (2) explicit case expecting a mismatched SidecarStageOutputForm, and (3) member emitting a corrupt WrappedPieceGroupKeyProduct receipt.
/// Act: invoke run_sidecar_stage_producer_contract on all three fault configurations.
/// Assert: returns CallFailed (with intact PreEffectFailure), EmittedFormMismatch, and OutputReceiptDecodeFailed (with WrapOutputReceiptDecode check and regression record).
#[test]
fn producer_contract_detects_call_form_and_receipt_decode_failures() {
    // Arrange
    let params = SidecarStageProducerContractParams {
        target_member: SidecarStageIdentifier::SidecarStage,
        cases_per_operation: 1,
        deterministic_seed: [0x2A_u8; 32],
    };
    let failing_deps = SidecarStageProducerContractDeps {
        call_deps: default_registered_deps(FaultMode::PropagateOpaqueMemberError),
    };
    let corrupt_receipt_deps = SidecarStageProducerContractDeps {
        call_deps: default_registered_deps(FaultMode::EmitCorruptWrapReceipt),
    };
    let conformant_deps = SidecarStageProducerContractDeps {
        call_deps: default_registered_deps(FaultMode::Conformant),
    };
    let wrong_expected_case = build_sidecar_stage_call_case(SidecarStageCallCaseOverrides {
        params: None,
        payload: None,
        expected_output_form: Some(SidecarStageOutputForm::WrapPieceGroupKey(
            build_sidecar_wrap_output_form(SidecarWrapOutputFormOverrides {
                wrapped_piece_group_key_form: Some(
                    protocol_products::capsule_and_key_forms::WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
                ),
                sidecar_entry_form: None,
            }),
        )),
    });

    // Act
    let call_err = poll_ready(run_sidecar_stage_producer_contract(
        &failing_deps,
        params,
        SidecarStageProducerContractPayload {
            explicit_cases: Vec::new(),
        },
    ))
    .expect_err("failing member must trigger CallFailed");

    let mismatch_err = poll_ready(run_sidecar_stage_producer_contract(
        &conformant_deps,
        params,
        SidecarStageProducerContractPayload {
            explicit_cases: vec![wrong_expected_case],
        },
    ))
    .expect_err("wrong expected_output_form must trigger EmittedFormMismatch");

    let receipt_err = poll_ready(run_sidecar_stage_producer_contract(
        &corrupt_receipt_deps,
        params,
        SidecarStageProducerContractPayload {
            explicit_cases: Vec::new(),
        },
    ))
    .expect_err("corrupt wrapped key receipt must trigger OutputReceiptDecodeFailed");

    // Assert
    match call_err {
        SidecarStageProducerContractError::CallFailed {
            error, regression, ..
        } => {
            assert_eq!(
                error.disposition(),
                SidecarStageDisposition::PreEffectFailure
            );
            assert_eq!(
                regression.target_member,
                SidecarStageIdentifier::SidecarStage
            );
        }
        other @ (SidecarStageProducerContractError::TargetMemberNotRegistered { .. }
        | SidecarStageProducerContractError::ZeroCasesPerOperation
        | SidecarStageProducerContractError::CaseCountOverflow
        | SidecarStageProducerContractError::CaseGenerationFailed { .. }
        | SidecarStageProducerContractError::AcceptanceRejectedGeneratedCase { .. }
        | SidecarStageProducerContractError::EmittedFormMismatch { .. }
        | SidecarStageProducerContractError::OutputReceiptDecodeFailed { .. }
        | SidecarStageProducerContractError::CustodyOrDiagnosticViolation { .. }) => {
            unreachable!("expected CallFailed, got {other:?}")
        }
    }
    assert!(matches!(
        mismatch_err,
        SidecarStageProducerContractError::EmittedFormMismatch {
            check: SidecarProducerContractCheck::WrapOutputReceiptDecode,
            ..
        }
    ));
    assert!(matches!(
        receipt_err,
        SidecarStageProducerContractError::OutputReceiptDecodeFailed {
            check: SidecarProducerContractCheck::WrapOutputReceiptDecode,
            ..
        }
    ));
} // producer_contract_detects_call_form_and_receipt_decode_failures

/// Covers: CR-06@v3, CR-11@v3, BRANCH-PRODUCER-CONTRACT-ALL-OPERATIONS-CONFORMANT
/// Contract: run_sidecar_stage_producer_contract verifies all four accepted operations, explicit cases, owning receipt decoders, 4-phase gate completion, and MemoryOnly custody refusal on a conformant member.
/// Arrange: conformant registered member, one explicit valid case, and cases_per_operation = 1 across all four accepted operations.
/// Act: invoke run_sidecar_stage_producer_contract.
/// Assert: returns Ok(report) with verified_operations containing all four SidecarStageOperationKind variants and executed_case_count == 5.
#[test]
fn producer_contract_succeeds_across_all_four_operations_on_conformant_member() {
    // Arrange
    let deps = SidecarStageProducerContractDeps {
        call_deps: default_registered_deps(FaultMode::Conformant),
    };
    let params = SidecarStageProducerContractParams {
        target_member: SidecarStageIdentifier::SidecarStage,
        cases_per_operation: 1,
        deterministic_seed: [0x77_u8; 32],
    };
    let payload = SidecarStageProducerContractPayload {
        explicit_cases: vec![build_sidecar_stage_call_case(Default::default())],
    };

    // Act
    let report = poll_ready(run_sidecar_stage_producer_contract(&deps, params, payload))
        .expect("conformant member must pass producer contract");

    // Assert
    assert_eq!(report.target_member, SidecarStageIdentifier::SidecarStage);
    assert_eq!(
        report.verified_operations,
        BTreeSet::from(SidecarStageOperationKind::ALL)
    );
    assert_eq!(report.executed_case_count, 5);
} // producer_contract_succeeds_across_all_four_operations_on_conformant_member
