//! Unit tests covering all seven branches of [`super::run_identity_stage_producer_contract`].

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};

use crate::acceptance::IdentityStageCompositionRefusal;
use crate::declaration::{
    BindIdentityFreshInputOverrides, IdentityStageFreshInput, IdentityStageIdentifier,
    IdentityStageInvocationEnvelope, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOperationKind, IdentityStagePayloadOverrides, build_bind_identity_fresh_input,
    build_identity_stage_member_declaration, build_identity_stage_payload,
};
use crate::error::IdentityStageDisposition;

use super::interface_contract::{
    IdentityStageConformanceDefect, IdentityStageContractCheck, IdentityStageContractError,
};
use super::mock::{
    IdentityStageCallDepsOverrides, IdentityStageContractCaseOverrides,
    IdentityStageContractDepsOverrides, IdentityStageProducerContractParamsOverrides,
    IdentityStageProducerContractPayloadOverrides, build_identity_stage_call_deps,
    build_identity_stage_contract_case, build_identity_stage_contract_deps,
    build_identity_stage_producer_contract_params, build_identity_stage_producer_contract_payload,
};
use super::run_identity_stage_producer_contract;
use super::test_support::{
    ConfigurableIdentityStagePort, TestPortFault, build_all_eleven_fresh_cases,
    build_case_for_operation, build_plan_for_operation, build_resume_case_for_operation,
    build_single_op_declaration, poll_ready,
};

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE
/// Contract: run_identity_stage_producer_contract refuses empty fresh_cases, ResumeByKey in fresh_cases, Fresh in resume_cases, and partial coverage reporting the lowest uncovered IdentityStageOperationKind in ascending Ord order.
/// Arrange: full 11-operation declaration, wired compliant deps, and four invalid payloads (empty fresh_cases, ResumeByKey inside fresh_cases, Fresh inside resume_cases, and fresh_cases omitting RegisterEnvelopeKeys and RotateAuthority).
/// Act: invoke run_identity_stage_producer_contract on each invalid payload.
/// Assert: each call returns the exact expected IdentityStageContractError (EmptyFreshCases, UnexpectedEnvelopeKind { 0, false }, UnexpectedEnvelopeKind { 0, true }, and MissingAcceptedOperationCoverage { RegisterEnvelopeKeys }).
#[test]
fn producer_contract_refuses_empty_misplaced_or_incomplete_cases() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let call_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::None,
    ));
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );
    let params = build_identity_stage_producer_contract_params(
        IdentityStageProducerContractParamsOverrides::default(),
    );

    // Act
    let empty_err = poll_ready(run_identity_stage_producer_contract(
        &deps,
        params,
        build_identity_stage_producer_contract_payload(
            IdentityStageProducerContractPayloadOverrides {
                fresh_cases: Some(Vec::new()),
                resume_cases: Some(Vec::new()),
            },
        ),
    ))
    .expect_err("empty fresh_cases must fail");

    let resume_in_fresh_err = poll_ready(run_identity_stage_producer_contract(
        &deps,
        params,
        build_identity_stage_producer_contract_payload(
            IdentityStageProducerContractPayloadOverrides {
                fresh_cases: Some(vec![build_resume_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                resume_cases: Some(Vec::new()),
            },
        ),
    ))
    .expect_err("ResumeByKey in fresh_cases must fail");

    let fresh_in_resume_err = poll_ready(run_identity_stage_producer_contract(
        &deps,
        params,
        build_identity_stage_producer_contract_payload(
            IdentityStageProducerContractPayloadOverrides {
                fresh_cases: Some(build_all_eleven_fresh_cases()),
                resume_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    50,
                )]),
            },
        ),
    ))
    .expect_err("Fresh in resume_cases must fail");

    let partial_cases: Vec<_> = build_all_eleven_fresh_cases()
        .into_iter()
        .filter(|c| {
            c.plan_params.operation_kind() != IdentityStageOperationKind::RegisterEnvelopeKeys
                && c.plan_params.operation_kind() != IdentityStageOperationKind::RotateAuthority
        })
        .collect();
    let missing_op_err = poll_ready(run_identity_stage_producer_contract(
        &deps,
        params,
        build_identity_stage_producer_contract_payload(
            IdentityStageProducerContractPayloadOverrides {
                fresh_cases: Some(partial_cases),
                resume_cases: Some(Vec::new()),
            },
        ),
    ))
    .expect_err("incomplete operation coverage must fail");

    // Assert
    assert_eq!(empty_err, IdentityStageContractError::EmptyFreshCases);
    assert_eq!(
        resume_in_fresh_err,
        IdentityStageContractError::UnexpectedEnvelopeKind {
            case_index: 0,
            expected_resume: false,
        }
    );
    assert_eq!(
        fresh_in_resume_err,
        IdentityStageContractError::UnexpectedEnvelopeKind {
            case_index: 0,
            expected_resume: true,
        }
    );
    assert_eq!(
        missing_op_err,
        IdentityStageContractError::MissingAcceptedOperationCoverage {
            missing_operation: IdentityStageOperationKind::RegisterEnvelopeKeys,
        }
    );
} // producer_contract_refuses_empty_misplaced_or_incomplete_cases

/// Covers: IW-01@v3, BRANCH-PRODUCER-CONTRACT-UNSELECTED-IDENTIFIER
/// Contract: run_identity_stage_producer_contract refuses an unregistered identifier in call_deps.members with UnselectedContractIdentifier.
/// Arrange: single-operation BindIdentity declaration, empty IdentityStageCallDeps, and a matching BindIdentity fresh case.
/// Act: invoke run_identity_stage_producer_contract.
/// Assert: returns Err(IdentityStageContractError::UnselectedContractIdentifier { identifier: AccountLifecycle }).
#[test]
fn producer_contract_refuses_unregistered_member_identifier() {
    // Arrange
    let declaration = build_single_op_declaration(IdentityStageOperationKind::BindIdentity);
    let call_deps = build_identity_stage_call_deps(IdentityStageCallDepsOverrides::default());
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );
    let params = build_identity_stage_producer_contract_params(
        IdentityStageProducerContractParamsOverrides::default(),
    );
    let payload = build_identity_stage_producer_contract_payload(
        IdentityStageProducerContractPayloadOverrides {
            fresh_cases: Some(vec![build_case_for_operation(
                IdentityStageOperationKind::BindIdentity,
                1,
            )]),
            resume_cases: Some(Vec::new()),
        },
    );

    // Act
    let err = poll_ready(run_identity_stage_producer_contract(&deps, params, payload))
        .expect_err("unregistered identifier must fail");

    // Assert
    assert_eq!(
        err,
        IdentityStageContractError::UnselectedContractIdentifier {
            identifier: IdentityStageIdentifier::AccountLifecycle,
        }
    );
} // producer_contract_refuses_unregistered_member_identifier

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-INPUT-REJECTED-BY-ACCEPTANCE
/// Contract: run_identity_stage_producer_contract refuses producer cases whose input forms fail admit_identity_stage_composition, surfacing the upstream IdentityStageCompositionRefusal as Error::source().
/// Arrange: BindIdentity declaration, wired compliant deps, and a BindIdentity fresh case carrying AnySchemeSigner handshake commitment which mismatches the planned PostQuantumOrHybridHandshake form.
/// Act: invoke run_identity_stage_producer_contract.
/// Assert: returns Err(ProducerInputRejectedByAcceptance { case_index: 0, refusal }) whose Error::source() downcasts to IdentityStageCompositionRefusal::HandshakeFormMismatch.
#[test]
fn producer_contract_refuses_case_rejected_by_acceptance_with_source() {
    // Arrange
    let declaration = build_single_op_declaration(IdentityStageOperationKind::BindIdentity);
    let call_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::None,
    ));
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );
    let bad_case = build_identity_stage_contract_case(IdentityStageContractCaseOverrides {
        plan_params: Some(build_plan_for_operation(
            IdentityStageOperationKind::BindIdentity,
        )),
        payload: Some(build_identity_stage_payload(
            IdentityStagePayloadOverrides {
                envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::BindIdentity(build_bind_identity_fresh_input(
                        BindIdentityFreshInputOverrides {
                            handshake_key_commitment: Some(build_handshake_key_commitment(
                                HandshakeKeyCommitmentConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                                    ),
                                    view: None,
                                },
                            )),
                            ..BindIdentityFreshInputOverrides::default()
                        },
                    )),
                ))),
                ..IdentityStagePayloadOverrides::default()
            },
        )),
    });

    // Act
    let err = poll_ready(run_identity_stage_producer_contract(
        &deps,
        build_identity_stage_producer_contract_params(
            IdentityStageProducerContractParamsOverrides::default(),
        ),
        build_identity_stage_producer_contract_payload(
            IdentityStageProducerContractPayloadOverrides {
                fresh_cases: Some(vec![bad_case]),
                resume_cases: Some(Vec::new()),
            },
        ),
    ))
    .expect_err("unadmitted fresh input must fail");

    // Assert
    let expected_refusal = IdentityStageCompositionRefusal::HandshakeFormMismatch {
        slot: crate::declaration::IdentityStageInputSlot::HandshakeKeyCommitment,
        expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
    };
    assert_eq!(
        err,
        IdentityStageContractError::ProducerInputRejectedByAcceptance {
            case_index: 0,
            refusal: expected_refusal.clone(),
        }
    );
    assert_eq!(
        err.source()
            .and_then(|s| s.downcast_ref::<IdentityStageCompositionRefusal>()),
        Some(&expected_refusal)
    );
} // producer_contract_refuses_case_rejected_by_acceptance_with_source

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-CALL-FAILED
/// Contract: run_identity_stage_producer_contract maps non-output-mismatch Fresh call failures to ProducerCallFailed and ResumeByKey call failures to ResumeCallFailed carrying secret-free disposition and member-source metadata.
/// Arrange: BindIdentity declaration with ReturnMemberPreEffectError fault for Fresh and FailResumeCall fault for ResumeByKey.
/// Act: invoke run_identity_stage_producer_contract on both faulted members.
/// Assert: Fresh failure returns ProducerCallFailed { case_index: 0, PreEffectFailure, None, true }; ResumeByKey failure returns ResumeCallFailed { case_index: 0, SettledPostEffectFailure, Some(AlreadyClaimedSingleUseOutput), false }.
#[test]
fn producer_contract_reports_fresh_and_resume_call_failures() {
    // Arrange
    let declaration = build_single_op_declaration(IdentityStageOperationKind::BindIdentity);
    let fresh_fail_deps =
        ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
            declaration.clone(),
            TestPortFault::ReturnMemberPreEffectError,
        ));
    let resume_fail_deps = ConfigurableIdentityStagePort::into_deps(
        ConfigurableIdentityStagePort::new(declaration.clone(), TestPortFault::FailResumeCall),
    );
    let params = build_identity_stage_producer_contract_params(
        IdentityStageProducerContractParamsOverrides::default(),
    );

    // Act
    let fresh_err = poll_ready(run_identity_stage_producer_contract(
        &build_identity_stage_contract_deps(
            &fresh_fail_deps,
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        params,
        build_identity_stage_producer_contract_payload(
            IdentityStageProducerContractPayloadOverrides {
                fresh_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                resume_cases: Some(Vec::new()),
            },
        ),
    ))
    .expect_err("fresh call failure must fail producer contract");

    let resume_err = poll_ready(run_identity_stage_producer_contract(
        &build_identity_stage_contract_deps(
            &resume_fail_deps,
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        params,
        build_identity_stage_producer_contract_payload(
            IdentityStageProducerContractPayloadOverrides {
                fresh_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                resume_cases: Some(vec![build_resume_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
            },
        ),
    ))
    .expect_err("resume call failure must fail producer contract");

    // Assert
    assert_eq!(
        fresh_err,
        IdentityStageContractError::ProducerCallFailed {
            case_index: 0,
            disposition: IdentityStageDisposition::PreEffectFailure,
            refusal_detail: None,
            has_member_source: true,
        }
    );
    assert_eq!(
        resume_err,
        IdentityStageContractError::ResumeCallFailed {
            case_index: 0,
            disposition: IdentityStageDisposition::SettledPostEffectFailure,
            refusal_detail: Some(
                crate::error::IdentityStageRefusalDetail::AlreadyClaimedSingleUseOutput
            ),
            has_member_source: false,
        }
    );
} // producer_contract_reports_fresh_and_resume_call_failures

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-VIOLATION
/// Contract: run_identity_stage_producer_contract catches output operation mismatches, output form-bundle mismatches, every product receipt decode failure, device-mutation ControlBranch-on-Reader violations, and custody-upgrade version invariant violations.
/// Arrange: table of 12 faulted single-operation declarations and ports spanning DescriptorOperation, PrincipalForm, inheritance bundle mismatch, all 7 product receipt-decoder defects, GrantControlBranchToReader, and CustodyUpgradeDidNotMatchTarget.
/// Act: invoke run_identity_stage_producer_contract for each fault scenario.
/// Assert: every scenario returns the exact expected OutputConformanceViolation { case_index: 0, check, defect }.
#[test]
fn producer_contract_detects_every_output_conformance_and_receipt_decode_defect() {
    // Arrange
    let cases = [
        (
            IdentityStageOperationKind::BindIdentity,
            TestPortFault::WrongOutputDescriptorOperation,
            IdentityStageContractCheck::ProducerOutputFormConformance,
            IdentityStageConformanceDefect::OutputOperationMismatch,
        ),
        (
            IdentityStageOperationKind::BindIdentity,
            TestPortFault::WrongOutputPrincipalForm,
            IdentityStageContractCheck::ProducerOutputFormConformance,
            IdentityStageConformanceDefect::OutputFormBundleMismatch,
        ),
        (
            IdentityStageOperationKind::BindIdentity,
            TestPortFault::WrongOutputBundleInheritance,
            IdentityStageContractCheck::ProducerOutputFormConformance,
            IdentityStageConformanceDefect::OutputFormBundleMismatch,
        ),
        (
            IdentityStageOperationKind::BindIdentity,
            TestPortFault::CorruptOutputPrincipal,
            IdentityStageContractCheck::ProducerOutputReceiptDecoding,
            IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
        ),
        (
            IdentityStageOperationKind::BindIdentity,
            TestPortFault::CorruptOutputHandshakeCommitment,
            IdentityStageContractCheck::ProducerOutputReceiptDecoding,
            IdentityStageConformanceDefect::HandshakeCommitmentReceiptDecodeFailed,
        ),
        (
            IdentityStageOperationKind::BindIdentity,
            TestPortFault::CorruptOutputPqCommitment,
            IdentityStageContractCheck::ProducerOutputReceiptDecoding,
            IdentityStageConformanceDefect::PqKeyCommitmentReceiptDecodeFailed,
        ),
        (
            IdentityStageOperationKind::BindIdentity,
            TestPortFault::CorruptOutputDidAnchor,
            IdentityStageContractCheck::ProducerOutputReceiptDecoding,
            IdentityStageConformanceDefect::DidAnchorReceiptDecodeFailed,
        ),
        (
            IdentityStageOperationKind::RegisterEnvelopeKeys,
            TestPortFault::CorruptOutputEnvelopePublicKey,
            IdentityStageContractCheck::ProducerOutputReceiptDecoding,
            IdentityStageConformanceDefect::EnvelopePublicKeyReceiptDecodeFailed,
        ),
        (
            IdentityStageOperationKind::CoordinateQ17gPairing,
            TestPortFault::CorruptOutputPairwiseEnvelope,
            IdentityStageContractCheck::ProducerOutputReceiptDecoding,
            IdentityStageConformanceDefect::PairwiseSyncEnvelopeReceiptDecodeFailed,
        ),
        (
            IdentityStageOperationKind::RotateAuthority,
            TestPortFault::CorruptOutputPreservedBinding,
            IdentityStageContractCheck::ProducerOutputReceiptDecoding,
            IdentityStageConformanceDefect::PreservedAuthorityBindingReceiptDecodeFailed,
        ),
        (
            IdentityStageOperationKind::AdmitDevice,
            TestPortFault::GrantControlBranchToReader,
            IdentityStageContractCheck::ProducerOutputFormConformance,
            IdentityStageConformanceDefect::DeviceMutationInvariantMismatch,
        ),
        (
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            TestPortFault::CustodyUpgradeDidNotMatchTarget,
            IdentityStageContractCheck::ProducerOutputFormConformance,
            IdentityStageConformanceDefect::CustodyUpgradeOrPurgeInvariantMismatch,
        ),
    ];

    for (op, fault, expected_check, expected_defect) in cases {
        let declaration = build_single_op_declaration(op);
        let call_deps = ConfigurableIdentityStagePort::into_deps(
            ConfigurableIdentityStagePort::new(declaration.clone(), fault),
        );
        let deps = build_identity_stage_contract_deps(
            &call_deps,
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        );

        // Act
        let err = poll_ready(run_identity_stage_producer_contract(
            &deps,
            build_identity_stage_producer_contract_params(
                IdentityStageProducerContractParamsOverrides::default(),
            ),
            build_identity_stage_producer_contract_payload(
                IdentityStageProducerContractPayloadOverrides {
                    fresh_cases: Some(vec![build_case_for_operation(op, 5)]),
                    resume_cases: Some(Vec::new()),
                },
            ),
        ))
        .expect_err("faulted output must fail producer conformance");

        // Assert
        assert_eq!(
            err,
            IdentityStageContractError::OutputConformanceViolation {
                case_index: 0,
                check: expected_check,
                defect: expected_defect,
            },
            "case {fault:?} on {}: unexpected producer conformance error",
            op.name(),
        );
    }
} // producer_contract_detects_every_output_conformance_and_receipt_decode_defect

/// Covers: IW-04@v3, IW-05@v3, BRANCH-PRODUCER-CONTRACT-SECRET-LEAK-IN-DIAGNOSTICS
/// Contract: run_identity_stage_producer_contract fails closed with ProducerSecretFreeDiagnostics / DiagnosticSecretLeak when output Debug rendering leaks raw bytes of a carried secret input.
/// Arrange: CoordinateQ17gPairing declaration and faulted port leaking raw presence_confirmation bytes into pairwise_envelope ciphertext.
/// Act: invoke run_identity_stage_producer_contract.
/// Assert: returns Err(OutputConformanceViolation { case_index: 0, ProducerSecretFreeDiagnostics, DiagnosticSecretLeak }).
#[test]
fn producer_contract_detects_raw_secret_leak_in_output_diagnostics() {
    // Arrange
    let declaration =
        build_single_op_declaration(IdentityStageOperationKind::CoordinateQ17gPairing);
    let call_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::LeakSecretBytesIntoOutput,
    ));
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );

    // Act
    let err = poll_ready(run_identity_stage_producer_contract(
        &deps,
        build_identity_stage_producer_contract_params(
            IdentityStageProducerContractParamsOverrides::default(),
        ),
        build_identity_stage_producer_contract_payload(
            IdentityStageProducerContractPayloadOverrides {
                fresh_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::CoordinateQ17gPairing,
                    9,
                )]),
                resume_cases: Some(Vec::new()),
            },
        ),
    ))
    .expect_err("secret leak in output Debug must fail producer contract");

    // Assert
    assert_eq!(
        err,
        IdentityStageContractError::OutputConformanceViolation {
            case_index: 0,
            check: IdentityStageContractCheck::ProducerSecretFreeDiagnostics,
            defect: IdentityStageConformanceDefect::DiagnosticSecretLeak,
        }
    );
} // producer_contract_detects_raw_secret_leak_in_output_diagnostics

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_identity_stage_producer_contract succeeds across all 11 operations plus ResumeByKey cases when every output passes form-bundle, receipt-decoder, invariant, and secret-free checks.
/// Arrange: full 11-operation declaration, compliant port, all 11 Fresh cases, and 2 ResumeByKey cases.
/// Act: invoke run_identity_stage_producer_contract.
/// Assert: returns Ok with fresh_cases_verified == 11, resume_cases_verified == 2, and verified_operations equal to all 11 IdentityStageOperationKind values.
#[test]
fn producer_contract_succeeds_over_all_eleven_operations_and_resumes() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let call_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::None,
    ));
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );
    let payload = build_identity_stage_producer_contract_payload(
        IdentityStageProducerContractPayloadOverrides {
            fresh_cases: Some(build_all_eleven_fresh_cases()),
            resume_cases: Some(vec![
                build_resume_case_for_operation(IdentityStageOperationKind::BindIdentity, 1),
                build_resume_case_for_operation(IdentityStageOperationKind::RotateAuthority, 11),
            ]),
        },
    );

    // Act
    let summary = poll_ready(run_identity_stage_producer_contract(
        &deps,
        build_identity_stage_producer_contract_params(
            IdentityStageProducerContractParamsOverrides::default(),
        ),
        payload,
    ))
    .expect("compliant member must pass producer contract");

    // Assert
    assert_eq!(summary.fresh_cases_verified, 11);
    assert_eq!(summary.resume_cases_verified, 2);
    assert_eq!(
        summary.verified_operations,
        IdentityStageOperationKind::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
} // producer_contract_succeeds_over_all_eleven_operations_and_resumes
