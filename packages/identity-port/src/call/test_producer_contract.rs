//! Unit tests for `test-support` [`super::run_identity_producer_contract`].

use std::collections::BTreeSet;
use std::error::Error as _;
use std::sync::atomic::Ordering;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::IdentityCompositionRefusal;
use crate::declaration::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor,
    IdentityCallPayloadOverrides, IdentityDeclarationError, IdentityIdentifier,
    IdentityMemberDeclarationConstructorParamsOverrides, IdentityOperationKind,
    IdentityPlanParamsOverrides, IdentityPortInput, PublisherAuthorityBindingFormDescriptor,
    ZeroMaintainerEscrowRequestOverrides, build_identity_call_payload,
    build_identity_member_declaration, build_identity_plan_params,
    build_zero_maintainer_escrow_request,
};
use crate::error::{
    IdentityError, IdentityRecoverableDisposition, IdentityRecoverableMemberSourceErrorParams,
    IdentityRecoveryAction, StubIdentityMemberError, StubIdentityMemberErrorOverrides,
    build_stub_identity_member_error,
};

use super::test_fixtures::{
    FaultMode, build_complete_escrow_cases, build_complete_publisher_cases,
    build_secret_single_use_input, deps_for_port, poll_immediate,
};
use super::{
    IdentityContractCase, IdentityContractCheck, IdentityContractError,
    IdentityProducerContractDeps, IdentityProducerContractFn, IdentityProducerContractParams,
    IdentityProducerContractPayload, IdentityProducerContractReport,
    run_identity_producer_contract,
};

/// Covers: PC-01@v3, PC-02@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-CASES
/// Contract: run_identity_producer_contract refuses an empty case list ahead of invocation with IdentityContractError::EmptyCaseList.
/// Arrange: valid publisher declaration, registered port with invocation counter, and empty cases Vec.
/// Act: invoke run_identity_producer_contract.
/// Assert: returns Err(IdentityContractError::EmptyCaseList) and never calls the port.
#[test]
fn producer_contract_rejects_empty_cases() {
    // Arrange
    let decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let (call_deps, count) = deps_for_port(decl.clone(), FaultMode::Normal);
    let deps = IdentityProducerContractDeps { call_deps };

    // Act
    let err = poll_immediate(run_identity_producer_contract(
        &deps,
        IdentityProducerContractParams { declaration: &decl },
        IdentityProducerContractPayload { cases: Vec::new() },
    ))
    .unwrap_err();

    // Assert
    assert_eq!(err, IdentityContractError::EmptyCaseList);
    assert_eq!(count.load(Ordering::SeqCst), 0);
} // producer_contract_rejects_empty_cases

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, BRANCH-PRODUCER-CONTRACT-CASE-NOT-ADMITTED
/// Contract: run_identity_producer_contract runs admit_identity_composition ahead of call_identity and fails closed with ProducerCaseNotAdmitted without invoking the port.
/// Arrange: publisher declaration supporting ExplicitPublisher and a case requesting unsupported CommitZeroMaintainerEscrow.
/// Act: invoke run_identity_producer_contract.
/// Assert: returns Err(ProducerCaseNotAdmitted { case_index: 0, refusal: UnsupportedOperation { .. } }) and port invocation count remains 0.
#[test]
fn producer_contract_rejects_unadmitted_case_before_invocation() {
    // Arrange
    let decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let (call_deps, count) = deps_for_port(decl.clone(), FaultMode::Normal);
    let deps = IdentityProducerContractDeps { call_deps };
    let bad_case = IdentityContractCase {
        plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            ..IdentityPlanParamsOverrides::default()
        }),
        call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::CommitEscrow(
                build_zero_maintainer_escrow_request(
                    ZeroMaintainerEscrowRequestOverrides::default(),
                ),
            )),
        }),
    };

    // Act
    let err = poll_immediate(run_identity_producer_contract(
        &deps,
        IdentityProducerContractParams { declaration: &decl },
        IdentityProducerContractPayload {
            cases: vec![bad_case],
        },
    ))
    .unwrap_err();

    // Assert
    assert_eq!(
        err,
        IdentityContractError::ProducerCaseNotAdmitted {
            case_index: 0,
            refusal: IdentityCompositionRefusal::UnsupportedOperation {
                operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            },
        }
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
} // producer_contract_rejects_unadmitted_case_before_invocation

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-PRODUCER-CONTRACT-CALL-OR-OUTPUT-FAILURE
/// Contract: For an admitted producer case, run_identity_producer_contract surfaces call_identity failures as ProducerCallFailed, mismatched output operations as ProducerOutputOperationMismatch, and failed decode_receipt checks as ProducerOutputReceiptDecodeFailed.
/// Arrange: single-case publisher declaration wired separately to AlwaysMemberSourcePreEffect, WrongOutputOperation, and WrongOutputFormDescriptor ports.
/// Act: run run_identity_producer_contract against each faulty port.
/// Assert: returns ProducerCallFailed (preserving StubIdentityMemberError source), ProducerOutputOperationMismatch, and ProducerOutputReceiptDecodeFailed respectively.
#[test]
fn producer_contract_surfaces_call_failure_operation_mismatch_and_receipt_decode_failure() {
    // Arrange
    let decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                IdentityOperationKind::BindPublisherAuthority,
            ])),
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            accepted_principal_forms: Some(BTreeSet::from([
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ])),
            accepted_publisher_binding_forms: Some(BTreeSet::from([
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ])),
            ..IdentityMemberDeclarationConstructorParamsOverrides::default()
        });
    let cases = build_complete_publisher_cases(&decl);
    let (fail_deps, _) = deps_for_port(decl.clone(), FaultMode::AlwaysMemberSourcePreEffect);
    let (mismatch_deps, _) = deps_for_port(decl.clone(), FaultMode::WrongOutputOperation);
    let (decode_deps, _) = deps_for_port(decl.clone(), FaultMode::WrongOutputFormDescriptor);

    // Act
    let call_failed = poll_immediate(run_identity_producer_contract(
        &IdentityProducerContractDeps {
            call_deps: fail_deps,
        },
        IdentityProducerContractParams { declaration: &decl },
        IdentityProducerContractPayload {
            cases: cases.clone(),
        },
    ))
    .unwrap_err();
    let op_mismatch = poll_immediate(run_identity_producer_contract(
        &IdentityProducerContractDeps {
            call_deps: mismatch_deps,
        },
        IdentityProducerContractParams { declaration: &decl },
        IdentityProducerContractPayload {
            cases: cases.clone(),
        },
    ))
    .unwrap_err();
    let decode_failed = poll_immediate(run_identity_producer_contract(
        &IdentityProducerContractDeps {
            call_deps: decode_deps,
        },
        IdentityProducerContractParams { declaration: &decl },
        IdentityProducerContractPayload { cases },
    ))
    .unwrap_err();

    // Assert
    let (_, expected_wrapper) = build_secret_single_use_input();
    let expected_call_failed = IdentityContractError::ProducerCallFailed {
        case_index: 0,
        error: Box::new(IdentityError::from_recoverable_member_source(
            IdentityRecoverableMemberSourceErrorParams {
                disposition: IdentityRecoverableDisposition::PreEffectFailure,
                operation: IdentityOperationKind::BindPublisherAuthority,
                capability_layer: crate::declaration::IdentityCapabilityLayer::PostQuantumAnchor,
                recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
                member_source: Box::new(build_stub_identity_member_error(
                    StubIdentityMemberErrorOverrides {
                        reason: Some("injected-member-fault".to_owned()),
                    },
                )),
                unconsumed_single_use_inputs: vec![expected_wrapper],
            },
        )),
    };
    assert_eq!(call_failed, expected_call_failed);
    let downcast_member = call_failed
        .source()
        .and_then(|s| s.downcast_ref::<IdentityError>())
        .and_then(|e| e.downcast_member_source_ref::<StubIdentityMemberError>())
        .cloned();
    assert_eq!(
        downcast_member,
        Some(StubIdentityMemberError {
            reason: "injected-member-fault".to_owned(),
        })
    );
    assert_eq!(
        op_mismatch,
        IdentityContractError::ProducerOutputOperationMismatch {
            case_index: 0,
            expected_operation: IdentityOperationKind::BindPublisherAuthority,
            actual_operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
        }
    );
    assert_eq!(
        decode_failed,
        IdentityContractError::ProducerOutputReceiptDecodeFailed {
            case_index: 0,
            error: IdentityDeclarationError::PublisherAuthorityBindingFormMismatch {
                expected_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                actual_form: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
            },
        }
    );
} // producer_contract_surfaces_call_failure_operation_mismatch_and_receipt_decode_failure

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-PRODUCER-CONTRACT-INCOMPLETE-COVERAGE
/// Contract: run_identity_producer_contract fails closed whenever any declared supported operation, accepted chain form, publisher binding form, escrow form, or DID record form is left uncovered.
/// Arrange: publisher and escrow declarations paired with case sets each omitting exactly one declared obligation.
/// Act: invoke run_identity_producer_contract on each incomplete case set.
/// Assert: returns the exact MissingSupportedOperationCoverage, MissingAcceptedChainCoverage, MissingAcceptedPublisherBindingFormCoverage, MissingAcceptedEscrowFormCoverage, and MissingAcceptedDidRecordFormCoverage errors.
#[test]
fn producer_contract_detects_missing_declared_coverage_across_all_sets() {
    // Arrange
    let pub_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let (pub_call_deps, _) = deps_for_port(pub_decl.clone(), FaultMode::Normal);
    let pub_deps = IdentityProducerContractDeps {
        call_deps: pub_call_deps,
    };
    let all_pub_cases = build_complete_publisher_cases(&pub_decl);

    let missing_op_cases: Vec<IdentityContractCase> = all_pub_cases
        .iter()
        .filter(|c| c.plan_params.operation != IdentityOperationKind::VerifyDidAnchor)
        .cloned()
        .collect();
    let missing_binding_form_cases: Vec<IdentityContractCase> = all_pub_cases
        .iter()
        .filter(|c| match &c.call_payload.input {
            IdentityPortInput::BindPublisher(req) => {
                req.binding_form
                    != PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher
            }
            IdentityPortInput::CommitEscrow(_)
            | IdentityPortInput::ConstructDid(_)
            | IdentityPortInput::VerifyDid(_) => true,
        })
        .cloned()
        .collect();
    let missing_did_construct_cases: Vec<IdentityContractCase> = all_pub_cases
        .iter()
        .filter(|c| match &c.call_payload.input {
            IdentityPortInput::ConstructDid(req) => {
                req.did_record_form != DidAnchorRecordFormDescriptor::ChainPqMultikey
            }
            IdentityPortInput::BindPublisher(_)
            | IdentityPortInput::CommitEscrow(_)
            | IdentityPortInput::VerifyDid(_) => true,
        })
        .cloned()
        .collect();
    let missing_did_verify_cases: Vec<IdentityContractCase> = all_pub_cases
        .iter()
        .filter(|c| match &c.call_payload.input {
            IdentityPortInput::VerifyDid(req) => {
                req.did_record.form_descriptor()
                    != DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest
            }
            IdentityPortInput::BindPublisher(_)
            | IdentityPortInput::CommitEscrow(_)
            | IdentityPortInput::ConstructDid(_) => true,
        })
        .cloned()
        .collect();

    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..IdentityMemberDeclarationConstructorParamsOverrides::default()
        });
    let (escrow_call_deps, _) = deps_for_port(escrow_decl.clone(), FaultMode::Normal);
    let escrow_deps = IdentityProducerContractDeps {
        call_deps: escrow_call_deps,
    };
    let all_escrow_cases = build_complete_escrow_cases(&escrow_decl);
    let missing_chain_cases: Vec<IdentityContractCase> = all_escrow_cases
        .iter()
        .filter(|c| c.plan_params.chain_forms != SuiteChainFormsIdentifier::Evm)
        .cloned()
        .collect();
    let missing_escrow_form_cases: Vec<IdentityContractCase> = all_escrow_cases
        .iter()
        .filter(|c| match &c.call_payload.input {
            IdentityPortInput::CommitEscrow(req) => {
                req.escrow_form
                    != EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement
            }
            IdentityPortInput::BindPublisher(_)
            | IdentityPortInput::ConstructDid(_)
            | IdentityPortInput::VerifyDid(_) => true,
        })
        .cloned()
        .collect();

    // Act
    let err_op = poll_immediate(run_identity_producer_contract(
        &pub_deps,
        IdentityProducerContractParams {
            declaration: &pub_decl,
        },
        IdentityProducerContractPayload {
            cases: missing_op_cases,
        },
    ))
    .unwrap_err();
    let err_chain = poll_immediate(run_identity_producer_contract(
        &escrow_deps,
        IdentityProducerContractParams {
            declaration: &escrow_decl,
        },
        IdentityProducerContractPayload {
            cases: missing_chain_cases,
        },
    ))
    .unwrap_err();
    let err_binding = poll_immediate(run_identity_producer_contract(
        &pub_deps,
        IdentityProducerContractParams {
            declaration: &pub_decl,
        },
        IdentityProducerContractPayload {
            cases: missing_binding_form_cases,
        },
    ))
    .unwrap_err();
    let err_escrow = poll_immediate(run_identity_producer_contract(
        &escrow_deps,
        IdentityProducerContractParams {
            declaration: &escrow_decl,
        },
        IdentityProducerContractPayload {
            cases: missing_escrow_form_cases,
        },
    ))
    .unwrap_err();
    let err_did_construct = poll_immediate(run_identity_producer_contract(
        &pub_deps,
        IdentityProducerContractParams {
            declaration: &pub_decl,
        },
        IdentityProducerContractPayload {
            cases: missing_did_construct_cases,
        },
    ))
    .unwrap_err();
    let err_did_verify = poll_immediate(run_identity_producer_contract(
        &pub_deps,
        IdentityProducerContractParams {
            declaration: &pub_decl,
        },
        IdentityProducerContractPayload {
            cases: missing_did_verify_cases,
        },
    ))
    .unwrap_err();

    // Assert
    assert_eq!(
        err_op,
        IdentityContractError::MissingSupportedOperationCoverage {
            operation: IdentityOperationKind::VerifyDidAnchor,
        }
    );
    assert_eq!(
        err_chain,
        IdentityContractError::MissingAcceptedChainCoverage {
            chain_forms: SuiteChainFormsIdentifier::Evm,
        }
    );
    assert_eq!(
        err_binding,
        IdentityContractError::MissingAcceptedPublisherBindingFormCoverage {
            binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
        }
    );
    assert_eq!(
        err_escrow,
        IdentityContractError::MissingAcceptedEscrowFormCoverage {
            escrow_form: EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
        }
    );
    assert_eq!(
        err_did_construct,
        IdentityContractError::MissingAcceptedDidRecordFormCoverage {
            operation: IdentityOperationKind::ConstructDidAnchor,
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqMultikey,
        }
    );
    assert_eq!(
        err_did_verify,
        IdentityContractError::MissingAcceptedDidRecordFormCoverage {
            operation: IdentityOperationKind::VerifyDidAnchor,
            did_record_form: DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest,
        }
    );
} // producer_contract_detects_missing_declared_coverage_across_all_sets

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-PRODUCER-CONTRACT-PASSED
/// Contract: When all submitted cases pass admission, call_identity, and decode_receipt and cover every declared operation, chain form, and output form descriptor, run_identity_producer_contract returns Ok(IdentityProducerContractReport).
/// Arrange: full ExplicitPublisher and FirstFinderEscrow declarations with complete case sets.
/// Act: invoke run_identity_producer_contract (via IdentityProducerContractFn) for both declarations.
/// Assert: each returns the exact expected IdentityProducerContractReport with cases_verified, covered_operations, covered_chain_forms, and all three producer checks_passed.
#[test]
fn producer_contract_passes_for_complete_publisher_and_escrow_declarations() {
    // Arrange
    let runner: IdentityProducerContractFn = run_identity_producer_contract;
    let pub_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let (pub_call_deps, _) = deps_for_port(pub_decl.clone(), FaultMode::Normal);
    let pub_cases = build_complete_publisher_cases(&pub_decl);
    let pub_case_count = pub_cases.len();

    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..IdentityMemberDeclarationConstructorParamsOverrides::default()
        });
    let (escrow_call_deps, _) = deps_for_port(escrow_decl.clone(), FaultMode::Normal);
    let escrow_cases = build_complete_escrow_cases(&escrow_decl);
    let escrow_case_count = escrow_cases.len();

    // Act
    let pub_report = poll_immediate(runner(
        &IdentityProducerContractDeps {
            call_deps: pub_call_deps,
        },
        IdentityProducerContractParams {
            declaration: &pub_decl,
        },
        IdentityProducerContractPayload { cases: pub_cases },
    ))
    .expect("complete publisher producer contract passes");
    let escrow_report = poll_immediate(runner(
        &IdentityProducerContractDeps {
            call_deps: escrow_call_deps,
        },
        IdentityProducerContractParams {
            declaration: &escrow_decl,
        },
        IdentityProducerContractPayload {
            cases: escrow_cases,
        },
    ))
    .expect("complete escrow producer contract passes");

    // Assert
    let expected_checks = BTreeSet::from([
        IdentityContractCheck::ProducerCaseAdmitted,
        IdentityContractCheck::ProducerOutputReceiptDecoded,
        IdentityContractCheck::ProducerDeclaredCoverageComplete,
    ]);
    assert_eq!(
        pub_report,
        IdentityProducerContractReport {
            identifier: IdentityIdentifier::PublisherAuthority,
            cases_verified: pub_case_count,
            covered_operations: BTreeSet::from([
                IdentityOperationKind::BindPublisherAuthority,
                IdentityOperationKind::ConstructDidAnchor,
                IdentityOperationKind::VerifyDidAnchor,
            ]),
            covered_chain_forms: BTreeSet::from([
                SuiteChainFormsIdentifier::Evm,
                SuiteChainFormsIdentifier::ChainPq,
            ]),
            checks_passed: expected_checks.clone(),
        }
    );
    assert_eq!(
        escrow_report,
        IdentityProducerContractReport {
            identifier: IdentityIdentifier::Escrow,
            cases_verified: escrow_case_count,
            covered_operations: BTreeSet::from([IdentityOperationKind::CommitZeroMaintainerEscrow]),
            covered_chain_forms: BTreeSet::from([
                SuiteChainFormsIdentifier::Evm,
                SuiteChainFormsIdentifier::ChainPq,
            ]),
            checks_passed: expected_checks,
        }
    );
} // producer_contract_passes_for_complete_publisher_and_escrow_declarations
