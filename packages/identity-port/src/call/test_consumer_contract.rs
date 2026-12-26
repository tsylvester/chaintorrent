//! Unit tests for `test-support` [`super::run_identity_consumer_contract`].

use std::collections::BTreeSet;
use std::error::Error as _;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::acceptance::IdentityCompositionRefusal;
use crate::declaration::{
    EscrowIdentityCommitmentFormDescriptor, IdentityCallPayloadOverrides, IdentityIdentifier,
    IdentityMemberDeclarationConstructorParamsOverrides, IdentityOperationKind,
    IdentityPlanParamsOverrides, IdentityPortInput, PublisherAuthorityBindingFormDescriptor,
    build_identity_call_payload, build_identity_member_declaration, build_identity_plan_params,
    build_zero_maintainer_escrow_request,
};
use crate::error::{
    IdentityDisposition, IdentityError, StubIdentityMemberError, StubIdentityMemberErrorOverrides,
    build_stub_identity_member_error,
};

use super::test_consumer_fixtures::{
    build_escrow_consumer_payload, build_publisher_consumer_payload,
    expected_publisher_bound_output_forms, expected_unaccepted_declaration_refusal,
    expected_unaccepted_opaque_member_error,
};
use super::test_fixtures::{FaultMode, deps_for_port, poll_immediate};
use super::{
    IdentityConsumerContractDeps, IdentityConsumerContractFn, IdentityConsumerContractParams,
    IdentityConsumerContractReport, IdentityConsumerExpectedRefusalKind, IdentityContractCase,
    IdentityContractCheck, IdentityContractError, IdentityUnacceptedFormVariant,
    run_identity_consumer_contract,
};

/// Covers: PC-01@v3, PC-02@v3, BRANCH-CONSUMER-CONTRACT-EMPTY-REQUIRED-CASES
/// Contract: run_identity_consumer_contract refuses empty accepted_cases, bound_admitted_cases, outside_bound_cases, or malformed_encoding_cases ahead of invocation.
/// Arrange: valid publisher declaration and four payloads each clearing one required bucket.
/// Act: invoke run_identity_consumer_contract on each payload.
/// Assert: returns EmptyCaseList, EmptyBoundCases, EmptyBoundCases, and EmptyMalformedEncodingCases respectively.
#[test]
fn consumer_contract_rejects_empty_required_case_buckets() {
    // Arrange
    let decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let (call_deps, _) = deps_for_port(decl.clone(), FaultMode::Normal);
    let deps = IdentityConsumerContractDeps { call_deps };
    let base = build_publisher_consumer_payload(&decl);

    let mut empty_accepted = base.clone();
    empty_accepted.accepted_cases.clear();
    let mut empty_bound_admitted = base.clone();
    empty_bound_admitted.bound_admitted_cases.clear();
    let mut empty_outside_bound = base.clone();
    empty_outside_bound.outside_bound_cases.clear();
    let mut empty_malformed = base;
    empty_malformed.malformed_encoding_cases.clear();

    // Act
    let err_accepted = poll_immediate(run_identity_consumer_contract(
        &deps,
        IdentityConsumerContractParams { declaration: &decl },
        empty_accepted,
    ))
    .unwrap_err();
    let err_bound_admitted = poll_immediate(run_identity_consumer_contract(
        &deps,
        IdentityConsumerContractParams { declaration: &decl },
        empty_bound_admitted,
    ))
    .unwrap_err();
    let err_outside_bound = poll_immediate(run_identity_consumer_contract(
        &deps,
        IdentityConsumerContractParams { declaration: &decl },
        empty_outside_bound,
    ))
    .unwrap_err();
    let err_malformed = poll_immediate(run_identity_consumer_contract(
        &deps,
        IdentityConsumerContractParams { declaration: &decl },
        empty_malformed,
    ))
    .unwrap_err();

    // Assert
    assert_eq!(err_accepted, IdentityContractError::EmptyCaseList);
    assert_eq!(err_bound_admitted, IdentityContractError::EmptyBoundCases);
    assert_eq!(err_outside_bound, IdentityContractError::EmptyBoundCases);
    assert_eq!(
        err_malformed,
        IdentityContractError::EmptyMalformedEncodingCases
    );
} // consumer_contract_rejects_empty_required_case_buckets

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-BOUND-FAILURE
/// Contract: run_identity_consumer_contract delegates accepted_cases failures through run_identity_producer_contract and fails closed when any bound_admitted_cases entry is rejected by admission or fails call_identity.
/// Arrange: publisher consumer payload with an unadmitted case placed in bound_admitted_cases and a second payload with incomplete accepted_cases.
/// Act: invoke run_identity_consumer_contract on both payloads.
/// Assert: returns ProducerCaseNotAdmitted for the bad bound case and MissingSupportedOperationCoverage for incomplete accepted_cases.
#[test]
fn consumer_contract_surfaces_accepted_and_bound_admitted_failures() {
    // Arrange
    let decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let (call_deps, _) = deps_for_port(decl.clone(), FaultMode::Normal);
    let deps = IdentityConsumerContractDeps { call_deps };
    let base = build_publisher_consumer_payload(&decl);

    let mut bad_bound = base.clone();
    bad_bound.bound_admitted_cases = vec![IdentityContractCase {
        plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            ..IdentityPlanParamsOverrides::default()
        }),
        call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::CommitEscrow(
                build_zero_maintainer_escrow_request(Default::default()),
            )),
        }),
    }];
    let mut incomplete_accepted = base;
    incomplete_accepted
        .accepted_cases
        .retain(|c| c.plan_params.operation != IdentityOperationKind::VerifyDidAnchor);

    // Act
    let err_bound = poll_immediate(run_identity_consumer_contract(
        &deps,
        IdentityConsumerContractParams { declaration: &decl },
        bad_bound,
    ))
    .unwrap_err();
    let err_accepted = poll_immediate(run_identity_consumer_contract(
        &deps,
        IdentityConsumerContractParams { declaration: &decl },
        incomplete_accepted,
    ))
    .unwrap_err();

    // Assert
    assert_eq!(
        err_bound,
        IdentityContractError::ProducerCaseNotAdmitted {
            case_index: 0,
            refusal: IdentityCompositionRefusal::UnsupportedOperation {
                operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            },
        }
    );
    assert_eq!(
        err_accepted,
        IdentityContractError::MissingSupportedOperationCoverage {
            operation: IdentityOperationKind::VerifyDidAnchor,
        }
    );
} // consumer_contract_surfaces_accepted_and_bound_admitted_failures

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-FORM-VIOLATION-OR-GAP
/// Contract: run_identity_consumer_contract rejects unaccepted_form_cases that are admitted, succeed, return wrong disposition, return non-ReceiptForm/SlotRelation refusal detail or opaque source, retain single-use inputs, or omit any unaccepted closed operation, chain form, posture, or slot-form variant.
/// Arrange: a narrowed publisher declaration tested against normal and faulty ports plus payloads omitting one unaccepted variant at a time.
/// Act: invoke run_identity_consumer_contract across each violation and coverage gap.
/// Assert: each violation returns its exact expected IdentityContractError value by whole-error equality and err_opaque preserves StubIdentityMemberError for Error::source downcasting.
#[test]
fn consumer_contract_enforces_unaccepted_form_refusal_and_complete_variant_coverage() {
    // Arrange
    let decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            accepted_principal_forms: Some(BTreeSet::from([
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ])),
            accepted_publisher_binding_forms: Some(BTreeSet::from([
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ])),
            ..IdentityMemberDeclarationConstructorParamsOverrides::default()
        });
    let base = build_publisher_consumer_payload(&decl);
    let (normal_deps, _) = deps_for_port(decl.clone(), FaultMode::Normal);
    let (succeeds_deps, _) = deps_for_port(decl.clone(), FaultMode::AlwaysSucceedPublisherBound);
    let (wrong_disp_deps, _) = deps_for_port(decl.clone(), FaultMode::UnacceptedWrongDisposition);
    let (wrong_detail_deps, _) = deps_for_port(
        decl.clone(),
        FaultMode::UnacceptedWrongRefusalDetailDeclaration,
    );
    let (opaque_deps, _) = deps_for_port(decl.clone(), FaultMode::UnacceptedOpaqueMemberSource);
    let (retained_deps, _) = deps_for_port(decl.clone(), FaultMode::UnacceptedRetainsSingleUse);

    let mut admitted_in_unaccepted = base.clone();
    admitted_in_unaccepted
        .unaccepted_form_cases
        .insert(0, base.accepted_cases[0].clone());

    let mut missing_op = base.clone();
    missing_op
        .unaccepted_form_cases
        .retain(|c| c.plan_params.operation != IdentityOperationKind::CommitZeroMaintainerEscrow);

    let mut missing_chain = base.clone();
    missing_chain
        .unaccepted_form_cases
        .retain(|c| c.plan_params.chain_forms != SuiteChainFormsIdentifier::Evm);

    let mut missing_posture = base.clone();
    missing_posture.unaccepted_form_cases.retain(|c| {
        c.plan_params.authority_posture != DeploymentAuthorityPosture::FirstFinderEscrow
    });

    let mut missing_handshake = base.clone();
    missing_handshake
        .unaccepted_form_cases
        .retain(|c| match &c.call_payload.input {
            IdentityPortInput::BindPublisher(req) => {
                req.handshake_key_commitment.form_descriptor()
                    != HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner
            }
            IdentityPortInput::CommitEscrow(_)
            | IdentityPortInput::ConstructDid(_)
            | IdentityPortInput::VerifyDid(_) => true,
        });

    // Act
    let run_err = |call_deps, payload| {
        poll_immediate(run_identity_consumer_contract(
            &IdentityConsumerContractDeps { call_deps },
            IdentityConsumerContractParams { declaration: &decl },
            payload,
        ))
        .unwrap_err()
    };
    let err_admitted = run_err(normal_deps.clone(), admitted_in_unaccepted);
    let err_succeeded = run_err(succeeds_deps, base.clone());
    let err_wrong_disp = run_err(wrong_disp_deps, base.clone());
    let err_wrong_detail = run_err(wrong_detail_deps, base.clone());
    let err_opaque = run_err(opaque_deps, base.clone());
    let err_retained = run_err(retained_deps, base);
    let err_missing_op = run_err(normal_deps.clone(), missing_op);
    let err_missing_chain = run_err(normal_deps.clone(), missing_chain);
    let err_missing_posture = run_err(normal_deps.clone(), missing_posture);
    let err_missing_handshake = run_err(normal_deps, missing_handshake);

    // Assert
    assert_eq!(
        err_admitted,
        IdentityContractError::UnacceptedCaseUnexpectedlyAdmitted {
            case_index: 0,
            output_forms: expected_publisher_bound_output_forms(),
        }
    );
    assert_eq!(
        err_succeeded,
        IdentityContractError::UnacceptedCaseUnexpectedlySucceeded {
            case_index: 0,
            output_operation: IdentityOperationKind::BindPublisherAuthority,
        }
    );
    assert_eq!(
        err_wrong_disp,
        IdentityContractError::UnacceptedCaseWrongDisposition {
            case_index: 0,
            actual_disposition: IdentityDisposition::SettledPostEffectFailure,
        }
    );
    assert_eq!(
        err_wrong_detail,
        IdentityContractError::UnacceptedCaseWrongRefusalDetail {
            case_index: 0,
            error: Box::new(expected_unaccepted_declaration_refusal(
                IdentityOperationKind::CommitZeroMaintainerEscrow,
            )),
        }
    );
    assert_eq!(
        err_opaque,
        IdentityContractError::UnacceptedCaseWrongRefusalDetail {
            case_index: 0,
            error: Box::new(expected_unaccepted_opaque_member_error(
                IdentityOperationKind::CommitZeroMaintainerEscrow,
            )),
        }
    );
    let opaque_source = err_opaque
        .source()
        .and_then(|s| s.downcast_ref::<IdentityError>())
        .and_then(|e| e.downcast_member_source_ref::<StubIdentityMemberError>())
        .cloned();
    assert_eq!(
        opaque_source,
        Some(build_stub_identity_member_error(
            StubIdentityMemberErrorOverrides::default(),
        ))
    );
    assert_eq!(
        err_retained,
        IdentityContractError::UnexpectedSingleUseInputRetained {
            case_index: 0,
            retained_count: 1,
        }
    );
    assert_eq!(
        err_missing_op,
        IdentityContractError::MissingUnacceptedOperationCoverage {
            operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
        }
    );
    assert_eq!(
        err_missing_chain,
        IdentityContractError::MissingUnacceptedChainCoverage {
            chain_forms: SuiteChainFormsIdentifier::Evm,
        }
    );
    assert_eq!(
        err_missing_posture,
        IdentityContractError::MissingUnacceptedPostureCoverage {
            posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        }
    );
    assert_eq!(
        err_missing_handshake,
        IdentityContractError::MissingUnacceptedFormCoverage {
            variant: IdentityUnacceptedFormVariant::Handshake(
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            ),
        }
    );
} // consumer_contract_enforces_unaccepted_form_refusal_and_complete_variant_coverage

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CONSUMER-CONTRACT-OUTSIDE-BOUND-OR-MALFORMED-VIOLATION
/// Contract: run_identity_consumer_contract requires every outside_bound_cases and malformed_encoding_cases entry to pass outer-form admission and fail call_identity with ValueRefusal and zero retained single-use inputs.
/// Arrange: publisher consumer payload tested with an unadmitted malformed case, an OutsideOrMalformedSucceeds port, an OutsideOrMalformedWrongDisposition port, and an OutsideOrMalformedRetainsSingleUse port.
/// Act: invoke run_identity_consumer_contract against each fault condition.
/// Assert: returns BoundOrMalformedCaseNotAdmitted, BoundOrMalformedCaseUnexpectedlySucceeded, BoundOrMalformedCaseWrongDisposition, and UnexpectedSingleUseInputRetained respectively.
#[test]
fn consumer_contract_enforces_outside_bound_and_malformed_encoding_value_refusals() {
    // Arrange
    let decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let base = build_publisher_consumer_payload(&decl);
    let (normal_deps, _) = deps_for_port(decl.clone(), FaultMode::Normal);
    let (succeeds_deps, _) = deps_for_port(decl.clone(), FaultMode::OutsideOrMalformedSucceeds);
    let (wrong_disp_deps, _) =
        deps_for_port(decl.clone(), FaultMode::OutsideOrMalformedWrongDisposition);
    let (retained_deps, _) =
        deps_for_port(decl.clone(), FaultMode::OutsideOrMalformedRetainsSingleUse);

    let mut bad_malformed = base.clone();
    bad_malformed.malformed_encoding_cases = vec![IdentityContractCase {
        plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            ..IdentityPlanParamsOverrides::default()
        }),
        call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
            idempotency_key: None,
            input: Some(IdentityPortInput::CommitEscrow(
                build_zero_maintainer_escrow_request(Default::default()),
            )),
        }),
    }];

    // Act
    let err_not_admitted = poll_immediate(run_identity_consumer_contract(
        &IdentityConsumerContractDeps {
            call_deps: normal_deps,
        },
        IdentityConsumerContractParams { declaration: &decl },
        bad_malformed,
    ))
    .unwrap_err();
    let err_succeeded = poll_immediate(run_identity_consumer_contract(
        &IdentityConsumerContractDeps {
            call_deps: succeeds_deps,
        },
        IdentityConsumerContractParams { declaration: &decl },
        base.clone(),
    ))
    .unwrap_err();
    let err_wrong_disp = poll_immediate(run_identity_consumer_contract(
        &IdentityConsumerContractDeps {
            call_deps: wrong_disp_deps,
        },
        IdentityConsumerContractParams { declaration: &decl },
        base.clone(),
    ))
    .unwrap_err();
    let err_retained = poll_immediate(run_identity_consumer_contract(
        &IdentityConsumerContractDeps {
            call_deps: retained_deps,
        },
        IdentityConsumerContractParams { declaration: &decl },
        base,
    ))
    .unwrap_err();

    // Assert
    assert_eq!(
        err_not_admitted,
        IdentityContractError::BoundOrMalformedCaseNotAdmitted {
            case_index: 0,
            expected_refusal_kind: IdentityConsumerExpectedRefusalKind::MalformedEncoding,
            refusal: IdentityCompositionRefusal::UnsupportedOperation {
                operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
            },
        }
    );
    assert_eq!(
        err_succeeded,
        IdentityContractError::BoundOrMalformedCaseUnexpectedlySucceeded {
            case_index: 0,
            expected_refusal_kind: IdentityConsumerExpectedRefusalKind::OutsideDeclaredBound,
            output_operation: IdentityOperationKind::BindPublisherAuthority,
        }
    );
    assert_eq!(
        err_wrong_disp,
        IdentityContractError::BoundOrMalformedCaseWrongDisposition {
            case_index: 0,
            expected_refusal_kind: IdentityConsumerExpectedRefusalKind::OutsideDeclaredBound,
            actual_disposition: IdentityDisposition::AmbiguousInFlightFailure,
        }
    );
    assert_eq!(
        err_retained,
        IdentityContractError::UnexpectedSingleUseInputRetained {
            case_index: 0,
            retained_count: 1,
        }
    );
} // consumer_contract_enforces_outside_bound_and_malformed_encoding_value_refusals

/// Covers: IW-01@v3, IW-03@v3, PC-01@v3, PC-02@v3, S42@v3, BRANCH-CONSUMER-CONTRACT-PASSED
/// Contract: When accepted, bound-admitted, unaccepted-form, outside-bound, and malformed-encoding buckets satisfy every contract invariant, run_identity_consumer_contract returns Ok(IdentityConsumerContractReport) with all eight IdentityContractCheck milestones passed.
/// Arrange: full ExplicitPublisher and narrowed FirstFinderEscrow declarations with complete five-bucket payloads.
/// Act: invoke run_identity_consumer_contract (via IdentityConsumerContractFn) for both declarations.
/// Assert: both return exact IdentityConsumerContractReport values carrying verified bucket counts, covered operations/chains, and all eight checks in IdentityContractCheck::ALL.
#[test]
fn consumer_contract_passes_all_eight_checks_for_publisher_and_escrow() {
    // Arrange
    let runner: IdentityConsumerContractFn = run_identity_consumer_contract;
    let pub_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let (pub_call_deps, _) = deps_for_port(pub_decl.clone(), FaultMode::Normal);
    let pub_payload = build_publisher_consumer_payload(&pub_decl);
    let pub_counts = (
        pub_payload.accepted_cases.len(),
        pub_payload.bound_admitted_cases.len(),
        pub_payload.unaccepted_form_cases.len(),
        pub_payload.outside_bound_cases.len(),
        pub_payload.malformed_encoding_cases.len(),
    );

    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            accepted_principal_forms: Some(BTreeSet::from([
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ])),
            accepted_escrow_forms: Some(BTreeSet::from([
                EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            ])),
            accepted_upstream_attestation_presences: Some(BTreeSet::from([
                UpstreamAttestationPresence::RecordedAbsence,
            ])),
            ..IdentityMemberDeclarationConstructorParamsOverrides::default()
        });
    let (escrow_call_deps, _) = deps_for_port(escrow_decl.clone(), FaultMode::Normal);
    let escrow_payload = build_escrow_consumer_payload(&escrow_decl);
    let escrow_counts = (
        escrow_payload.accepted_cases.len(),
        escrow_payload.bound_admitted_cases.len(),
        escrow_payload.unaccepted_form_cases.len(),
        escrow_payload.outside_bound_cases.len(),
        escrow_payload.malformed_encoding_cases.len(),
    );

    // Act
    let pub_report = poll_immediate(runner(
        &IdentityConsumerContractDeps {
            call_deps: pub_call_deps,
        },
        IdentityConsumerContractParams {
            declaration: &pub_decl,
        },
        pub_payload,
    ))
    .expect("complete publisher consumer contract passes");
    let escrow_report = poll_immediate(runner(
        &IdentityConsumerContractDeps {
            call_deps: escrow_call_deps,
        },
        IdentityConsumerContractParams {
            declaration: &escrow_decl,
        },
        escrow_payload,
    ))
    .expect("complete escrow consumer contract passes");

    // Assert
    let all_checks = BTreeSet::from(IdentityContractCheck::ALL);
    assert_eq!(
        pub_report,
        IdentityConsumerContractReport {
            identifier: IdentityIdentifier::PublisherAuthority,
            accepted_cases_verified: pub_counts.0,
            bound_admitted_cases_verified: pub_counts.1,
            unaccepted_form_cases_verified: pub_counts.2,
            outside_bound_cases_verified: pub_counts.3,
            malformed_encoding_cases_verified: pub_counts.4,
            covered_operations: BTreeSet::from([
                IdentityOperationKind::BindPublisherAuthority,
                IdentityOperationKind::ConstructDidAnchor,
                IdentityOperationKind::VerifyDidAnchor,
            ]),
            covered_chain_forms: BTreeSet::from([
                SuiteChainFormsIdentifier::Evm,
                SuiteChainFormsIdentifier::ChainPq,
            ]),
            checks_passed: all_checks.clone(),
        }
    );
    assert_eq!(
        escrow_report,
        IdentityConsumerContractReport {
            identifier: IdentityIdentifier::Escrow,
            accepted_cases_verified: escrow_counts.0,
            bound_admitted_cases_verified: escrow_counts.1,
            unaccepted_form_cases_verified: escrow_counts.2,
            outside_bound_cases_verified: escrow_counts.3,
            malformed_encoding_cases_verified: escrow_counts.4,
            covered_operations: BTreeSet::from([IdentityOperationKind::CommitZeroMaintainerEscrow]),
            covered_chain_forms: BTreeSet::from([SuiteChainFormsIdentifier::ChainPq]),
            checks_passed: all_checks,
        }
    );
} // consumer_contract_passes_all_eight_checks_for_publisher_and_escrow
