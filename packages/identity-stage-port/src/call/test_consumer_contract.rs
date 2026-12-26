//! Unit tests covering all ten branches of [`super::run_identity_stage_consumer_contract`].

use std::error::Error;

use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    build_handshake_key_commitment,
};

use crate::acceptance::IdentityStageCompositionRefusal;
use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputSlot,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    build_identity_stage_member_declaration,
};
use crate::error::IdentityStageDisposition;

use super::interface_contract::{
    IdentityStageContractCheck, IdentityStageContractError, MAX_CONTRACT_SAMPLES_PER_SLOT,
    MIN_CONTRACT_SAMPLES_PER_SLOT,
};
use super::mock::{
    IdentityStageBindBaselineOverrides, IdentityStageCallDepsOverrides,
    IdentityStageConsumerBaselinesOverrides, IdentityStageConsumerContractParamsOverrides,
    IdentityStageConsumerContractPayloadOverrides, IdentityStageContractDepsOverrides,
    build_identity_stage_bind_baseline, build_identity_stage_call_deps,
    build_identity_stage_consumer_baselines, build_identity_stage_consumer_contract_params,
    build_identity_stage_consumer_contract_payload, build_identity_stage_contract_deps,
};
use super::run_identity_stage_consumer_contract;
use super::test_support::{
    ConfigurableIdentityStagePort, TestPortFault, build_all_eleven_fresh_cases,
    build_case_for_operation, build_resume_case_for_operation, build_single_op_declaration,
    poll_ready,
};

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-COVERAGE
/// Contract: run_identity_stage_consumer_contract refuses out-of-range sample counts (0 and 65), empty accepted_cases, misplaced envelopes, incomplete operation coverage, missing required baselines, and baselines failing acceptance (exposing refusal via Error::source()).
/// Arrange: full 11-operation declaration with wired compliant deps, plus invalid params/payload combinations.
/// Act: invoke run_identity_stage_consumer_contract on each invalid input.
/// Assert: returns InvalidSampleCount (0 and 65), EmptyFreshCases, UnexpectedEnvelopeKind (both fresh-slot and resume-slot), MissingAcceptedOperationCoverage, MissingConsumerBaseline, and ConsumerBaselineRejectedByAcceptance with downcastable Error::source().
#[test]
fn consumer_contract_refuses_invalid_params_coverage_and_baselines() {
    // Arrange
    let full_decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let call_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        full_decl.clone(),
        TestPortFault::None,
    ));
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &full_decl,
        IdentityStageContractDepsOverrides::default(),
    );

    // Act
    let zero_samples = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides {
                malformed_samples_per_slot: Some(0),
                ..IdentityStageConsumerContractParamsOverrides::default()
            },
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(build_all_eleven_fresh_cases()),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("0 samples must fail");

    let over_samples = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides {
                malformed_samples_per_slot: Some(MAX_CONTRACT_SAMPLES_PER_SLOT + 1),
                ..IdentityStageConsumerContractParamsOverrides::default()
            },
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(build_all_eleven_fresh_cases()),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("65 samples must fail");

    let empty_err = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(Vec::new()),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("empty accepted_cases must fail");

    let resume_in_accepted_err = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_resume_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("ResumeByKey in accepted_cases must fail");

    let fresh_in_resume_err = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(build_all_eleven_fresh_cases()),
                accepted_resume_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    50,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("Fresh in accepted_resume_cases must fail");

    let partial_cases: Vec<_> = build_all_eleven_fresh_cases()
        .into_iter()
        .filter(|c| {
            c.plan_params.operation_kind() != IdentityStageOperationKind::RegisterEnvelopeKeys
                && c.plan_params.operation_kind() != IdentityStageOperationKind::RotateAuthority
        })
        .collect();
    let missing_op_err = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(partial_cases),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("incomplete operation coverage must fail");

    let missing_baseline_err = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(build_all_eleven_fresh_cases()),
                baselines: Some(build_identity_stage_consumer_baselines(
                    IdentityStageConsumerBaselinesOverrides {
                        coordinate_q17g_pairing: Some(None),
                        ..IdentityStageConsumerBaselinesOverrides::default()
                    },
                )),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("missing required pairing baseline must fail");

    let bad_baseline = build_identity_stage_bind_baseline(IdentityStageBindBaselineOverrides {
        handshake_key_commitment: Some(build_handshake_key_commitment(
            HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
                view: None,
            },
        )),
        ..IdentityStageBindBaselineOverrides::default()
    });
    let rejected_baseline_err = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(build_all_eleven_fresh_cases()),
                baselines: Some(build_identity_stage_consumer_baselines(
                    IdentityStageConsumerBaselinesOverrides {
                        bind_identity: Some(Some(bad_baseline)),
                        ..IdentityStageConsumerBaselinesOverrides::default()
                    },
                )),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("baseline failing acceptance must fail");

    // Assert
    assert_eq!(
        zero_samples,
        IdentityStageContractError::InvalidSampleCount {
            actual_samples: 0,
            min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
            max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
        }
    );
    assert_eq!(
        over_samples,
        IdentityStageContractError::InvalidSampleCount {
            actual_samples: 65,
            min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
            max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
        }
    );
    assert_eq!(empty_err, IdentityStageContractError::EmptyFreshCases);
    assert_eq!(
        resume_in_accepted_err,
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
    assert_eq!(
        missing_baseline_err,
        IdentityStageContractError::MissingConsumerBaseline {
            operation: IdentityStageOperationKind::CoordinateQ17gPairing,
        }
    );
    let expected_refusal = IdentityStageCompositionRefusal::HandshakeFormMismatch {
        slot: IdentityStageInputSlot::HandshakeKeyCommitment,
        expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
    };
    assert_eq!(
        rejected_baseline_err,
        IdentityStageContractError::ConsumerBaselineRejectedByAcceptance {
            operation: IdentityStageOperationKind::BindIdentity,
            refusal: expected_refusal.clone(),
        }
    );
    assert_eq!(
        rejected_baseline_err
            .source()
            .and_then(|s| s.downcast_ref::<IdentityStageCompositionRefusal>()),
        Some(&expected_refusal)
    );
} // consumer_contract_refuses_invalid_params_coverage_and_baselines

/// Covers: IW-01@v3, BRANCH-CONSUMER-CONTRACT-UNSELECTED-IDENTIFIER
/// Contract: run_identity_stage_consumer_contract refuses an unregistered identifier in call_deps.members with UnselectedContractIdentifier.
/// Arrange: BindIdentity declaration, empty IdentityStageCallDeps, valid BindIdentity case and baseline.
/// Act: invoke run_identity_stage_consumer_contract.
/// Assert: returns Err(IdentityStageContractError::UnselectedContractIdentifier { identifier: AccountLifecycle }).
#[test]
fn consumer_contract_refuses_unregistered_member_identifier() {
    // Arrange
    let declaration = build_single_op_declaration(IdentityStageOperationKind::BindIdentity);
    let call_deps = build_identity_stage_call_deps(IdentityStageCallDepsOverrides::default());
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );

    // Act
    let err = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("unregistered identifier must fail");

    // Assert
    assert_eq!(
        err,
        IdentityStageContractError::UnselectedContractIdentifier {
            identifier: IdentityStageIdentifier::AccountLifecycle,
        }
    );
} // consumer_contract_refuses_unregistered_member_identifier

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILED
/// Contract: run_identity_stage_consumer_contract returns ConsumerAcceptedCaseFailed on Fresh case failure and ResumeCallFailed on ResumeByKey failure.
/// Arrange: BindIdentity declaration wired to ReturnMemberPreEffectError and FailResumeCall ports.
/// Act: invoke run_identity_stage_consumer_contract on both faulted ports.
/// Assert: returns ConsumerAcceptedCaseFailed and ResumeCallFailed with exact disposition and member-source metadata.
#[test]
fn consumer_contract_reports_accepted_fresh_and_resume_case_failures() {
    // Arrange
    let declaration = build_single_op_declaration(IdentityStageOperationKind::BindIdentity);
    let fresh_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::ReturnMemberPreEffectError,
    ));
    let resume_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::FailResumeCall,
    ));

    // Act
    let fresh_err = poll_ready(run_identity_stage_consumer_contract(
        &build_identity_stage_contract_deps(
            &fresh_deps,
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("accepted fresh failure must fail");

    let resume_err = poll_ready(run_identity_stage_consumer_contract(
        &build_identity_stage_contract_deps(
            &resume_deps,
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                accepted_resume_cases: Some(vec![build_resume_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("accepted resume failure must fail");

    // Assert
    assert_eq!(
        fresh_err,
        IdentityStageContractError::ConsumerAcceptedCaseFailed {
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
} // consumer_contract_reports_accepted_fresh_and_resume_case_failures

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-VARIANT-VIOLATION
/// Contract: run_identity_stage_consumer_contract fails closed with UnacceptedVariantAdmitted when a member admits a closed descriptor variant outside declaration's accepted sets (e.g., AnySchemeSigner on BindIdentity).
/// Arrange: BindIdentity declaration (accepting only PostQuantumOrHybridHandshake and LaunchStageHandshake) wired to AdmitUnacceptedHandshakeForm port.
/// Act: invoke run_identity_stage_consumer_contract.
/// Assert: returns Err(UnacceptedVariantAdmitted { check: ConsumerUnacceptedVariantRefusal, slot: HandshakeKeyCommitment }).
#[test]
fn consumer_contract_detects_admitted_unaccepted_descriptor_variant() {
    // Arrange
    let declaration = build_single_op_declaration(IdentityStageOperationKind::BindIdentity);
    let call_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::AdmitUnacceptedHandshakeForm,
    ));
    let deps = build_identity_stage_contract_deps(
        &call_deps,
        &declaration,
        IdentityStageContractDepsOverrides::default(),
    );

    // Act
    let err = poll_ready(run_identity_stage_consumer_contract(
        &deps,
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::BindIdentity,
                    1,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("admitting unaccepted handshake form must fail");

    // Assert
    assert_eq!(
        err,
        IdentityStageContractError::UnacceptedVariantAdmitted {
            check: IdentityStageContractCheck::ConsumerUnacceptedVariantRefusal,
            slot: IdentityStageInputSlot::HandshakeKeyCommitment,
        }
    );
} // consumer_contract_detects_admitted_unaccepted_descriptor_variant

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, EC-04@v3, BRANCH-CONSUMER-CONTRACT-BOUND-ENFORCEMENT-VIOLATION
/// Contract: run_identity_stage_consumer_contract fails closed with DeclaredBoundAdmittanceViolation when a member refuses an at-bound PurgeRevokedDeviceLocalState call and with DeclaredBoundRefusalViolation when a member admits an out-of-bound shallower SettlementTierIdentifier.
/// Arrange: PurgeRevokedDeviceLocalState declaration wired to RefuseAtBoundPurge and AdmitShallowRevocationTier faulted ports.
/// Act: invoke run_identity_stage_consumer_contract on both faulted ports.
/// Assert: returns DeclaredBoundAdmittanceViolation and DeclaredBoundRefusalViolation on RevocationStateView respectively.
#[test]
fn consumer_contract_detects_bound_admittance_and_refusal_violations() {
    // Arrange
    let declaration =
        build_single_op_declaration(IdentityStageOperationKind::PurgeRevokedDeviceLocalState);
    let admit_fail_deps = ConfigurableIdentityStagePort::into_deps(
        ConfigurableIdentityStagePort::new(declaration.clone(), TestPortFault::RefuseAtBoundPurge),
    );
    let refuse_fail_deps =
        ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
            declaration.clone(),
            TestPortFault::AdmitShallowRevocationTier,
        ));

    // Act
    let admit_err = poll_ready(run_identity_stage_consumer_contract(
        &build_identity_stage_contract_deps(
            &admit_fail_deps,
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
                    8,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("refusing at-bound purge must fail");

    let refuse_err = poll_ready(run_identity_stage_consumer_contract(
        &build_identity_stage_contract_deps(
            &refuse_fail_deps,
            &declaration,
            IdentityStageContractDepsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_params(
            IdentityStageConsumerContractParamsOverrides::default(),
        ),
        build_identity_stage_consumer_contract_payload(
            IdentityStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_case_for_operation(
                    IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
                    8,
                )]),
                ..IdentityStageConsumerContractPayloadOverrides::default()
            },
        ),
    ))
    .expect_err("admitting shallower revocation tier must fail");

    // Assert
    assert_eq!(
        admit_err,
        IdentityStageContractError::DeclaredBoundAdmittanceViolation {
            check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
            slot: IdentityStageInputSlot::RevocationStateView,
        }
    );
    assert_eq!(
        refuse_err,
        IdentityStageContractError::DeclaredBoundRefusalViolation {
            check: IdentityStageContractCheck::ConsumerDeclaredBoundEnforcement,
            slot: IdentityStageInputSlot::RevocationStateView,
        }
    );
} // consumer_contract_detects_bound_admittance_and_refusal_violations
