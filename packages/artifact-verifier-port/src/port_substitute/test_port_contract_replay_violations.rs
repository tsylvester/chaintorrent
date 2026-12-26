//! Unit tests proving `run_artifact_verifier_port_contract` detects key-replay/conflict and outer-edge `PreEffectFailure` violations with whole-error equality and member-source downcasting.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::call::{
    ArtifactVerifierAttestationViolation, ArtifactVerifierCallDeps,
    ArtifactVerifierProducerContractError, SingleArtifactVerifierMemberDepsParamsOverrides,
    build_single_artifact_verifier_member_deps_params,
};
use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierOutputOverrides, build_artifact_verifier_output,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRefusalDetail,
    build_artifact_verifier_error,
};

use super::test::poll_send_future;
use super::test_port_contract_violations::{FaultyPort, FaultyPortMode};
use super::{
    ArtifactVerifierPortContractCaseGroup, ArtifactVerifierPortContractDepsOverrides,
    ArtifactVerifierPortContractError, ArtifactVerifierPortContractParamsOverrides,
    ArtifactVerifierPortContractPayloadOverrides, ArtifactVerifierSubstituteMemberError,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    build_artifact_verifier_port_contract_deps, build_artifact_verifier_port_contract_params,
    build_artifact_verifier_port_contract_payload, build_artifact_verifier_substitute_member_error,
    run_artifact_verifier_port_contract,
};

/// Covers: SI-04@v3, BRANCH-PORT-CONTRACT-KEY-REPLAY-OR-CONFLICT-VIOLATION
/// Contract: run_artifact_verifier_port_contract maps UnexpectedCallFailure on initial/replay calls to ReplayAcceptedCaseFailed, other producer violations to ReplayOutputConformanceViolation, and detects conflict-case success and ticket loss.
/// Arrange: faulty ports faulting call 7 (replay initial), call 8 (replay matching with MemberSource), and call 9 (conflict case).
/// Act: invoke run_artifact_verifier_port_contract across replay failure, replay conformance violation, conflict success, and conflict ticket loss.
/// Assert: returns exact whole ReplayAcceptedCaseFailed (with downcastable MemberSource), ReplayOutputConformanceViolation, RefusalCaseUnexpectedlySucceeded, and SingleUseRecoveryViolation on IdempotentKeyReplay.
#[test]
fn port_contract_detects_key_replay_and_conflict_violations() {
    // Arrange
    let params = build_artifact_verifier_port_contract_params(
        ArtifactVerifierPortContractParamsOverrides::default(),
    );
    let ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    // Call 7 = replay initial, Call 8 = replay matching, Call 9 = conflict case
    let replay_fails =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(FaultyPortMode::FailReplayCallOnCallIndex(
                        8,
                    ))),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let initial_conformance =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(
                        FaultyPortMode::NonConformingOutputOnCallIndex(7),
                    )),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let conflict_succeeds =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(
                        FaultyPortMode::SucceedInsteadOfRefusingOnCallIndex(9),
                    )),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let conflict_drops_ticket =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(FaultyPortMode::DropTicketOnCallIndex(9))),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });

    // Act
    let err_replay_fail = poll_send_future(run_artifact_verifier_port_contract(
        &replay_fails,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("failing matching replay must return ReplayAcceptedCaseFailed");
    let err_initial_conf = poll_send_future(run_artifact_verifier_port_contract(
        &initial_conformance,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err(
        "non-conforming initial replay output must return ReplayOutputConformanceViolation",
    );
    let err_conflict_succ = poll_send_future(run_artifact_verifier_port_contract(
        &conflict_succeeds,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("conflicting fingerprint succeeding must fail");
    let err_conflict_drop = poll_send_future(run_artifact_verifier_port_contract(
        &conflict_drops_ticket,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("dropped ticket on conflict must fail");

    // Assert
    let expected_replay_member = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(ArtifactVerifierSubstituteMemberReason::VerifierRuntimeUnavailable),
            ..Default::default()
        },
    );
    assert_eq!(
        err_replay_fail,
        ArtifactVerifierPortContractError::ReplayAcceptedCaseFailed {
            case_index: 0,
            is_replay_call: true,
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::MemberSource {
                    verifier: ArtifactVerifierIdentifier::Sigstore,
                    source: Box::new(expected_replay_member.clone()),
                }),
                unconsumed_single_use_ticket: Some(None),
            }),
        }
    );
    if let ArtifactVerifierPortContractError::ReplayAcceptedCaseFailed { error, .. } =
        &err_replay_fail
    {
        assert_eq!(
            error.downcast_member_source_ref::<ArtifactVerifierSubstituteMemberError>(),
            Some(&expected_replay_member)
        );
    }
    assert_eq!(
        err_initial_conf,
        ArtifactVerifierPortContractError::ReplayOutputConformanceViolation {
            case_index: 0,
            is_replay_call: false,
            violation: ArtifactVerifierProducerContractError::AttestationViewViolation {
                case_index: 0,
                violation: ArtifactVerifierAttestationViolation::ArtifactDigestOrLength,
            },
        }
    );
    assert_eq!(
        err_conflict_succ,
        ArtifactVerifierPortContractError::RefusalCaseUnexpectedlySucceeded {
            group: ArtifactVerifierPortContractCaseGroup::IdempotentKeyReplay,
            case_index: 0,
            output: build_artifact_verifier_output(ArtifactVerifierOutputOverrides::default()),
        }
    );
    assert_eq!(
        err_conflict_drop,
        ArtifactVerifierPortContractError::SingleUseRecoveryViolation {
            group: ArtifactVerifierPortContractCaseGroup::IdempotentKeyReplay,
            case_index: 0,
            expected_ticket_form: Some(ticket_form),
            recovered_ticket_form: None,
        }
    );
} // port_contract_detects_key_replay_and_conflict_violations

/// Covers: SI-04@v3, S30@v3, BRANCH-PORT-CONTRACT-OUTER-EDGE-PRE-EFFECT-VIOLATION
/// Contract: run_artifact_verifier_port_contract rejects outer-edge PreEffectFailure ports that unexpectedly succeed, omit Error::source, or lose unconsumed SingleUseWrapper tickets.
/// Arrange: three faulty pre-effect ports succeeding, returning PreEffectFailure without Error::source, and dropping the single-use ticket.
/// Act: invoke run_artifact_verifier_port_contract on all three faulty pre-effect deps.
/// Assert: returns exact whole RefusalCaseUnexpectedlySucceeded, RefusalCaseWrongError, and SingleUseRecoveryViolation for OuterEdgePreEffectFailure.
#[test]
fn port_contract_detects_outer_edge_pre_effect_failure_violations() {
    // Arrange
    let params = build_artifact_verifier_port_contract_params(
        ArtifactVerifierPortContractParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let pre_succ =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            pre_effect_failure_call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(FaultyPortMode::SucceedOnPreEffect)),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let pre_no_source =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            pre_effect_failure_call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(
                        FaultyPortMode::WrongPreEffectErrorWithoutSource,
                    )),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let pre_drop_ticket =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            pre_effect_failure_call_deps: Some(ArtifactVerifierCallDeps::from_single_member(
                build_single_artifact_verifier_member_deps_params(
                    Arc::new(FaultyPort::new(FaultyPortMode::DropTicketOnPreEffect)),
                    SingleArtifactVerifierMemberDepsParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });

    // Act
    let err_succ = poll_send_future(run_artifact_verifier_port_contract(
        &pre_succ,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("outer-edge pre-effect succeeding must fail");
    let err_wrong = poll_send_future(run_artifact_verifier_port_contract(
        &pre_no_source,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("outer-edge pre-effect without Error::source must fail");
    let err_drop = poll_send_future(run_artifact_verifier_port_contract(
        &pre_drop_ticket,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("outer-edge pre-effect dropping ticket must fail");

    // Assert
    assert_eq!(
        err_succ,
        ArtifactVerifierPortContractError::RefusalCaseUnexpectedlySucceeded {
            group: ArtifactVerifierPortContractCaseGroup::OuterEdgePreEffectFailure,
            case_index: 0,
            output: build_artifact_verifier_output(ArtifactVerifierOutputOverrides::default()),
        }
    );
    assert_eq!(
        err_wrong,
        ArtifactVerifierPortContractError::RefusalCaseWrongError {
            group: ArtifactVerifierPortContractCaseGroup::OuterEdgePreEffectFailure,
            case_index: 0,
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                        identifier: ArtifactVerifierIdentifier::Sigstore,
                    },
                )),
                unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x92; 16]),
                            },
                        ))),
                    },
                ))),
            }),
        }
    );
    assert_eq!(
        err_drop,
        ArtifactVerifierPortContractError::SingleUseRecoveryViolation {
            group: ArtifactVerifierPortContractCaseGroup::OuterEdgePreEffectFailure,
            case_index: 0,
            expected_ticket_form: Some(ticket_form),
            recovered_ticket_form: None,
        }
    );
} // port_contract_detects_outer_edge_pre_effect_failure_violations
