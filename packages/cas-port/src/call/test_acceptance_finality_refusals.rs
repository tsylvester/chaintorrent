//! Unit tests for `call_cas` stage-plan finality, saga-wiring, and crash-repetition `accept_cas_forms` policy refusals.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};

use crate::declaration::{
    CasCiphertextIsolationForm, CasCohesiveMemberDeclarationParamsOverrides,
    CasCohesiveOperationTableOverrides, CasCrashRepetitionBehavior, CasEvictionFormDescriptor,
    CasFinalityMode, CasHitAccessBoundaryForm, CasIdentifier, CasMemberDeclaration,
    CasMemberDeclarationConstructorParamsOverrides, CasOperationKind, CasQuotaMode,
    CasStagePlanParamsOverrides, CasSymlinkPolicyForm,
    CasTarballByteLimitConstructorParamsOverrides, CasValidPrimaryIrreversibleParamsOverrides,
    build_cas_cohesive_member_declaration_params, build_cas_cohesive_operation_table,
    build_cas_member_declaration, build_cas_stage_plan_params, build_cas_tarball_byte_limit,
    build_cas_valid_primary_irreversible_params,
};
use crate::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasTicketEligibleRefusalDetail,
};
use crate::port::{
    CasCallPayload, CasCallPayloadOverrides, CasCallReturn, CasInputOverrides,
    CasInvocationEnvelope, build_cas_call_payload, build_cas_input,
};

use super::call_cas;
use super::interface::CasCallParams;
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, CasRegisteredMemberOverrides,
    build_cas_call_deps, build_cas_call_params, build_cas_registered_member,
};
use super::mock_fixtures::block_on_future;
use super::test_harness::{InMemoryTestPort, PortFaultMode, SharedTestPort};

struct PolicyRefusalCase {
    name: &'static str,
    params: CasCallParams,
    payload: CasCallPayload,
    expected_error: CasError,
    expected_ticket: Option<SingleUseWrapper>,
}

struct PolicyRefusalOutcome {
    name: &'static str,
    outcome: CasCallReturn,
    expected_error: CasError,
    expected_ticket: Option<SingleUseWrapper>,
}

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CALL-ACCEPTANCE-REFUSED@v3
/// Contract: call_cas maps terminal-finality, missing-irreversible-finality, missing-saga-wiring, and unadmitted crash-repetition accept_cas_forms refusals onto CasTicketEligibleRefusalDetail::PolicyViolation while recovering single-use tickets intact.
/// Arrange: constrained and crash-repeating registered Filesystem members paired with four finality, saga-wiring, and crash-repetition PolicyViolation plans built directly from builders.
/// Act: invoke call_cas for every plan carrying a PublicUnscoped ticket.
/// Assert: ports receive zero invocations, every outcome equals the exact whole expected ValueRefusal CasError, and every unconsumed SingleUseWrapper is recovered intact by move.
#[test]
fn call_cas_maps_finality_saga_and_crash_repetition_acceptance_refusals() {
    // Arrange
    let member_limit =
        build_cas_tarball_byte_limit(CasTarballByteLimitConstructorParamsOverrides {
            max_tarball_bytes: Some(67_108_864),
        });
    let SharedTestPort {
        spy,
        port: constrained_port,
    } = InMemoryTestPort::shared(PortFaultMode::Normal);
    let deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(
                constrained_port,
                CasRegisteredMemberOverrides {
                    declaration: Some(build_cas_member_declaration(
                        CasMemberDeclarationConstructorParamsOverrides {
                            accepted_quota_modes: Some(BTreeSet::from([
                                CasQuotaMode::UnboundedRetention,
                            ])),
                            accepted_eviction_forms: Some(BTreeSet::from([
                                CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                            ])),
                            max_tarball_byte_length: Some(member_limit),
                            ..Default::default()
                        },
                    )),
                },
            ),
        )])),
    });
    let SharedTestPort {
        spy: crash_spy,
        port: crash_port,
    } = InMemoryTestPort::shared(PortFaultMode::Normal);
    let crash_deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(
                crash_port,
                CasRegisteredMemberOverrides {
                    declaration: Some(CasMemberDeclaration::from_cohesive(
                        build_cas_cohesive_member_declaration_params(
                            CasCohesiveMemberDeclarationParamsOverrides {
                                operations: Some(build_cas_cohesive_operation_table(
                                    CasCohesiveOperationTableOverrides {
                                        commit_artifact: Some(
                                            build_cas_valid_primary_irreversible_params(
                                                CasValidPrimaryIrreversibleParamsOverrides {
                                                    crash_repetition: Some(
                                                        CasCrashRepetitionBehavior::MayRepeatAfterCrash,
                                                    ),
                                                    ..Default::default()
                                                },
                                            ),
                                        ),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            ),
        )])),
    });

    let marker = b"POL_REFUSAL";
    let default_policy = CasTicketEligibleRefusalDetail::PolicyViolation {
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
    };

    let constrained_cases: Vec<PolicyRefusalCase> = vec![
        PolicyRefusalCase {
            name: "terminal_finality_forbidden",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    requested_finality: Some(Some(CasFinalityMode::Terminal)),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        single_use_ticket: Some(Some(build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: default_policy,
                unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                )),
            }),
            expected_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                },
            )),
        },
        PolicyRefusalCase {
            name: "missing_irreversible_finality",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    requested_finality: Some(None),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        single_use_ticket: Some(Some(build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: default_policy,
                unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                )),
            }),
            expected_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                },
            )),
        },
        PolicyRefusalCase {
            name: "compensable_missing_saga_wiring",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    finalizer_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        single_use_ticket: Some(Some(build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )))),
                ..Default::default()
            }),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: default_policy,
                unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                )),
            }),
            expected_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                },
            )),
        },
    ];
    let crash_params = build_cas_call_params(Default::default());
    let crash_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(marker.to_vec())),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )))),
        ..Default::default()
    });

    // Act
    let mut constrained_outcomes = Vec::with_capacity(constrained_cases.len());
    for case in constrained_cases {
        let outcome = block_on_future(call_cas(&deps, case.params, case.payload));
        constrained_outcomes.push(PolicyRefusalOutcome {
            name: case.name,
            outcome,
            expected_error: case.expected_error,
            expected_ticket: case.expected_ticket,
        });
    }
    let crash_outcome = block_on_future(call_cas(&crash_deps, crash_params, crash_payload));

    // Assert
    for recorded in constrained_outcomes {
        let case_name = recorded.name;
        let err = recorded.outcome.expect_err(case_name);
        assert_eq!(err, recorded.expected_error, "case: {case_name}");
        assert_eq!(
            err.into_unconsumed_single_use_ticket(),
            recorded.expected_ticket,
            "case ticket: {case_name}"
        );
    }
    let crash_err = crash_outcome.expect_err("unadmitted crash repetition must refuse");
    assert_eq!(
        crash_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::CommitArtifact,
            member: Some(CasIdentifier::Filesystem),
            detail: default_policy,
            unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(marker.to_vec())),
                    ..Default::default()
                }
            )),
        })
    );
    assert_eq!(
        crash_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(marker.to_vec())),
                ..Default::default()
            }
        ))
    );
    assert_eq!(spy.invocation_count(), 0);
    assert_eq!(crash_spy.invocation_count(), 0);
} // call_cas_maps_finality_saga_and_crash_repetition_acceptance_refusals
