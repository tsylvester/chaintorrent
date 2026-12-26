//! Unit tests for `call_cas` stage-plan policy, quota-mode, eviction-form, and zero-ceiling `accept_cas_forms` refusals.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};

use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm, CasIdentifier,
    CasMemberDeclarationConstructorParamsOverrides, CasOperationKind, CasQuotaFormDescriptor,
    CasQuotaMode, CasStagePlanParamsOverrides, CasSymlinkPolicyForm,
    CasTarballByteLimitConstructorParamsOverrides, build_cas_member_declaration,
    build_cas_quota_bytes, build_cas_stage_plan_params, build_cas_tarball_byte_limit,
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
/// Contract: call_cas maps symlink, ciphertext-isolation, hit-access-boundary, quota-mode, eviction-form, and zero-ceiling accept_cas_forms refusals onto exact CasTicketEligibleRefusalDetail::PolicyViolation variants while recovering single-use tickets intact.
/// Arrange: constrained registered Filesystem member paired with six stage-plan PolicyViolation plans built directly from builders.
/// Act: invoke call_cas for every plan carrying a PublicUnscoped ticket.
/// Assert: port receives zero invocations, every outcome equals the exact whole expected ValueRefusal CasError, and every unconsumed SingleUseWrapper is recovered intact by move.
#[test]
fn call_cas_maps_stage_plan_policy_and_retention_acceptance_refusals() {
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

    let marker = b"POL_REFUSAL";
    let default_policy = CasTicketEligibleRefusalDetail::PolicyViolation {
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
    };

    let constrained_cases: Vec<PolicyRefusalCase> = vec![
        PolicyRefusalCase {
            name: "symlink_policy_violation",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    symlink_policy: Some(CasSymlinkPolicyForm::SymlinksPermitted),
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
                detail: CasTicketEligibleRefusalDetail::PolicyViolation {
                    symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                },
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
            name: "ciphertext_store_coupling",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    ciphertext_isolation: Some(
                        CasCiphertextIsolationForm::SharedWithCiphertextStore,
                    ),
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
                detail: CasTicketEligibleRefusalDetail::PolicyViolation {
                    symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                    ciphertext_isolation: CasCiphertextIsolationForm::SharedWithCiphertextStore,
                    hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                },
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
            name: "hit_requires_remote_or_auth",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    hit_access_boundary: Some(
                        CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
                    ),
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
                detail: CasTicketEligibleRefusalDetail::PolicyViolation {
                    symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                    ciphertext_isolation:
                        CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                    hit_access_boundary: CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
                },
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
            name: "unaccepted_quota_mode",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
                        max_retained_bytes: build_cas_quota_bytes(Default::default()),
                    }),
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
            name: "unaccepted_eviction_form",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    eviction_form: Some(CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly),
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
            name: "zero_declared_tarball_ceiling",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    declared_tarball_byte_ceiling: Some(Some(0)),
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
    assert_eq!(spy.invocation_count(), 0);
} // call_cas_maps_stage_plan_policy_and_retention_acceptance_refusals
