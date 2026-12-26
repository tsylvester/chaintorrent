//! Unit tests for `call_cas` tarball-ceiling overflow and bounded-quota-below-ceiling `accept_cas_forms` refusals.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{
    CasEvictionFormDescriptor, CasIdentifier, CasMemberDeclarationConstructorParamsOverrides,
    CasOperationKind, CasQuotaBytesConstructorParamsOverrides, CasQuotaFormDescriptor,
    CasQuotaMode, CasStagePlanParamsOverrides, CasTarballByteLimit,
    CasTarballByteLimitConstructorParamsOverrides, CasTarballLimitPreset,
    CasTarballLimitPresetParams, MAX_CAS_TARBALL_BYTE_LENGTH, build_cas_member_declaration,
    build_cas_quota_bytes, build_cas_stage_plan_params, build_cas_tarball_byte_limit,
};
use crate::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasTicketEligibleRefusalDetail,
};
use crate::port::{CasCallPayload, CasCallReturn, build_cas_call_payload};

use super::call_cas;
use super::interface::CasCallParams;
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, CasRegisteredMemberOverrides,
    build_cas_call_deps, build_cas_call_params, build_cas_registered_member,
};
use super::mock_fixtures::block_on_future;
use super::test_harness::{InMemoryTestPort, PortFaultMode, SharedTestPort};

struct LimitRefusalCase {
    name: &'static str,
    params: CasCallParams,
    payload: CasCallPayload,
    expected_error: CasError,
    expected_ticket: Option<SingleUseWrapper>,
}

struct LimitRefusalOutcome {
    name: &'static str,
    outcome: CasCallReturn,
    expected_error: CasError,
    expected_ticket: Option<SingleUseWrapper>,
}

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CALL-ACCEPTANCE-REFUSED@v3
/// Contract: call_cas maps tarball ceiling overflows above protocol or member limits onto TarballByteLengthExceedsLimit and bounded-quota-below-ceiling plans onto QuotaExceeded with zero port dispatch.
/// Arrange: constrained (64 MiB tarball limit) and full registered Filesystem members paired with two ceiling-overflow plans and one bounded-quota-below-ceiling plan built directly from builders.
/// Act: invoke call_cas for each ceiling-overflow and bounded-quota refusal plan.
/// Assert: ports receive zero invocations, every outcome equals the exact whole expected ValueRefusal CasError, and into_unconsumed_single_use_ticket() returns None.
#[test]
fn call_cas_maps_tarball_ceiling_and_bounded_quota_acceptance_refusals() {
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
        spy: full_spy,
        port: full_port,
    } = InMemoryTestPort::shared(PortFaultMode::Normal);
    let full_deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(full_port, Default::default()),
        )])),
    });
    let small_quota = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(2_048),
    });

    let ceiling_cases: Vec<LimitRefusalCase> = vec![
        LimitRefusalCase {
            name: "ceiling_above_protocol_max",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    declared_tarball_byte_ceiling: Some(Some(
                        MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1),
                    )),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(Default::default()),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                    actual_bytes: MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1),
                    max_tarball_bytes: CasTarballByteLimit::from_preset(
                        CasTarballLimitPresetParams {
                            preset: CasTarballLimitPreset::Maximum1GiB,
                        },
                    ),
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
        LimitRefusalCase {
            name: "ceiling_above_member_limit",
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    declared_tarball_byte_ceiling: Some(Some(67_108_865)),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(Default::default()),
            expected_error: CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                member: Some(CasIdentifier::Filesystem),
                detail: CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                    actual_bytes: 67_108_865,
                    max_tarball_bytes: member_limit,
                },
                unconsumed_single_use_ticket: None,
            }),
            expected_ticket: None,
        },
    ];
    let quota_params = build_cas_call_params(CasCallParamsOverrides {
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
                max_retained_bytes: small_quota,
            }),
            declared_tarball_byte_ceiling: Some(Some(4_096)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let quota_payload = build_cas_call_payload(Default::default());

    // Act
    let mut ceiling_outcomes = Vec::with_capacity(ceiling_cases.len());
    for case in ceiling_cases {
        let outcome = block_on_future(call_cas(&deps, case.params, case.payload));
        ceiling_outcomes.push(LimitRefusalOutcome {
            name: case.name,
            outcome,
            expected_error: case.expected_error,
            expected_ticket: case.expected_ticket,
        });
    }
    let quota_outcome = block_on_future(call_cas(&full_deps, quota_params, quota_payload));

    // Assert
    for recorded in ceiling_outcomes {
        let case_name = recorded.name;
        let err = recorded.outcome.expect_err(case_name);
        assert_eq!(err, recorded.expected_error, "case: {case_name}");
        assert_eq!(
            err.into_unconsumed_single_use_ticket(),
            recorded.expected_ticket,
            "case ticket: {case_name}"
        );
    }
    let quota_err = quota_outcome.expect_err("bounded quota below ceiling must refuse");
    assert_eq!(
        quota_err,
        CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
            disposition: CasPreEffectDisposition::ValueRefusal,
            operation: CasOperationKind::CommitArtifact,
            member: Some(CasIdentifier::Filesystem),
            detail: CasTicketEligibleRefusalDetail::QuotaExceeded {
                quota_ceiling: small_quota,
                pinned_bytes: 0,
                required_bytes: 4_096,
                available_evictable_bytes: 0,
            },
            unconsumed_single_use_ticket: None,
        })
    );
    assert!(quota_err.into_unconsumed_single_use_ticket().is_none());
    assert_eq!(spy.invocation_count(), 0);
    assert_eq!(full_spy.invocation_count(), 0);
} // call_cas_maps_tarball_ceiling_and_bounded_quota_acceptance_refusals
