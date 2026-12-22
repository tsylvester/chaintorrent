//! Unit tests for `IPackageHostPort::invoke` on `InMemoryPackageHostPortSubstitute` across outer-edge refusals, admission refusals, and `tracing` telemetry.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use subtle::ConstantTimeEq as _;

use crate::declaration::{
    LoopbackHttpMethod, LoopbackInboundRequestView, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostIdentifier, PackageHostInputSlot, PackageHostStagePlanParamsOverrides,
    build_package_host_stage_plan_params,
};
use crate::error::{
    PackageHostAuthorityViolation, PackageHostError, PostCustodyMemberErrorParams,
    PostCustodyPackageHostDisposition, PreEffectMemberErrorParams, PreEffectPackageHostDisposition,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
};
use crate::port::{
    IPackageHostPort, PackageHostInput, PackageHostPortParams, PackageHostPortPayload,
};

use super::test_harness::{capture_telemetry, poll_ready};
use super::{
    InMemoryPackageHostPortSubstituteOverrides, PackageHostSubstituteOuterEdgeRefusal,
    SubstituteMemberAdapterError, build_in_memory_package_host_port_substitute,
};

fn build_ping_payload(params: PackageHostPortParams) -> PackageHostPortPayload {
    let request = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: params.expected_input_forms().loopback_request,
        view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
            method: LoopbackHttpMethod::Get,
            route: LoopbackRegistryRoute::ReadinessPing,
            raw_byte_length: 41,
        }),
    })
    .expect("ping request encodes");
    PackageHostPortPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        input: PackageHostInput::ServeLoopbackRequest {
            loopback_request: request,
        },
        single_use_inputs: BTreeMap::new(),
    }
}

fn build_secret_single_use() -> (SingleUseFormDescriptor, SingleUseWrapper) {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let form = SingleUseFormDescriptor::Unscoped { secret_form };
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xA5_u8; 32]),
            },
        ))),
    });
    (form, wrapper)
}

/// Covers: XA-01, BRANCH-SUBSTITUTE-INVOKE-OUTER-EDGE-REFUSAL
/// Contract: active outer_edge_refusal short-circuits invoke ahead of payload decoding for PreEffectMember, PostCustodyMember, PreEffectRefusal, and ReplayedOutcome while preserving opaque sources, single-use recovery, counters, and tracing telemetry.
/// Arrange: InMemoryPackageHostPortSubstitute stepped through all four PackageHostSubstituteOuterEdgeRefusal arms with a valid ping payload carrying a secret-backed SingleUseWrapper on pre-effect cases.
/// Act: invoke IPackageHostPort::invoke under capture_telemetry for each outer-edge refusal arm.
/// Assert: each arm equals the whole expected PackageHostError, recovers opaque SubstituteMemberAdapterError by downcast where present, recovers identical SingleUseWrapper via constant-time ct_eq on pre-effect arms (and holds zero single-use inputs on post-custody/replayed arms), updates counters, and emits secret-free tracing span and refusal event.
#[test]
fn invoke_honors_all_outer_edge_refusal_arms_and_telemetry() {
    // Arrange
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let params = PackageHostPortParams {
        plan_params: build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides::default(),
        ),
    };

    // Act & Assert — PreEffectMember
    substitute
        .set_outer_edge_refusal(Some(
            PackageHostSubstituteOuterEdgeRefusal::PreEffectMember {
                member: PackageHostIdentifier::Npm,
                disposition: PreEffectPackageHostDisposition::PreEffectFailure,
                message: "loopback listener unavailable".to_owned(),
            },
        ))
        .expect("pre-effect member refusal sets");
    let (su_form, su_wrapper) = build_secret_single_use();
    let (_, expected_su_for_err) = build_secret_single_use();
    let (_, expected_su_for_ct) = build_secret_single_use();
    let mut payload = build_ping_payload(params);
    payload
        .single_use_inputs
        .insert(PackageHostInputSlot::LoopbackInboundRequest, su_wrapper);
    let capture = capture_telemetry(|| poll_ready(substitute.invoke(params, payload)));
    let err = capture
        .value
        .expect("future ready")
        .expect_err("outer-edge pre-effect member must fail");
    let expected_pre_member =
        PackageHostError::from_pre_effect_member(PreEffectMemberErrorParams {
            member: PackageHostIdentifier::Npm,
            disposition: PreEffectPackageHostDisposition::PreEffectFailure,
            source: Box::new(SubstituteMemberAdapterError {
                message: "loopback listener unavailable".to_owned(),
            }),
            unconsumed_single_use_inputs: BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                expected_su_for_err,
            )]),
        });
    assert_eq!(err, expected_pre_member);
    assert_eq!(
        err.downcast_member_source::<SubstituteMemberAdapterError>(),
        Some(&SubstituteMemberAdapterError {
            message: "loopback listener unavailable".to_owned(),
        })
    );
    let recovered = err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.len(), 1);
    let recovered_su = recovered
        .get(&PackageHostInputSlot::LoopbackInboundRequest)
        .expect("recovered single-use wrapper present");
    assert_eq!(recovered_su.form_descriptor(), su_form);
    assert!(bool::from(recovered_su.ct_eq(&expected_su_for_ct)));
    assert!(
        capture
            .telemetry
            .spans
            .iter()
            .any(|s| s.fields.get("namespace").map(String::as_str) == Some("npm"))
    );
    assert!(
        capture
            .telemetry
            .events
            .iter()
            .any(|e| e.fields.get("refusal_detail").map(String::as_str) == Some("member_source"))
    );

    // Act & Assert — PostCustodyMember
    substitute
        .set_outer_edge_refusal(Some(
            PackageHostSubstituteOuterEdgeRefusal::PostCustodyMember {
                member: PackageHostIdentifier::Npm,
                disposition: PostCustodyPackageHostDisposition::AmbiguousInFlight,
                message: "post-custody reset".to_owned(),
            },
        ))
        .expect("post-custody member refusal sets");
    let err = poll_ready(substitute.invoke(params, build_ping_payload(params)))
        .expect("future ready")
        .expect_err("post-custody member must fail");
    let expected_post_member =
        PackageHostError::from_post_custody_member(PostCustodyMemberErrorParams {
            member: PackageHostIdentifier::Npm,
            disposition: PostCustodyPackageHostDisposition::AmbiguousInFlight,
            source: Box::new(SubstituteMemberAdapterError {
                message: "post-custody reset".to_owned(),
            }),
        });
    assert_eq!(err, expected_post_member);
    assert_eq!(
        err.downcast_member_source::<SubstituteMemberAdapterError>(),
        Some(&SubstituteMemberAdapterError {
            message: "post-custody reset".to_owned(),
        })
    );
    assert!(!err.has_unconsumed_single_use_inputs());

    // Act & Assert — PreEffectRefusal
    substitute
        .set_outer_edge_refusal(Some(
            PackageHostSubstituteOuterEdgeRefusal::PreEffectRefusal(
                PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
            ),
        ))
        .expect("pre-effect refusal sets");
    let (su_form2, su_wrapper2) = build_secret_single_use();
    let (_, expected_su2_for_err) = build_secret_single_use();
    let (_, expected_su2_for_ct) = build_secret_single_use();
    let mut payload2 = build_ping_payload(params);
    payload2
        .single_use_inputs
        .insert(PackageHostInputSlot::AliasLookupQuery, su_wrapper2);
    let err = poll_ready(substitute.invoke(params, payload2))
        .expect("future ready")
        .expect_err("pre-effect refusal must fail");
    let expected_pre_refusal =
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
            unconsumed_single_use_inputs: BTreeMap::from([(
                PackageHostInputSlot::AliasLookupQuery,
                expected_su2_for_err,
            )]),
        });
    assert_eq!(err, expected_pre_refusal);
    let recovered2 = err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered2.len(), 1);
    let recovered_su2 = recovered2
        .get(&PackageHostInputSlot::AliasLookupQuery)
        .expect("recovered second single-use wrapper present");
    assert_eq!(recovered_su2.form_descriptor(), su_form2);
    assert!(bool::from(recovered_su2.ct_eq(&expected_su2_for_ct)));

    // Act & Assert — ReplayedOutcome
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    substitute
        .set_outer_edge_refusal(Some(
            PackageHostSubstituteOuterEdgeRefusal::ReplayedOutcome(outcome.clone()),
        ))
        .expect("replayed outcome sets");
    let err = poll_ready(substitute.invoke(params, build_ping_payload(params)))
        .expect("future ready")
        .expect_err("replayed outcome must fail");
    let expected_replayed =
        PackageHostError::from_replayed_failure(ReplayedFailureErrorParams { outcome });
    assert_eq!(err, expected_replayed);
    assert!(!err.has_unconsumed_single_use_inputs());

    let snap = substitute.snapshot();
    assert_eq!(snap.invocation_count, 4);
    assert_eq!(snap.refused_count, 4);
    assert_eq!(snap.observed_operations.len(), 4);
} // invoke_honors_all_outer_edge_refusal_arms_and_telemetry

/// Covers: XA-01, BRANCH-SUBSTITUTE-INVOKE-ADMISSION-REFUSAL
/// Contract: invoke delegates admission to payload.admit_for_invocation, refusing non-empty single_use_inputs, SagaRun keys, and Blake3Bao1k commitment scheme while returning moved single-use wrappers intact.
/// Arrange: InMemoryPackageHostPortSubstitute with outer_edge_refusal cleared and payloads violating single-use exclusion, idempotency scope, and commitment scheme.
/// Act: invoke IPackageHostPort::invoke for each invalid invocation.
/// Assert: each equals its whole expected PackageHostError, single-use input is recovered identically via constant-time ct_eq, and invocation_count and refused_count increment to 3.
#[test]
fn invoke_propagates_admission_refusals_and_recovers_single_use() {
    // Arrange
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let params = PackageHostPortParams {
        plan_params: build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides::default(),
        ),
    };
    let (su_form, su_wrapper) = build_secret_single_use();
    let (_, expected_su_for_err) = build_secret_single_use();
    let (_, expected_su_for_ct) = build_secret_single_use();
    let mut su_payload = build_ping_payload(params);
    su_payload
        .single_use_inputs
        .insert(PackageHostInputSlot::LoopbackInboundRequest, su_wrapper);

    let mut saga_payload = build_ping_payload(params);
    saga_payload.idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });

    let bad_scheme_params = PackageHostPortParams {
        plan_params: build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides {
            commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            ..PackageHostStagePlanParamsOverrides::default()
        }),
    };

    // Act
    let su_err = poll_ready(substitute.invoke(params, su_payload))
        .expect("ready")
        .expect_err("single-use input must be refused");
    let saga_err = poll_ready(substitute.invoke(params, saga_payload))
        .expect("ready")
        .expect_err("SagaRun key must be refused");
    let scheme_err = poll_ready(substitute.invoke(bad_scheme_params, build_ping_payload(params)))
        .expect("ready")
        .expect_err("Blake3Bao1k must be refused");
    let snap = substitute.snapshot();

    // Assert
    assert_eq!(
        su_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                scope: params.plan_params.authority_scope,
                violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                    slot: PackageHostInputSlot::LoopbackInboundRequest,
                    single_use_form: su_form,
                },
            },
            unconsumed_single_use_inputs: BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                expected_su_for_err,
            )]),
        })
    );
    let recovered = su_err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.len(), 1);
    let recovered_su = recovered
        .get(&PackageHostInputSlot::LoopbackInboundRequest)
        .expect("recovered admission single-use wrapper present");
    assert_eq!(recovered_su.form_descriptor(), su_form);
    assert!(bool::from(recovered_su.ct_eq(&expected_su_for_ct)));
    assert_eq!(
        saga_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                scope: params.plan_params.authority_scope,
                violation: PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
                    scope_kind: IdempotencyScopeKind::SagaRun,
                },
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    assert_eq!(
        scheme_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
                namespace: bad_scheme_params.plan_params.namespace,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                deployment_id_form: bad_scheme_params.plan_params.deployment_id_form,
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    assert_eq!(snap.invocation_count, 3);
    assert_eq!(snap.refused_count, 3);
} // invoke_propagates_admission_refusals_and_recovers_single_use
