//! Unit tests covering `ResolutionStageCallDeps` formatting/bounds, unselected-member refusal, and `SI-20` cache-only isolation of `call_resolution_stage` for [`super`].

use std::collections::BTreeMap;

use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, ResolutionOperatingMode,
    ResolutionStageCallParamsOverrides, ResolutionStageExecutionContextConstructorParamsOverrides,
    ResolutionStageFreshInput, ResolutionStageIdentifier, ResolutionStageInputForm,
    ResolutionStageInvocationEnvelope, ResolutionStageOperationKind, ResolutionStageOutputForm,
    ResolutionStagePayloadOverrides, ResolutionStagePlanParametersConstructorParamsOverrides,
    ResolutionStagePortParamsOverrides, ResolutionStageResumeInputOverrides,
    ResolutionStageUnconsumedSignedIntentsParams, ResolutionStageUnconsumedSingleUseInputs,
    build_enqueue_grant_request_batch_input, build_resolution_stage_call_params,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
    build_resolution_stage_plan_parameters, build_resolution_stage_port_params,
    build_resolution_stage_resume_input,
};
use crate::error::{
    DefaultHedgedOnlyOperation, ResolutionFailedCapability, ResolutionRecoveryAction,
    ResolutionStageDisposition, ResolutionStageRefusalDetail,
    ResolutionStageRefusalErrorParamsOverrides, build_resolution_stage_refusal_error,
};
use crate::port::IResolutionStagePort;

use super::call_resolution_stage;
use super::interface::ResolutionStageCallDeps;
use super::mock::{ResolutionStageCallDepsOverrides, build_resolution_stage_call_deps};
use super::test_support_port::{CountingConformantPort, grant_batch_call_params, poll_call_ready};

fn require_send_sync<T: Send + Sync>() {}

/// Covers: PR-03, SI-20, BRANCH-CALL-DEPS-DEBUG-SECRET-FREE
/// Contract: `ResolutionStageCallDeps` satisfies `Send + Sync` and its `Debug` formats sorted `ResolutionStageIdentifier::name()` keys alone with zero concrete type names or secret bytes.
/// Arrange: a `ResolutionStageCallDeps` built with `CountingConformantPort` keyed under `ResolutionStageIdentifier::HedgedResolution`.
/// Act: verify compile-time `Send + Sync` on `ResolutionStageCallDeps` and format it via `std::fmt::Debug`.
/// Assert: the `Debug` output names `ResolutionStageCallDeps` and `"hedged_resolution"`, and omits the concrete test port type name `"CountingConformantPort"`.
#[test]
fn call_deps_debug_formats_sorted_member_keys_without_concrete_type_names() {
    // Arrange
    require_send_sync::<ResolutionStageCallDeps>();
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});

    // Act
    let debug_text = format!("{deps:?}");

    // Assert
    assert!(debug_text.contains("ResolutionStageCallDeps"));
    assert!(debug_text.contains("hedged_resolution"));
    assert!(!debug_text.contains("CountingConformantPort"));
} // call_deps_debug_formats_sorted_member_keys_without_concrete_type_names

/// Covers: PR-10, LC-12, BRANCH-CALL-UNSELECTED-MEMBER
/// Contract: when `deps.members.get(&params.member_id)` returns `None`, `call_resolution_stage` refuses with `ValueRefusal`, `FamilyDispatch`, `AlignPlanDeclarationAndRetry`, and `UnselectedIdentifier`, returning moved single-use inputs intact on `Fresh` and empty on `ResumeByKey`.
/// Arrange: an empty `ResolutionStageCallDeps`, a `Fresh(EnqueueGrantRequestBatch)` payload carrying one built `SignedIntentProduct`, and a `ResumeByKey` payload.
/// Act: invoke `call_resolution_stage` with both payloads.
/// Assert: both return whole expected `ResolutionStageError` values with `UnselectedIdentifier { identifier: HedgedResolution }`; the `Fresh` error returns the exact moved `SignedIntentProduct` and the `ResumeByKey` error returns an empty single-use carrier.
#[test]
fn call_resolution_stage_refuses_unselected_member_and_recovers_single_use_inputs() {
    // Arrange
    let deps =
        build_resolution_stage_call_deps(BTreeMap::new(), ResolutionStageCallDepsOverrides {});
    let params = grant_batch_call_params();
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let fresh_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                build_enqueue_grant_request_batch_input(EnqueueGrantRequestBatchInputOverrides {
                    signed_intents: Some(vec![build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )]),
                    ..Default::default()
                }),
            ),
        ))),
    });
    let resume_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides::default()),
        )),
    });
    let expected_fresh_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::FamilyDispatch),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::UnselectedIdentifier {
                identifier: ResolutionStageIdentifier::HedgedResolution,
            }),
            unconsumed_single_use_inputs: Some(
                ResolutionStageUnconsumedSingleUseInputs::from_signed_intents(
                    ResolutionStageUnconsumedSignedIntentsParams {
                        signed_intents: vec![build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )],
                    },
                ),
            ),
        });
    let expected_resume_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::FamilyDispatch),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::UnselectedIdentifier {
                identifier: ResolutionStageIdentifier::HedgedResolution,
            }),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let fresh_outcome =
        poll_call_ready(call_resolution_stage(&deps, params.clone(), fresh_payload));
    let resume_outcome = poll_call_ready(call_resolution_stage(&deps, params, resume_payload));

    // Assert
    let Some(Err(fresh_err)) = fresh_outcome else {
        assert!(fresh_outcome.as_ref().is_some_and(Result::is_err));
        return;
    };
    assert_eq!(fresh_err, expected_fresh_err);
    assert_eq!(
        fresh_err
            .into_unconsumed_single_use_inputs()
            .into_signed_intents(),
        vec![expected_intent]
    );
    let Some(Err(resume_err)) = resume_outcome else {
        assert!(resume_outcome.as_ref().is_some_and(Result::is_err));
        return;
    };
    assert_eq!(resume_err, expected_resume_err);
    assert!(resume_err.into_unconsumed_single_use_inputs().is_empty());
} // call_resolution_stage_refuses_unselected_member_and_recovers_single_use_inputs

/// Covers: SI-20, PR-09, PR-10, PR-11, LC-12, BRANCH-CALL-CACHE-ONLY-FORBIDDEN-OPERATION
/// Contract: under `CacheOnly` mode, if `accepted_input_form`, `execution_context`, or envelope carries any `DefaultHedgedOnlyOperation`, `call_resolution_stage` refuses with `CacheOnlyIsolation`, `RestoreEndpointHealthOrSwitchMode`, and `CacheOnlyModeViolation` while moving single-use inputs out of `Fresh`.
/// Arrange: a wired `ResolutionStageCallDeps` and a `CacheOnly` `ResolvePackage` call paired with `Fresh(EnqueueGrantRequestBatch)` carrying one `SignedIntentProduct`.
/// Act: invoke `call_resolution_stage` over the `CacheOnly` call parameters and forbidden `EnqueueGrantRequestBatch` payload.
/// Assert: returns whole expected `ResolutionStageError` carrying `CacheOnlyModeViolation { forbidden_operation: EnqueueGrantRequestBatch }` and recovers the exact `SignedIntentProduct` by move.
#[test]
fn call_resolution_stage_refuses_cache_only_forbidden_operation_with_single_use_recovery() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let cache_only_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            ..Default::default()
        },
    );
    let params = build_resolution_stage_call_params(ResolutionStageCallParamsOverrides {
        port_params: Some(build_resolution_stage_port_params(
            ResolutionStagePortParamsOverrides {
                plan_parameters: Some(cache_only_plan),
                accepted_input_form: Some(ResolutionStageInputForm::ResolvePackageCacheOnly {
                    plaintext_root_form: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                }),
                expected_output_form: Some(ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                    plaintext_root_form: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                }),
            },
        )),
        ..Default::default()
    });
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                build_enqueue_grant_request_batch_input(EnqueueGrantRequestBatchInputOverrides {
                    signed_intents: Some(vec![build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )]),
                    ..Default::default()
                }),
            ),
        ))),
    });
    let expected_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            failed_capability: Some(ResolutionFailedCapability::CacheOnlyIsolation),
            recovery_action: Some(ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode),
            detail: Some(ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
            }),
            unconsumed_single_use_inputs: Some(
                ResolutionStageUnconsumedSingleUseInputs::from_signed_intents(
                    ResolutionStageUnconsumedSignedIntentsParams {
                        signed_intents: vec![build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )],
                    },
                ),
            ),
        });

    // Act
    let outcome = poll_call_ready(call_resolution_stage(&deps, params, payload));

    // Assert
    let Some(Err(actual_err)) = outcome else {
        assert!(outcome.as_ref().is_some_and(Result::is_err));
        return;
    };
    assert_eq!(actual_err, expected_err);
    assert_eq!(
        actual_err
            .into_unconsumed_single_use_inputs()
            .into_signed_intents(),
        vec![expected_intent]
    );
} // call_resolution_stage_refuses_cache_only_forbidden_operation_with_single_use_recovery
