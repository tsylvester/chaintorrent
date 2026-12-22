//! Unit tests covering pre-dispatch cross-slot, acceptance, output-form disagreement, and envelope-alignment refusals of `call_resolution_stage` for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, ResolutionConsentStateConstructorParamsOverrides,
    ResolutionCrossSlotRelation, ResolutionOperatingMode, ResolutionStageCallParamsOverrides,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFinalityMode,
    ResolutionStageFreshInput, ResolutionStageIdentifier, ResolutionStageInputForm,
    ResolutionStageInputSlot, ResolutionStageInvocationEnvelope, ResolutionStageOperationKind,
    ResolutionStageOutputForm, ResolutionStagePayloadOverrides,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStagePortParamsOverrides,
    ResolutionStageUnconsumedSignedIntentsParams, ResolutionStageUnconsumedSingleUseInputs,
    ResolvePackageInputOverrides, build_enqueue_grant_request_batch_input,
    build_resolution_consent_state, build_resolution_stage_call_params,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
    build_resolution_stage_plan_parameters, build_resolution_stage_port_params,
    build_resolve_package_input,
};
use crate::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParamsOverrides,
    build_resolution_stage_refusal_error,
};
use crate::port::IResolutionStagePort;

use super::call_resolution_stage;
use super::mock::{ResolutionStageCallDepsOverrides, build_resolution_stage_call_deps};
use super::test_support_port::{CountingConformantPort, grant_batch_call_params, poll_call_ready};

/// Covers: PR-03, PR-12, SI-13, SI-20, BRANCH-CALL-ACCEPTANCE-CROSS-SLOT-REFUSED
/// Contract: when pre-dispatch acceptance returns `CrossSlotRelationViolation`, `call_resolution_stage` preserves `relation` and maps `CacheOnlyZeroRemoteTraffic` to `CacheOnlyIsolation` and other relations to `ReceiptValidation`.
/// Arrange: wired `ResolutionStageCallDeps`, one `CacheOnly` health call with `CustodyProtected` (`CacheOnlyZeroRemoteTraffic`), and one `DefaultHedged` package call with `Blake3Bao1k` + `PurePostQuantumLattice` (`CompatibilityStatementSuiteAlignment`).
/// Act: invoke `call_resolution_stage` on both violating parameter sets.
/// Assert: both return whole expected `ResolutionStageError` values preserving exact `relation` and capability mapping (`CacheOnlyIsolation` vs `ReceiptValidation`).
#[test]
fn call_resolution_stage_preserves_cross_slot_relation_and_capability_mapping() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let cache_only_health_params =
        build_resolution_stage_call_params(ResolutionStageCallParamsOverrides {
            port_params: Some(build_resolution_stage_port_params(
                ResolutionStagePortParamsOverrides {
                    plan_parameters: Some(build_resolution_stage_plan_parameters(
                        ResolutionStagePlanParametersConstructorParamsOverrides {
                            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                            operation_kind: Some(
                                ResolutionStageOperationKind::EvaluateIndependenceHealth,
                            ),
                            finality_mode: Some(ResolutionStageFinalityMode::Resumable),
                            ..Default::default()
                        },
                    )),
                    accepted_input_form: Some(
                        ResolutionStageInputForm::EvaluateIndependenceHealth {
                            operating_mode: ResolutionOperatingMode::CacheOnly,
                            tls_profile_form:
                                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                            secret_custody_class: SecretCustodyClass::CustodyProtected,
                        },
                    ),
                    expected_output_form: Some(
                        ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                            operating_mode: ResolutionOperatingMode::CacheOnly,
                            active_probe_verified: true,
                        },
                    ),
                },
            )),
            ..Default::default()
        });
    let hedged_suite_params =
        build_resolution_stage_call_params(ResolutionStageCallParamsOverrides {
            port_params: Some(build_resolution_stage_port_params(
                ResolutionStagePortParamsOverrides {
                    accepted_input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                        statement_form:
                            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let expected_cache_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
            failed_capability: Some(ResolutionFailedCapability::CacheOnlyIsolation),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::CrossSlotRelationViolation {
                relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
            }),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });
    let expected_suite_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::CrossSlotRelationViolation {
                relation: ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment,
            }),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let cache_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        cache_only_health_params,
        build_resolution_stage_payload(ResolutionStagePayloadOverrides::default()),
    ));
    let suite_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        hedged_suite_params,
        build_resolution_stage_payload(ResolutionStagePayloadOverrides::default()),
    ));

    // Assert
    assert_eq!(cache_outcome, Some(Err(expected_cache_err)));
    assert_eq!(suite_outcome, Some(Err(expected_suite_err)));
} // call_resolution_stage_preserves_cross_slot_relation_and_capability_mapping

/// Covers: PR-10, LC-12, SI-20, BRANCH-CALL-ACCEPTANCE-RECEIPT-FORM-REFUSED
/// Contract: non-cross-slot acceptance refusals (such as missing consent) and `expected_output_form` disagreement both fail closed with `ReceiptFormRefusal { expected_slot }` and preserve moved single-use inputs.
/// Arrange: wired `ResolutionStageCallDeps`, one unconsented `EnqueueGrantRequestBatch` call carrying a `SignedIntentProduct`, and one `ResolvePackage` call with mismatched `expected_output_form`.
/// Act: invoke `call_resolution_stage` on both cases.
/// Assert: both return whole expected `ReceiptFormRefusal` errors on their input slots, and the grant-batch refusal returns the exact moved `SignedIntentProduct`.
#[test]
fn call_resolution_stage_refuses_non_cross_slot_acceptance_and_output_form_disagreement() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let unconsented_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            consent_state: Some(build_resolution_consent_state(
                ResolutionConsentStateConstructorParamsOverrides {
                    automatic_grant_requests_consented: Some(false),
                    ..Default::default()
                },
            )),
            finality_mode: Some(ResolutionStageFinalityMode::Compensable),
            ..Default::default()
        },
    );
    let grant_params = build_resolution_stage_call_params(ResolutionStageCallParamsOverrides {
        port_params: Some(build_resolution_stage_port_params(
            ResolutionStagePortParamsOverrides {
                plan_parameters: Some(unconsented_plan),
                accepted_input_form: Some(ResolutionStageInputForm::EnqueueGrantRequestBatch {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                    caip2_namespace: Caip2ChainNamespace::Eip155,
                    finality_mode: ResolutionStageFinalityMode::Compensable,
                }),
                expected_output_form: Some(ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    caip2_namespace: Caip2ChainNamespace::Eip155,
                    finality_mode: ResolutionStageFinalityMode::Compensable,
                    open_request_authorizes_nothing: true,
                }),
            },
        )),
        ..Default::default()
    });
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let grant_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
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
    let mismatched_output_params =
        build_resolution_stage_call_params(ResolutionStageCallParamsOverrides {
            port_params: Some(build_resolution_stage_port_params(
                ResolutionStagePortParamsOverrides {
                    expected_output_form: Some(
                        ResolutionStageOutputForm::SynthesizedOutagePackument {
                            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                            dist_tags_best_effort: true,
                        },
                    ),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let expected_grant_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::GrantRequestBatch,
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
    let expected_output_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::PackageRequest,
            }),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let grant_outcome = poll_call_ready(call_resolution_stage(&deps, grant_params, grant_payload));
    let output_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        mismatched_output_params,
        build_resolution_stage_payload(ResolutionStagePayloadOverrides::default()),
    ));

    // Assert
    let Some(Err(grant_err)) = grant_outcome else {
        assert!(grant_outcome.as_ref().is_some_and(Result::is_err));
        return;
    };
    assert_eq!(grant_err, expected_grant_err);
    assert_eq!(
        grant_err
            .into_unconsumed_single_use_inputs()
            .into_signed_intents(),
        vec![expected_intent]
    );
    assert_eq!(output_outcome, Some(Err(expected_output_err)));
} // call_resolution_stage_refuses_non_cross_slot_acceptance_and_output_form_disagreement

/// Covers: PR-03, PR-10, LC-12, BRANCH-CALL-ENVELOPE-ALIGNMENT-REFUSED
/// Contract: when execution-context operation, envelope operation, or envelope input form disagrees with the admitted call parameters, `call_resolution_stage` fails closed with `ReceiptFormRefusal { expected_slot }` and recovers moved single-use inputs.
/// Arrange: wired `ResolutionStageCallDeps`, admitted `EnqueueGrantRequestBatch` params paired with a `Fresh` payload whose `execution_context.operation_kind()` is `ResolvePackage` (carrying one `SignedIntentProduct`), and an admitted `ResolvePackage` call with mismatched envelope `input_form`.
/// Act: invoke `call_resolution_stage` on both misaligned payloads.
/// Assert: both return whole expected `ReceiptFormRefusal` errors, and the grant-batch refusal recovers the exact moved `SignedIntentProduct`.
#[test]
fn call_resolution_stage_refuses_misaligned_execution_context_or_envelope_headers() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let grant_params = grant_batch_call_params();
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let misaligned_ctx_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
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
    let resolve_params =
        build_resolution_stage_call_params(ResolutionStageCallParamsOverrides::default());
    let misaligned_form_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
            ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
                ResolvePackageInputOverrides {
                    input_form: Some(ResolutionStageInputForm::ResolvePackageCacheOnly {
                        plaintext_root_form: MerkleRootForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        },
                    }),
                    ..Default::default()
                },
            )),
        ))),
        ..Default::default()
    });
    let expected_ctx_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::GrantRequestBatch,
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
    let expected_form_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::PackageRequest,
            }),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let ctx_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        grant_params,
        misaligned_ctx_payload,
    ));
    let form_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        resolve_params,
        misaligned_form_payload,
    ));

    // Assert
    let Some(Err(ctx_err)) = ctx_outcome else {
        assert!(ctx_outcome.as_ref().is_some_and(Result::is_err));
        return;
    };
    assert_eq!(ctx_err, expected_ctx_err);
    assert_eq!(
        ctx_err
            .into_unconsumed_single_use_inputs()
            .into_signed_intents(),
        vec![expected_intent]
    );
    assert_eq!(form_outcome, Some(Err(expected_form_err)));
} // call_resolution_stage_refuses_misaligned_execution_context_or_envelope_headers
