//! Unit tests proving execution-context lease fencing and move-only single-use input recovery.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use super::interface::ResolutionStageOperationKind;
use super::interface_envelopes::{
    ResolutionStageExecutionContext, ResolutionStageFreshInput,
    ResolutionStageUnconsumedSingleUseInputs,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;
use super::mock_envelopes::{
    ResolutionStageExecutionContextConstructorParamsOverrides,
    ResolutionStageUnconsumedSignedIntentsParamsOverrides,
    ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
    build_resolution_stage_execution_context_constructor_params,
    build_resolution_stage_unconsumed_signed_intents_params,
    build_resolution_stage_unconsumed_single_use_inputs_params,
};
use super::mock_inputs::{
    EnqueueGrantRequestBatchInputOverrides, ResolvePackageInputOverrides,
    build_enqueue_grant_request_batch_input, build_evaluate_independence_health_input,
    build_prefetch_set_match_input, build_resolve_package_input,
    build_synthesize_outage_packument_input,
};

/// Covers: PR-10, PR-11, LC-12, BRANCH-EXECUTION-CONTEXT-MISSING-FENCING-TOKEN, BRANCH-EXECUTION-CONTEXT-VALID
/// Contract: `ResolutionStageExecutionContext::try_new` requires `Some(FencingToken)` on reconcilable operations and admits both `Some` and `None` on non-reconciled operations.
/// Arrange: context params with `None` token on `EnqueueGrantRequestBatch` and `PrefetchSetMatch`, `Some` token on `EnqueueGrantRequestBatch`, and `None` token on `ResolvePackage`.
/// Act: invoke `ResolutionStageExecutionContext::try_new` across all cases.
/// Assert: missing fencing tokens on reconcilable operations return `MissingFencingTokenForReconcilableOperation`, while valid contexts are admitted.
#[test]
fn execution_context_try_new_enforces_fencing_token_on_reconcilable_operations() {
    // Arrange
    let missing_grant = build_resolution_stage_execution_context_constructor_params(
        ResolutionStageExecutionContextConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            fencing_token: Some(None),
            ..Default::default()
        },
    );
    let missing_prefetch = build_resolution_stage_execution_context_constructor_params(
        ResolutionStageExecutionContextConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            fencing_token: Some(None),
            ..Default::default()
        },
    );
    let valid_grant = build_resolution_stage_execution_context_constructor_params(
        ResolutionStageExecutionContextConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            ..Default::default()
        },
    );
    let valid_resolve = build_resolution_stage_execution_context_constructor_params(
        ResolutionStageExecutionContextConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            fencing_token: Some(None),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_eq!(
        ResolutionStageExecutionContext::try_new(missing_grant),
        Err(
            ResolutionStageDeclarationError::MissingFencingTokenForReconcilableOperation {
                operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            }
        )
    );
    assert_eq!(
        ResolutionStageExecutionContext::try_new(missing_prefetch),
        Err(
            ResolutionStageDeclarationError::MissingFencingTokenForReconcilableOperation {
                operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
            }
        )
    );

    let admitted_grant = ResolutionStageExecutionContext::try_new(valid_grant)
        .expect("BRANCH-EXECUTION-CONTEXT-VALID: reconcilable with fencing token");
    assert_eq!(
        admitted_grant.operation_kind(),
        ResolutionStageOperationKind::EnqueueGrantRequestBatch
    );
    assert!(admitted_grant.fencing_token().is_some());
    assert_eq!(
        admitted_grant.idempotency_key(),
        valid_grant.idempotency_key
    );
    assert_eq!(
        admitted_grant.input_fingerprint(),
        valid_grant.input_fingerprint
    );
    assert_eq!(
        admitted_grant.outcome_record_version(),
        valid_grant.outcome_record_version
    );

    let admitted_resolve = ResolutionStageExecutionContext::try_new(valid_resolve)
        .expect("BRANCH-EXECUTION-CONTEXT-VALID: non-reconciled without fencing token");
    assert!(admitted_resolve.fencing_token().is_none());
} // execution_context_try_new_enforces_fencing_token_on_reconcilable_operations

/// Covers: PR-10, LC-12, BRANCH-SINGLE-USE-RECOVERY-EXTRACTION-AND-DISPLAY
/// Contract: `ResolutionStageFreshInput::into_unconsumed_single_use_inputs` recovers intact single-use signed intents by move, `ResolutionStageUnconsumedSingleUseInputs` supports `empty`/`from_signed_intents`/`from_parts`/`into_signed_intents`/`into_parts`, and `Debug`/`Display` render metadata only without secret bytes.
/// Arrange: fresh inputs across all 5 operations, plus a sentinel secret byte pattern inside a `SingleUseWrapper` and a built `SignedIntentProduct`.
/// Act: inspect `operation_kind`/`input_form`, recover single-use inputs, format `Debug` and `Display`, and extract intact parts.
/// Assert: counts and extracted intact single-use handles match exactly, and neither `Debug` nor `Display` leaks sentinel secret bytes.
#[test]
fn single_use_recovery_extracts_intact_handles_and_renders_metadata_only() {
    // Arrange
    let sentinel = b"SECRET_SENTINEL_RESOLUTION_00001";
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let grant_input = ResolutionStageFreshInput::EnqueueGrantRequestBatch(
        build_enqueue_grant_request_batch_input(EnqueueGrantRequestBatchInputOverrides {
            signed_intents: Some(vec![build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )]),
            ..Default::default()
        }),
    );
    let resolve_input = ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
        ResolvePackageInputOverrides::default(),
    ));
    let outage_input = ResolutionStageFreshInput::SynthesizeOutagePackument(
        build_synthesize_outage_packument_input(Default::default()),
    );
    let prefetch_input = ResolutionStageFreshInput::PrefetchSetMatch(
        build_prefetch_set_match_input(Default::default()),
    );
    let health_input = ResolutionStageFreshInput::EvaluateIndependenceHealth(
        build_evaluate_independence_health_input(Default::default()),
    );
    let secret_single_use = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(sentinel.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let expected_secret_copy =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(sentinel.to_vec()),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });

    // Act
    assert_eq!(
        resolve_input.operation_kind(),
        ResolutionStageOperationKind::ResolvePackage
    );
    assert_eq!(
        resolve_input.input_form().operation_kind(),
        ResolutionStageOperationKind::ResolvePackage
    );
    assert!(resolve_input.into_unconsumed_single_use_inputs().is_empty());
    assert_eq!(
        outage_input.operation_kind(),
        ResolutionStageOperationKind::SynthesizeOutagePackument
    );
    assert!(outage_input.into_unconsumed_single_use_inputs().is_empty());
    assert_eq!(
        prefetch_input.operation_kind(),
        ResolutionStageOperationKind::PrefetchSetMatch
    );
    assert!(
        prefetch_input
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
    assert_eq!(
        health_input.operation_kind(),
        ResolutionStageOperationKind::EvaluateIndependenceHealth
    );
    assert!(health_input.into_unconsumed_single_use_inputs().is_empty());

    assert_eq!(
        grant_input.operation_kind(),
        ResolutionStageOperationKind::EnqueueGrantRequestBatch
    );
    let recovered = grant_input.into_unconsumed_single_use_inputs();
    assert!(!recovered.is_empty());
    assert_eq!(recovered.signed_intent_count(), 1);
    assert_eq!(recovered.extra_single_use_count(), 0);
    let extracted_intents = recovered.into_signed_intents();

    let empty = ResolutionStageUnconsumedSingleUseInputs::empty();
    let from_intents = ResolutionStageUnconsumedSingleUseInputs::from_signed_intents(
        build_resolution_stage_unconsumed_signed_intents_params(
            ResolutionStageUnconsumedSignedIntentsParamsOverrides::default(),
        ),
    );
    let from_parts = ResolutionStageUnconsumedSingleUseInputs::from_parts(
        build_resolution_stage_unconsumed_single_use_inputs_params(
            ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                signed_intents: Some(from_intents.into_signed_intents()),
                extra_single_use: Some(vec![secret_single_use]),
            },
        ),
    );
    let debug_text = format!("{from_parts:?}");
    let display_text = format!("{from_parts}");
    let parts = from_parts.into_parts();

    // Assert
    assert!(empty.is_empty());
    assert_eq!(extracted_intents, vec![expected_intent]);
    assert_eq!(parts.signed_intents.len(), 1);
    assert_eq!(parts.extra_single_use, vec![expected_secret_copy]);
    assert!(debug_text.contains("signed_intent_count"));
    assert!(debug_text.contains("extra_single_use_count"));
    assert!(display_text.contains("signed_intents=1"));
    assert!(display_text.contains("extra_single_use=1"));
    assert!(!debug_text.contains("SECRET_SENTINEL"));
    assert!(!display_text.contains("SECRET_SENTINEL"));
} // single_use_recovery_extracts_intact_handles_and_renders_metadata_only
