//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`FirstFinderStageError`] and constructor params in [`super`], re-exporting mismatch, collection, and unconsumed-input builders.

#![allow(clippy::expect_used)]

use crate::declaration::{FirstFinderBootstrapPhase, FirstFinderStageIdentifier};

use super::interface::{
    FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderStageDisposition,
    FirstFinderStageError, FirstFinderStageErrorCause, FirstFinderStageErrorConstructorParams,
    FirstFinderStageRefusalDetail, FirstFinderStageUnconsumedInputs,
    FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
    FirstFinderValueRefusalDetail,
};

pub use super::mock_collections::{
    BoundedRecoveredEncapsulatedKeysConstructorParamsOverrides,
    BoundedRecoveredEncapsulatedKeysOverrides,
    BoundedRecoveredPieceGroupKeysConstructorParamsOverrides,
    BoundedRecoveredPieceGroupKeysOverrides,
    BoundedRecoveredSignedIntentsConstructorParamsOverrides,
    BoundedRecoveredSignedIntentsOverrides, FirstFinderKeyPayloadComparisonParamsOverrides,
    FirstFinderKeyPayloadMismatchConstructorParamsOverrides,
    FirstFinderKeyPayloadMismatchOverrides,
    FirstFinderReceiptFormMismatchConstructorParamsOverrides,
    FirstFinderReceiptFormMismatchOverrides,
    NonEmptyRecoveredEncapsulatedKeysConstructorParamsOverrides,
    NonEmptyRecoveredEncapsulatedKeysOverrides,
    NonEmptyRecoveredPieceGroupKeysConstructorParamsOverrides,
    NonEmptyRecoveredPieceGroupKeysOverrides,
    NonEmptyRecoveredSignedIntentsConstructorParamsOverrides,
    NonEmptyRecoveredSignedIntentsOverrides, SingleRecoveredEncapsulatedKeyParamsOverrides,
    SingleRecoveredPieceGroupKeyParamsOverrides, SingleRecoveredSignedIntentParamsOverrides,
    build_bounded_recovered_encapsulated_keys,
    build_bounded_recovered_encapsulated_keys_constructor_params,
    build_bounded_recovered_piece_group_keys,
    build_bounded_recovered_piece_group_keys_constructor_params,
    build_bounded_recovered_signed_intents,
    build_bounded_recovered_signed_intents_constructor_params,
    build_first_finder_key_payload_comparison_params, build_first_finder_key_payload_mismatch,
    build_first_finder_key_payload_mismatch_constructor_params,
    build_first_finder_receipt_form_mismatch,
    build_first_finder_receipt_form_mismatch_constructor_params,
    build_non_empty_recovered_encapsulated_keys,
    build_non_empty_recovered_encapsulated_keys_constructor_params,
    build_non_empty_recovered_piece_group_keys,
    build_non_empty_recovered_piece_group_keys_constructor_params,
    build_non_empty_recovered_signed_intents,
    build_non_empty_recovered_signed_intents_constructor_params,
    build_single_recovered_encapsulated_key_params, build_single_recovered_piece_group_key_params,
    build_single_recovered_signed_intent_params,
};
pub use super::mock_unconsumed::{
    DeploymentIdAllocationUnconsumedInputsOverrides,
    FirstFinderStageUnconsumedInputsConstructorParamsOverrides,
    FirstFinderStageUnconsumedInputsOverrides, FirstFinderStageUnconsumedInputsPartsOverrides,
    FirstFinderStageUnconsumedInputsSummaryOverrides, IssuanceSecretUnconsumedInputsOverrides,
    MintReissueWitnessUnconsumedInputsOverrides, PayloadCipherIvUnconsumedInputsOverrides,
    SelfGrantWrapCoinsUnconsumedInputsOverrides, build_deployment_id_allocation_unconsumed_inputs,
    build_first_finder_stage_unconsumed_inputs,
    build_first_finder_stage_unconsumed_inputs_constructor_params,
    build_first_finder_stage_unconsumed_inputs_parts,
    build_first_finder_stage_unconsumed_inputs_summary, build_issuance_secret_unconsumed_inputs,
    build_mint_reissue_witness_unconsumed_inputs, build_payload_cipher_iv_unconsumed_inputs,
    build_self_grant_wrap_coins_unconsumed_inputs,
};

/// Optional field overrides for [`build_first_finder_validated_error_params`].
#[derive(Default)]
pub struct FirstFinderValidatedErrorParamsOverrides {
    /// Optional replacement First Finder bootstrap phase.
    pub phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement `XA-04` failed capability identifier.
    pub failed_capability: Option<FirstFinderFailedCapability>,
    /// Optional replacement `XA-04` safe recovery action identifier.
    pub recovery_action: Option<FirstFinderRecoveryAction>,
    /// Optional replacement validated disposition/cause/recovery payload.
    pub payload: Option<FirstFinderValidatedErrorPayload>,
}

/// Builds valid [`FirstFinderValidatedErrorParams`] defaulting to a `ValueRefusalDetail::UnselectedIdentifier` payload.
#[must_use]
pub fn build_first_finder_validated_error_params(
    overrides: FirstFinderValidatedErrorParamsOverrides,
) -> FirstFinderValidatedErrorParams {
    FirstFinderValidatedErrorParams {
        phase: overrides
            .phase
            .unwrap_or(FirstFinderBootstrapPhase::ForegroundCasServe),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(FirstFinderFailedCapability::StageAdmission),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration),
        payload: overrides.payload.unwrap_or(
            FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
                    identifier: FirstFinderStageIdentifier::Bootstrap,
                },
                unconsumed_inputs: None,
            },
        ),
    }
}

/// Optional field overrides for [`build_first_finder_stage_error_constructor_params`].
#[derive(Default)]
pub struct FirstFinderStageErrorConstructorParamsOverrides {
    /// Optional replacement concrete-independent disposition.
    pub disposition: Option<FirstFinderStageDisposition>,
    /// Optional replacement First Finder bootstrap phase.
    pub phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement `XA-04` failed capability identifier.
    pub failed_capability: Option<FirstFinderFailedCapability>,
    /// Optional replacement `XA-04` safe recovery action identifier.
    pub recovery_action: Option<FirstFinderRecoveryAction>,
    /// Optional replacement family cause (overridable with any concrete `MemberSource`).
    pub cause: Option<FirstFinderStageErrorCause>,
    /// Optional replacement optional unconsumed single-use inputs bundle.
    pub unconsumed_inputs: Option<Option<FirstFinderStageUnconsumedInputs>>,
}

/// Optional field overrides for [`build_first_finder_stage_error`].
#[derive(Default)]
pub struct FirstFinderStageErrorOverrides {
    /// Optional replacement concrete-independent disposition.
    pub disposition: Option<FirstFinderStageDisposition>,
    /// Optional replacement First Finder bootstrap phase.
    pub phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement `XA-04` failed capability identifier.
    pub failed_capability: Option<FirstFinderFailedCapability>,
    /// Optional replacement `XA-04` safe recovery action identifier.
    pub recovery_action: Option<FirstFinderRecoveryAction>,
    /// Optional replacement family cause (overridable with any concrete `MemberSource`).
    pub cause: Option<FirstFinderStageErrorCause>,
    /// Optional replacement optional unconsumed single-use inputs bundle.
    pub unconsumed_inputs: Option<Option<FirstFinderStageUnconsumedInputs>>,
}

/// Builds valid [`FirstFinderStageErrorConstructorParams`] defaulting to a valid `FirstFinderStageRefusalDetail` with overridable `cause`.
#[must_use]
pub fn build_first_finder_stage_error_constructor_params(
    overrides: FirstFinderStageErrorConstructorParamsOverrides,
) -> FirstFinderStageErrorConstructorParams {
    FirstFinderStageErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(FirstFinderStageDisposition::ValueRefusal),
        phase: overrides
            .phase
            .unwrap_or(FirstFinderBootstrapPhase::ForegroundCasServe),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(FirstFinderFailedCapability::StageAdmission),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration),
        cause: overrides
            .cause
            .unwrap_or(FirstFinderStageErrorCause::RefusalDetail(
                FirstFinderStageRefusalDetail::UnselectedIdentifier {
                    identifier: FirstFinderStageIdentifier::Bootstrap,
                },
            )),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or(None),
    }
}

/// Builds a real validated [`FirstFinderStageError`] via [`FirstFinderStageError::try_new`], defaulting to a valid [`FirstFinderStageRefusalDetail`] with overridable `cause`.
#[must_use]
pub fn build_first_finder_stage_error(
    overrides: FirstFinderStageErrorOverrides,
) -> FirstFinderStageError {
    FirstFinderStageError::try_new(build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: overrides.disposition,
            phase: overrides.phase,
            failed_capability: overrides.failed_capability,
            recovery_action: overrides.recovery_action,
            cause: overrides.cause,
            unconsumed_inputs: overrides.unconsumed_inputs,
        },
    ))
    .expect("built FirstFinderStageErrorConstructorParams satisfy family error invariants")
}
