//! Reusable `test-support` builders for [`super`] infallible and boundary error constructor parameters, family errors, and move-preserving build errors (`CR-03@v2`).

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    SignatureIdentifier, SignatureInputSlot, SignatureOperationKind, SignatureSignInputSlot,
    SigningKeyConstructorParamsOverrides, SingleUseSigningMaterial,
    build_single_use_signing_material,
};

use super::interface::{
    SignatureDisposition, SignatureError, SignatureErrorBuildError, SignatureErrorCause,
    SignatureErrorClassification, SignatureErrorConstructorParams, SignatureErrorParams,
    SignatureErrorValidationReason, SignaturePreEffectDisposition, SignatureRecoverableSignCause,
    SignatureRefusalDetail,
};

/// Optional field overrides for [`build_signature_error_params`].
#[derive(Debug, Default)]
pub struct SignatureErrorParamsOverrides {
    /// Optional replacement [`SignatureIdentifier`].
    pub member_identifier: Option<SignatureIdentifier>,
    /// Optional replacement `Option<StageIdempotencyKey>` (outer `Some` overrides presence).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`SignatureErrorClassification`].
    pub classification: Option<SignatureErrorClassification>,
}

/// Builds valid typed [`SignatureErrorParams`] for [`SignatureError::new`] with overridable defaults.
#[must_use]
pub fn build_signature_error_params(
    overrides: SignatureErrorParamsOverrides,
) -> SignatureErrorParams {
    SignatureErrorParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(SignatureIdentifier::MlDsa87),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        classification: overrides.classification.unwrap_or(
            SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                    expected_slot: SignatureSignInputSlot::MessageTranscript,
                },
                unconsumed_signing_material: None,
            },
        ),
    }
}

/// Optional field overrides for [`build_signature_error_constructor_params`] and [`build_signature_error`].
#[derive(Debug, Default)]
pub struct SignatureErrorConstructorParamsOverrides {
    /// Optional replacement [`SignatureDisposition`].
    pub disposition: Option<SignatureDisposition>,
    /// Optional replacement [`SignatureIdentifier`].
    pub member_identifier: Option<SignatureIdentifier>,
    /// Optional replacement [`SignatureOperationKind`].
    pub operation: Option<SignatureOperationKind>,
    /// Optional replacement `Option<StageIdempotencyKey>` (outer `Some` overrides presence).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`SignatureErrorCause`].
    pub cause: Option<SignatureErrorCause>,
    /// Optional replacement `Option<SingleUseSigningMaterial>` (outer `Some` overrides presence).
    pub unconsumed_signing_material: Option<Option<SingleUseSigningMaterial>>,
}

/// Builds valid [`SignatureErrorConstructorParams`] with overridable defaults.
#[must_use]
pub fn build_signature_error_constructor_params(
    overrides: SignatureErrorConstructorParamsOverrides,
) -> SignatureErrorConstructorParams {
    let cause = overrides
        .cause
        .unwrap_or(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::MessageTranscript,
            },
        ));
    let member_identifier = match overrides.member_identifier {
        Some(identifier) => identifier,
        None => match &cause {
            SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::UnselectedIdentifier {
                identifier,
            }) => *identifier,
            SignatureErrorCause::MemberSource(_)
            | SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReceiptFormRefusal { .. }
                | SignatureRefusalDetail::ReplayedFailure { .. }
                | SignatureRefusalDetail::LiveLeaseConflict
                | SignatureRefusalDetail::KeyPayloadMismatch
                | SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
            ) => SignatureIdentifier::MlDsa87,
        },
    };
    SignatureErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(SignatureDisposition::ValueRefusal),
        member_identifier,
        operation: overrides.operation.unwrap_or(SignatureOperationKind::Sign),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        cause,
        unconsumed_signing_material: overrides.unconsumed_signing_material.unwrap_or(None),
    }
}

/// Builds a valid real [`SignatureError`] via [`SignatureError::try_new`].
#[must_use]
pub fn build_signature_error(
    overrides: SignatureErrorConstructorParamsOverrides,
) -> SignatureError {
    SignatureError::try_new(build_signature_error_constructor_params(overrides))
        .expect("built SignatureErrorConstructorParams satisfy SignatureError::try_new invariants")
}

/// Optional field overrides for [`build_signature_error_build_error`].
#[derive(Debug, Default)]
pub struct SignatureErrorBuildErrorOverrides {
    /// Optional replacement [`SignatureErrorValidationReason`].
    pub reason: Option<SignatureErrorValidationReason>,
    /// Optional replacement `Option<SingleUseSigningMaterial>` (outer `Some` overrides presence).
    pub unconsumed_signing_material: Option<Option<SingleUseSigningMaterial>>,
}

/// Builds a move-preserving [`SignatureErrorBuildError`] with overridable defaults.
#[must_use]
pub fn build_signature_error_build_error(
    overrides: SignatureErrorBuildErrorOverrides,
) -> SignatureErrorBuildError {
    SignatureErrorBuildError {
        reason: overrides
            .reason
            .unwrap_or(SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial),
        unconsumed_signing_material: overrides.unconsumed_signing_material.unwrap_or_else(|| {
            Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default(),
            ))
        }),
    }
}
