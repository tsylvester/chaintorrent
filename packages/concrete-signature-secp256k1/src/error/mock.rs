//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] (`CR-03`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::SigningKeyFormDescriptor;

use crate::declaration::SECP256K1_MEMBER_IDENTIFIER;

use super::interface::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorParams, Secp256k1FamilyErrorParams,
    Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParams, Secp256k1SignReason,
};

/// Optional field overrides for [`build_secp256k1_error_params`].
#[derive(Debug, Default)]
pub struct Secp256k1ErrorParamsOverrides {
    /// Optional replacement operation-scoped [`Secp256k1ErrorClassification`].
    pub classification: Option<Secp256k1ErrorClassification>,
}

/// Builds a valid [`Secp256k1ErrorParams`] value defaulting to a `Sign` `ValueRefusal` with zero unconsumed signing material (`CR-03`, `X33`).
#[must_use]
pub fn build_secp256k1_error_params(
    overrides: Secp256k1ErrorParamsOverrides,
) -> Secp256k1ErrorParams {
    Secp256k1ErrorParams {
        classification: overrides
            .classification
            .unwrap_or(Secp256k1ErrorClassification::Sign {
                reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
                unconsumed_signing_material: None,
            }),
    }
}

/// Optional field overrides for [`build_secp256k1_error`].
#[derive(Debug, Default)]
pub struct Secp256k1ErrorOverrides {
    /// Optional replacement operation-scoped [`Secp256k1ErrorClassification`].
    pub classification: Option<Secp256k1ErrorClassification>,
}

/// Builds a valid [`Secp256k1Error`] value via [`Secp256k1Error::new`] and [`build_secp256k1_error_params`] (`CR-03`, `X33`).
#[must_use]
pub fn build_secp256k1_error(overrides: Secp256k1ErrorOverrides) -> Secp256k1Error {
    Secp256k1Error::new(build_secp256k1_error_params(
        Secp256k1ErrorParamsOverrides {
            classification: overrides.classification,
        },
    ))
}

/// Optional field overrides for [`build_secp256k1_family_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1FamilyErrorParamsOverrides {
    /// Optional replacement `Option<StageIdempotencyKey>` (outer `Some` overrides presence).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
}

/// Builds a valid [`Secp256k1FamilyErrorParams`] value composing [`build_stage_idempotency_key`] (`CR-03`, `X33`).
#[must_use]
pub fn build_secp256k1_family_error_params(
    overrides: Secp256k1FamilyErrorParamsOverrides,
) -> Secp256k1FamilyErrorParams {
    Secp256k1FamilyErrorParams {
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_secp256k1_receipt_refusal_params`].
#[derive(Debug, Default)]
pub struct Secp256k1ReceiptRefusalParamsOverrides {
    /// Optional replacement pre-decode [`SignatureCompositionRefusal`].
    pub refusal: Option<SignatureCompositionRefusal>,
    /// Optional replacement `Option<StageIdempotencyKey>` (outer `Some` overrides presence).
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`Secp256k1ReceiptRefusalOperation`].
    pub operation: Option<Secp256k1ReceiptRefusalOperation>,
}

/// Builds a valid [`Secp256k1ReceiptRefusalParams`] value composing [`SECP256K1_MEMBER_IDENTIFIER`], [`SigningKeyFormDescriptor::Ed25519IdentitySeed`], [`SignatureCompositionRefusal::UnacceptedSigningKeyForm`], and [`build_stage_idempotency_key`] (`CR-03`, `X33`).
#[must_use]
pub fn build_secp256k1_receipt_refusal_params(
    overrides: Secp256k1ReceiptRefusalParamsOverrides,
) -> Secp256k1ReceiptRefusalParams {
    Secp256k1ReceiptRefusalParams {
        refusal: overrides.refusal.unwrap_or(
            SignatureCompositionRefusal::UnacceptedSigningKeyForm {
                member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            },
        ),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        operation: overrides
            .operation
            .unwrap_or(Secp256k1ReceiptRefusalOperation::Sign {
                unconsumed_signing_material: None,
            }),
    }
}
