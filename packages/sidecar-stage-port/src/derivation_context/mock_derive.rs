//! Reusable `test-support` builders for `DeriveContextMaterial*` types and `mock_derive_context_material`.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use hashing_port::call::{HashingCallDeps, HashingCallDepsOverrides, build_hashing_call_deps};
use hashing_port::declaration::{BYTES64_DIGEST_BYTE_LENGTH, HashingIdentifier};

use super::interface::{
    DerivationContext, DerivationContextError, DerivationContextForm, DerivationHashingSource,
    DerivationTranscriptRequest, DeriveContextMaterialDeps, DeriveContextMaterialError,
    DeriveContextMaterialErrorConstructorParams, DeriveContextMaterialFailureReason,
    DeriveContextMaterialParams, DeriveContextMaterialPayload, DeriveContextMaterialReturn,
    DeriveContextMaterialSuccessReturn,
};
use super::mock::{
    DEFAULT_MOCK_DIGEST_FILL, DerivationContextOverrides, build_derivation_context,
    default_derivation_context_form,
};

/// Optional field overrides for [`build_derive_context_material_deps`].
#[derive(Clone, Debug, Default)]
pub struct DeriveContextMaterialDepsOverrides {
    /// Optional replacement [`HashingCallDeps`].
    pub hashing: Option<HashingCallDeps>,
}

/// Builds a valid [`DeriveContextMaterialDeps`] delegating default `hashing` creation to [`build_hashing_call_deps`].
#[must_use]
pub fn build_derive_context_material_deps(
    overrides: DeriveContextMaterialDepsOverrides,
) -> DeriveContextMaterialDeps {
    DeriveContextMaterialDeps {
        hashing: overrides
            .hashing
            .unwrap_or_else(|| build_hashing_call_deps(HashingCallDepsOverrides::default())),
    }
}

/// Optional field overrides for [`build_derive_context_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeriveContextMaterialParamsOverrides {
    /// Optional replacement [`HashingIdentifier`].
    pub hashing_identifier: Option<HashingIdentifier>,
    /// Optional replacement [`DerivationContextForm`].
    pub expected_context_form: Option<DerivationContextForm>,
    /// Optional replacement [`DerivationTranscriptRequest`].
    pub request: Option<DerivationTranscriptRequest>,
}

/// Builds valid [`DeriveContextMaterialParams`] defaulting to `CtMerkle`, `default_derivation_context_form()`, and `PublicDigest64`.
#[must_use]
pub fn build_derive_context_material_params(
    overrides: DeriveContextMaterialParamsOverrides,
) -> DeriveContextMaterialParams {
    DeriveContextMaterialParams {
        hashing_identifier: overrides
            .hashing_identifier
            .unwrap_or(HashingIdentifier::CtMerkle),
        expected_context_form: overrides
            .expected_context_form
            .unwrap_or_else(default_derivation_context_form),
        request: overrides
            .request
            .unwrap_or(DerivationTranscriptRequest::PublicDigest64),
    }
}

/// Optional field overrides for [`build_derive_context_material_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeriveContextMaterialPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`DerivationContext`].
    pub context: Option<DerivationContext>,
    /// Optional replacement [`DerivationHashingSource`].
    pub source: Option<DerivationHashingSource>,
}

/// Builds a valid move-only [`DeriveContextMaterialPayload`] aligned with [`build_derive_context_material_params`] defaults.
#[must_use]
pub fn build_derive_context_material_payload(
    overrides: DeriveContextMaterialPayloadOverrides,
) -> DeriveContextMaterialPayload {
    DeriveContextMaterialPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        context: overrides
            .context
            .unwrap_or_else(|| build_derivation_context(DerivationContextOverrides::default())),
        source: overrides
            .source
            .unwrap_or(DerivationHashingSource::TranscriptOnly),
    }
}

/// Optional field overrides for [`build_derive_context_material_error_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeriveContextMaterialErrorConstructorParamsOverrides {
    /// Optional replacement [`DeriveContextMaterialFailureReason`].
    pub reason: Option<DeriveContextMaterialFailureReason>,
    /// Optional replacement unconsumed [`SingleUseWrapper`] vector.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds valid [`DeriveContextMaterialErrorConstructorParams`].
#[must_use]
pub fn build_derive_context_material_error_constructor_params(
    overrides: DeriveContextMaterialErrorConstructorParamsOverrides,
) -> DeriveContextMaterialErrorConstructorParams {
    DeriveContextMaterialErrorConstructorParams {
        reason: overrides
            .reason
            .unwrap_or(DeriveContextMaterialFailureReason::ContextValidation(
                DerivationContextError::TranscriptLengthOverflow,
            )),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_derive_context_material_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeriveContextMaterialErrorOverrides {
    /// Optional replacement [`DeriveContextMaterialFailureReason`].
    pub reason: Option<DeriveContextMaterialFailureReason>,
    /// Optional replacement unconsumed [`SingleUseWrapper`] vector.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`DeriveContextMaterialError`] via [`DeriveContextMaterialError::new`].
#[must_use]
pub fn build_derive_context_material_error(
    overrides: DeriveContextMaterialErrorOverrides,
) -> DeriveContextMaterialError {
    DeriveContextMaterialError::new(build_derive_context_material_error_constructor_params(
        DeriveContextMaterialErrorConstructorParamsOverrides {
            reason: overrides.reason,
            unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs,
        },
    ))
}

/// Production-typed standalone function mock implementing [`super::DeriveContextMaterialFn`].
pub fn mock_derive_context_material(
    _deps: &DeriveContextMaterialDeps,
    params: DeriveContextMaterialParams,
    _payload: DeriveContextMaterialPayload,
) -> DeriveContextMaterialReturn {
    match params.request {
        DerivationTranscriptRequest::PublicDigest64 => {
            Ok(DeriveContextMaterialSuccessReturn::PublicDigest(
                [DEFAULT_MOCK_DIGEST_FILL; BYTES64_DIGEST_BYTE_LENGTH],
            ))
        }
        DerivationTranscriptRequest::PublicXofStream { output_byte_length } => {
            let len = usize::try_from(output_byte_length)
                .unwrap_or(32_usize)
                .max(1_usize);
            Ok(DeriveContextMaterialSuccessReturn::PublicStream(vec![
                DEFAULT_MOCK_DIGEST_FILL;
                len
            ]))
        }
        DerivationTranscriptRequest::SecretDigest64 { output_secret_form }
        | DerivationTranscriptRequest::SecretXofMaterial { output_secret_form } => {
            let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(output_secret_form),
                secret_bytes: None,
            });
            Ok(DeriveContextMaterialSuccessReturn::ConfidentialMaterial(
                secret,
            ))
        }
    }
}
