//! Reusable `test-support` builders for [`super`] operation `Params` and `Payload` structs, re-exporting per-role `Input` and `Output` builders.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentViewOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    build_initial_pq_key_commitment_view, build_pq_key_commitment,
};

use crate::declaration::{
    MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, RecipientGenerateKeysPlanParamsOverrides,
    RecipientUnwrapPlanParamsOverrides, RecipientVerifyPopPlanParamsOverrides,
    RecipientWrapPlanParamsOverrides, build_recipient_generate_keys_plan_params,
    build_recipient_unwrap_plan_params, build_recipient_verify_pop_plan_params,
    build_recipient_wrap_plan_params,
};

use super::interface::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysParams,
    EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams, EnvelopeUnwrapInput,
    EnvelopeUnwrapInvocation, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
    EnvelopeUnwrapPlanParams, EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation,
    EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload, EnvelopeVerifyPopPlanParams,
    EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapParams, EnvelopeWrapPayload,
    EnvelopeWrapPlanParams,
};

pub(super) const DEFAULT_ROOT_PQ_COMMITMENT_BYTE: u8 = 0xBD;
pub(super) const DEFAULT_READER_PQ_COMMITMENT_BYTE: u8 = 0xAC;

pub(super) fn default_initial_pq_anchor(commitment_byte: u8) -> PqKeyCommitment {
    build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: Some(PqKeyCommitmentView::InitialAnchor(
            build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                scheme_id: None,
                commitment: Some([commitment_byte; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    })
}

pub(super) fn default_pairwise_secrets_bundle() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
        }),
        secret_bytes: None,
    })
}

/// Optional field overrides for [`build_envelope_generate_keys_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeGenerateKeysParamsOverrides {
    /// Optional replacement [`EnvelopeGenerateKeysPlanParams`].
    pub plan_params: Option<EnvelopeGenerateKeysPlanParams>,
}

/// Builds a valid [`EnvelopeGenerateKeysParams`] instance with recipient-delivery defaults and field overrides.
#[must_use]
pub fn build_envelope_generate_keys_params(
    overrides: EnvelopeGenerateKeysParamsOverrides,
) -> EnvelopeGenerateKeysParams {
    EnvelopeGenerateKeysParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeGenerateKeysPlanParams::RecipientDelivery(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides::default(),
                ),
            )
        }),
    }
}

/// Optional field overrides for [`build_envelope_verify_pop_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeVerifyPopParamsOverrides {
    /// Optional replacement [`EnvelopeVerifyPopPlanParams`].
    pub plan_params: Option<EnvelopeVerifyPopPlanParams>,
}

/// Builds a valid [`EnvelopeVerifyPopParams`] instance with recipient-delivery defaults and field overrides.
#[must_use]
pub fn build_envelope_verify_pop_params(
    overrides: EnvelopeVerifyPopParamsOverrides,
) -> EnvelopeVerifyPopParams {
    EnvelopeVerifyPopParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeVerifyPopPlanParams::RecipientDelivery(build_recipient_verify_pop_plan_params(
                RecipientVerifyPopPlanParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_envelope_wrap_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeWrapParamsOverrides {
    /// Optional replacement [`EnvelopeWrapPlanParams`].
    pub plan_params: Option<EnvelopeWrapPlanParams>,
}

/// Builds a valid [`EnvelopeWrapParams`] instance with recipient-delivery defaults and field overrides.
#[must_use]
pub fn build_envelope_wrap_params(overrides: EnvelopeWrapParamsOverrides) -> EnvelopeWrapParams {
    EnvelopeWrapParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeWrapPlanParams::RecipientDelivery(build_recipient_wrap_plan_params(
                RecipientWrapPlanParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_envelope_unwrap_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeUnwrapParamsOverrides {
    /// Optional replacement [`EnvelopeUnwrapPlanParams`].
    pub plan_params: Option<EnvelopeUnwrapPlanParams>,
}

/// Builds a valid [`EnvelopeUnwrapParams`] instance with recipient-delivery defaults and field overrides.
#[must_use]
pub fn build_envelope_unwrap_params(
    overrides: EnvelopeUnwrapParamsOverrides,
) -> EnvelopeUnwrapParams {
    EnvelopeUnwrapParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            EnvelopeUnwrapPlanParams::RecipientDelivery(build_recipient_unwrap_plan_params(
                RecipientUnwrapPlanParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_envelope_generate_keys_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeGenerateKeysPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`EnvelopeGenerateKeysInvocation`].
    pub invocation: Option<EnvelopeGenerateKeysInvocation>,
}

/// Builds a valid [`EnvelopeGenerateKeysPayload`] instance with fresh recipient-delivery defaults and field overrides.
#[must_use]
pub fn build_envelope_generate_keys_payload(
    overrides: EnvelopeGenerateKeysPayloadOverrides,
) -> EnvelopeGenerateKeysPayload {
    EnvelopeGenerateKeysPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        invocation: overrides.invocation.unwrap_or_else(|| {
            EnvelopeGenerateKeysInvocation::Fresh(EnvelopeGenerateKeysInput::RecipientDelivery(
                build_recipient_generate_keys_input(RecipientGenerateKeysInputOverrides::default()),
            ))
        }),
    }
}

/// Optional field overrides for [`build_envelope_verify_pop_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopeVerifyPopPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`EnvelopeVerifyPopInvocation`].
    pub invocation: Option<EnvelopeVerifyPopInvocation>,
}

/// Builds a valid [`EnvelopeVerifyPopPayload`] instance with fresh recipient-delivery defaults and field overrides.
#[must_use]
pub fn build_envelope_verify_pop_payload(
    overrides: EnvelopeVerifyPopPayloadOverrides,
) -> EnvelopeVerifyPopPayload {
    EnvelopeVerifyPopPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        invocation: overrides.invocation.unwrap_or_else(|| {
            EnvelopeVerifyPopInvocation::Fresh(EnvelopeVerifyPopInput::RecipientDelivery(
                build_recipient_verify_pop_input(RecipientVerifyPopInputOverrides::default()),
            ))
        }),
    }
}

/// Optional field overrides for [`build_envelope_wrap_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeWrapPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`EnvelopeWrapInvocation`].
    pub invocation: Option<EnvelopeWrapInvocation>,
}

/// Builds a valid move-only [`EnvelopeWrapPayload`] instance with fresh recipient-delivery defaults and field overrides.
#[must_use]
pub fn build_envelope_wrap_payload(overrides: EnvelopeWrapPayloadOverrides) -> EnvelopeWrapPayload {
    EnvelopeWrapPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        invocation: overrides.invocation.unwrap_or_else(|| {
            EnvelopeWrapInvocation::Fresh(Box::new(EnvelopeWrapInput::RecipientDelivery(
                build_recipient_wrap_input(RecipientWrapInputOverrides::default()),
            )))
        }),
    }
}

/// Optional field overrides for [`build_envelope_unwrap_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeUnwrapPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`EnvelopeUnwrapInvocation`].
    pub invocation: Option<EnvelopeUnwrapInvocation>,
}

/// Builds a valid [`EnvelopeUnwrapPayload`] instance with fresh recipient-delivery defaults and field overrides.
#[must_use]
pub fn build_envelope_unwrap_payload(
    overrides: EnvelopeUnwrapPayloadOverrides,
) -> EnvelopeUnwrapPayload {
    EnvelopeUnwrapPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        invocation: overrides.invocation.unwrap_or_else(|| {
            EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(
                build_recipient_unwrap_input(RecipientUnwrapInputOverrides::default()),
            ))
        }),
    }
}

pub use super::mock_inputs::{
    PairwiseGenerateKeysInputOverrides, PairwiseUnwrapInputOverrides,
    PairwiseVerifyPopInputOverrides, PairwiseWrapInputOverrides,
    RecipientGenerateKeysInputOverrides, RecipientUnwrapInputOverrides,
    RecipientVerifyPopInputOverrides, RecipientWrapInputOverrides,
    build_pairwise_generate_keys_input, build_pairwise_unwrap_input,
    build_pairwise_verify_pop_input, build_pairwise_wrap_input,
    build_recipient_generate_keys_input, build_recipient_unwrap_input,
    build_recipient_verify_pop_input, build_recipient_wrap_input,
};

pub use super::mock_outputs::{
    PairwiseGenerateKeysOutputOverrides, PairwiseUnwrapOutputOverrides,
    PairwiseVerifyPopOutputOverrides, PairwiseWrapOutputOverrides,
    RecipientGenerateKeysOutputOverrides, RecipientUnwrapOutputOverrides,
    RecipientVerifyPopOutputOverrides, RecipientWrapOutputOverrides,
    build_pairwise_generate_keys_output, build_pairwise_unwrap_output,
    build_pairwise_verify_pop_output, build_pairwise_wrap_output,
    build_recipient_generate_keys_output, build_recipient_unwrap_output,
    build_recipient_verify_pop_output, build_recipient_wrap_output,
};
