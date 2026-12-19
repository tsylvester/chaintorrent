//! Reusable `test-support` `Option`-override builders for [`super`] signed-intent transcript extraction boundary parameter, input, payload, summary, and output structs.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalId};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonce, IntentNonceConstructorParamsOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentProduct, build_caip2_chain_id, build_intent_nonce,
    build_signed_intent_product,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ChainFormsIdentifier, ChainFormsPlanParams, ChainIntentTranscriptConstructorParamsOverrides,
    ChainIntentTranscriptFormDescriptor, ChainIntentTranscriptProduct, ChainWordLayout,
    build_chain_intent_transcript_product,
};

use super::interface_intent::{
    ExtractSignedIntentTranscriptInput, ExtractSignedIntentTranscriptInvocationEnvelope,
    ExtractSignedIntentTranscriptOutput, ExtractSignedIntentTranscriptParams,
    ExtractSignedIntentTranscriptPayload, ExtractedIntentSignerSummary,
};
use super::mock::{
    DEFAULT_EVM_CHAIN_ID, DEFAULT_PQ_CHAIN_ID, default_plan_for_chain, default_principal_for_chain,
};
use super::mock_intent::DEFAULT_INTENT_EXPIRY_UNIX_SECONDS;

/// Optional field overrides for [`build_extract_signed_intent_transcript_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtractSignedIntentTranscriptParamsOverrides {
    /// Optional replacement [`ChainFormsPlanParams`].
    pub plan_params: Option<ChainFormsPlanParams>,
    /// Optional replacement accepted [`SignedIntentFormDescriptor`].
    pub accepted_signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement expected [`ChainIntentTranscriptFormDescriptor`].
    pub expected_intent_transcript_form: Option<ChainIntentTranscriptFormDescriptor>,
}

/// Builds valid [`ExtractSignedIntentTranscriptParams`], aligning unspecified fields with `accepted_signed_intent_form`, `expected_intent_transcript_form`, or `plan_params` (`EvmEip712` by default).
#[must_use]
pub fn build_extract_signed_intent_transcript_params(
    overrides: ExtractSignedIntentTranscriptParamsOverrides,
) -> ExtractSignedIntentTranscriptParams {
    let chain_forms = overrides
        .accepted_signed_intent_form
        .map(|form| match form {
            SignedIntentFormDescriptor::EvmEip712 => ChainFormsIdentifier::Evm,
            SignedIntentFormDescriptor::PqNativeMlDsa87 => ChainFormsIdentifier::Pq,
        })
        .or_else(|| {
            overrides
                .expected_intent_transcript_form
                .map(ChainIntentTranscriptFormDescriptor::chain_forms_identifier)
        })
        .or_else(|| overrides.plan_params.map(|p| p.expected_chain_forms))
        .unwrap_or(ChainFormsIdentifier::Evm);
    ExtractSignedIntentTranscriptParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| default_plan_for_chain(chain_forms)),
        accepted_signed_intent_form: overrides
            .accepted_signed_intent_form
            .unwrap_or_else(|| chain_forms.signed_intent_form()),
        expected_intent_transcript_form: overrides
            .expected_intent_transcript_form
            .unwrap_or_else(|| chain_forms.intent_transcript_form()),
    }
}

/// Optional field overrides for [`build_extract_signed_intent_transcript_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExtractSignedIntentTranscriptInputOverrides {
    /// Optional replacement move-only [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`ExtractSignedIntentTranscriptInput`] defaulting to an `EvmEip712` [`SignedIntentProduct`].
#[must_use]
pub fn build_extract_signed_intent_transcript_input(
    overrides: ExtractSignedIntentTranscriptInputOverrides,
) -> ExtractSignedIntentTranscriptInput {
    ExtractSignedIntentTranscriptInput {
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_extract_signed_intent_transcript_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExtractSignedIntentTranscriptPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`ExtractSignedIntentTranscriptInvocationEnvelope`].
    pub envelope: Option<ExtractSignedIntentTranscriptInvocationEnvelope>,
}

/// Builds a valid move-only [`ExtractSignedIntentTranscriptPayload`] defaulting to `Fresh(...)`.
#[must_use]
pub fn build_extract_signed_intent_transcript_payload(
    overrides: ExtractSignedIntentTranscriptPayloadOverrides,
) -> ExtractSignedIntentTranscriptPayload {
    ExtractSignedIntentTranscriptPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(
                build_extract_signed_intent_transcript_input(
                    ExtractSignedIntentTranscriptInputOverrides::default(),
                ),
            )
        }),
    }
}

/// Optional field overrides for [`build_extracted_intent_signer_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractedIntentSignerSummaryOverrides {
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement target contract [`PrincipalId`].
    pub target_contract: Option<PrincipalId>,
    /// Optional replacement acting account [`PrincipalId`].
    pub acting_identity: Option<PrincipalId>,
    /// Optional replacement [`IntentActionKind`].
    pub action_kind: Option<IntentActionKind>,
    /// Optional replacement [`IntentNonce`].
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement expiration Unix timestamp in seconds.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement [`SignatureSchemeId`].
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte signer public-key commitment bytes.
    pub signer_key_commitment_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`ExtractedIntentSignerSummary`], aligning default principal widths and signer scheme with `caip2_chain_id` (`eip155:8453` `Secp256k1` by default).
#[must_use]
pub fn build_extracted_intent_signer_summary(
    overrides: ExtractedIntentSignerSummaryOverrides,
) -> ExtractedIntentSignerSummary {
    let caip2_chain_id = overrides.caip2_chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(DEFAULT_EVM_CHAIN_ID),
        })
    });
    let (
        chain_forms,
        default_target_fill,
        default_acting_fill,
        default_scheme,
        default_commit_fill,
    ) = match caip2_chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => (
            ChainFormsIdentifier::Evm,
            0x11_u8,
            0x22_u8,
            SignatureSchemeId::Secp256k1,
            0x55_u8,
        ),
        Caip2ChainNamespace::ChainPq => (
            ChainFormsIdentifier::Pq,
            0x12_u8,
            0x23_u8,
            SignatureSchemeId::MlDsa87,
            0x45_u8,
        ),
    };
    ExtractedIntentSignerSummary {
        caip2_chain_id,
        target_contract: overrides
            .target_contract
            .unwrap_or_else(|| default_principal_for_chain(chain_forms, default_target_fill)),
        acting_identity: overrides
            .acting_identity
            .unwrap_or_else(|| default_principal_for_chain(chain_forms, default_acting_fill)),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Lock),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_INTENT_EXPIRY_UNIX_SECONDS),
        signer_scheme: overrides.signer_scheme.unwrap_or(default_scheme),
        signer_key_commitment_bytes: overrides
            .signer_key_commitment_bytes
            .unwrap_or([default_commit_fill; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_extract_signed_intent_transcript_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExtractSignedIntentTranscriptOutputOverrides {
    /// Optional replacement [`ChainIntentTranscriptFormDescriptor`].
    pub intent_transcript_form: Option<ChainIntentTranscriptFormDescriptor>,
    /// Optional replacement [`ChainWordLayout`].
    pub word_layout: Option<ChainWordLayout>,
    /// Optional replacement [`ChainIntentTranscriptProduct`].
    pub intent_transcript: Option<ChainIntentTranscriptProduct>,
    /// Optional replacement [`ExtractedIntentSignerSummary`].
    pub signer_summary: Option<ExtractedIntentSignerSummary>,
    /// Optional replacement move-only [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`ExtractSignedIntentTranscriptOutput`], aligning unspecified fields with `intent_transcript_form`, `word_layout`, or `signed_intent`.
#[must_use]
pub fn build_extract_signed_intent_transcript_output(
    overrides: ExtractSignedIntentTranscriptOutputOverrides,
) -> ExtractSignedIntentTranscriptOutput {
    let chain_forms = overrides
        .intent_transcript_form
        .map(ChainIntentTranscriptFormDescriptor::chain_forms_identifier)
        .or_else(|| {
            overrides
                .word_layout
                .map(ChainWordLayout::chain_forms_identifier)
        })
        .or_else(|| {
            overrides
                .signed_intent
                .as_ref()
                .map(|product| match product.form_descriptor() {
                    SignedIntentFormDescriptor::EvmEip712 => ChainFormsIdentifier::Evm,
                    SignedIntentFormDescriptor::PqNativeMlDsa87 => ChainFormsIdentifier::Pq,
                })
        })
        .unwrap_or(ChainFormsIdentifier::Evm);
    let intent_transcript_form = overrides
        .intent_transcript_form
        .unwrap_or_else(|| chain_forms.intent_transcript_form());
    let default_caip2 = match chain_forms {
        ChainFormsIdentifier::Evm => build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(DEFAULT_EVM_CHAIN_ID),
        }),
        ChainFormsIdentifier::Pq => build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(DEFAULT_PQ_CHAIN_ID),
        }),
    };
    ExtractSignedIntentTranscriptOutput {
        intent_transcript_form,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| intent_transcript_form.word_layout()),
        intent_transcript: overrides.intent_transcript.unwrap_or_else(|| {
            build_chain_intent_transcript_product(ChainIntentTranscriptConstructorParamsOverrides {
                form_descriptor: Some(intent_transcript_form),
                view: None,
            })
        }),
        signer_summary: overrides.signer_summary.unwrap_or_else(|| {
            build_extracted_intent_signer_summary(ExtractedIntentSignerSummaryOverrides {
                caip2_chain_id: Some(default_caip2),
                ..ExtractedIntentSignerSummaryOverrides::default()
            })
        }),
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(chain_forms.signed_intent_form()),
                view: None,
            })
        }),
    }
}
