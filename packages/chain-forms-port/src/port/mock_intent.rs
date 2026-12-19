//! Reusable `test-support` `Option`-override builders for [`super`] explicit-`IntentNonce` unsigned intent-transcript and signed-intent assembly boundary structs.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonce, IntentNonceConstructorParamsOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentProduct, build_caip2_chain_id, build_intent_nonce,
    build_signed_intent_product, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    ChainAssembleIntentInputForms, ChainAssembleIntentInputFormsOverrides, ChainFormsIdentifier,
    ChainFormsPlanParams, ChainIntentTranscriptConstructorParamsOverrides,
    ChainIntentTranscriptFormDescriptor, ChainIntentTranscriptProduct,
    ChainUnsignedIntentInputForms, ChainUnsignedIntentInputFormsOverrides, ChainWordLayout,
    build_chain_assemble_intent_input_forms, build_chain_intent_transcript_product,
    build_chain_unsigned_intent_input_forms,
};

use super::interface_intent::{
    AssembleSignedIntentInput, AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentOutput,
    AssembleSignedIntentParams, AssembleSignedIntentPayload, EncodeUnsignedIntentTranscriptInput,
    EncodeUnsignedIntentTranscriptInvocationEnvelope, EncodeUnsignedIntentTranscriptOutput,
    EncodeUnsignedIntentTranscriptParams, EncodeUnsignedIntentTranscriptPayload,
    IntentClaimVoucherAttachment, IntentContentTermsAttachment,
    IntentDeploymentAllocationAttachment, IntentHashCardAttachment, IntentPaymentAssetAttachment,
    IntentPqCommitmentAttachment, IntentProtocolAttachments, IntentReleaseSetAttachment,
    IntentSignerKeyCommitmentInput, IntentSingleUseAttachments,
    IntentStatementTranscriptAttachment,
};
use super::mock::{
    DEFAULT_EVM_CHAIN_ID, DEFAULT_PQ_CHAIN_ID, default_plan_for_chain, default_principal_for_chain,
};

pub(super) const DEFAULT_INTENT_EXPIRY_UNIX_SECONDS: u64 = 1_900_000_600;

/// Optional field overrides for [`build_encode_unsigned_intent_transcript_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncodeUnsignedIntentTranscriptParamsOverrides {
    /// Optional replacement [`ChainFormsPlanParams`].
    pub plan_params: Option<ChainFormsPlanParams>,
    /// Optional replacement [`ChainUnsignedIntentInputForms`].
    pub input_forms: Option<ChainUnsignedIntentInputForms>,
    /// Optional replacement [`ChainIntentTranscriptFormDescriptor`].
    pub expected_intent_transcript_form: Option<ChainIntentTranscriptFormDescriptor>,
}

/// Builds valid [`EncodeUnsignedIntentTranscriptParams`], aligning unspecified fields with `expected_intent_transcript_form`, `plan_params`, or `input_forms` (`EvmEip712` by default).
#[must_use]
pub fn build_encode_unsigned_intent_transcript_params(
    overrides: EncodeUnsignedIntentTranscriptParamsOverrides,
) -> EncodeUnsignedIntentTranscriptParams {
    let chain_forms = overrides
        .expected_intent_transcript_form
        .map(ChainIntentTranscriptFormDescriptor::chain_forms_identifier)
        .or_else(|| overrides.plan_params.map(|p| p.expected_chain_forms))
        .or_else(|| {
            overrides
                .input_forms
                .map(|forms| forms.word_layout.chain_forms_identifier())
        })
        .unwrap_or(ChainFormsIdentifier::Evm);
    EncodeUnsignedIntentTranscriptParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| default_plan_for_chain(chain_forms)),
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_chain_unsigned_intent_input_forms(ChainUnsignedIntentInputFormsOverrides {
                word_layout: Some(chain_forms.word_layout()),
                ..ChainUnsignedIntentInputFormsOverrides::default()
            })
        }),
        expected_intent_transcript_form: overrides
            .expected_intent_transcript_form
            .unwrap_or_else(|| chain_forms.intent_transcript_form()),
    }
}

/// Optional field overrides for [`build_intent_protocol_attachments`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntentProtocolAttachmentsOverrides {
    /// Optional replacement [`IntentReleaseSetAttachment`].
    pub release_compatibility_set: Option<IntentReleaseSetAttachment>,
    /// Optional replacement [`IntentHashCardAttachment`].
    pub hash_card: Option<IntentHashCardAttachment>,
    /// Optional replacement [`IntentContentTermsAttachment`].
    pub content_terms: Option<IntentContentTermsAttachment>,
    /// Optional replacement [`IntentPaymentAssetAttachment`].
    pub payment_asset: Option<IntentPaymentAssetAttachment>,
    /// Optional replacement [`IntentStatementTranscriptAttachment`].
    pub statement_transcript: Option<IntentStatementTranscriptAttachment>,
    /// Optional replacement [`IntentPqCommitmentAttachment`].
    pub pq_key_commitment: Option<IntentPqCommitmentAttachment>,
}

/// Builds valid [`IntentProtocolAttachments`] defaulting to unattached/unconstrained slots matching `IntentActionKind::Lock`.
#[must_use]
pub fn build_intent_protocol_attachments(
    overrides: IntentProtocolAttachmentsOverrides,
) -> IntentProtocolAttachments {
    IntentProtocolAttachments {
        release_compatibility_set: overrides
            .release_compatibility_set
            .unwrap_or(IntentReleaseSetAttachment::Unconstrained),
        hash_card: overrides
            .hash_card
            .unwrap_or(IntentHashCardAttachment::Unattached),
        content_terms: overrides
            .content_terms
            .unwrap_or(IntentContentTermsAttachment::Unattached),
        payment_asset: overrides
            .payment_asset
            .unwrap_or(IntentPaymentAssetAttachment::Unattached),
        statement_transcript: overrides
            .statement_transcript
            .unwrap_or(IntentStatementTranscriptAttachment::Unattached),
        pq_key_commitment: overrides
            .pq_key_commitment
            .unwrap_or(IntentPqCommitmentAttachment::Unattached),
    }
}

/// Optional field overrides for [`build_intent_single_use_attachments`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IntentSingleUseAttachmentsOverrides {
    /// Optional replacement [`IntentDeploymentAllocationAttachment`].
    pub deployment_allocation: Option<IntentDeploymentAllocationAttachment>,
    /// Optional replacement [`IntentClaimVoucherAttachment`].
    pub claim_voucher: Option<IntentClaimVoucherAttachment>,
}

/// Builds valid move-only [`IntentSingleUseAttachments`] defaulting both slots to `Absent`.
#[must_use]
pub fn build_intent_single_use_attachments(
    overrides: IntentSingleUseAttachmentsOverrides,
) -> IntentSingleUseAttachments {
    IntentSingleUseAttachments {
        deployment_allocation: overrides
            .deployment_allocation
            .unwrap_or(IntentDeploymentAllocationAttachment::Absent),
        claim_voucher: overrides
            .claim_voucher
            .unwrap_or(IntentClaimVoucherAttachment::Absent),
    }
}

/// Optional field overrides for [`build_encode_unsigned_intent_transcript_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EncodeUnsignedIntentTranscriptInputOverrides {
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
    /// Optional replacement non-empty call payload bytes.
    pub call_payload: Option<Vec<u8>>,
    /// Optional replacement [`IntentProtocolAttachments`].
    pub protocol_attachments: Option<IntentProtocolAttachments>,
    /// Optional replacement move-only [`IntentSingleUseAttachments`].
    pub single_use_attachments: Option<IntentSingleUseAttachments>,
}

/// Builds a valid move-only [`EncodeUnsignedIntentTranscriptInput`], aligning default principal widths with `caip2_chain_id` (`eip155:8453` `Lock` by default).
#[must_use]
pub fn build_encode_unsigned_intent_transcript_input(
    overrides: EncodeUnsignedIntentTranscriptInputOverrides,
) -> EncodeUnsignedIntentTranscriptInput {
    let caip2_chain_id = overrides.caip2_chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(DEFAULT_EVM_CHAIN_ID),
        })
    });
    let chain_forms = match caip2_chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => ChainFormsIdentifier::Evm,
        Caip2ChainNamespace::ChainPq => ChainFormsIdentifier::Pq,
    };
    EncodeUnsignedIntentTranscriptInput {
        caip2_chain_id,
        target_contract: overrides
            .target_contract
            .unwrap_or_else(|| default_principal_for_chain(chain_forms, 0x71)),
        acting_identity: overrides
            .acting_identity
            .unwrap_or_else(|| default_principal_for_chain(chain_forms, 0x72)),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Lock),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_INTENT_EXPIRY_UNIX_SECONDS),
        call_payload: overrides
            .call_payload
            .unwrap_or_else(|| vec![0xE1_u8, 0xE2_u8, 0xE3_u8, 0xE4_u8]),
        protocol_attachments: overrides.protocol_attachments.unwrap_or_else(|| {
            build_intent_protocol_attachments(IntentProtocolAttachmentsOverrides::default())
        }),
        single_use_attachments: overrides.single_use_attachments.unwrap_or_else(|| {
            build_intent_single_use_attachments(IntentSingleUseAttachmentsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_encode_unsigned_intent_transcript_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EncodeUnsignedIntentTranscriptPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`EncodeUnsignedIntentTranscriptInvocationEnvelope`].
    pub envelope: Option<EncodeUnsignedIntentTranscriptInvocationEnvelope>,
}

/// Builds a valid move-only [`EncodeUnsignedIntentTranscriptPayload`] defaulting to `Fresh(...)`.
#[must_use]
pub fn build_encode_unsigned_intent_transcript_payload(
    overrides: EncodeUnsignedIntentTranscriptPayloadOverrides,
) -> EncodeUnsignedIntentTranscriptPayload {
    EncodeUnsignedIntentTranscriptPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides::default(),
                ),
            ))
        }),
    }
}

/// Optional field overrides for [`build_encode_unsigned_intent_transcript_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EncodeUnsignedIntentTranscriptOutputOverrides {
    /// Optional replacement [`ChainIntentTranscriptFormDescriptor`].
    pub intent_transcript_form: Option<ChainIntentTranscriptFormDescriptor>,
    /// Optional replacement [`ChainWordLayout`].
    pub word_layout: Option<ChainWordLayout>,
    /// Optional replacement [`Caip2ChainNamespace`].
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement [`ChainIntentTranscriptProduct`].
    pub intent_transcript: Option<ChainIntentTranscriptProduct>,
    /// Optional replacement [`IntentSingleUseAttachments`].
    pub returned_single_use_attachments: Option<IntentSingleUseAttachments>,
}

/// Builds a valid move-only [`EncodeUnsignedIntentTranscriptOutput`], aligning unspecified fields with `intent_transcript_form` or `intent_transcript`.
#[must_use]
pub fn build_encode_unsigned_intent_transcript_output(
    overrides: EncodeUnsignedIntentTranscriptOutputOverrides,
) -> EncodeUnsignedIntentTranscriptOutput {
    let intent_transcript_form = overrides
        .intent_transcript_form
        .or_else(|| {
            overrides
                .intent_transcript
                .as_ref()
                .map(ChainIntentTranscriptProduct::form_descriptor)
        })
        .or_else(|| {
            overrides
                .word_layout
                .map(|layout| layout.chain_forms_identifier().intent_transcript_form())
        })
        .unwrap_or(ChainIntentTranscriptFormDescriptor::EvmEip712);
    EncodeUnsignedIntentTranscriptOutput {
        intent_transcript_form,
        word_layout: overrides
            .word_layout
            .unwrap_or_else(|| intent_transcript_form.word_layout()),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or_else(|| intent_transcript_form.caip2_namespace()),
        intent_transcript: overrides.intent_transcript.unwrap_or_else(|| {
            build_chain_intent_transcript_product(ChainIntentTranscriptConstructorParamsOverrides {
                form_descriptor: Some(intent_transcript_form),
                view: None,
            })
        }),
        returned_single_use_attachments: overrides.returned_single_use_attachments.unwrap_or_else(
            || build_intent_single_use_attachments(IntentSingleUseAttachmentsOverrides::default()),
        ),
    }
}

/// Optional field overrides for [`build_assemble_signed_intent_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssembleSignedIntentParamsOverrides {
    /// Optional replacement [`ChainFormsPlanParams`].
    pub plan_params: Option<ChainFormsPlanParams>,
    /// Optional replacement [`ChainAssembleIntentInputForms`].
    pub input_forms: Option<ChainAssembleIntentInputForms>,
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub expected_signed_intent_form: Option<SignedIntentFormDescriptor>,
}

/// Builds valid [`AssembleSignedIntentParams`], aligning unspecified fields with `expected_signed_intent_form`, `plan_params`, or `input_forms` (`EvmEip712` by default).
#[must_use]
pub fn build_assemble_signed_intent_params(
    overrides: AssembleSignedIntentParamsOverrides,
) -> AssembleSignedIntentParams {
    let chain_forms = overrides
        .expected_signed_intent_form
        .map(|form| match form {
            SignedIntentFormDescriptor::EvmEip712 => ChainFormsIdentifier::Evm,
            SignedIntentFormDescriptor::PqNativeMlDsa87 => ChainFormsIdentifier::Pq,
        })
        .or_else(|| overrides.plan_params.map(|p| p.expected_chain_forms))
        .or_else(|| {
            overrides
                .input_forms
                .map(|forms| forms.intent_transcript_form.chain_forms_identifier())
        })
        .unwrap_or(ChainFormsIdentifier::Evm);
    AssembleSignedIntentParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| default_plan_for_chain(chain_forms)),
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_chain_assemble_intent_input_forms(ChainAssembleIntentInputFormsOverrides {
                intent_transcript_form: Some(chain_forms.intent_transcript_form()),
                ..ChainAssembleIntentInputFormsOverrides::default()
            })
        }),
        expected_signed_intent_form: overrides
            .expected_signed_intent_form
            .unwrap_or_else(|| chain_forms.signed_intent_form()),
    }
}

/// Optional field overrides for [`build_assemble_signed_intent_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssembleSignedIntentInputOverrides {
    /// Optional replacement [`ChainIntentTranscriptProduct`].
    pub intent_transcript: Option<ChainIntentTranscriptProduct>,
    /// Optional replacement [`IntentSignerKeyCommitmentInput`].
    pub signer_key_commitment: Option<IntentSignerKeyCommitmentInput>,
    /// Optional replacement [`SignatureSchemeId`].
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement detached signature bytes.
    pub signature_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`AssembleSignedIntentInput`] aligned with [`build_assemble_signed_intent_params`] defaults.
#[must_use]
pub fn build_assemble_signed_intent_input(
    overrides: AssembleSignedIntentInputOverrides,
) -> AssembleSignedIntentInput {
    let intent_transcript = overrides.intent_transcript.unwrap_or_else(|| {
        build_chain_intent_transcript_product(
            ChainIntentTranscriptConstructorParamsOverrides::default(),
        )
    });
    let chain_forms = intent_transcript.form_descriptor().chain_forms_identifier();
    let signer_scheme = overrides
        .signer_scheme
        .unwrap_or(SignatureSchemeId::MlDsa87);
    let default_commitment = match chain_forms {
        ChainFormsIdentifier::Evm => IntentSignerKeyCommitmentInput::Handshake(
            build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
                view: None,
            }),
        ),
        ChainFormsIdentifier::Pq => IntentSignerKeyCommitmentInput::PqAnchor(
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            }),
        ),
    };
    let default_sig_len = signature_byte_bounds_for_scheme(signer_scheme).max_bytes;
    AssembleSignedIntentInput {
        intent_transcript,
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or(default_commitment),
        signer_scheme,
        signature_bytes: overrides
            .signature_bytes
            .unwrap_or_else(|| vec![0x76_u8; default_sig_len]),
    }
}

/// Optional field overrides for [`build_assemble_signed_intent_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssembleSignedIntentPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`AssembleSignedIntentInvocationEnvelope`].
    pub envelope: Option<AssembleSignedIntentInvocationEnvelope>,
}

/// Builds a valid [`AssembleSignedIntentPayload`] defaulting to `Fresh(...)`.
#[must_use]
pub fn build_assemble_signed_intent_payload(
    overrides: AssembleSignedIntentPayloadOverrides,
) -> AssembleSignedIntentPayload {
    AssembleSignedIntentPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            AssembleSignedIntentInvocationEnvelope::Fresh(build_assemble_signed_intent_input(
                AssembleSignedIntentInputOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_assemble_signed_intent_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AssembleSignedIntentOutputOverrides {
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement [`SingleUseFormDescriptor`].
    pub target_single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement [`IntentNonce`].
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement [`SignatureSchemeId`].
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement move-only [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`AssembleSignedIntentOutput`], aligning unspecified fields with `signed_intent_form` or `signed_intent`.
#[must_use]
pub fn build_assemble_signed_intent_output(
    overrides: AssembleSignedIntentOutputOverrides,
) -> AssembleSignedIntentOutput {
    let signed_intent = overrides.signed_intent.unwrap_or_else(|| {
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: overrides.signed_intent_form,
            view: None,
        })
    });
    let signed_intent_form = overrides
        .signed_intent_form
        .unwrap_or_else(|| signed_intent.form_descriptor());
    let declared_byte_length = signed_intent
        .expose_for_custody()
        .map_or(MIN_SINGLE_USE_BYTE_LENGTH, <[u8]>::len);
    let (default_namespace, default_chain_id, default_scheme) = match signed_intent_form {
        SignedIntentFormDescriptor::EvmEip712 => (
            Caip2ChainNamespace::Eip155,
            DEFAULT_EVM_CHAIN_ID,
            SignatureSchemeId::Secp256k1,
        ),
        SignedIntentFormDescriptor::PqNativeMlDsa87 => (
            Caip2ChainNamespace::ChainPq,
            DEFAULT_PQ_CHAIN_ID,
            SignatureSchemeId::MlDsa87,
        ),
    };
    AssembleSignedIntentOutput {
        signed_intent_form,
        target_single_use_form: overrides.target_single_use_form.unwrap_or(
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length,
            },
        ),
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(default_namespace),
                chain_id: Some(default_chain_id),
            })
        }),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        signer_scheme: overrides.signer_scheme.unwrap_or(default_scheme),
        signed_intent,
    }
}
