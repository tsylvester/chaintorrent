//! Reusable `test-support` `Option`-override builders for [`super`] unsigned intent-transcript views, constructor/receipt parameter structs, and [`ChainIntentTranscriptProduct`].

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    PrincipalId, build_compatibility_suite_id,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, EIP712_HASH_BYTES,
    IntentActionKind, IntentNonce, IntentNonceConstructorParamsOverrides, build_caip2_chain_id,
    build_intent_nonce,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};

use super::interface::{
    ChainFormsIdentifier, ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES, PQ_QRVM_WORD_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES,
};
use super::interface_products::{
    ChainIntentTranscriptConstructorParams, ChainIntentTranscriptProduct,
    ChainIntentTranscriptReceiptParams, ChainIntentTranscriptView, EvmIntentTranscriptView,
    EvmRecipientPopTranscriptView, PqIntentTranscriptView, PqRecipientPopTranscriptView,
};
use super::mock::{
    DEFAULT_EVM_CHAIN_ID, DEFAULT_EXPIRY_UNIX_SECONDS, DEFAULT_PQ_CHAIN_ID,
    default_principal_for_chain,
};

/// Optional field overrides for [`build_evm_recipient_pop_transcript_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmRecipientPopTranscriptViewOverrides {
    pub pop_form: Option<ChainPopTranscriptFormDescriptor>,
    pub source_pop_form: Option<PopStatementFormDescriptor>,
    pub chain_id: Option<u64>,
    pub suite_id: Option<CompatibilitySuiteId>,
    pub registry_contract: Option<PrincipalId>,
    pub recipient_principal: Option<PrincipalId>,
    pub recipient_pq_key_commitment: Option<PqKeyCommitment>,
    pub public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub transcript_digest: Option<[u8; EVM_TRANSCRIPT_DIGEST_BYTES]>,
    pub canonical_transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`EvmRecipientPopTranscriptView`].
pub fn build_evm_recipient_pop_transcript_view(
    overrides: EvmRecipientPopTranscriptViewOverrides,
) -> EvmRecipientPopTranscriptView {
    let pop_form = overrides
        .pop_form
        .unwrap_or(ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr);
    let default_source = match pop_form {
        ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr => {
            PopStatementFormDescriptor::SchnorrBls12_381Pop
        }
        ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
        | ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey => {
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
        }
        ChainPopTranscriptFormDescriptor::EvmAlternativeDDual
        | ChainPopTranscriptFormDescriptor::PqAlternativeDDual => {
            PopStatementFormDescriptor::AlternativeDDualPop
        }
    };
    EvmRecipientPopTranscriptView {
        pop_form,
        source_pop_form: overrides.source_pop_form.unwrap_or(default_source),
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_EVM_CHAIN_ID),
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Evm, 0x45)),
        recipient_principal: overrides
            .recipient_principal
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Evm, 0x46)),
        recipient_pq_key_commitment: overrides.recipient_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([0xD1_u8; BYTES64_IDENTIFIER_BYTES]),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([0xA5_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
        canonical_transcript_bytes: overrides
            .canonical_transcript_bytes
            .unwrap_or_else(|| vec![0xB5_u8; EVM_WORD_BYTES * 2]),
    }
}

/// Optional field overrides for [`build_pq_recipient_pop_transcript_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqRecipientPopTranscriptViewOverrides {
    pub pop_form: Option<ChainPopTranscriptFormDescriptor>,
    pub source_pop_form: Option<PopStatementFormDescriptor>,
    pub chain_id: Option<u64>,
    pub suite_id: Option<CompatibilitySuiteId>,
    pub registry_contract: Option<PrincipalId>,
    pub recipient_principal: Option<PrincipalId>,
    pub recipient_pq_key_commitment: Option<PqKeyCommitment>,
    pub public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub transcript_digest: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    pub canonical_transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`PqRecipientPopTranscriptView`].
pub fn build_pq_recipient_pop_transcript_view(
    overrides: PqRecipientPopTranscriptViewOverrides,
) -> PqRecipientPopTranscriptView {
    let pop_form = overrides
        .pop_form
        .unwrap_or(ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey);
    let default_source = match pop_form {
        ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey
        | ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey => {
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
        }
        ChainPopTranscriptFormDescriptor::PqAlternativeDDual
        | ChainPopTranscriptFormDescriptor::EvmAlternativeDDual => {
            PopStatementFormDescriptor::AlternativeDDualPop
        }
        ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr => {
            PopStatementFormDescriptor::SchnorrBls12_381Pop
        }
    };
    PqRecipientPopTranscriptView {
        pop_form,
        source_pop_form: overrides.source_pop_form.unwrap_or(default_source),
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_PQ_CHAIN_ID),
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Pq, 0x55)),
        recipient_principal: overrides
            .recipient_principal
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Pq, 0x56)),
        recipient_pq_key_commitment: overrides.recipient_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([0xD2_u8; BYTES64_IDENTIFIER_BYTES]),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([0xA6_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
        canonical_transcript_bytes: overrides
            .canonical_transcript_bytes
            .unwrap_or_else(|| vec![0xB6_u8; PQ_QRVM_WORD_BYTES]),
    }
}

/// Optional field overrides for [`build_evm_intent_transcript_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmIntentTranscriptViewOverrides {
    pub caip2_chain_id: Option<Caip2ChainId>,
    pub target_contract: Option<PrincipalId>,
    pub acting_identity: Option<PrincipalId>,
    pub action_kind: Option<IntentActionKind>,
    pub intent_nonce: Option<IntentNonce>,
    pub expires_at_unix_seconds: Option<u64>,
    pub call_payload: Option<Vec<u8>>,
    pub eip712_domain_separator: Option<[u8; EIP712_HASH_BYTES]>,
    pub eip712_struct_hash: Option<[u8; EIP712_HASH_BYTES]>,
    pub eip712_signing_digest: Option<[u8; EVM_TRANSCRIPT_DIGEST_BYTES]>,
    pub unsigned_txid: Option<[u8; EVM_TRANSCRIPT_DIGEST_BYTES]>,
    pub canonical_unsigned_transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`EvmIntentTranscriptView`].
pub fn build_evm_intent_transcript_view(
    overrides: EvmIntentTranscriptViewOverrides,
) -> EvmIntentTranscriptView {
    EvmIntentTranscriptView {
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(DEFAULT_EVM_CHAIN_ID),
            })
        }),
        target_contract: overrides
            .target_contract
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Evm, 0x71)),
        acting_identity: overrides
            .acting_identity
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Evm, 0x72)),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Lock),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRY_UNIX_SECONDS),
        call_payload: overrides
            .call_payload
            .unwrap_or_else(|| vec![0xE1_u8, 0xE2_u8, 0xE3_u8, 0xE4_u8]),
        eip712_domain_separator: overrides
            .eip712_domain_separator
            .unwrap_or([0x11_u8; EIP712_HASH_BYTES]),
        eip712_struct_hash: overrides
            .eip712_struct_hash
            .unwrap_or([0x22_u8; EIP712_HASH_BYTES]),
        eip712_signing_digest: overrides
            .eip712_signing_digest
            .unwrap_or([0x33_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
        unsigned_txid: overrides
            .unsigned_txid
            .unwrap_or([0x44_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
        canonical_unsigned_transcript_bytes: overrides
            .canonical_unsigned_transcript_bytes
            .unwrap_or_else(|| vec![0x91_u8; EVM_WORD_BYTES * 2]),
    }
}

/// Optional field overrides for [`build_pq_intent_transcript_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqIntentTranscriptViewOverrides {
    pub caip2_chain_id: Option<Caip2ChainId>,
    pub target_contract: Option<PrincipalId>,
    pub acting_identity: Option<PrincipalId>,
    pub action_kind: Option<IntentActionKind>,
    pub intent_nonce: Option<IntentNonce>,
    pub expires_at_unix_seconds: Option<u64>,
    pub call_payload: Option<Vec<u8>>,
    pub unsigned_intent_digest: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    pub unsigned_txid: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    pub canonical_unsigned_transcript_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`PqIntentTranscriptView`].
pub fn build_pq_intent_transcript_view(
    overrides: PqIntentTranscriptViewOverrides,
) -> PqIntentTranscriptView {
    PqIntentTranscriptView {
        caip2_chain_id: overrides.caip2_chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::ChainPq),
                chain_id: Some(DEFAULT_PQ_CHAIN_ID),
            })
        }),
        target_contract: overrides
            .target_contract
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Pq, 0x81)),
        acting_identity: overrides
            .acting_identity
            .unwrap_or_else(|| default_principal_for_chain(ChainFormsIdentifier::Pq, 0x82)),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Lock),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRY_UNIX_SECONDS),
        call_payload: overrides
            .call_payload
            .unwrap_or_else(|| vec![0xF1_u8, 0xF2_u8, 0xF3_u8, 0xF4_u8]),
        unsigned_intent_digest: overrides
            .unsigned_intent_digest
            .unwrap_or([0x55_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
        unsigned_txid: overrides
            .unsigned_txid
            .unwrap_or([0x66_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
        canonical_unsigned_transcript_bytes: overrides
            .canonical_unsigned_transcript_bytes
            .unwrap_or_else(|| vec![0x92_u8; PQ_QRVM_WORD_BYTES]),
    }
}

/// Optional field overrides for [`build_chain_intent_transcript_constructor_params`] and [`build_chain_intent_transcript_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainIntentTranscriptConstructorParamsOverrides {
    pub form_descriptor: Option<ChainIntentTranscriptFormDescriptor>,
    pub view: Option<ChainIntentTranscriptView>,
}

/// Builds valid [`ChainIntentTranscriptConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_chain_intent_transcript_constructor_params(
    overrides: ChainIntentTranscriptConstructorParamsOverrides,
) -> ChainIntentTranscriptConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(ChainIntentTranscriptFormDescriptor::EvmEip712), None) | (None, None) => (
            ChainIntentTranscriptFormDescriptor::EvmEip712,
            ChainIntentTranscriptView::EvmEip712(build_evm_intent_transcript_view(
                EvmIntentTranscriptViewOverrides::default(),
            )),
        ),
        (Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87), None) => (
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
            ChainIntentTranscriptView::PqMlDsa87(build_pq_intent_transcript_view(
                PqIntentTranscriptViewOverrides::default(),
            )),
        ),
    };
    ChainIntentTranscriptConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`ChainIntentTranscriptProduct`] via [`ChainIntentTranscriptProduct::try_new`].
pub fn build_chain_intent_transcript_product(
    overrides: ChainIntentTranscriptConstructorParamsOverrides,
) -> ChainIntentTranscriptProduct {
    ChainIntentTranscriptProduct::try_new(build_chain_intent_transcript_constructor_params(
        overrides,
    ))
    .expect("built ChainIntentTranscriptConstructorParams satisfy intent transcript invariants")
}

/// Optional field overrides for [`build_chain_intent_transcript_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainIntentTranscriptReceiptParamsOverrides {
    pub accepted_form: Option<ChainIntentTranscriptFormDescriptor>,
}

/// Builds [`ChainIntentTranscriptReceiptParams`].
pub fn build_chain_intent_transcript_receipt_params(
    overrides: ChainIntentTranscriptReceiptParamsOverrides,
) -> ChainIntentTranscriptReceiptParams {
    ChainIntentTranscriptReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ChainIntentTranscriptFormDescriptor::EvmEip712),
    }
}
