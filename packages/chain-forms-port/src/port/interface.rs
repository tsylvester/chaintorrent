//! Cohesive dynamically dispatchable [`IChainFormsPort`] trait, synchronous two-arm return aliases, and principal-derivation boundary types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
};
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment,
};

use crate::declaration::{
    ChainFormsPlanParams, ChainIdentityFormDescriptor, ChainIdentityInputForms, ChainWordLayout,
};
use crate::error::ChainFormsError;

use super::interface_intent::{
    AssembleSignedIntentOutput, AssembleSignedIntentParams, AssembleSignedIntentPayload,
    ChainFormsOutput, EncodeUnsignedIntentTranscriptOutput, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, ExtractSignedIntentTranscriptOutput,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
};
use super::interface_statement::{
    EncodeStatementTranscriptOutput, EncodeStatementTranscriptParams,
    EncodeStatementTranscriptPayload,
};

/// Direct synchronous two-arm return alias for [`IChainFormsPort::derive_principal`].
pub type DerivePrincipalReturn = Result<DerivePrincipalOutput, ChainFormsError>;

/// Direct synchronous two-arm return alias for [`IChainFormsPort::encode_statement_transcript`].
pub type EncodeStatementTranscriptReturn = Result<EncodeStatementTranscriptOutput, ChainFormsError>;

/// Direct synchronous two-arm return alias for [`IChainFormsPort::encode_unsigned_intent_transcript`].
pub type EncodeUnsignedIntentTranscriptReturn =
    Result<EncodeUnsignedIntentTranscriptOutput, ChainFormsError>;

/// Direct synchronous two-arm return alias for [`IChainFormsPort::assemble_signed_intent`].
pub type AssembleSignedIntentReturn = Result<AssembleSignedIntentOutput, ChainFormsError>;

/// Direct synchronous two-arm return alias for [`IChainFormsPort::extract_signed_intent_transcript`].
pub type ExtractSignedIntentTranscriptReturn =
    Result<ExtractSignedIntentTranscriptOutput, ChainFormsError>;

/// Unified direct synchronous two-arm return alias for `chain-forms-port/call` dispatch over `dyn IChainFormsPort`.
pub type ChainFormsPortReturn = Result<ChainFormsOutput, ChainFormsError>;

/// Cohesive dynamically dispatchable port interface implemented whole by Stage-1 `Base` `evm` and Stage-2 `Chain_PQ` `pq` pure in-process chain-forms concretes (`CR-09`, `LC-13`, `BS32`, `BS33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, LC-13, BS33@v2
/// // Contract: IChainFormsPort dispatches synchronously behind Arc<dyn IChainFormsPort> (Send + Sync), returning 512-bit PqWords512 / 64-byte ProtocolBytes64 outputs on Fresh Chain_PQ calls and refusing stateless ResumeByKey envelopes fail-closed with bound stage-key attribution.
/// // Arrange: a zero-lock stub implementing IChainFormsPort behind Arc<dyn IChainFormsPort>, Chain_PQ DerivePrincipalParams, one Fresh(PqNativePrincipal) payload, and one ResumeByKey payload.
/// // Act: invoke derive_principal across &dyn IChainFormsPort for both Fresh and ResumeByKey payloads.
/// // Assert: Fresh returns PqBytes64Native with PqWords512 (64-byte words) and ProtocolBytes64 principal, while ResumeByKey fails closed with PreEffectFailure, Bound(stage_key), and KeyPayloadMismatch.
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use chain_forms_port::declaration::{
///     ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanConstructorParams,
///     ChainFormsPlanParams, ChainIdentityFormDescriptor, ChainIdentityInputForms,
///     ChainWordLayout, ContentTermsFormExpectation, HashCardFormExpectation,
///     PaymentAssetFormExpectation, PqIdentityInputForms,
/// };
/// use chain_forms_port::error::{
///     ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
///     ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsMemberContext,
///     ChainFormsRefusalDetail, ChainFormsStageKeyContext,
/// };
/// use chain_forms_port::port::{
///     AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
///     DerivePrincipalInput, DerivePrincipalInvocationEnvelope, DerivePrincipalOutput,
///     DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
///     EncodeStatementTranscriptParams, EncodeStatementTranscriptPayload,
///     EncodeStatementTranscriptReturn, EncodeUnsignedIntentTranscriptParams,
///     EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
///     ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
///     ExtractSignedIntentTranscriptReturn, IChainFormsPort, PqPrincipalBindingInput,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
///     build_compatibility_statement_product,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
///     SettlementTierIdentifier,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, PqKeyCommitmentFormDescriptor, build_did_document_anchor,
///     build_pq_key_commitment,
/// };
///
/// struct StubPqPort;
///
/// impl IChainFormsPort for StubPqPort {
///     fn derive_principal(
///         &self,
///         params: DerivePrincipalParams,
///         payload: DerivePrincipalPayload,
///     ) -> DerivePrincipalReturn {
///         match payload.envelope {
///             DerivePrincipalInvocationEnvelope::Fresh(
///                 DerivePrincipalInput::PqNativePrincipal(binding),
///             ) => Ok(DerivePrincipalOutput {
///                 identity_form: params.expected_identity_form,
///                 word_layout: params.plan_params.expected_word_layout,
///                 derived_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
///                     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///                     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///                         bytes: [0x5A_u8; BYTES64_IDENTIFIER_BYTES],
///                     }),
///                 })
///                 .expect("non-zero 64-byte principal is valid"),
///                 pq_key_commitment: binding.pq_key_commitment,
///                 did_document_anchor: binding.did_document_anchor,
///             }),
///             DerivePrincipalInvocationEnvelope::Fresh(DerivePrincipalInput::EvmAccount(_))
///             | DerivePrincipalInvocationEnvelope::ResumeByKey => {
///                 Err(ChainFormsError::new(ChainFormsErrorParams {
///                     context: ChainFormsErrorContext {
///                         member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
///                         operation: ChainFormsOperationKind::DerivePrincipal,
///                         stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
///                     },
///                     classification: ChainFormsFailureClassification::WithoutInputRecovery {
///                         disposition: ChainFormsDisposition::PreEffectFailure,
///                         cause: ChainFormsErrorCause::RefusalDetail(
///                             ChainFormsRefusalDetail::KeyPayloadMismatch,
///                         ),
///                     },
///                 }))
///             }
///         }
///     }
///     fn encode_statement_transcript(
///         &self,
///         _params: EncodeStatementTranscriptParams,
///         payload: EncodeStatementTranscriptPayload,
///     ) -> EncodeStatementTranscriptReturn {
///         Err(ChainFormsError::new(ChainFormsErrorParams {
///             context: ChainFormsErrorContext {
///                 member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
///                 operation: ChainFormsOperationKind::EncodeStatementTranscript,
///                 stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
///             },
///             classification: ChainFormsFailureClassification::WithoutInputRecovery {
///                 disposition: ChainFormsDisposition::PreEffectFailure,
///                 cause: ChainFormsErrorCause::RefusalDetail(
///                     ChainFormsRefusalDetail::KeyPayloadMismatch,
///                 ),
///             },
///         }))
///     }
///     fn encode_unsigned_intent_transcript(
///         &self,
///         _params: EncodeUnsignedIntentTranscriptParams,
///         payload: EncodeUnsignedIntentTranscriptPayload,
///     ) -> EncodeUnsignedIntentTranscriptReturn {
///         Err(ChainFormsError::new(ChainFormsErrorParams {
///             context: ChainFormsErrorContext {
///                 member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
///                 operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
///                 stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
///             },
///             classification: ChainFormsFailureClassification::WithoutInputRecovery {
///                 disposition: ChainFormsDisposition::PreEffectFailure,
///                 cause: ChainFormsErrorCause::RefusalDetail(
///                     ChainFormsRefusalDetail::KeyPayloadMismatch,
///                 ),
///             },
///         }))
///     }
///     fn assemble_signed_intent(
///         &self,
///         _params: AssembleSignedIntentParams,
///         payload: AssembleSignedIntentPayload,
///     ) -> AssembleSignedIntentReturn {
///         Err(ChainFormsError::new(ChainFormsErrorParams {
///             context: ChainFormsErrorContext {
///                 member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
///                 operation: ChainFormsOperationKind::AssembleSignedIntent,
///                 stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
///             },
///             classification: ChainFormsFailureClassification::WithoutInputRecovery {
///                 disposition: ChainFormsDisposition::PreEffectFailure,
///                 cause: ChainFormsErrorCause::RefusalDetail(
///                     ChainFormsRefusalDetail::KeyPayloadMismatch,
///                 ),
///             },
///         }))
///     }
///     fn extract_signed_intent_transcript(
///         &self,
///         _params: ExtractSignedIntentTranscriptParams,
///         payload: ExtractSignedIntentTranscriptPayload,
///     ) -> ExtractSignedIntentTranscriptReturn {
///         Err(ChainFormsError::new(ChainFormsErrorParams {
///             context: ChainFormsErrorContext {
///                 member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
///                 operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
///                 stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
///             },
///             classification: ChainFormsFailureClassification::WithoutInputRecovery {
///                 disposition: ChainFormsDisposition::PreEffectFailure,
///                 cause: ChainFormsErrorCause::RefusalDetail(
///                     ChainFormsRefusalDetail::KeyPayloadMismatch,
///                 ),
///             },
///         }))
///     }
/// }
///
/// // Arrange
/// let port: Arc<dyn IChainFormsPort> = Arc::new(StubPqPort);
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let params = DerivePrincipalParams {
///     plan_params: ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
///         identifier: ChainFormsIdentifier::Pq,
///         release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
///         expected_hash_card_form: HashCardFormExpectation::Unconstrained,
///         expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
///         expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
///     }),
///     input_forms: ChainIdentityInputForms::PqBytes64Native(PqIdentityInputForms {
///         word_layout: ChainWordLayout::PqWords512,
///         pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///     }),
///     expected_identity_form: ChainIdentityFormDescriptor::PqBytes64Native,
///     expected_compatibility_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
/// };
/// let fresh_payload = DerivePrincipalPayload {
///     idempotency_key: stage_key,
///     envelope: DerivePrincipalInvocationEnvelope::Fresh(
///         DerivePrincipalInput::PqNativePrincipal(PqPrincipalBindingInput {
///             compatibility_statement: build_compatibility_statement_product(Default::default()),
///             pq_key_commitment: build_pq_key_commitment(Default::default()),
///             did_document_anchor: build_did_document_anchor(Default::default()),
///         }),
///     ),
/// };
/// let resume_payload = DerivePrincipalPayload {
///     idempotency_key: stage_key,
///     envelope: DerivePrincipalInvocationEnvelope::ResumeByKey,
/// };
///
/// // Act
/// let fresh_out = port.derive_principal(params, fresh_payload)?;
/// let resume_err = port.derive_principal(params, resume_payload).unwrap_err();
///
/// // Assert
/// assert_eq!(fresh_out.identity_form, ChainIdentityFormDescriptor::PqBytes64Native);
/// assert_eq!(fresh_out.word_layout, ChainWordLayout::PqWords512);
/// assert_eq!(fresh_out.word_layout.word_bytes(), 64);
/// assert_eq!(
///     fresh_out.derived_principal.form_descriptor(),
///     PrincipalIdFormDescriptor::ProtocolBytes64
/// );
/// assert_eq!(resume_err.disposition(), ChainFormsDisposition::PreEffectFailure);
/// assert_eq!(resume_err.stage_key(), ChainFormsStageKeyContext::Bound(stage_key));
/// assert_eq!(
///     resume_err.refusal_detail(),
///     Some(&ChainFormsRefusalDetail::KeyPayloadMismatch)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IChainFormsPort: Send + Sync {
    /// Derives a chain-canonical account [`PrincipalId`] (`20`-byte `EvmBytes20` vs `64`-byte `ProtocolBytes64`) from validated key-commitment and DID-anchor boundary products.
    fn derive_principal(
        &self,
        params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn;

    /// Encodes a word-aligned (`256`-bit `EvmWords256` vs `512`-bit `PqWords512`) delivery-settlement or recipient-PoP registration [`ChainStatementTranscriptProduct`](crate::declaration::ChainStatementTranscriptProduct) and verified binding summary.
    fn encode_statement_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn;

    /// Encodes a signature-free explicit-`IntentNonce` [`ChainIntentTranscriptProduct`](crate::declaration::ChainIntentTranscriptProduct) while returning borrow-inspected single-use attachments unconsumed on `Ok` or inside [`ChainFormsError`] on pre-effect `Err`.
    fn encode_unsigned_intent_transcript(
        &self,
        params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn;

    /// Assembles a move-only single-use [`SignedIntentProduct`](protocol_products::intent_and_voucher_forms::SignedIntentProduct) from a validated unsigned intent transcript, signer key commitment, signature scheme, and detached signature bytes.
    fn assemble_signed_intent(
        &self,
        params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn;

    /// Extracts the signature-free [`ChainIntentTranscriptProduct`](crate::declaration::ChainIntentTranscriptProduct) and verified signer summary by non-consuming inspection while returning move-only [`SignedIntentProduct`](protocol_products::intent_and_voucher_forms::SignedIntentProduct) custody intact across `Ok` and pre-effect `Err`.
    fn extract_signed_intent_transcript(
        &self,
        params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn;
}

/// Control and slot-expectation parameters for [`IChainFormsPort::derive_principal`] (`LC-13`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DerivePrincipalParams {
    /// Admitted stage plan parameters fixing member, word layout, and addressing widths.
    pub plan_params: ChainFormsPlanParams,
    /// Declared principal-derivation input slot form descriptors (`EvmBytes20` vs `PqBytes64Native`).
    pub input_forms: ChainIdentityInputForms,
    /// Expected identity form descriptor (`EvmBytes20` vs `PqBytes64Native`).
    pub expected_identity_form: ChainIdentityFormDescriptor,
    /// Expected compatibility-statement form descriptor.
    pub expected_compatibility_form: CompatibilityStatementFormDescriptor,
}

/// Classical-launch `Base` `evm` principal-derivation input pairing `handshake_key_commitment` with a mandatory `InitialMlDsa87Anchor` post-quantum anchor and DID-document anchor.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvmPrincipalBindingInput {
    /// Admitted compatibility-suite statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Release-admitted handshake key-commitment product.
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Mandatory `InitialMlDsa87Anchor` post-quantum anchor commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// On-chain DID-document anchor commitment.
    pub did_document_anchor: DidDocumentAnchor,
}

/// Post-quantum `Chain_PQ` `pq` native `bytes64` principal-derivation input binding pure `InitialMlDsa87Anchor` `ML-DSA-87` authority without a classical handshake slot (`BS33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PqPrincipalBindingInput {
    /// Admitted post-quantum or hybrid compatibility-suite statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Mandatory `InitialMlDsa87Anchor` native `0x03` `ML-DSA-87` authority commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// On-chain DID-document anchor commitment.
    pub did_document_anchor: DidDocumentAnchor,
}

/// Closed principal-derivation input sum making cross-chain handshake-slot combinations unrepresentable without `Option<HandshakeKeyCommitment>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DerivePrincipalInput {
    /// Stage-1 `Base` EVM `bytes20` account binding (`handshake_key_commitment` + post-quantum anchor).
    EvmAccount(EvmPrincipalBindingInput),
    /// Stage-2 `Chain_PQ` native `bytes64` account binding (`ML-DSA-87` anchor without classical handshake slot).
    PqNativePrincipal(PqPrincipalBindingInput),
}

/// Closed invocation envelope for [`IChainFormsPort::derive_principal`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DerivePrincipalInvocationEnvelope {
    /// Fresh invocation supplying [`DerivePrincipalInput`].
    Fresh(DerivePrincipalInput),
    /// Key-only resumption (refused fail-closed by stateless `PureStatelessTransform` members).
    ResumeByKey,
}

/// Execution-context payload for [`IChainFormsPort::derive_principal`] pairing [`StageIdempotencyKey`] with [`DerivePrincipalInvocationEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DerivePrincipalPayload {
    /// Deterministic stage idempotency key bound onto [`ChainFormsError`] attribution.
    pub idempotency_key: StageIdempotencyKey,
    /// Invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: DerivePrincipalInvocationEnvelope,
}

/// Chain-canonical account principal derivation output returned by [`IChainFormsPort::derive_principal`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DerivePrincipalOutput {
    /// Verified identity form descriptor (`EvmBytes20` vs `PqBytes64Native`).
    pub identity_form: ChainIdentityFormDescriptor,
    /// Verified canonical word layout (`EvmWords256` `32` B vs `PqWords512` `64` B, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Derived account [`PrincipalId`] (`20`-byte `EvmBytes20` vs `64`-byte `ProtocolBytes64`).
    pub derived_principal: PrincipalId,
    /// Bound `InitialMlDsa87Anchor` post-quantum anchor commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// Bound on-chain DID-document anchor commitment.
    pub did_document_anchor: DidDocumentAnchor,
}
