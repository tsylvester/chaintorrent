//! Unsigned explicit-`IntentNonce` intent-transcript, signed-intent assembly, signed-intent transcript extraction, and unified five-operation boundary types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, ReleaseCompatibilitySetProduct,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsProduct, PaymentAssetId, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ClaimVoucherProduct, IntentActionKind, IntentNonce,
    SignedIntentFormDescriptor, SignedIntentProduct,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, SignatureSchemeId,
};

use crate::declaration::{
    ChainAssembleIntentInputForms, ChainFormsPlanParams, ChainIntentTranscriptFormDescriptor,
    ChainIntentTranscriptProduct, ChainStatementTranscriptProduct, ChainUnsignedIntentInputForms,
    ChainWordLayout,
};

use super::interface::{DerivePrincipalInput, DerivePrincipalOutput, DerivePrincipalParams};
use super::interface_statement::{
    EncodeStatementTranscriptInput, EncodeStatementTranscriptOutput,
    EncodeStatementTranscriptParams,
};

/// Control and slot-expectation parameters for [`super::IChainFormsPort::encode_unsigned_intent_transcript`] (`LC-13`, `BS32`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncodeUnsignedIntentTranscriptParams {
    /// Admitted stage plan parameters fixing member, `CAIP-2` namespace, word layout, and attachment constraints.
    pub plan_params: ChainFormsPlanParams,
    /// Declared unsigned-intent input slot form descriptors.
    pub input_forms: ChainUnsignedIntentInputForms,
    /// Expected emitted [`ChainIntentTranscriptFormDescriptor`] (`EvmEip712` vs `PqMlDsa87`).
    pub expected_intent_transcript_form: ChainIntentTranscriptFormDescriptor,
}

/// Closed release-compatibility-set attachment presence avoiding `Option` fields on [`IntentProtocolAttachments`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentReleaseSetAttachment {
    /// Stage leaves the release compatibility set unconstrained on this intent.
    Unconstrained,
    /// Intent binds an admitted [`ReleaseCompatibilitySetProduct`].
    AdmittedSet(ReleaseCompatibilitySetProduct),
}

/// Closed deployment hash-card attachment presence avoiding `Option` fields on [`IntentProtocolAttachments`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentHashCardAttachment {
    /// Intent carries no deployment hash card.
    Unattached,
    /// Intent binds a [`DeploymentHashCardProduct`].
    HashCard(DeploymentHashCardProduct),
}

/// Closed content-terms attachment presence avoiding `Option` fields on [`IntentProtocolAttachments`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentContentTermsAttachment {
    /// Intent carries no content-terms product.
    Unattached,
    /// Intent binds a [`ContentTermsProduct`].
    Terms(ContentTermsProduct),
}

/// Closed payment-asset attachment presence avoiding `Option` fields on [`IntentProtocolAttachments`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentPaymentAssetAttachment {
    /// Intent carries no payment-asset identifier.
    Unattached,
    /// Intent binds a [`PaymentAssetId`].
    PaymentAsset(PaymentAssetId),
}

/// Closed statement-transcript attachment presence avoiding `Option` fields on [`IntentProtocolAttachments`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentStatementTranscriptAttachment {
    /// Intent carries no delivery or recipient-PoP statement transcript.
    Unattached,
    /// Intent binds a [`ChainStatementTranscriptProduct`].
    Transcript(ChainStatementTranscriptProduct),
}

/// Closed post-quantum anchor attachment presence avoiding `Option` fields on [`IntentProtocolAttachments`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentPqCommitmentAttachment {
    /// Intent carries no rotated post-quantum key commitment.
    Unattached,
    /// Intent binds a [`PqKeyCommitment`] (such as `RotationGuardedMlDsa87` on `RotatePqKeyCommitment`).
    PqCommitment(PqKeyCommitment),
}

/// Grouped non-single-use protocol attachments supplied to [`EncodeUnsignedIntentTranscriptInput`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IntentProtocolAttachments {
    /// Release compatibility-set attachment presence (`Unconstrained` or `AdmittedSet`).
    pub release_compatibility_set: IntentReleaseSetAttachment,
    /// Deployment hash-card attachment presence (`Unattached` or `HashCard`).
    pub hash_card: IntentHashCardAttachment,
    /// Content-terms attachment presence (`Unattached` or `Terms`).
    pub content_terms: IntentContentTermsAttachment,
    /// Payment-asset attachment presence (`Unattached` or `PaymentAsset`).
    pub payment_asset: IntentPaymentAssetAttachment,
    /// Delivery or recipient-PoP statement transcript attachment presence (`Unattached` or `Transcript`).
    pub statement_transcript: IntentStatementTranscriptAttachment,
    /// Post-quantum anchor key-commitment attachment presence (`Unattached` or `PqCommitment`).
    pub pq_key_commitment: IntentPqCommitmentAttachment,
}

/// Closed move-only single-use `deployment_id` allocation attachment presence (`Send + Sync + 'static`, form-descriptor-only `Debug`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum IntentDeploymentAllocationAttachment {
    /// Action consumes no registry-allocated single-use `deployment_id`.
    Absent,
    /// `RegisterDeployment` carries a move-only single-use `DeploymentId` [`SingleUseWrapper`].
    SingleUseAllocation(SingleUseWrapper),
}

/// Closed move-only single-use `CT-CLAIM-VOUCHER-V1` claim-voucher attachment presence (`Send + Sync + 'static`, form-descriptor-only `Debug`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum IntentClaimVoucherAttachment {
    /// Action carries no single-use claim voucher.
    Absent,
    /// `ClaimEscrow` carries a move-only single-use [`ClaimVoucherProduct`].
    ClaimVoucher(ClaimVoucherProduct),
}

/// Grouped move-only single-use attachments borrow-inspected during [`super::IChainFormsPort::encode_unsigned_intent_transcript`] and returned unconsumed on `Ok` or inside [`crate::error::ChainFormsError`] on pre-effect `Err`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IntentSingleUseAttachments {
    /// Move-only single-use `deployment_id` allocation presence (`Absent` or `SingleUseAllocation`).
    pub deployment_allocation: IntentDeploymentAllocationAttachment,
    /// Move-only single-use claim-voucher presence (`Absent` or `ClaimVoucher`).
    pub claim_voucher: IntentClaimVoucherAttachment,
}

/// Move-only input for [`super::IChainFormsPort::encode_unsigned_intent_transcript`] (`LC-13`, `BS32`, `BS33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, BS32, BS33@v2
/// // Contract: EncodeUnsignedIntentTranscriptInput pairs explicit IntentCounter nonces and CAIP-2 chainpq:<chain_id> routing with move-only single-use attachments whose Debug diagnostics expose form descriptors alone.
/// // Arrange: CAIP-2 chainpq:512001, 64-byte ProtocolBytes64 target and acting principals, IntentCounter nonce 7, and a PublicUnscoped DeploymentId SingleUseWrapper holding marker payload bytes.
/// // Act: construct EncodeUnsignedIntentTranscriptInput and render its Debug representation.
/// // Assert: CAIP-2 namespace is ChainPq, nonce counter is 7, Chain_PQ word layout is 64-byte PqWords512, and Debug text names PublicUnscoped DeploymentId while omitting raw marker bytes.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
/// use chain_forms_port::port::{
///     EncodeUnsignedIntentTranscriptInput, IntentClaimVoucherAttachment,
///     IntentContentTermsAttachment, IntentDeploymentAllocationAttachment,
///     IntentHashCardAttachment, IntentPaymentAssetAttachment, IntentPqCommitmentAttachment,
///     IntentProtocolAttachments, IntentReleaseSetAttachment, IntentSingleUseAttachments,
///     IntentStatementTranscriptAttachment,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
///     PrincipalIdView, ProtocolBytes64PrincipalView, build_principal_id,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
///     IntentNonce, IntentNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let raw_marker = b"RAW_ALLOCATION_MARKER_64_BYTES_DO_NOT_LEAK_IN_DEBUG_DIAGNOSTICS!";
/// let allocation = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::DeploymentId,
///         declared_byte_length: raw_marker.len(),
///     },
///     material: SingleUseMaterial::Public(raw_marker.to_vec()),
/// })?;
/// let target_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///     view: Some(PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x81_u8; BYTES64_IDENTIFIER_BYTES],
///     })),
/// });
/// let acting_identity = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///     view: Some(PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x82_u8; BYTES64_IDENTIFIER_BYTES],
///     })),
/// });
///
/// // Act
/// let input = EncodeUnsignedIntentTranscriptInput {
///     caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///         namespace: Caip2ChainNamespace::ChainPq,
///         chain_id: 512_001,
///     })?,
///     target_contract,
///     acting_identity,
///     action_kind: IntentActionKind::RegisterDeployment,
///     intent_nonce: IntentNonce::try_new(IntentNonceConstructorParams {
///         replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///         counter: 7,
///     })?,
///     expires_at_unix_seconds: 1_900_000_600,
///     call_payload: vec![0xCA, 0xFE],
///     protocol_attachments: IntentProtocolAttachments {
///         release_compatibility_set: IntentReleaseSetAttachment::Unconstrained,
///         hash_card: IntentHashCardAttachment::Unattached,
///         content_terms: IntentContentTermsAttachment::Unattached,
///         payment_asset: IntentPaymentAssetAttachment::Unattached,
///         statement_transcript: IntentStatementTranscriptAttachment::Unattached,
///         pq_key_commitment: IntentPqCommitmentAttachment::Unattached,
///     },
///     single_use_attachments: IntentSingleUseAttachments {
///         deployment_allocation: IntentDeploymentAllocationAttachment::SingleUseAllocation(
///             allocation,
///         ),
///         claim_voucher: IntentClaimVoucherAttachment::Absent,
///     },
/// };
/// let debug_text = format!("{input:?}");
///
/// // Assert
/// assert_eq!(input.caip2_chain_id.namespace(), Caip2ChainNamespace::ChainPq);
/// assert_eq!(input.intent_nonce.counter(), 7);
/// assert_eq!(ChainFormsIdentifier::Pq.word_layout(), ChainWordLayout::PqWords512);
/// assert_eq!(ChainFormsIdentifier::Pq.word_layout().word_bytes(), 64);
/// assert!(debug_text.contains("PublicUnscoped"));
/// assert!(debug_text.contains("DeploymentId"));
/// assert!(!debug_text.contains("RAW_ALLOCATION_MARKER"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EncodeUnsignedIntentTranscriptInput {
    /// `CAIP-2` chain identifier (`eip155:<chain_id>` vs `chainpq:<chain_id>`, `BS32`).
    pub caip2_chain_id: Caip2ChainId,
    /// Target contract [`PrincipalId`] (`20` B vs `64` B).
    pub target_contract: PrincipalId,
    /// Acting account [`PrincipalId`] (`20` B vs `64` B).
    pub acting_identity: PrincipalId,
    /// Closed signed-intent action classification (`LC-13`).
    pub action_kind: IntentActionKind,
    /// Explicit monotonic `IntentCounter` [`IntentNonce`].
    pub intent_nonce: IntentNonce,
    /// Non-zero expiration Unix timestamp in seconds.
    pub expires_at_unix_seconds: u64,
    /// Non-empty call payload bytes (`1..=1_572_864` B).
    pub call_payload: Vec<u8>,
    /// Non-single-use protocol attachments.
    pub protocol_attachments: IntentProtocolAttachments,
    /// Move-only single-use deployment-allocation and claim-voucher attachments.
    pub single_use_attachments: IntentSingleUseAttachments,
}

/// Closed move-only invocation envelope for [`super::IChainFormsPort::encode_unsigned_intent_transcript`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EncodeUnsignedIntentTranscriptInvocationEnvelope {
    /// Fresh invocation supplying uniquely boxed move-only [`EncodeUnsignedIntentTranscriptInput`] so zero-sized `ResumeByKey` does not inflate stack frames.
    Fresh(Box<EncodeUnsignedIntentTranscriptInput>),
    /// Key-only resumption (refused fail-closed by stateless `PureStatelessTransform` members).
    ResumeByKey,
}

/// Move-only execution-context payload for [`super::IChainFormsPort::encode_unsigned_intent_transcript`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EncodeUnsignedIntentTranscriptPayload {
    /// Deterministic stage idempotency key bound onto [`crate::error::ChainFormsError`] attribution.
    pub idempotency_key: StageIdempotencyKey,
    /// Invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope,
}

/// Move-only output returned by [`super::IChainFormsPort::encode_unsigned_intent_transcript`] carrying the signature-free unsigned intent transcript and unconsumed single-use attachments (`LC-13`, `BS32`, `BS33`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EncodeUnsignedIntentTranscriptOutput {
    /// Verified unsigned intent transcript form descriptor (`EvmEip712` vs `PqMlDsa87`).
    pub intent_transcript_form: ChainIntentTranscriptFormDescriptor,
    /// Verified canonical word layout (`EvmWords256` vs `PqWords512`, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Verified `CAIP-2` chain namespace (`Eip155` vs `ChainPq`, `BS32`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Signature-free [`ChainIntentTranscriptProduct`] preserving invariant `unsigned_txid` across re-signing.
    pub intent_transcript: ChainIntentTranscriptProduct,
    /// Borrow-inspected move-only single-use attachments returned unconsumed for downstream settlement custody.
    pub returned_single_use_attachments: IntentSingleUseAttachments,
}

/// Control and slot-expectation parameters for [`super::IChainFormsPort::assemble_signed_intent`] (`LC-13`, `BS32`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssembleSignedIntentParams {
    /// Admitted stage plan parameters fixing member, `CAIP-2` namespace, and word layout.
    pub plan_params: ChainFormsPlanParams,
    /// Declared signed-intent assembly input slot form descriptors.
    pub input_forms: ChainAssembleIntentInputForms,
    /// Expected emitted [`SignedIntentFormDescriptor`] (`EvmEip712` vs `PqNativeMlDsa87`).
    pub expected_signed_intent_form: SignedIntentFormDescriptor,
}

/// Closed signer public-key commitment input matching [`crate::declaration::ChainIntentSignerCommitmentForm`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntentSignerKeyCommitmentInput {
    /// Device-registry or handshake signer commitment (`Base` EVM non-rotation actions).
    Handshake(HandshakeKeyCommitment),
    /// Pure `ML-DSA-87` post-quantum anchor commitment (`Chain_PQ` and `RotatePqKeyCommitment`).
    PqAnchor(PqKeyCommitment),
}

/// Input for [`super::IChainFormsPort::assemble_signed_intent`] pairing a signature-free unsigned intent transcript with externally produced detached signature bytes (`LC-13`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssembleSignedIntentInput {
    /// Signature-free unsigned [`ChainIntentTranscriptProduct`].
    pub intent_transcript: ChainIntentTranscriptProduct,
    /// Authorizing signer key-commitment product (`Handshake` or `PqAnchor`).
    pub signer_key_commitment: IntentSignerKeyCommitmentInput,
    /// Authorizing [`SignatureSchemeId`] (`ML-DSA-87`-only on `Chain_PQ` and `RotatePqKeyCommitment`).
    pub signer_scheme: SignatureSchemeId,
    /// Detached signature bytes produced externally by `signature-port` or signing-only `wallet-port`.
    pub signature_bytes: Vec<u8>,
}

/// Closed invocation envelope for [`super::IChainFormsPort::assemble_signed_intent`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AssembleSignedIntentInvocationEnvelope {
    /// Fresh invocation supplying [`AssembleSignedIntentInput`].
    Fresh(AssembleSignedIntentInput),
    /// Key-only resumption (refused fail-closed by stateless `PureStatelessTransform` members).
    ResumeByKey,
}

/// Execution-context payload for [`super::IChainFormsPort::assemble_signed_intent`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssembleSignedIntentPayload {
    /// Deterministic stage idempotency key bound onto [`crate::error::ChainFormsError`] attribution.
    pub idempotency_key: StageIdempotencyKey,
    /// Invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: AssembleSignedIntentInvocationEnvelope,
}

/// Move-only output returned by [`super::IChainFormsPort::assemble_signed_intent`] carrying single-use [`SignedIntentProduct`] custody (`LC-13`, `BS32`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct AssembleSignedIntentOutput {
    /// Verified [`SignedIntentFormDescriptor`] (`EvmEip712` vs `PqNativeMlDsa87`).
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Projected [`SingleUseFormDescriptor`] (`PublicUnscoped` `SignedIntent`).
    pub target_single_use_form: SingleUseFormDescriptor,
    /// Verified `CAIP-2` chain identifier (`eip155:<chain_id>` vs `chainpq:<chain_id>`, `BS32`).
    pub caip2_chain_id: Caip2ChainId,
    /// Explicit monotonic `IntentCounter` [`IntentNonce`].
    pub intent_nonce: IntentNonce,
    /// Authorizing [`SignatureSchemeId`].
    pub signer_scheme: SignatureSchemeId,
    /// Move-only single-use [`SignedIntentProduct`].
    pub signed_intent: SignedIntentProduct,
}

/// Control and slot-expectation parameters for [`super::IChainFormsPort::extract_signed_intent_transcript`] (`LC-13`, `BS32`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtractSignedIntentTranscriptParams {
    /// Admitted stage plan parameters fixing member, `CAIP-2` namespace, and word layout.
    pub plan_params: ChainFormsPlanParams,
    /// Accepted incoming [`SignedIntentFormDescriptor`] (`EvmEip712` vs `PqNativeMlDsa87`).
    pub accepted_signed_intent_form: SignedIntentFormDescriptor,
    /// Expected extracted [`ChainIntentTranscriptFormDescriptor`] (`EvmEip712` vs `PqMlDsa87`).
    pub expected_intent_transcript_form: ChainIntentTranscriptFormDescriptor,
}

/// Move-only input for [`super::IChainFormsPort::extract_signed_intent_transcript`] carrying single-use [`SignedIntentProduct`] custody (`LC-13`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ExtractSignedIntentTranscriptInput {
    /// Move-only [`SignedIntentProduct`] inspected without consumption and returned intact across `Ok` and pre-effect `Err`.
    pub signed_intent: SignedIntentProduct,
}

/// Closed move-only invocation envelope for [`super::IChainFormsPort::extract_signed_intent_transcript`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ExtractSignedIntentTranscriptInvocationEnvelope {
    /// Fresh invocation supplying move-only [`ExtractSignedIntentTranscriptInput`].
    Fresh(ExtractSignedIntentTranscriptInput),
    /// Key-only resumption (refused fail-closed by stateless `PureStatelessTransform` members).
    ResumeByKey,
}

/// Move-only execution-context payload for [`super::IChainFormsPort::extract_signed_intent_transcript`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ExtractSignedIntentTranscriptPayload {
    /// Deterministic stage idempotency key bound onto [`crate::error::ChainFormsError`] attribution.
    pub idempotency_key: StageIdempotencyKey,
    /// Invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: ExtractSignedIntentTranscriptInvocationEnvelope,
}

/// Verified signer and explicit-nonce header metadata extracted from [`SignedIntentProduct`] (`LC-13`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtractedIntentSignerSummary {
    /// Verified `CAIP-2` chain identifier (`eip155:<chain_id>` vs `chainpq:<chain_id>`, `BS32`).
    pub caip2_chain_id: Caip2ChainId,
    /// Verified target contract [`PrincipalId`] (`20` B vs `64` B).
    pub target_contract: PrincipalId,
    /// Verified acting account [`PrincipalId`] (`20` B vs `64` B).
    pub acting_identity: PrincipalId,
    /// Verified [`IntentActionKind`].
    pub action_kind: IntentActionKind,
    /// Verified explicit `IntentCounter` [`IntentNonce`].
    pub intent_nonce: IntentNonce,
    /// Verified non-zero expiration Unix timestamp in seconds.
    pub expires_at_unix_seconds: u64,
    /// Verified authorizing [`SignatureSchemeId`].
    pub signer_scheme: SignatureSchemeId,
    /// Verified `64`-byte signer public-key commitment bytes.
    pub signer_key_commitment_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Move-only output returned by [`super::IChainFormsPort::extract_signed_intent_transcript`] preserving single-use [`SignedIntentProduct`] custody alongside the extracted unsigned transcript (`LC-13`, `BS32`, `BS33`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ExtractSignedIntentTranscriptOutput {
    /// Verified extracted [`ChainIntentTranscriptFormDescriptor`].
    pub intent_transcript_form: ChainIntentTranscriptFormDescriptor,
    /// Verified canonical word layout (`EvmWords256` vs `PqWords512`, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Extracted signature-free [`ChainIntentTranscriptProduct`].
    pub intent_transcript: ChainIntentTranscriptProduct,
    /// Verified extracted signer and explicit-nonce summary.
    pub signer_summary: ExtractedIntentSignerSummary,
    /// Unconsumed move-only [`SignedIntentProduct`] returned for downstream submission and settlement stages.
    pub signed_intent: SignedIntentProduct,
}

/// Closed five-operation parameter sum consumed by `chain-forms-port/call` and `plan-orchestrator` across [`crate::declaration::ChainFormsOperationKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsOperationParams {
    /// Parameters for [`super::IChainFormsPort::derive_principal`].
    DerivePrincipal(DerivePrincipalParams),
    /// Parameters for [`super::IChainFormsPort::encode_statement_transcript`].
    EncodeStatementTranscript(EncodeStatementTranscriptParams),
    /// Parameters for [`super::IChainFormsPort::encode_unsigned_intent_transcript`].
    EncodeUnsignedIntentTranscript(EncodeUnsignedIntentTranscriptParams),
    /// Parameters for [`super::IChainFormsPort::assemble_signed_intent`].
    AssembleSignedIntent(AssembleSignedIntentParams),
    /// Parameters for [`super::IChainFormsPort::extract_signed_intent_transcript`].
    ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptParams),
}

/// Closed move-only five-operation input sum consumed by `chain-forms-port/call` and `plan-orchestrator`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ChainFormsInput {
    /// Input for [`super::IChainFormsPort::derive_principal`].
    DerivePrincipal(DerivePrincipalInput),
    /// Input for [`super::IChainFormsPort::encode_statement_transcript`].
    EncodeStatementTranscript(EncodeStatementTranscriptInput),
    /// Uniquely boxed move-only input for [`super::IChainFormsPort::encode_unsigned_intent_transcript`].
    EncodeUnsignedIntentTranscript(Box<EncodeUnsignedIntentTranscriptInput>),
    /// Input for [`super::IChainFormsPort::assemble_signed_intent`].
    AssembleSignedIntent(AssembleSignedIntentInput),
    /// Move-only input for [`super::IChainFormsPort::extract_signed_intent_transcript`].
    ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptInput),
}

/// Closed move-only unified invocation envelope consumed by `chain-forms-port/call`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ChainFormsInvocationEnvelope {
    /// Fresh invocation carrying [`ChainFormsInput`].
    Fresh(ChainFormsInput),
    /// Key-only resumption (refused fail-closed by stateless `PureStatelessTransform` members).
    ResumeByKey,
}

/// Closed move-only five-operation output sum returned by `chain-forms-port/call` (`ChainFormsPortReturn`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, BS32
/// // Contract: ChainFormsOutput::AssembleSignedIntent preserves move-only single-use SignedIntentProduct custody bound to CAIP-2 chainpq:<chain_id>, pure ML-DSA-87 authority, and explicit IntentNonce until single-commit consumption.
/// // Arrange: a PqNativeMlDsa87 SignedIntentProduct on chainpq:512001 with IntentCounter nonce 3 wrapped inside AssembleSignedIntentOutput and ChainFormsOutput::AssembleSignedIntent.
/// // Act: move the assembled output out of ChainFormsOutput and commit signed_intent once under SingleUseCommitMode::OutputEmission.
/// // Assert: CAIP-2 text equals "chainpq:512001", signer_scheme is MlDsa87, nonce counter is 3, and commit receipt matches target_single_use_form.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
///     SingleUseFormDescriptor,
/// };
/// use chain_forms_port::port::{AssembleSignedIntentOutput, ChainFormsOutput};
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentNonce,
///     IntentNonceConstructorParams, PqSignedIntentViewOverrides,
///     SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentView,
///     build_pq_signed_intent_view, build_signed_intent_product,
/// };
/// use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
///
/// // Arrange
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 3,
/// })?;
/// let signed_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
///     form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
///     view: Some(SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
///         PqSignedIntentViewOverrides {
///             chain_id: Some(512_001),
///             intent_nonce: Some(intent_nonce),
///             ..PqSignedIntentViewOverrides::default()
///         },
///     ))),
/// });
/// let target_single_use_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: signed_intent.expose_for_custody()?.len(),
/// };
/// let unified = ChainFormsOutput::AssembleSignedIntent(AssembleSignedIntentOutput {
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     target_single_use_form,
///     caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///         namespace: Caip2ChainNamespace::ChainPq,
///         chain_id: 512_001,
///     })?,
///     intent_nonce,
///     signer_scheme: SignatureSchemeId::MlDsa87,
///     signed_intent,
/// });
///
/// // Act
/// let ChainFormsOutput::AssembleSignedIntent(assembled) = unified else {
///     panic!("expected AssembleSignedIntent arm");
/// };
/// let receipt = assembled.signed_intent.commit(SingleUseCommitParams {
///     mode: SingleUseCommitMode::OutputEmission,
/// })?;
///
/// // Assert
/// assert_eq!(assembled.caip2_chain_id.as_caip2_text(), "chainpq:512001");
/// assert_eq!(assembled.signer_scheme, SignatureSchemeId::MlDsa87);
/// assert_eq!(assembled.intent_nonce.counter(), 3);
/// assert_eq!(receipt.form_descriptor, target_single_use_form);
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ChainFormsOutput {
    /// Output of [`super::IChainFormsPort::derive_principal`].
    DerivePrincipal(DerivePrincipalOutput),
    /// Output of [`super::IChainFormsPort::encode_statement_transcript`].
    EncodeStatementTranscript(EncodeStatementTranscriptOutput),
    /// Move-only output of [`super::IChainFormsPort::encode_unsigned_intent_transcript`].
    EncodeUnsignedIntentTranscript(EncodeUnsignedIntentTranscriptOutput),
    /// Move-only output of [`super::IChainFormsPort::assemble_signed_intent`].
    AssembleSignedIntent(AssembleSignedIntentOutput),
    /// Move-only output of [`super::IChainFormsPort::extract_signed_intent_transcript`].
    ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptOutput),
}
