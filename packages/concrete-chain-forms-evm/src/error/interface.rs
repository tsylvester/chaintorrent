//! Public Stage-1 `Base` EVM error context, typed failure detail, compile-time pre-effect recovery classification, and uniquely owned pointer-sized [`EvmChainFormsError`] surface for [`super`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{ChainFormsDeclarationError, ChainFormsOperationKind};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsInputSlot, ChainFormsPreEffectDisposition,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};

use crate::declaration::{
    EvmChainFormsDeclarationError, EvmDeliveryTranscriptFamily, EvmIntentSignerAuthorityClass,
    EvmPopTranscriptFamily,
};

pub use super::interface_enums::{
    EvmCanonicalFramingDefect, EvmChainFormsErrorKind, EvmCodecStage, EvmIntentFieldDefect,
    EvmSingleUseRecoverySlot,
};

/// Operation and stage idempotency-key attribution attached to every [`EvmChainFormsError`] with Stage-1 `Base` EVM member attribution fixed on projection (`CR-09`, `LC-13`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, LC-13, BRANCH-CONTEXT-TO-PORT-CONTEXT
/// // Contract: EvmChainFormsErrorContext::to_port_context fixes ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm) while preserving operation and stage_key.
/// // Arrange: EvmChainFormsErrorContext for DerivePrincipal with ChainFormsStageKeyContext::Absent.
/// // Act: project to ChainFormsErrorContext via to_port_context().
/// // Assert: member equals Selected(Evm), operation equals DerivePrincipal, and stage_key equals Absent.
/// use chain_forms_port::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};
/// use chain_forms_port::error::{
///     ChainFormsErrorContext, ChainFormsMemberContext, ChainFormsStageKeyContext,
/// };
/// use concrete_chain_forms_evm::error::EvmChainFormsErrorContext;
///
/// // Arrange
/// let context = EvmChainFormsErrorContext {
///     operation: ChainFormsOperationKind::DerivePrincipal,
///     stage_key: ChainFormsStageKeyContext::Absent,
/// };
///
/// // Act
/// let port_context = context.to_port_context();
///
/// // Assert
/// assert_eq!(
///     port_context,
///     ChainFormsErrorContext {
///         member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
///         operation: ChainFormsOperationKind::DerivePrincipal,
///         stage_key: ChainFormsStageKeyContext::Absent,
///     },
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsErrorContext {
    /// Operation selector (`DerivePrincipal` through `ExtractSignedIntentTranscript`).
    pub operation: ChainFormsOperationKind,
    /// Stage idempotency-key attribution (`Absent` or `Bound(StageIdempotencyKey)`).
    pub stage_key: ChainFormsStageKeyContext,
}

/// Secret-free, uniquely owned typed failure detail for Stage-1 `Base` EVM chain-forms transforms carrying zero `Arc`/`Rc` handles, zero vendor types, and zero raw secret bytes (`CR-09`, `LC-13`, `BS33`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvmChainFormsErrorDetail {
    /// Upstream Stage-1 `Base` EVM declaration refusal preserved intact via `Error::source`.
    Declaration(EvmChainFormsDeclarationError),
    /// Upstream concrete-independent `chain-forms-port` declaration failure preserved intact via `Error::source`.
    PortDeclaration(ChainFormsDeclarationError),
    /// Upstream `chain-forms-port` receipt-acceptance refusal preserved intact via `Error::source`.
    ReceiptAcceptance {
        /// Failing closed acceptance slot.
        slot: ChainFormsAcceptanceSlot,
        /// Intact upstream [`ChainFormsCompositionRefusal`].
        source: ChainFormsCompositionRefusal,
    },
    /// Upstream [`SingleUseWrapperError`] custody failure preserved intact via `Error::source`.
    SingleUseCustody {
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Intact upstream [`SingleUseWrapperError`].
        source: SingleUseWrapperError,
    },
    /// Upstream [`SecretWrapperError`] keyed-digest failure preserved intact via `Error::source`.
    SecretDigest {
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Intact upstream [`SecretWrapperError`].
        source: SecretWrapperError,
    },
    /// `256`-bit `EvmWords256` canonical word-alignment refusal (`BS33`).
    WordAlignment {
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Closed canonical framing defect identifier.
        defect: EvmCanonicalFramingDefect,
        /// Actual byte length of the rejected payload.
        actual_byte_length: usize,
        /// Required EVM word width in bytes (`EVM_WORD_BYTES = 32`).
        word_bytes: usize,
    },
    /// Wire payload length outside declared inclusive bounds (`CR-09`, `BS33`).
    WireLengthOutOfBounds {
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Actual byte length of the rejected wire payload.
        actual_byte_length: usize,
        /// Inclusive minimum admitted byte length.
        min_byte_length: usize,
        /// Inclusive maximum admitted byte length.
        max_byte_length: usize,
    },
    /// `20`-byte `EvmBytes20` principal derivation length refusal (`LC-13`, `X33`).
    PrincipalDerivation {
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Expected byte length for `EvmBytes20` principal derivation (`20`).
        expected_byte_length: usize,
        /// Actual byte length observed.
        actual_byte_length: usize,
    },
    /// Stage-1 `Base` EVM verifiable-delivery statement transcript framing refusal (`CR-09`, `BS33`).
    DeliveryTranscript {
        /// Closed Stage-1 `Base` EVM delivery transcript family.
        family: EvmDeliveryTranscriptFamily,
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Closed canonical framing defect identifier.
        defect: EvmCanonicalFramingDefect,
    },
    /// Stage-1 `Base` EVM on-chain recipient PoP transcript framing refusal (`CR-09`, `BS33`).
    PopTranscript {
        /// Closed Stage-1 `Base` EVM recipient PoP transcript family.
        family: EvmPopTranscriptFamily,
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Closed canonical framing defect identifier.
        defect: EvmCanonicalFramingDefect,
    },
    /// Stage-1 `Base` EVM `EIP-712` explicit-`IntentNonce` intent refusal (`LC-13`, `BS33`, `X33`).
    Eip712Intent {
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Closed `EIP-712` intent defect identifier.
        defect: EvmIntentFieldDefect,
    },
    /// Stage-1 `Base` EVM intent signer-authority refusal (`LC-13`, `X33`).
    SignerAuthority {
        /// Closed signer-authority class enforced for the action.
        authority_class: EvmIntentSignerAuthorityClass,
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Closed intent signer defect identifier.
        defect: EvmIntentFieldDefect,
    },
    /// Confined private EVM ABI or `EIP-712` codec refusal carrying zero vendor types (`CR-09`, `LC-13`, `BS33`).
    PrivateCodec {
        /// Closed private EVM codec stage where refusal occurred.
        stage: EvmCodecStage,
        /// Failing closed input slot.
        slot: ChainFormsInputSlot,
        /// Closed canonical framing defect identifier.
        defect: EvmCanonicalFramingDefect,
    },
}

/// Compile-time failure classification restricting move-only [`ChainFormsSingleUseInput`] recovery strictly to [`ChainFormsPreEffectDisposition`] (`ValueRefusal` and `PreEffectFailure`) outcomes (`X33`).
#[derive(Debug)]
pub enum EvmChainFormsFailureClassification {
    /// Failure across any [`ChainFormsDisposition`] carrying zero unconsumed single-use inputs.
    WithoutInputRecovery {
        /// Concrete-independent failure disposition.
        disposition: ChainFormsDisposition,
        /// Secret-free typed Stage-1 `Base` EVM failure detail.
        detail: EvmChainFormsErrorDetail,
    },
    /// Pre-effect failure (`ValueRefusal` or `PreEffectFailure`) returning unconsumed move-only single-use inputs intact by value (`X33`).
    PreEffectRecovered {
        /// Compile-time pre-effect failure disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: ChainFormsPreEffectDisposition,
        /// Secret-free typed Stage-1 `Base` EVM failure detail.
        detail: EvmChainFormsErrorDetail,
        /// Unconsumed move-only deployment-allocation, signed-intent, and claim-voucher wrappers preserved by move.
        unconsumed_inputs: Vec<ChainFormsSingleUseInput>,
    },
}

/// Total constructor parameters consumed by [`EvmChainFormsError::new`].
#[derive(Debug)]
pub struct EvmChainFormsErrorParams {
    /// Operation and stage-key attribution for the failure.
    pub context: EvmChainFormsErrorContext,
    /// Compile-time partitioned failure disposition, detail, and pre-effect single-use recovery payload.
    pub classification: EvmChainFormsFailureClassification,
}

/// Owned components extracted by move from [`EvmChainFormsError::into_parts`].
#[derive(Debug)]
pub struct EvmChainFormsErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: ChainFormsDisposition,
    /// Operation and stage-key attribution for the failure.
    pub context: EvmChainFormsErrorContext,
    /// Secret-free typed Stage-1 `Base` EVM failure detail.
    pub detail: EvmChainFormsErrorDetail,
    /// Unconsumed move-only single-use inputs preserved across pre-effect refusals.
    pub unconsumed_inputs: Vec<ChainFormsSingleUseInput>,
}

/// Private heap-allocated error payload boxed inside [`EvmChainFormsError`] so `EvmChainFormsError` stays pointer-sized (`< 128` bytes).
pub(super) struct EvmChainFormsErrorInner {
    /// Operation and stage-key attribution.
    pub(super) context: EvmChainFormsErrorContext,
    /// Compile-time partitioned failure classification preserving pre-effect single-use invariants.
    pub(super) classification: EvmChainFormsFailureClassification,
}

/// Uniquely owned, pointer-sized, secret-free, thread-safe Stage-1 `Base` EVM member error (`Send + Sync + 'static`, omitting `Clone` and `Copy`, zero `Arc` or `Rc`, zero vendor types; `CR-09`, `LC-13`, `BS33`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-NEW-PRE-EFFECT-RECOVERED, BRANCH-ERROR-INSPECT-CONTEXT-DETAIL-AND-INPUTS, BRANCH-ERROR-INTO-FAMILY-PRE-EFFECT-RECOVERED, BRANCH-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY, BRANCH-ERROR-TRAIT-SOURCE-NONE
/// // Contract: EvmChainFormsError::new stays pointer-sized (< 128 bytes), preserves move-only single-use inputs across into_family_error(), retains intact downcast_member_source::<EvmChainFormsError>(), and emits secret-free Debug/Display text.
/// // Arrange: an Eip712Intent refusal with a PublicUnscoped SignedIntent SingleUseWrapper carrying ASCII marker "INTENT_BYTES_RAW".
/// // Act: construct EvmChainFormsError under PreEffectRecovered, inspect metadata and Debug/Display, convert via into_family_error(), downcast the member source, and extract unconsumed inputs by move.
/// // Assert: size_of equals size_of::<usize>() (< 128), member_identifier equals Evm, kind equals Eip712IntentViolation, Error::source is None, Debug/Display omit "INTENT_BYTES_RAW", ChainFormsError carries Selected(Evm) and ValueRefusal, downcast_member_source recovers the exact detail, and into_unconsumed_single_use_inputs returns the single BoundaryWrapper carrying form_descriptor intact.
/// use std::error::Error;
///
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use chain_forms_port::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};
/// use chain_forms_port::error::{
///     ChainFormsDisposition, ChainFormsInputSlot, ChainFormsMemberContext,
///     ChainFormsPreEffectDisposition, ChainFormsSingleUseInput, ChainFormsSingleUseInputKind,
///     ChainFormsStageKeyContext,
/// };
/// use concrete_chain_forms_evm::error::{
///     EvmChainFormsError, EvmChainFormsErrorContext, EvmChainFormsErrorDetail,
///     EvmChainFormsErrorKind, EvmChainFormsErrorParams, EvmChainFormsFailureClassification,
///     EvmIntentFieldDefect,
/// };
///
/// // Arrange
/// let form_descriptor = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 16,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor,
///     material: SingleUseMaterial::Public(b"INTENT_BYTES_RAW".to_vec()),
/// })?;
/// let detail = EvmChainFormsErrorDetail::Eip712Intent {
///     slot: ChainFormsInputSlot::SignedIntent,
///     defect: EvmIntentFieldDefect::ZeroOrInvalidIntentNonce,
/// };
///
/// // Act
/// let error = EvmChainFormsError::new(EvmChainFormsErrorParams {
///     context: EvmChainFormsErrorContext {
///         operation: ChainFormsOperationKind::AssembleSignedIntent,
///         stage_key: ChainFormsStageKeyContext::Absent,
///     },
///     classification: EvmChainFormsFailureClassification::PreEffectRecovered {
///         disposition: ChainFormsPreEffectDisposition::ValueRefusal,
///         detail: detail.clone(),
///         unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(wrapper)],
///     },
/// });
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let member_id = error.member_identifier();
/// let kind = error.kind();
/// let source_is_none = error.source().is_none();
/// let family_error = error.into_family_error();
/// let downcast_detail = family_error
///     .downcast_member_source::<EvmChainFormsError>()
///     .map(|member| member.detail().clone());
/// let family_member = family_error.member();
/// let family_disposition = family_error.disposition();
/// let recovered = family_error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<EvmChainFormsError>(),
///     std::mem::size_of::<usize>(),
/// );
/// assert!(std::mem::size_of::<EvmChainFormsError>() < 128);
/// assert_eq!(member_id, ChainFormsIdentifier::Evm);
/// assert_eq!(kind, EvmChainFormsErrorKind::Eip712IntentViolation);
/// assert!(source_is_none);
/// assert!(!debug_text.contains("INTENT_BYTES_RAW"));
/// assert!(!display_text.contains("INTENT_BYTES_RAW"));
/// assert_eq!(
///     family_member,
///     ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
/// );
/// assert_eq!(family_disposition, ChainFormsDisposition::ValueRefusal);
/// assert_eq!(downcast_detail, Some(detail));
/// assert_eq!(recovered.len(), 1);
/// assert_eq!(
///     recovered[0].kind(),
///     ChainFormsSingleUseInputKind::BoundaryWrapper,
/// );
/// assert_eq!(
///     recovered[0].single_use_form_descriptor(),
///     Some(form_descriptor),
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct EvmChainFormsError {
    /// Uniquely owned heap-allocated error payload.
    pub(super) inner: Box<EvmChainFormsErrorInner>,
}
