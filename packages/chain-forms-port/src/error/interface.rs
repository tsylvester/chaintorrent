//! Concrete-independent failure dispositions, closed input-slot and single-use input-kind identifiers, stage error context, closed family refusal details, move-only pre-effect single-use input recovery containers, and thread-safe [`ChainFormsError`] definitions for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{SettlementOutcomeEnvelope, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::intent_and_voucher_forms::{ClaimVoucherProduct, SignedIntentProduct};

use crate::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};

pub(super) type InternalIdentifierAdmissionReturn<T> = Result<T, ChainFormsErrorIdentifierError>;

/// Closed identifier naming every identifier domain in [`super`] for typed boundary intake refusals (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsErrorDomain {
    /// Domain of [`ChainFormsErrorDomain`] itself (`"error_domain"`, wire code `1_u8`).
    ErrorDomain,
    /// Domain of [`ChainFormsDisposition`] (`"chain_forms_disposition"`, wire code `2_u8`).
    Disposition,
    /// Domain of [`ChainFormsPreEffectDisposition`] (`"chain_forms_pre_effect_disposition"`, wire code `3_u8`).
    PreEffectDisposition,
    /// Domain of [`ChainFormsInputSlot`] (`"chain_forms_input_slot"`, wire code `4_u8`).
    InputSlot,
    /// Domain of [`ChainFormsSingleUseInputKind`] (`"chain_forms_single_use_input_kind"`, wire code `5_u8`).
    SingleUseInputKind,
}

/// Two-arm boundary admission return type for [`ChainFormsErrorDomain`].
pub type ChainFormsErrorDomainAdmissionReturn =
    Result<ChainFormsErrorDomain, ChainFormsErrorIdentifierError>;

/// Concrete-independent failure disposition across all `chain-forms-port` operations (`1_u8..=4_u8`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, BRANCH-DISPOSITION-PRE-EFFECT-RECOVERY-ADMITTED, BRANCH-DISPOSITION-POST-CUSTODY-RECOVERY-FORBIDDEN, BRANCH-PRE-EFFECT-DISPOSITION-INTO-DISPOSITION
/// // Contract: ValueRefusal and PreEffectFailure admit single-use recovery and round-trip through ChainFormsPreEffectDisposition, while post-custody dispositions forbid recovery.
/// // Arrange: all four closed ChainFormsDisposition variants.
/// // Act: evaluate admits_single_use_recovery() and as_pre_effect() on each variant, and project ValueRefusal back via into_disposition().
/// // Assert: pre-effect variants return true and Some(pre_effect), post-custody variants return false and None, and into_disposition() recovers ValueRefusal.
/// use chain_forms_port::error::{ChainFormsDisposition, ChainFormsPreEffectDisposition};
///
/// // Arrange
/// let value_refusal = ChainFormsDisposition::ValueRefusal;
/// let pre_effect = ChainFormsDisposition::PreEffectFailure;
/// let settled = ChainFormsDisposition::SettledPostEffectFailure;
/// let in_flight = ChainFormsDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let value_pre = value_refusal.as_pre_effect();
/// let pre_projected = pre_effect.as_pre_effect();
/// let settled_pre = settled.as_pre_effect();
/// let in_flight_pre = in_flight.as_pre_effect();
///
/// // Assert
/// assert!(value_refusal.admits_single_use_recovery());
/// assert!(pre_effect.admits_single_use_recovery());
/// assert!(!settled.admits_single_use_recovery());
/// assert!(!in_flight.admits_single_use_recovery());
/// assert_eq!(value_pre, Some(ChainFormsPreEffectDisposition::ValueRefusal));
/// assert_eq!(
///     pre_projected,
///     Some(ChainFormsPreEffectDisposition::PreEffectFailure)
/// );
/// assert_eq!(settled_pre, None);
/// assert_eq!(in_flight_pre, None);
/// assert_eq!(
///     ChainFormsPreEffectDisposition::ValueRefusal.into_disposition(),
///     ChainFormsDisposition::ValueRefusal
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsDisposition {
    /// Payload, form-descriptor, or service refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure prior to an irreversible effect entering durable in-flight store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an irreversible effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect remains in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`ChainFormsDisposition`].
pub type ChainFormsDispositionAdmissionReturn =
    Result<ChainFormsDisposition, ChainFormsErrorIdentifierError>;

/// Pre-effect subset of [`ChainFormsDisposition`] eligible to carry unconsumed move-only single-use inputs (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsPreEffectDisposition {
    /// Payload or pure-transform value refusal prior to custody (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Pre-custody failure before any irreversible effect entered in-flight store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
}

/// Two-arm boundary admission return type for [`ChainFormsPreEffectDisposition`].
pub type ChainFormsPreEffectDispositionAdmissionReturn =
    Result<ChainFormsPreEffectDisposition, ChainFormsErrorIdentifierError>;

/// Closed input-slot identifier attributing [`ChainFormsRefusalDetail::ReceiptFormRefusal`] across all `chain-forms-port` operations and stage plan expectations (`1_u8..=21_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsInputSlot {
    /// Handshake key-commitment slot (`"handshake_key_commitment"`, wire code `1_u8`).
    HandshakeKeyCommitment,
    /// Post-quantum anchor key-commitment slot (`"pq_key_commitment"`, wire code `2_u8`).
    PqKeyCommitment,
    /// On-chain DID-document anchor slot (`"did_document_anchor"`, wire code `3_u8`).
    DidDocumentAnchor,
    /// Verifiable-delivery statement slot (`"delivery_statement"`, wire code `4_u8`).
    DeliveryStatement,
    /// Recipient envelope-key PoP statement slot (`"pop_statement"`, wire code `5_u8`).
    PopStatement,
    /// Deployment hash-card slot (`"deployment_hash_card"`, wire code `6_u8`).
    DeploymentHashCard,
    /// Content-terms slot (`"content_terms"`, wire code `7_u8`).
    ContentTerms,
    /// Payment-asset identifier slot (`"payment_asset_id"`, wire code `8_u8`).
    PaymentAssetId,
    /// Single-use deployment allocation slot (`"deployment_allocation"`, wire code `9_u8`).
    DeploymentAllocation,
    /// Target contract principal slot (`"target_contract"`, wire code `10_u8`).
    TargetContract,
    /// Acting account identity principal slot (`"acting_identity"`, wire code `11_u8`).
    ActingIdentity,
    /// `CAIP-2` chain identifier slot (`"caip2_chain_id"`, wire code `12_u8`).
    Caip2ChainId,
    /// Explicit monotonic `IntentNonce` slot (`"intent_nonce"`, wire code `13_u8`).
    IntentNonce,
    /// Signed-intent call payload slot (`"intent_call_payload"`, wire code `14_u8`).
    IntentCallPayload,
    /// Unsigned intent transcript product slot (`"unsigned_intent_transcript"`, wire code `15_u8`).
    UnsignedIntentTranscript,
    /// Device or authority signer public-key commitment slot (`"signer_key_commitment"`, wire code `16_u8`).
    SignerKeyCommitment,
    /// Intent signature bytes slot (`"intent_signature"`, wire code `17_u8`).
    IntentSignature,
    /// Move-only signed-intent product slot (`"signed_intent"`, wire code `18_u8`).
    SignedIntent,
    /// Move-only claim-voucher product slot (`"claim_voucher"`, wire code `19_u8`).
    ClaimVoucher,
    /// Statement transcript product slot (`"statement_transcript"`, wire code `20_u8`).
    StatementTranscript,
    /// Release compatibility-suite statement slot (`"compatibility_suite"`, wire code `21_u8`).
    CompatibilitySuite,
}

/// Two-arm boundary admission return type for [`ChainFormsInputSlot`].
pub type ChainFormsInputSlotAdmissionReturn =
    Result<ChainFormsInputSlot, ChainFormsErrorIdentifierError>;

/// Closed classification of unconsumed move-only single-use inputs carried inside [`ChainFormsSingleUseInput`] (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsSingleUseInputKind {
    /// Raw boundary [`SingleUseWrapper`] (`"boundary_single_use_wrapper"`, wire code `1_u8`).
    BoundaryWrapper,
    /// Move-only [`SignedIntentProduct`] (`"signed_intent_product"`, wire code `2_u8`).
    SignedIntent,
    /// Move-only [`ClaimVoucherProduct`] (`"claim_voucher_product"`, wire code `3_u8`).
    ClaimVoucher,
}

/// Two-arm boundary admission return type for [`ChainFormsSingleUseInputKind`].
pub type ChainFormsSingleUseInputKindAdmissionReturn =
    Result<ChainFormsSingleUseInputKind, ChainFormsErrorIdentifierError>;

/// Secret-free uniquely owned boundary identifier refusal returned when text or wire-code intake fails (`Send + Sync + 'static`, holding zero `Arc` or `Rc` handles).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainFormsErrorIdentifierError {
    /// Boundary text matched no closed variant in `domain`.
    UnrecognizedIdentifierName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: ChainFormsErrorDomain,
        /// Unrecognized boundary spelling supplied by the caller.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (including reserved `0_u8`).
    InvalidWireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: ChainFormsErrorDomain,
        /// Unrecognized or reserved `u8` wire code.
        wire_code: u8,
    },
}

/// Closed member-selection attribution avoiding nested `Option<Option<T>>` builder states on [`ChainFormsErrorContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsMemberContext {
    /// Failure occurred before a registered concrete member was bound (such as an unselected identifier refusal).
    Unbound,
    /// Failure occurred while attributed to the selected [`ChainFormsIdentifier`].
    Selected(ChainFormsIdentifier),
}

/// Closed stage idempotency-key attribution avoiding nested `Option<Option<T>>` builder states on [`ChainFormsErrorContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsStageKeyContext {
    /// Pure or unkeyed call executing without a bound [`StageIdempotencyKey`].
    Absent,
    /// Stage or inner call executing under a bound [`StageIdempotencyKey`].
    Bound(StageIdempotencyKey),
}

/// Stage, member, and operation attribution attached to every [`ChainFormsError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsErrorContext {
    /// Bound member attribution (`Unbound` or `Selected`).
    pub member: ChainFormsMemberContext,
    /// Operation selector (`DerivePrincipal` through `ExtractSignedIntentTranscript`).
    pub operation: ChainFormsOperationKind,
    /// Stage idempotency-key attribution (`Absent` or `Bound`).
    pub stage_key: ChainFormsStageKeyContext,
}

/// Closed family-level refusal detail covering every `chain-forms-port` refusal where no live concrete member error exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainFormsRefusalDetail {
    /// On-receipt form descriptor failed acceptance for `expected_slot`.
    ReceiptFormRefusal {
        /// Closed input slot whose received form descriptor failed acceptance.
        expected_slot: ChainFormsInputSlot,
    },
    /// Family call requested `identifier` when no member for `identifier` was registered in the selection table.
    UnselectedIdentifier {
        /// Unselected [`ChainFormsIdentifier`] requested by the caller.
        identifier: ChainFormsIdentifier,
    },
    /// Retry under a settled failure key replayed its data-only [`SettlementOutcomeEnvelope`] with zero stored error objects or codes.
    ReplayedFailure {
        /// Data-only settled outcome envelope recorded by the idempotency store.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Concurrent caller holds a live unexpired lease for the same idempotency key.
    LiveLeaseConflict,
    /// Retry presented payload bytes whose secret-safe fingerprint differed from the recorded key fingerprint.
    KeyPayloadMismatch,
    /// Retry attempted to claim a single-use settled output that was already delivered once and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Move-only container preserving unconsumed single-use inputs across pre-effect refusals (`Send + Sync + 'static`, omitting `Clone` and `Copy`, zero `Arc` or `Rc`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, LC-13@v2, BRANCH-SINGLE-USE-INPUT-BOUNDARY-WRAPPER-METADATA, BRANCH-SINGLE-USE-INPUT-METADATA-ONLY-DEBUG-AND-DISPLAY
/// // Contract: ChainFormsSingleUseInput::BoundaryWrapper projects wrapper, secret, and custody-class descriptors without consumption and omits private payload bytes from Debug and Display.
/// // Arrange: construct an AssetScoped WrappingKey SingleUseWrapper carrying ASCII secret bytes "RAW_SECRET_MARKER!" and wrap it in ChainFormsSingleUseInput::BoundaryWrapper.
/// // Act: inspect non-consuming descriptor projections and format Debug and Display text.
/// // Assert: kind, single_use_form_descriptor, secret_form_descriptor, and secret_custody_class match the wrapper while signed_intent/claim_voucher descriptors are None and formatted text omits "RAW_SECRET_MARKER!".
/// use boundary_wrappers::secret_wrapper::{
///     SecretCustodyClass, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use chain_forms_port::error::{ChainFormsSingleUseInput, ChainFormsSingleUseInputKind};
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::WrappingKey {
///     declared_byte_length: 18,
/// };
/// let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: b"RAW_SECRET_MARKER!".to_vec(),
///         },
///     )?),
/// })?;
/// let input = ChainFormsSingleUseInput::BoundaryWrapper(wrapper);
///
/// // Act
/// let debug_text = format!("{input:?}");
/// let display_text = format!("{input}");
///
/// // Assert
/// assert_eq!(input.kind(), ChainFormsSingleUseInputKind::BoundaryWrapper);
/// assert_eq!(input.single_use_form_descriptor(), Some(single_use_form));
/// assert_eq!(input.secret_form_descriptor(), Some(secret_form));
/// assert_eq!(
///     input.secret_custody_class(),
///     Some(SecretCustodyClass::CustodyProtected)
/// );
/// assert_eq!(input.signed_intent_form_descriptor(), None);
/// assert_eq!(input.claim_voucher_form_descriptor(), None);
/// assert!(!debug_text.contains("RAW_SECRET_MARKER!"));
/// assert!(!display_text.contains("RAW_SECRET_MARKER!"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub enum ChainFormsSingleUseInput {
    /// Unconsumed raw boundary [`SingleUseWrapper`].
    BoundaryWrapper(SingleUseWrapper),
    /// Unconsumed move-only [`SignedIntentProduct`] (`LC-13`).
    SignedIntent(SignedIntentProduct),
    /// Unconsumed move-only [`ClaimVoucherProduct`].
    ClaimVoucher(ClaimVoucherProduct),
}

/// Closed family cause carried by [`ChainFormsError`] and [`ChainFormsErrorParts`] (`Send + Sync + 'static`, omitting `Clone` and `Copy`, zero `Arc` or `Rc`).
#[derive(Debug)]
pub enum ChainFormsErrorCause {
    /// Concrete or adapter member error preserved intact as a uniquely owned opaque source for reference downcasting.
    MemberSource(Box<dyn Error + Send + Sync + 'static>),
    /// Closed family-level refusal detail where no live concrete member error exists.
    RefusalDetail(ChainFormsRefusalDetail),
}

/// Compile-time pre-effect subset of [`ChainFormsErrorCause`] excluding `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` (`Send + Sync + 'static`, omitting `Clone` and `Copy`).
#[derive(Debug)]
pub enum ChainFormsPreEffectCause {
    /// Concrete or adapter member error raised before any irreversible effect entered durable store custody.
    MemberSource(Box<dyn Error + Send + Sync + 'static>),
    /// On-receipt form descriptor failed acceptance for `expected_slot` prior to decode or custody commit.
    ReceiptFormRefusal {
        /// Closed input slot whose received form descriptor failed acceptance.
        expected_slot: ChainFormsInputSlot,
    },
    /// Family call requested `identifier` when no member for `identifier` was selected.
    UnselectedIdentifier {
        /// Unselected [`ChainFormsIdentifier`] requested by the caller.
        identifier: ChainFormsIdentifier,
    },
    /// Pre-custody store acquisition observed a live unexpired lease conflict before taking input custody.
    LiveLeaseConflict,
    /// Pre-custody store check observed a payload fingerprint mismatch before taking input custody.
    KeyPayloadMismatch,
}

/// Compile-time failure classification partitioning single-use input recovery eligibility so post-effect, in-flight, replayed, and already-claimed errors carrying single-use inputs are unrepresentable.
#[derive(Debug)]
pub enum ChainFormsFailureClassification {
    /// Any disposition and cause carrying zero unconsumed single-use inputs.
    WithoutInputRecovery {
        /// Concrete-independent failure disposition.
        disposition: ChainFormsDisposition,
        /// Closed member-source or family-refusal cause.
        cause: ChainFormsErrorCause,
    },
    /// Pre-effect refusal (`ValueRefusal` or `PreEffectFailure`) with a recovery-eligible cause carrying zero or more unconsumed move-only single-use inputs.
    PreEffectRecovered {
        /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: ChainFormsPreEffectDisposition,
        /// Pre-effect cause (`MemberSource`, `ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch`).
        cause: ChainFormsPreEffectCause,
        /// Unconsumed move-only single-use inputs returned to the caller by value.
        unconsumed_inputs: Vec<ChainFormsSingleUseInput>,
    },
}

/// Total constructor parameters consumed by [`ChainFormsError::new`].
#[derive(Debug)]
pub struct ChainFormsErrorParams {
    /// Member, operation, and stage-key attribution for the failure.
    pub context: ChainFormsErrorContext,
    /// Compile-time partitioned disposition, cause, and pre-effect single-use recovery payload.
    pub classification: ChainFormsFailureClassification,
}

/// Owned components extracted by move from [`ChainFormsError::into_parts`].
#[derive(Debug)]
pub struct ChainFormsErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: ChainFormsDisposition,
    /// Member, operation, and stage-key attribution.
    pub context: ChainFormsErrorContext,
    /// Uniquely owned opaque member source or closed family refusal detail.
    pub cause: ChainFormsErrorCause,
    /// Unconsumed move-only single-use inputs preserved across pre-effect refusals.
    pub unconsumed_inputs: Vec<ChainFormsSingleUseInput>,
}

/// Private heap-allocated error payload boxed inside [`ChainFormsError`] so `ChainFormsError` stays pointer-sized (`< 128` bytes).
pub(super) struct ChainFormsErrorInner {
    /// Concrete-independent failure disposition.
    pub(super) disposition: ChainFormsDisposition,
    /// Stage, member, and operation attribution.
    pub(super) context: ChainFormsErrorContext,
    /// Uniquely owned opaque member source or closed family refusal detail.
    pub(super) cause: ChainFormsErrorCause,
    /// Unconsumed move-only single-use inputs preserved across pre-effect refusals.
    pub(super) unconsumed_inputs: Vec<ChainFormsSingleUseInput>,
}

/// Uniquely owned thread-safe `chain-forms-port` family error (`Send + Sync + 'static`, omitting `Clone` and `Copy`, zero `Arc` or `Rc`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, LC-13@v2, BRANCH-CAUSE-FROM-MEMBER-ERROR, BRANCH-ERROR-NEW-PRE-EFFECT-RECOVERED@v2, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH@v2, BRANCH-ERROR-EXTRACT-UNCONSUMED-INPUTS-BY-MOVE@v2
/// // Contract: ChainFormsError::new boxes its representation to stay pointer-sized (< 128 bytes), preserves a concrete member error for reference downcasting, and returns unconsumed move-only single-use inputs by value on PreEffectRecovered refusals.
/// // Arrange: a concrete leaf member error and an unconsumed PublicUnscoped SignedIntent SingleUseWrapper inside ChainFormsSingleUseInput::BoundaryWrapper.
/// // Act: construct ChainFormsError under PreEffectRecovered, downcast the concrete member source by reference, and extract unconsumed inputs by move.
/// // Assert: ChainFormsError is pointer-sized (< 128 bytes), disposition equals ValueRefusal, downcast_member_source recovers the exact concrete error, and into_unconsumed_single_use_inputs returns the single BoundaryWrapper input intact.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use chain_forms_port::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};
/// use chain_forms_port::error::{
///     ChainFormsDisposition, ChainFormsError, ChainFormsErrorContext,
///     ChainFormsErrorIdentifierError, ChainFormsErrorDomain, ChainFormsErrorParams,
///     ChainFormsFailureClassification, ChainFormsMemberContext, ChainFormsPreEffectCause,
///     ChainFormsPreEffectDisposition, ChainFormsSingleUseInput, ChainFormsSingleUseInputKind,
///     ChainFormsStageKeyContext,
/// };
///
/// // Arrange
/// let member_error = ChainFormsErrorIdentifierError::InvalidWireCode {
///     domain: ChainFormsErrorDomain::InputSlot,
///     wire_code: 0,
/// };
/// let form_descriptor = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 4,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor,
///     material: SingleUseMaterial::Public(vec![0xDE, 0xAD, 0xBE, 0xEF]),
/// })?;
///
/// // Act
/// let error = ChainFormsError::new(ChainFormsErrorParams {
///     context: ChainFormsErrorContext {
///         member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
///         operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
///         stage_key: ChainFormsStageKeyContext::Absent,
///     },
///     classification: ChainFormsFailureClassification::PreEffectRecovered {
///         disposition: ChainFormsPreEffectDisposition::ValueRefusal,
///         cause: ChainFormsPreEffectCause::from_member_error(member_error.clone()),
///         unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(wrapper)],
///     },
/// });
/// let recovered_source = error
///     .downcast_member_source::<ChainFormsErrorIdentifierError>()
///     .cloned();
/// let disposition = error.disposition();
/// let extracted = error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(std::mem::size_of::<ChainFormsError>(), std::mem::size_of::<usize>());
/// assert!(std::mem::size_of::<ChainFormsError>() < 128);
/// assert_eq!(disposition, ChainFormsDisposition::ValueRefusal);
/// assert_eq!(recovered_source, Some(member_error));
/// assert_eq!(extracted.len(), 1);
/// assert_eq!(extracted[0].kind(), ChainFormsSingleUseInputKind::BoundaryWrapper);
/// assert_eq!(extracted[0].single_use_form_descriptor(), Some(form_descriptor));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ChainFormsError {
    /// Uniquely owned heap-allocated error payload.
    pub(super) inner: Box<ChainFormsErrorInner>,
}

/// Concrete-independent leaf member error provided behind `test-support` for opaque-source downcasting and outer-equality tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SampleChainFormsMemberError {
    /// Deterministic numeric member-error diagnostic code.
    pub code: u16,
    /// Static secret-free diagnostic detail string.
    pub detail: &'static str,
}
