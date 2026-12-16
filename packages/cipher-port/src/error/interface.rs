//! Failure dispositions, closed family-level refusal classifications and details, move-only single-use recovery carriers, invariant validation errors, and uniquely owned thread-safe `CipherError` types for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, SingleUsePieceGroupKeyProduct,
};
use protocol_products::compatibility_suite::{
    CompatibilitySuiteError, SuitePayloadCipherIdentifier,
};
use protocol_products::deployment_identity::{DeploymentId, DeploymentIdentityError};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndex, PieceGeometryError, PieceGeometryForm,
};

use crate::declaration::{
    CipherDeclarationError, CipherIdentifier, CipherInputSlot, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherOperation, CipherSliceFormDescriptor,
    CipherSlicePayloadKind, SingleUseCipherIvProduct,
};

/// Uniquely owned thread-safe opaque concrete or adapter member error source (`Send + Sync + 'static`, zero `Arc` or `Rc`).
pub type CipherMemberErrorSource = Box<dyn Error + Send + Sync + 'static>;

/// Borrowed thread-safe opaque concrete or adapter member error reference.
pub type CipherMemberErrorRef<'a> = &'a (dyn Error + Send + Sync + 'static);

/// Borrowed `std::error::Error` source reference returned by `Error::source` and refusal-source accessors.
pub type CipherStdErrorSourceRef<'a> = &'a (dyn Error + 'static);

/// Direct two-arm fallible constructor return type for [`CipherError::try_new`].
pub type CipherErrorTryNewReturn = Result<CipherError, CipherErrorValidationError>;

/// Concrete-independent failure disposition for `cipher-port` invocations (`CR-01`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, CR-07, BRANCH-DISPOSITION-SPELLING-AND-DISPLAY, BRANCH-DISPOSITION-ADMITS-PRE-EFFECT-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-REFUSES-POST-CUSTODY-SINGLE-USE-RECOVERY, BRANCH-CLOSED-SET-ORDER
/// // Contract: CipherDisposition maps all four closed variants to distinct snake-case spellings and Display output, admits single-use recovery solely on pre-effect dispositions, and orders strictly in declaration order.
/// // Arrange: collect CipherDisposition::ALL in reverse into a BTreeSet.
/// // Act: query name(), Display, admits_single_use_recovery(), and BTreeSet iteration order.
/// // Assert: spellings and Display match canonical snake-case strings, ValueRefusal and PreEffectFailure return true while SettledPostEffectFailure and AmbiguousInFlightFailure return false, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use cipher_port::error::CipherDisposition;
///
/// // Arrange
/// let reversed: BTreeSet<CipherDisposition> = CipherDisposition::ALL.into_iter().rev().collect();
///
/// // Act
/// let ordered: Vec<CipherDisposition> = reversed.into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &CipherDisposition::ALL);
/// assert_eq!(CipherDisposition::ValueRefusal.name(), "value_refusal");
/// assert_eq!(CipherDisposition::PreEffectFailure.to_string(), "pre_effect_failure");
/// assert_eq!(CipherDisposition::SettledPostEffectFailure.name(), "settled_post_effect_failure");
/// assert_eq!(CipherDisposition::AmbiguousInFlightFailure.name(), "ambiguous_in_flight_failure");
/// assert!(CipherDisposition::ValueRefusal.admits_single_use_recovery());
/// assert!(CipherDisposition::PreEffectFailure.admits_single_use_recovery());
/// assert!(!CipherDisposition::SettledPostEffectFailure.admits_single_use_recovery());
/// assert!(!CipherDisposition::AmbiguousInFlightFailure.admits_single_use_recovery());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherDisposition {
    /// Payload, receipt-form, counter-overflow, alignment, or member validation refusal with zero irreversible effect performed.
    ValueRefusal,
    /// Failure ahead of any irreversible effect entering in-flight durable store custody.
    PreEffectFailure,
    /// Observed failure after an effect settled.
    SettledPostEffectFailure,
    /// Failure while an irreversible effect remains in flight and unsettled.
    AmbiguousInFlightFailure,
}

/// Closed family-level refusal classification identifier for [`CipherRefusalDetail`] (`CR-01`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherRefusalKind {
    /// Slot-form, custody, suite, cross-slot, or receipt-decoder conformance refusal.
    ReceiptFormRefusal,
    /// Checked `64`-bit or `32`-bit counter wraparound or `2^68` / `2^36` addressable-extent breach.
    CounterOverflow,
    /// `16`-byte AES block-alignment, single-key piece-group containment, layout, or window-agreement refusal.
    AlignmentRefusal,
    /// Unselected payload-cipher member identifier.
    UnselectedIdentifier,
    /// Replayed settled failure carrying data-only [`SettlementOutcomeEnvelope`].
    ReplayedFailure,
    /// Active in-flight lease conflict on an idempotency key.
    LiveLeaseConflict,
    /// Composite input payload fingerprint mismatch against an existing idempotency key.
    KeyPayloadMismatch,
    /// Single-use output claim attempted after the claim-once output was already delivered.
    AlreadyClaimedSingleUseOutput,
}

/// Closed slot-form, suite, cross-slot, wrapper-metadata, and upstream receipt-decoder conformance refusal reason (`CR-01`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CipherReceiptRefusalReason {
    /// Received [`PieceGeometryForm`] is not accepted by the member declaration.
    GeometryFormUnaccepted {
        /// Unaccepted [`PieceGeometryForm`] encountered on [`CipherInputSlot::PieceGeometry`].
        received_form: PieceGeometryForm,
    },
    /// Received [`CipherIvFormDescriptor`] disagreed with the accepted initialization-vector product form.
    IvFormUnaccepted {
        /// Expected [`CipherIvFormDescriptor`].
        expected_form: CipherIvFormDescriptor,
        /// Unaccepted [`CipherIvFormDescriptor`] encountered.
        received_form: CipherIvFormDescriptor,
    },
    /// Received [`CipherIvSlotFormDescriptor`] disagreed with the accepted initialization-vector slot form.
    IvSlotFormUnaccepted {
        /// Expected [`CipherIvSlotFormDescriptor`].
        expected_form: CipherIvSlotFormDescriptor,
        /// Unaccepted [`CipherIvSlotFormDescriptor`] encountered.
        received_form: CipherIvSlotFormDescriptor,
    },
    /// Received [`CipherKeySlotFormDescriptor`] disagreed with the accepted piece-group key slot form.
    KeySlotFormUnaccepted {
        /// Expected [`CipherKeySlotFormDescriptor`].
        expected_form: CipherKeySlotFormDescriptor,
        /// Unaccepted [`CipherKeySlotFormDescriptor`] encountered.
        received_form: CipherKeySlotFormDescriptor,
    },
    /// Received [`CipherSliceFormDescriptor`] disagreed with the accepted input slice form.
    SliceFormUnaccepted {
        /// Expected [`CipherSliceFormDescriptor`].
        expected_form: CipherSliceFormDescriptor,
        /// Unaccepted [`CipherSliceFormDescriptor`] encountered.
        received_form: CipherSliceFormDescriptor,
    },
    /// Input slice confidentiality kind disagreed with the required input kind for `operation`.
    OperationSliceKindMismatch {
        /// Requested [`CipherOperation`].
        operation: CipherOperation,
        /// Required [`CipherSlicePayloadKind`] for `operation`.
        expected_kind: CipherSlicePayloadKind,
        /// Received [`CipherSlicePayloadKind`].
        received_kind: CipherSlicePayloadKind,
    },
    /// Requested [`CipherOperation`] disallows the received [`CipherIvCustodyMode`].
    OperationIvCustodyDisallowed {
        /// Requested [`CipherOperation`].
        operation: CipherOperation,
        /// Disallowed [`CipherIvCustodyMode`].
        received_mode: CipherIvCustodyMode,
    },
    /// Initialization-vector custody mode disagreed with plan expectations.
    IvCustodyModeMismatch {
        /// Expected [`CipherIvCustodyMode`].
        expected_mode: CipherIvCustodyMode,
        /// Received [`CipherIvCustodyMode`].
        received_mode: CipherIvCustodyMode,
    },
    /// Piece-group key custody mode disagreed with plan expectations.
    KeyCustodyModeMismatch {
        /// Expected [`CipherKeyCustodyMode`].
        expected_mode: CipherKeyCustodyMode,
        /// Received [`CipherKeyCustodyMode`].
        received_mode: CipherKeyCustodyMode,
    },
    /// Compatibility-suite payload cipher disagreed with the member's declared [`SuitePayloadCipherIdentifier`].
    SuiteCipherMismatch {
        /// Expected [`SuitePayloadCipherIdentifier`].
        expected_cipher: SuitePayloadCipherIdentifier,
        /// Received [`SuitePayloadCipherIdentifier`].
        received_cipher: SuitePayloadCipherIdentifier,
    },
    /// Initialization-vector, piece-group key, and input slice slots carried disagreeing [`DeploymentId`] values.
    CrossSlotDeploymentIdMismatch {
        /// Reference [`CipherInputSlot`] establishing `expected_deployment_id`.
        reference_slot: CipherInputSlot,
        /// Mismatched [`CipherInputSlot`] carrying `received_deployment_id`.
        mismatched_slot: CipherInputSlot,
        /// Expected [`DeploymentId`] from `reference_slot`.
        expected_deployment_id: DeploymentId,
        /// Received [`DeploymentId`] on `mismatched_slot`.
        received_deployment_id: DeploymentId,
    },
    /// Piece-group key and input slice slots targeted distinct [`GroupIndex`] values.
    CrossSlotGroupIndexMismatch {
        /// [`GroupIndex`] bound into [`CipherInputSlot::PieceGroupKey`].
        key_group_index: GroupIndex,
        /// [`GroupIndex`] bound into [`CipherInputSlot::InputSlice`].
        slice_group_index: GroupIndex,
    },
    /// Single-use initialization-vector wrapper carried an unexpected [`SingleUseFormDescriptor`].
    SingleUsePayloadIvFormMismatch {
        /// Expected [`SingleUseFormDescriptor`].
        expected_form: SingleUseFormDescriptor,
        /// Received [`SingleUseFormDescriptor`].
        received_form: SingleUseFormDescriptor,
    },
    /// Decoded piece-group key [`boundary_wrappers::secret_wrapper::SecretWrapper`] carried unexpected material-kind or custody-class metadata.
    PieceGroupKeySecretMetadataMismatch {
        /// Expected [`SecretMaterialKind`] (`SecretMaterialKind::PieceGroupKey`).
        expected_material_kind: SecretMaterialKind,
        /// Received [`SecretMaterialKind`].
        received_material_kind: SecretMaterialKind,
        /// Expected [`SecretCustodyClass`] (`SecretCustodyClass::MemoryOnly`).
        expected_custody_class: SecretCustodyClass,
        /// Received [`SecretCustodyClass`].
        received_custody_class: SecretCustodyClass,
    },
    /// Intact [`CipherDeclarationError`] surfaced from [`crate::declaration`].
    Declaration(CipherDeclarationError),
    /// Intact [`SecretWrapperError`] surfaced from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Intact [`SingleUseWrapperError`] surfaced from [`boundary_wrappers::single_use_wrapper`].
    SingleUseWrapper(SingleUseWrapperError),
    /// Intact [`DeploymentIdentityError`] surfaced from [`protocol_products::deployment_identity`].
    DeploymentIdentity(DeploymentIdentityError),
    /// Intact [`PieceGeometryError`] surfaced from [`protocol_products::piece_geometry`].
    PieceGeometry(PieceGeometryError),
    /// Intact [`CapsuleAndKeyFormsError`] surfaced from [`protocol_products::capsule_and_key_forms`].
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Intact [`CompatibilitySuiteError`] surfaced from [`protocol_products::compatibility_suite`].
    CompatibilitySuite(CompatibilitySuiteError),
}

/// Closed checked counter-wraparound and addressable-extent ceiling refusal reason (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherCounterOverflowReason {
    /// Block counter wrapped or exceeded `u64::MAX` (`64/64`) or `u32::MAX` (`96/32`) before carry into high-order IV bytes.
    BlockCounterWraparound {
        /// Governing [`CounterLayout`].
        counter_layout: CounterLayout,
        /// Starting `16`-byte block counter index.
        starting_block_index: u64,
        /// Requested `16`-byte cipher block count from `starting_block_index`.
        block_count: u32,
    },
    /// Slice end byte exceeded `2^68` (`64/64`) or `2^36` (`96/32`) addressable bytes.
    AddressableExtentExceeded {
        /// Governing [`CounterLayout`].
        counter_layout: CounterLayout,
        /// Maximum non-wrapping addressable byte extent for `counter_layout`.
        max_addressable_bytes: u128,
        /// Actual slice end byte offset in the deployment stream.
        actual_end_byte: u128,
    },
    /// Requested intra-window `block_offset` lay at or above `block_count`.
    BlockOffsetOutOfWindow {
        /// Rejected zero-based block offset inside the slice window.
        block_offset: u32,
        /// Total `16`-byte cipher blocks covered by the slice window.
        block_count: u32,
    },
    /// Checked integer arithmetic or width conversion overflowed while resolving counter or byte spans.
    CheckedArithmeticOverflow,
}

/// Closed `16`-byte AES block-alignment, single-key piece-group containment, layout, and window-agreement refusal reason (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherAlignmentRefusalReason {
    /// Counter layout disagreed across geometry, initialization vector, key, slice, or counter window.
    CounterLayoutDisagreement {
        /// Expected [`CounterLayout`].
        expected_layout: CounterLayout,
        /// Actual [`CounterLayout`] encountered.
        actual_layout: CounterLayout,
    },
    /// Slice payload had `0` bytes.
    EmptySlicePayload,
    /// Slice payload exceeded the member's or family's maximum slice byte ceiling.
    SliceExceedsMaxBytes {
        /// Inclusive maximum slice payload byte length.
        max_bytes: u32,
        /// Actual slice payload byte length encountered.
        actual_bytes: usize,
    },
    /// Piece-group index lay at or above manifest `group_count`.
    GroupIndexOutOfBounds {
        /// Rejected zero-based piece-group index.
        group_index: u64,
        /// Manifest piece-group count (`0` on empty deployments).
        group_count: u64,
    },
    /// Intra-group byte offset was not an exact multiple of `block_bytes` (`16`).
    UnalignedGroupByteOffset {
        /// Required cipher block width in bytes (`16`).
        block_bytes: u32,
        /// Unaligned intra-group byte offset.
        group_byte_offset: u32,
    },
    /// Non-terminal slice byte length was not an exact multiple of `block_bytes` (`16`).
    UnalignedNonTerminalSlice {
        /// Required cipher block width in bytes (`16`).
        block_bytes: u32,
        /// Unaligned non-terminal slice byte length.
        slice_byte_length: u32,
    },
    /// Slice span `group_byte_offset + slice_byte_length` straddled or exceeded the containing piece-group byte span.
    SliceStraddlesGroupBoundary {
        /// Zero-based piece-group index.
        group_index: u64,
        /// Containing piece-group byte length.
        group_byte_length: u32,
        /// Intra-group starting byte offset.
        group_byte_offset: u32,
        /// Requested slice byte length.
        slice_byte_length: u32,
    },
    /// `(group_index, group_byte_offset, starting_block_index)` disagreed on the deployment stream starting block offset.
    StartingBlockOffsetMismatch {
        /// Zero-based piece-group index.
        group_index: u64,
        /// Intra-group byte offset.
        group_byte_offset: u32,
        /// Inconsistent starting `16`-byte block counter index.
        starting_block_index: u64,
    },
    /// Decoded slice metadata disagreed with the resolved [`crate::declaration::CipherCounterWindow`].
    WindowDescriptorDisagreement {
        /// Expected starting block index from [`crate::declaration::CipherCounterWindow`].
        expected_starting_block_index: u64,
        /// Actual starting block index on [`crate::declaration::CipherSliceView`].
        actual_starting_block_index: u64,
        /// Expected slice byte length from [`crate::declaration::CipherCounterWindow`].
        expected_byte_length: u32,
        /// Actual slice byte length on [`crate::declaration::CipherSliceView`].
        actual_byte_length: u32,
        /// Expected terminal-slice flag from [`crate::declaration::CipherCounterWindow`].
        expected_is_final: bool,
        /// Actual terminal-slice flag on [`crate::declaration::CipherSliceView`].
        actual_is_final: bool,
    },
}

/// Input parameters for [`CipherRefusalDetail::from_declaration_error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifyDeclarationErrorParams {
    /// Input slot on which `error` was encountered when classifying receipt-form refusals.
    pub slot: CipherInputSlot,
    /// Upstream [`CipherDeclarationError`] classified onto [`CipherRefusalDetail`].
    pub error: CipherDeclarationError,
}

/// Closed family-level refusal detail where no concrete member error source exists (`CR-01`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW, BRANCH-REFUSAL-DETAIL-KIND-AND-DEFAULT-DISPOSITION, BRANCH-REFUSAL-DETAIL-DISPOSITION-ADMITTED, BRANCH-REFUSAL-DETAIL-DISPOSITION-REFUSED
/// // Contract: CipherRefusalDetail::from_declaration_error maps checked 64-bit counter wraparound onto CounterOverflow with default ValueRefusal disposition and refuses post-settlement dispositions.
/// // Arrange: CipherDeclarationError::CounterBlockOverflow under CounterLayout::SixtyFourIvSixtyFour at u64::MAX across 1 block.
/// // Act: classify via CipherRefusalDetail::from_declaration_error and query kind(), default_disposition(), and admits_disposition().
/// // Assert: detail equals CounterOverflow(BlockCounterWraparound), kind is CounterOverflow, default_disposition is ValueRefusal, ValueRefusal is admitted, and SettledPostEffectFailure is refused.
/// use cipher_port::declaration::{CipherDeclarationError, CipherInputSlot};
/// use cipher_port::error::{
///     CipherCounterOverflowReason, CipherDisposition, CipherRefusalDetail, CipherRefusalKind,
///     ClassifyDeclarationErrorParams,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let params = ClassifyDeclarationErrorParams {
///     slot: CipherInputSlot::InputSlice,
///     error: CipherDeclarationError::CounterBlockOverflow {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         starting_block_index: u64::MAX,
///         block_count: 1,
///     },
/// };
///
/// // Act
/// let detail = CipherRefusalDetail::from_declaration_error(params);
///
/// // Assert
/// assert_eq!(
///     detail,
///     CipherRefusalDetail::CounterOverflow {
///         reason: CipherCounterOverflowReason::BlockCounterWraparound {
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             starting_block_index: u64::MAX,
///             block_count: 1,
///         },
///     }
/// );
/// assert_eq!(detail.kind(), CipherRefusalKind::CounterOverflow);
/// assert_eq!(detail.default_disposition(), CipherDisposition::ValueRefusal);
/// assert!(detail.admits_disposition(CipherDisposition::ValueRefusal));
/// assert!(!detail.admits_disposition(CipherDisposition::SettledPostEffectFailure));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CipherRefusalDetail {
    /// Slot-form, custody, suite, cross-slot, or receipt-decoder conformance refusal on `slot`.
    ReceiptFormRefusal {
        /// Input slot whose form, metadata, or receipt decoding failed conformance.
        slot: CipherInputSlot,
        /// Typed refusal reason carrying closed descriptors or intact upstream product/wrapper errors.
        reason: CipherReceiptRefusalReason,
    },
    /// Checked counter-wraparound or addressable-extent ceiling refusal.
    CounterOverflow {
        /// Typed checked counter-overflow or extent-ceiling reason.
        reason: CipherCounterOverflowReason,
    },
    /// `16`-byte block-alignment, single-group containment, layout, or window-agreement refusal.
    AlignmentRefusal {
        /// Typed alignment, containment, or window-agreement reason.
        reason: CipherAlignmentRefusalReason,
    },
    /// Invocation targeted a [`CipherIdentifier`] not registered or selected in the active wiring.
    UnselectedIdentifier {
        /// Unselected [`CipherIdentifier`].
        identifier: CipherIdentifier,
    },
    /// Retry encountered an already-settled failure recorded as data-only [`SettlementOutcomeEnvelope`].
    ReplayedFailure {
        /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] carrying zero stored errors or error codes.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Another lease holder currently owns an unsettled in-flight lease for the idempotency key.
    LiveLeaseConflict,
    /// Retry input payload fingerprint disagreed with the fingerprint recorded under the idempotency key.
    KeyPayloadMismatch,
    /// Single-use claim-once output was already claimed and erased on a prior delivery.
    AlreadyClaimedSingleUseOutput,
}

/// Closed identifier classifying the two arms of [`CipherCause`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherCauseKind {
    /// Concrete or adapter member error carried unchanged behind [`CipherMemberErrorSource`].
    MemberSource,
    /// Family-level refusal detail carried as [`CipherRefusalDetail`].
    FamilyRefusal,
}

/// Closed uniquely owned family error cause pairing either an opaque concrete member error source or a [`CipherRefusalDetail`].
#[derive(Debug)]
pub enum CipherCause {
    /// Concrete or adapter member error carried unchanged behind a uniquely owned downcastable source.
    MemberSource {
        /// Closed [`CipherIdentifier`] of the concrete or adapter member that raised `source`.
        member_identifier: CipherIdentifier,
        /// Uniquely owned thread-safe opaque member error source.
        source: CipherMemberErrorSource,
    },
    /// Family-level refusal detail where no concrete member error source exists.
    FamilyRefusal(CipherRefusalDetail),
}

/// Move-only pre-effect recovery carrier returning unconsumed single-use piece-group key and initialization-vector inputs by move (`CR-07`).
pub struct CipherRecoveredSingleUseInputs {
    /// Unconsumed move-only [`SingleUsePieceGroupKeyProduct`], when a single-use piece-group key was supplied.
    pub piece_group_key: Option<SingleUsePieceGroupKeyProduct>,
    /// Unconsumed move-only [`SingleUseCipherIvProduct`], when a single-use initialization-vector allocation was supplied.
    pub initialization_vector: Option<SingleUseCipherIvProduct>,
}

/// Closed constructor invariant violation classifying why [`CipherError::try_new`] rejected a `(disposition, cause, unconsumed_inputs)` triple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherErrorInvariantError {
    /// `disposition` contradicted the lifecycle stage of a [`CipherCause::FamilyRefusal`] detail.
    DispositionIncompatibleWithRefusalDetail {
        /// Rejected [`CipherDisposition`].
        disposition: CipherDisposition,
        /// [`CipherRefusalKind`] of the incompatible [`CipherRefusalDetail`].
        refusal_kind: CipherRefusalKind,
    },
    /// Non-empty unconsumed single-use inputs were attached to a post-custody or post-settlement [`CipherDisposition`].
    SingleUseRecoveryDisallowedForDisposition {
        /// Post-custody or post-settlement [`CipherDisposition`] forbidding single-use recovery.
        disposition: CipherDisposition,
    },
    /// Non-empty unconsumed single-use inputs were attached to [`CipherRefusalDetail::ReplayedFailure`].
    SingleUseRecoveryDisallowedOnReplayedFailure,
}

/// Move-only validation error returned by [`CipherError::try_new`] preserving unconsumed single-use inputs intact (`CR-07`).
pub struct CipherErrorValidationError {
    pub(super) reason: CipherErrorInvariantError,
    pub(super) unconsumed_inputs: Box<CipherRecoveredSingleUseInputs>,
}

/// Owned constructor input parameters moved into [`CipherError::try_new`].
#[derive(Debug)]
pub struct CipherErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: CipherDisposition,
    /// Uniquely owned opaque member source or closed family refusal detail.
    pub cause: CipherCause,
    /// Unconsumed move-only single-use piece-group key and initialization-vector wrappers returned on pre-effect refusal.
    pub unconsumed_inputs: CipherRecoveredSingleUseInputs,
}

/// Decomposed owned fields extracted from [`CipherError::into_parts`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CipherErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: CipherDisposition,
    /// Uniquely owned opaque member source or closed family refusal detail.
    pub cause: CipherCause,
    /// Unconsumed move-only single-use piece-group key and initialization-vector wrappers.
    pub unconsumed_inputs: CipherRecoveredSingleUseInputs,
}

/// Uniquely owned thread-safe secret-safe `cipher-port` family error (`CR-01`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, CR-07, BRANCH-TRY-NEW-VALID, BRANCH-ERROR-INSPECT-AND-OPAQUE-MEMBER-DOWNCAST, BRANCH-ERROR-INTO-UNCONSUMED-SINGLE-USE-AND-PARTS, BRANCH-ERROR-STD-SOURCE-AND-SECRET-SAFE-DIAGNOSTICS
/// // Contract: CipherError::try_new preserves an opaque member error for typed reference downcasting, formats descriptor-only diagnostics, and returns unconsumed single-use inputs intact by move on pre-effect refusal.
/// // Arrange: local member error type, non-zero DeploymentId, and SingleUseCipherIvProduct carrying ASCII IV bytes b"IV_64BIT".
/// // Act: construct CipherError via try_new, inspect metadata and downcast member error, format Debug and Display, and extract unconsumed inputs by move.
/// // Assert: accessors report ValueRefusal, MemberSource, Some(Aes256Ctr), and present single-use inputs, direct and Error::source() downcasts recover LocalMemberError { rejected_block: 99 }, Debug and Display omit "IV_64BIT" while Display names "cipher_iv_64_bit", and extracted SingleUseCipherIvProduct decodes to the original CipherIvView.
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
/// use cipher_port::declaration::{
///     CipherIdentifier, CipherIvFormDescriptor, CipherIvReceiptParams, CipherIvView,
///     SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
/// };
/// use cipher_port::error::{
///     CipherCause, CipherCauseKind, CipherDisposition, CipherError, CipherErrorConstructorParams,
///     CipherRecoveredSingleUseInputs,
/// };
/// use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct LocalMemberError {
///     rejected_block: u64,
/// }
/// impl Display for LocalMemberError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "member rejected block {}", self.rejected_block)
///     }
/// }
/// impl Error for LocalMemberError {}
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x21_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: b"IV_64BIT",
/// })?;
/// let expected_view = CipherIvView { deployment_id, initialization_vector: iv };
/// let single_use_iv = SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///     view: expected_view.clone(),
/// })?;
///
/// // Act
/// let error = CipherError::try_new(CipherErrorConstructorParams {
///     disposition: CipherDisposition::ValueRefusal,
///     cause: CipherCause::MemberSource {
///         member_identifier: CipherIdentifier::Aes256Ctr,
///         source: Box::new(LocalMemberError { rejected_block: 99 }),
///     },
///     unconsumed_inputs: CipherRecoveredSingleUseInputs {
///         piece_group_key: None,
///         initialization_vector: Some(single_use_iv),
///     },
/// })?;
/// let debug_text = format!("{error:?}");
/// let display_text = error.to_string();
/// let downcast = error.downcast_member_source_ref::<LocalMemberError>();
/// let std_downcast = error.source().and_then(|src| src.downcast_ref::<LocalMemberError>());
///
/// // Assert
/// assert_eq!(error.disposition(), CipherDisposition::ValueRefusal);
/// assert_eq!(error.cause_kind(), CipherCauseKind::MemberSource);
/// assert_eq!(error.member_identifier(), Some(CipherIdentifier::Aes256Ctr));
/// assert!(error.has_unconsumed_single_use_inputs());
/// assert_eq!(downcast, Some(&LocalMemberError { rejected_block: 99 }));
/// assert_eq!(std_downcast, Some(&LocalMemberError { rejected_block: 99 }));
/// assert!(!debug_text.contains("IV_64BIT"));
/// assert!(!display_text.contains("IV_64BIT"));
/// assert!(display_text.contains("cipher_iv_64_bit"));
/// let recovered = error.into_unconsumed_single_use_inputs();
/// let recovered_iv = recovered.initialization_vector.ok_or("missing recovered single-use IV")?;
/// let decoded = recovered_iv.decode_receipt(CipherIvReceiptParams {
///     accepted_form: CipherIvFormDescriptor::SixtyFourBit,
/// })?;
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CipherError {
    pub(super) disposition: CipherDisposition,
    pub(super) cause: Box<CipherCause>,
    pub(super) unconsumed_inputs: Box<CipherRecoveredSingleUseInputs>,
}
