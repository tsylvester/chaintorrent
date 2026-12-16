//! Family error causes, move-only single-use recovery carriers, invariant validation errors, narrow compile-time lifecycle-valid cause and constructor parameter sums, and uniquely owned thread-safe `CipherError` types for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use protocol_products::capsule_and_key_forms::SingleUsePieceGroupKeyProduct;

use crate::declaration::{CipherIdentifier, CipherInputSlot, SingleUseCipherIvProduct};

use super::interface::{
    CipherAlignmentRefusalReason, CipherCounterOverflowReason, CipherDisposition,
    CipherMemberErrorSource, CipherReceiptRefusalReason, CipherRefusalDetail, CipherRefusalKind,
};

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

/// Move-only pre-effect recovery carrier returning unconsumed single-use piece-group key and initialization-vector inputs by move (`CR-07@v2`).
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

/// Move-only validation error returned by [`CipherError::try_new`] preserving unconsumed single-use inputs intact (`CR-07@v2`).
pub struct CipherErrorValidationError {
    pub(super) reason: CipherErrorInvariantError,
    pub(super) unconsumed_inputs: Box<CipherRecoveredSingleUseInputs>,
}

/// Closed settled or pre-effect failure disposition admitted on [`CipherValidErrorParams::ReplayedFailure`] (`CR-01@v2`, `CR-07@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherReplayedDisposition {
    /// Payload, receipt-form, counter-overflow, alignment, or member validation refusal with zero irreversible effect performed.
    ValueRefusal,
    /// Failure ahead of any irreversible effect entering in-flight durable store custody.
    PreEffectFailure,
    /// Observed failure after an effect settled.
    SettledPostEffectFailure,
}

/// Closed uniquely owned cause admitted under [`CipherDisposition::ValueRefusal`] (`CR-01@v2`, `CR-07@v2`).
#[derive(Debug)]
pub enum CipherValueRefusalCause {
    /// Concrete or adapter member error carried unchanged behind [`CipherMemberErrorSource`].
    MemberSource {
        /// Closed [`CipherIdentifier`] of the concrete or adapter member that raised `source`.
        member_identifier: CipherIdentifier,
        /// Uniquely owned thread-safe opaque member error source.
        source: CipherMemberErrorSource,
    },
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
    /// Retry input payload fingerprint disagreed with the fingerprint recorded under the idempotency key.
    KeyPayloadMismatch,
}

/// Closed uniquely owned cause admitted under [`CipherDisposition::PreEffectFailure`] (`CR-01@v2`, `CR-07@v2`).
#[derive(Debug)]
pub enum CipherPreEffectCause {
    /// Concrete or adapter member error carried unchanged behind [`CipherMemberErrorSource`].
    MemberSource {
        /// Closed [`CipherIdentifier`] of the concrete or adapter member that raised `source`.
        member_identifier: CipherIdentifier,
        /// Uniquely owned thread-safe opaque member error source.
        source: CipherMemberErrorSource,
    },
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
    /// Retry input payload fingerprint disagreed with the fingerprint recorded under the idempotency key.
    KeyPayloadMismatch,
    /// Another lease holder currently owns an unsettled in-flight lease for the idempotency key.
    LiveLeaseConflict,
}

/// Closed uniquely owned cause admitted under [`CipherDisposition::SettledPostEffectFailure`] (`CR-01@v2`, `CR-07@v2`).
#[derive(Debug)]
pub enum CipherSettledPostEffectCause {
    /// Concrete or adapter member error carried unchanged behind [`CipherMemberErrorSource`].
    MemberSource {
        /// Closed [`CipherIdentifier`] of the concrete or adapter member that raised `source`.
        member_identifier: CipherIdentifier,
        /// Uniquely owned thread-safe opaque member error source.
        source: CipherMemberErrorSource,
    },
    /// Single-use claim-once output was already claimed and erased on a prior delivery.
    AlreadyClaimedSingleUseOutput,
}

/// Closed uniquely owned cause admitted under [`CipherDisposition::AmbiguousInFlightFailure`] (`CR-01@v2`, `CR-07@v2`).
#[derive(Debug)]
pub enum CipherAmbiguousInFlightCause {
    /// Concrete or adapter member error carried unchanged behind [`CipherMemberErrorSource`].
    MemberSource {
        /// Closed [`CipherIdentifier`] of the concrete or adapter member that raised `source`.
        member_identifier: CipherIdentifier,
        /// Uniquely owned thread-safe opaque member error source.
        source: CipherMemberErrorSource,
    },
    /// Another lease holder currently owns an unsettled in-flight lease for the idempotency key.
    LiveLeaseConflict,
}

/// Closed compile-time lifecycle-valid constructor sum for [`CipherError::from_valid`] (`CR-01@v2`, `CR-07@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01@v2, CR-07@v2, BRANCH-FROM-VALID-LIFECYCLE-CONSTRUCTION
/// // Contract: CipherError::from_valid and CipherError::from construct CipherError infallibly across narrow lifecycle causes and CipherReplayedDisposition orders strictly across ALL while preserving pre-effect single-use recovery and empty post-settlement recovery.
/// // Arrange: reversed CipherReplayedDisposition::ALL in a BTreeSet, non-zero DeploymentId, SingleUseCipherIvProduct, CipherValueRefusalCause::CounterOverflow, and CipherSettledPostEffectCause::AlreadyClaimedSingleUseOutput.
/// // Act: collect ordered CipherReplayedDisposition variants, convert narrow cause via CipherCause::from, and construct CipherError values via CipherError::from_valid and CipherError::from.
/// // Assert: CipherReplayedDisposition::ALL orders strictly ascending with canonical spellings and CipherDisposition projections, converted cause equals FamilyRefusal(CounterOverflow), ValueRefusal error carries CounterOverflow and recovers SingleUseCipherIvProduct by move, and SettledPostEffectFailure error carries empty unconsumed inputs.
/// use std::collections::BTreeSet;
/// use cipher_port::declaration::{
///     CipherIvFormDescriptor, CipherIvReceiptParams, CipherIvView, SingleUseCipherIvProduct,
///     SingleUseCipherIvProductConstructorParams,
/// };
/// use cipher_port::error::{
///     CipherCause, CipherCounterOverflowReason, CipherDisposition, CipherError,
///     CipherRecoveredSingleUseInputs, CipherRefusalDetail, CipherRefusalKind,
///     CipherReplayedDisposition, CipherSettledPostEffectCause, CipherValidErrorParams,
///     CipherValueRefusalCause,
/// };
/// use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let reversed_replayed: BTreeSet<CipherReplayedDisposition> =
///     CipherReplayedDisposition::ALL.into_iter().rev().collect();
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: b"VALID_IV",
/// })?;
/// let expected_view = CipherIvView { deployment_id, initialization_vector: iv };
/// let single_use_iv = SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///     view: expected_view.clone(),
/// })?;
/// let overflow_reason = CipherCounterOverflowReason::BlockCounterWraparound {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     starting_block_index: u64::MAX,
///     block_count: 1,
/// };
///
/// // Act
/// let ordered_replayed: Vec<CipherReplayedDisposition> = reversed_replayed.into_iter().collect();
/// let converted_cause = CipherCause::from(CipherValueRefusalCause::CounterOverflow {
///     reason: overflow_reason,
/// });
/// let value_error = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
///     cause: CipherValueRefusalCause::CounterOverflow {
///         reason: overflow_reason,
///     },
///     unconsumed_inputs: CipherRecoveredSingleUseInputs {
///         piece_group_key: None,
///         initialization_vector: Some(single_use_iv),
///     },
/// });
/// let settled_error = CipherError::from(CipherValidErrorParams::SettledPostEffectFailure {
///     cause: CipherSettledPostEffectCause::AlreadyClaimedSingleUseOutput,
/// });
///
/// // Assert
/// assert_eq!(ordered_replayed.as_slice(), &CipherReplayedDisposition::ALL);
/// assert_eq!(CipherReplayedDisposition::ValueRefusal.name(), "value_refusal");
/// assert_eq!(CipherReplayedDisposition::PreEffectFailure.to_string(), "pre_effect_failure");
/// assert_eq!(
///     CipherDisposition::from(CipherReplayedDisposition::SettledPostEffectFailure),
///     CipherDisposition::SettledPostEffectFailure
/// );
/// assert_eq!(
///     converted_cause,
///     CipherCause::FamilyRefusal(CipherRefusalDetail::CounterOverflow {
///         reason: overflow_reason,
///     })
/// );
/// assert_eq!(value_error.disposition(), CipherDisposition::ValueRefusal);
/// assert_eq!(value_error.refusal_kind(), Some(CipherRefusalKind::CounterOverflow));
/// assert!(value_error.has_unconsumed_single_use_inputs());
/// assert_eq!(settled_error.disposition(), CipherDisposition::SettledPostEffectFailure);
/// assert!(!settled_error.has_unconsumed_single_use_inputs());
/// let recovered = value_error.into_unconsumed_single_use_inputs();
/// let recovered_iv = recovered.initialization_vector.ok_or("missing recovered single-use IV")?;
/// let decoded = recovered_iv.decode_receipt(CipherIvReceiptParams {
///     accepted_form: CipherIvFormDescriptor::SixtyFourBit,
/// })?;
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub enum CipherValidErrorParams {
    /// Payload, receipt-form, counter-overflow, alignment, or member validation refusal with optional unconsumed single-use recovery.
    ValueRefusal {
        /// Lifecycle-valid [`CipherValueRefusalCause`].
        cause: CipherValueRefusalCause,
        /// Unconsumed move-only single-use piece-group key and initialization-vector wrappers returned on pre-effect refusal.
        unconsumed_inputs: CipherRecoveredSingleUseInputs,
    },
    /// Failure ahead of any irreversible effect entering in-flight durable store custody with optional unconsumed single-use recovery.
    PreEffectFailure {
        /// Lifecycle-valid [`CipherPreEffectCause`].
        cause: CipherPreEffectCause,
        /// Unconsumed move-only single-use piece-group key and initialization-vector wrappers returned on pre-effect refusal.
        unconsumed_inputs: CipherRecoveredSingleUseInputs,
    },
    /// Replayed settled failure carrying data-only [`SettlementOutcomeEnvelope`] with zero unconsumed single-use inputs.
    ReplayedFailure {
        /// Settled or pre-effect [`CipherReplayedDisposition`] recorded for the replayed failure.
        disposition: CipherReplayedDisposition,
        /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] carrying zero stored errors or error codes.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Observed failure after an effect settled with zero unconsumed single-use inputs.
    SettledPostEffectFailure {
        /// Lifecycle-valid [`CipherSettledPostEffectCause`].
        cause: CipherSettledPostEffectCause,
    },
    /// Failure while an irreversible effect remains in flight and unsettled with zero unconsumed single-use inputs.
    AmbiguousInFlightFailure {
        /// Lifecycle-valid [`CipherAmbiguousInFlightCause`].
        cause: CipherAmbiguousInFlightCause,
    },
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

/// Uniquely owned thread-safe secret-safe `cipher-port` family error (`CR-01@v2`, `CR-07@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01@v2, CR-07@v2, BRANCH-TRY-NEW-VALID@v2, BRANCH-ERROR-INSPECT-AND-OPAQUE-MEMBER-DOWNCAST, BRANCH-ERROR-INTO-UNCONSUMED-SINGLE-USE-AND-PARTS, BRANCH-ERROR-STD-SOURCE-AND-SECRET-SAFE-DIAGNOSTICS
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
