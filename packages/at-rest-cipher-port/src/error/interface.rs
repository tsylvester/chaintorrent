//! Closed failure-disposition, cause-kind, refusal-kind, and receipt-slot identifiers, opaque member-source aliases, family refusal details, descriptor projections, constructor validation reasons, and thread-safe [`AtRestCipherError`] types for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use crate::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestPlaintextFormDescriptor,
    AtRestRecoverableInput,
};

pub(super) type InternalErrorIdentifierAdmissionReturn<T> =
    Result<T, AtRestCipherErrorValidationReason>;

/// Closed identifier domain typing unknown-spelling boundary refusals in [`AtRestCipherErrorValidationReason::UnknownIdentifierName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherErrorDomain {
    /// Identifier domain for [`AtRestCipherErrorDomain`] spellings (`"domain"`).
    Domain,
    /// Identifier domain for [`AtRestCipherDisposition`] spellings (`"disposition"`).
    Disposition,
    /// Identifier domain for [`AtRestCipherCauseKind`] spellings (`"cause_kind"`).
    CauseKind,
    /// Identifier domain for [`AtRestCipherRefusalKind`] spellings (`"refusal_kind"`).
    RefusalKind,
    /// Identifier domain for [`AtRestReceiptSlot`] spellings (`"receipt_slot"`).
    ReceiptSlot,
}

/// Two-arm boundary text admission return type for [`AtRestCipherErrorDomain::try_from_name`].
pub type AtRestCipherErrorDomainAdmissionReturn =
    Result<AtRestCipherErrorDomain, AtRestCipherErrorValidationReason>;

/// Concrete-independent failure disposition classifying irreversible-effect and input-recovery semantics (`CR-07@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-DISPOSITION-ADMITS-RECOVERABLE-INPUT, BRANCH-DISPOSITION-FORBIDS-RECOVERABLE-INPUT
/// // Contract: boundary text admits known AtRestCipherDisposition spellings and classifies pre-effect vs post-effect recoverable-input eligibility.
/// // Arrange: canonical boundary spellings "value_refusal" and "settled_post_effect_failure".
/// // Act: admit both spellings via AtRestCipherDisposition::try_from_name and evaluate admits_recoverable_input.
/// // Assert: ValueRefusal admits recoverable inputs while SettledPostEffectFailure forbids them.
/// use at_rest_cipher_port::error::{
///     AtRestCipherDisposition, AtRestCipherErrorValidationReason,
/// };
///
/// // Arrange
/// let pre_effect_name = "value_refusal";
/// let post_effect_name = "settled_post_effect_failure";
///
/// // Act
/// let pre_effect = AtRestCipherDisposition::try_from_name(pre_effect_name)?;
/// let post_effect = AtRestCipherDisposition::try_from_name(post_effect_name)?;
///
/// // Assert
/// assert_eq!(pre_effect, AtRestCipherDisposition::ValueRefusal);
/// assert!(pre_effect.admits_recoverable_input());
/// assert_eq!(post_effect, AtRestCipherDisposition::SettledPostEffectFailure);
/// assert!(!post_effect.admits_recoverable_input());
/// Ok::<(), AtRestCipherErrorValidationReason>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherDisposition {
    /// Payload, policy, or receipt refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect has settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary text admission return type for [`AtRestCipherDisposition::try_from_name`].
pub type AtRestCipherDispositionAdmissionReturn =
    Result<AtRestCipherDisposition, AtRestCipherErrorValidationReason>;

/// Narrowed pre-effect failure disposition subset admitting optional unconsumed input recovery in [`AtRestCipherError::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestPreEffectDisposition {
    /// Payload, policy, or receipt refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Narrowed post-effect failure disposition subset forbidding pre-effect input recovery by construction in [`AtRestCipherError::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestPostEffectDisposition {
    /// Observed failure after an effect has settled (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Closed cause-arm classification distinguishing live opaque member errors from family refusal details.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherCauseKind {
    /// Live concrete or adapter member error carried inside [`AtRestCipherCause::MemberSource`] (`"member_source"`).
    MemberSource,
    /// Family-level refusal carried inside [`AtRestCipherCause::RefusalDetail`] (`"refusal_detail"`).
    RefusalDetail,
}

/// Two-arm boundary text admission return type for [`AtRestCipherCauseKind::try_from_name`].
pub type AtRestCipherCauseKindAdmissionReturn =
    Result<AtRestCipherCauseKind, AtRestCipherErrorValidationReason>;

/// Closed family-level refusal classification projected from [`AtRestCipherRefusalDetail::kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestCipherRefusalKind {
    /// Received input or output slot form disagreed with the stage's admitted slot form (`"receipt_form_refusal"`).
    ReceiptFormRefusal,
    /// Requested [`AtRestCipherIdentifier`] was not bound in the call's port map (`"unselected_identifier"`).
    UnselectedIdentifier,
    /// Replayed data-only [`ObservedSettlementOutcome`] recorded an observed service failure (`"replayed_failure"`).
    ReplayedFailure,
    /// Concurrent active lease already owns the stage's idempotency key (`"live_lease_conflict"`).
    LiveLeaseConflict,
    /// Stage idempotency key matched an existing record whose input fingerprint differed (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// Single-use claim-once custody output has already been claimed or erased (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary text admission return type for [`AtRestCipherRefusalKind::try_from_name`].
pub type AtRestCipherRefusalKindAdmissionReturn =
    Result<AtRestCipherRefusalKind, AtRestCipherErrorValidationReason>;

/// Closed input, output, and `clock-port` timestamp slot identifier typing [`AtRestCipherRefusalDetail::ReceiptFormRefusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestReceiptSlot {
    /// Custody plaintext subject slot (`"plaintext_subject"`).
    PlaintextSubject,
    /// Authenticated associated-data context slot (`"associated_data_context"`).
    AssociatedDataContext,
    /// Optional `32`-byte `Q17g` pairwise session-key slot (`"pairwise_session_key"`).
    PairwiseSessionKey,
    /// Authenticated ciphertext product slot (`"ciphertext"`).
    Ciphertext,
    /// Lifecycle erasure-reason slot (`"erasure_reason"`).
    ErasureReason,
    /// Authenticated erasure-receipt product slot (`"erasure_receipt"`).
    ErasureReceipt,
    /// `clock-port`-issued call start or completion timestamp slot (`"clock_timestamp"`).
    ClockTimestamp,
}

/// Two-arm boundary text admission return type for [`AtRestReceiptSlot::try_from_name`].
pub type AtRestReceiptSlotAdmissionReturn =
    Result<AtRestReceiptSlot, AtRestCipherErrorValidationReason>;

/// Uniquely owned thread-safe opaque concrete or adapter member error source.
pub type OpaqueAtRestMemberSource = Box<dyn Error + Send + Sync + 'static>;

/// Optional shared borrow of a thread-safe opaque member error source.
pub type BorrowedThreadSafeErrorSource<'a> = Option<&'a (dyn Error + Send + Sync + 'static)>;

/// Closed concrete-independent family refusal detail when no live member error source exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtRestCipherRefusalDetail {
    /// Received boundary input or output failed slot form or receipt verification.
    ReceiptFormRefusal {
        /// Typed slot whose form or receipt check failed.
        expected_slot: AtRestReceiptSlot,
    },
    /// Family call requested a member identifier absent from injected port bindings.
    UnselectedIdentifier {
        /// Unbound member identifier.
        identifier: AtRestCipherIdentifier,
    },
    /// Durable idempotency replay surfaced a previously settled data-only failure observation.
    ReplayedFailure {
        /// Narrowed additive-versioned data-only external-service failure observation.
        outcome: ObservedSettlementOutcome,
    },
    /// Another execution currently holds an active lease on the stage idempotency key.
    LiveLeaseConflict,
    /// Reused stage idempotency key arrived with a mismatched input fingerprint.
    KeyPayloadMismatch,
    /// Single-use claim-once custody output has already been claimed or erased.
    AlreadyClaimedSingleUseOutput,
}

/// Narrowed live non-replay family refusal subset consumed by [`AtRestCipherTypedFailure::PreEffectRefusal`] and [`AtRestCipherTypedFailure::PostEffectRefusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestLiveRefusalDetail {
    /// Received boundary input, output, or `clock-port` timestamp failed slot form or receipt verification.
    ReceiptFormRefusal {
        /// Typed slot whose form or receipt check failed.
        expected_slot: AtRestReceiptSlot,
    },
    /// Family call requested a member identifier absent from injected port bindings.
    UnselectedIdentifier {
        /// Unbound member identifier.
        identifier: AtRestCipherIdentifier,
    },
    /// Another execution currently holds an active lease on the stage idempotency key.
    LiveLeaseConflict,
    /// Reused stage idempotency key arrived with a mismatched input fingerprint.
    KeyPayloadMismatch,
    /// Single-use claim-once custody output has already been claimed or erased.
    AlreadyClaimedSingleUseOutput,
}

/// Uniquely owned two-arm failure cause pairing an opaque member error source or a closed family refusal detail.
pub enum AtRestCipherCause {
    /// Concrete or adapter member error preserved unchanged behind an opaque thread-safe trait object.
    MemberSource {
        /// Member identifier of the concrete or adapter that raised `source`.
        member_identifier: AtRestCipherIdentifier,
        /// Uniquely owned boxed member error recoverable by shared reference via downcasting.
        source: OpaqueAtRestMemberSource,
    },
    /// Family-level refusal detail where no live member error exists.
    RefusalDetail(AtRestCipherRefusalDetail),
}

/// Closed 3-arm non-empty secret-free form-descriptor projection of [`AtRestRecoverableInput`] for diagnostics, telemetry, and non-test outer equality (`CR-07@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestRecoverableInputDescriptors {
    /// Projected [`AtRestPlaintextFormDescriptor`] of an unconsumed custody subject alone.
    CustodySubject(AtRestPlaintextFormDescriptor),
    /// Projected [`SecretFormDescriptor`] of an unconsumed `Q17g` pairwise session key alone.
    PairwiseSessionKey(SecretFormDescriptor),
    /// Projected descriptors of an unconsumed custody subject paired with an unconsumed `Q17g` pairwise session key.
    SubjectWithPairwise {
        /// Projected [`AtRestPlaintextFormDescriptor`] of the unconsumed custody subject.
        subject_form: AtRestPlaintextFormDescriptor,
        /// Projected [`SecretFormDescriptor`] of the unconsumed `Q17g` pairwise session key.
        pairwise_session_key_form: SecretFormDescriptor,
    },
}

/// Secret-free validation refusal reason returned by identifier text admissions and [`AtRestCipherError::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtRestCipherErrorValidationReason {
    /// Boundary text matched no canonical spelling in the target closed identifier's `ALL` slice.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: AtRestCipherErrorDomain,
        /// Unrecognized boundary text preserved for diagnostic reporting.
        unrecognized_name: String,
    },
    /// Supplied recoverable input under a post-effect or ambiguous in-flight failure disposition.
    RecoverableInputForbiddenForDisposition {
        /// Disposition that forbids pre-effect input recovery.
        disposition: AtRestCipherDisposition,
    },
    /// Supplied recoverable input alongside [`AtRestCipherRefusalDetail::ReplayedFailure`].
    ReplayedFailureCannotCarryRecoverableInput,
}

/// Closed 5-arm move-only typed failure sum making invalid disposition/cause/recovery combinations unrepresentable in [`AtRestCipherError::new`].
pub enum AtRestCipherTypedFailure {
    /// Live pre-effect member error admitting optional unconsumed input recovery.
    PreEffectMember {
        /// Narrowed pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: AtRestPreEffectDisposition,
        /// Member identifier of the concrete or adapter that raised `source`.
        member_identifier: AtRestCipherIdentifier,
        /// Uniquely owned boxed member error recoverable by shared reference via downcasting.
        source: OpaqueAtRestMemberSource,
        /// Optional unconsumed secret and/or move-only single-use custody wrappers.
        recoverable_input: Option<AtRestRecoverableInput>,
    },
    /// Live post-effect or ambiguous in-flight member error carrying zero recoverable inputs.
    PostEffectMember {
        /// Narrowed post-effect disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: AtRestPostEffectDisposition,
        /// Member identifier of the concrete or adapter that raised `source`.
        member_identifier: AtRestCipherIdentifier,
        /// Uniquely owned boxed member error recoverable by shared reference via downcasting.
        source: OpaqueAtRestMemberSource,
    },
    /// Live pre-effect family refusal detail admitting optional unconsumed input recovery.
    PreEffectRefusal {
        /// Narrowed pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: AtRestPreEffectDisposition,
        /// Narrowed live non-replay refusal detail.
        detail: AtRestLiveRefusalDetail,
        /// Optional unconsumed secret and/or move-only single-use custody wrappers.
        recoverable_input: Option<AtRestRecoverableInput>,
    },
    /// Live post-effect or ambiguous in-flight family refusal detail carrying zero recoverable inputs.
    PostEffectRefusal {
        /// Narrowed post-effect disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: AtRestPostEffectDisposition,
        /// Narrowed live non-replay refusal detail.
        detail: AtRestLiveRefusalDetail,
    },
    /// Replayed data-only settled failure observation carrying zero recoverable inputs.
    ReplayedSettlement {
        /// Concrete-independent failure disposition recorded for the replayed observation.
        disposition: AtRestCipherDisposition,
        /// Narrowed data-only external-service failure observation.
        outcome: ObservedSettlementOutcome,
    },
}

/// Move-only parameters consumed by infallible [`AtRestCipherError::new`].
pub struct AtRestCipherErrorNewParams {
    /// Cohesive `at-rest-cipher-port` operation being executed (`Seal`, `Open`, or `Erase`).
    pub operation: AtRestCipherOperation,
    /// Closed 5-arm typed failure payload.
    pub failure: AtRestCipherTypedFailure,
}

/// Move-only constructor parameters consumed by [`AtRestCipherError::try_new`].
pub struct AtRestCipherErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: AtRestCipherDisposition,
    /// Cohesive `at-rest-cipher-port` operation being executed (`Seal`, `Open`, or `Erase`).
    pub operation: AtRestCipherOperation,
    /// Closed two-arm failure cause (`MemberSource` or `RefusalDetail`).
    pub cause: AtRestCipherCause,
    /// Optional unconsumed secret and/or move-only single-use custody wrappers returned on pre-effect refusals.
    pub recoverable_input: Option<AtRestRecoverableInput>,
}

/// Two-arm construction return type for [`AtRestCipherError::try_new`].
pub type AtRestCipherErrorTryNewReturn =
    Result<AtRestCipherError, AtRestCipherErrorConstructorError>;

/// Move-only constructor refusal pairing [`AtRestCipherErrorValidationReason`] with the caller's non-nullable unconsumed [`AtRestRecoverableInput`].
pub struct AtRestCipherErrorConstructorError {
    pub(super) reason: AtRestCipherErrorValidationReason,
    pub(super) unconsumed_input: Box<AtRestRecoverableInput>,
}

/// Move-only split record returned by [`AtRestCipherError::split_unconsumed_input`], separating [`AtRestRecoverableInput`] from the stripped [`AtRestCipherError`].
pub struct AtRestCipherErrorSplit {
    /// Stripped [`AtRestCipherError`] preserving `disposition`, `operation`, and `cause` (including any opaque `MemberSource`) with `recoverable_input: None`.
    pub error: AtRestCipherError,
    /// Extracted unconsumed secret and/or single-use custody wrappers, if any were carried.
    pub unconsumed_input: Option<AtRestRecoverableInput>,
}

/// Thread-safe, uniquely owned, concrete-independent failure for `at-rest-cipher-port` preserving opaque member sources and unconsumed secret or single-use wrappers (`CR-07@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-ERROR-NEW-INFALLIBLE, BRANCH-ERROR-TRY-NEW-VALID@v2, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-AND-DOWNCAST-HIT, BRANCH-ERROR-RECOVERABLE-INPUT-PRESENT-INSPECT-AND-EXTRACT@v2
/// // Contract: AtRestCipherError::new and AtRestCipherError::try_new preserve an opaque member error for reference downcasting and return unconsumed single-use custody wrappers via split_unconsumed_input.
/// // Arrange: a boxed member error and a move-only SingleUseWrapper staged inside AtRestRecoverableInput::CustodySubject under PreEffectFailure, plus a valid boundary constructor parameter record.
/// // Act: construct AtRestCipherError infallibly via new and fallibly via try_new, split out the unconsumed input, and downcast the remaining stripped error's member source.
/// // Assert: the single-use subject is recovered intact while the stripped error equals the boundary-constructed error and retains its downcastable member source.
/// use std::fmt::{Display, Formatter};
///
/// use at_rest_cipher_port::declaration::{
///     AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodySubject,
///     AtRestRecoverableInput,
/// };
/// use at_rest_cipher_port::error::{
///     AtRestCipherCause, AtRestCipherDisposition, AtRestCipherError,
///     AtRestCipherErrorConstructorParams, AtRestCipherErrorNewParams,
///     AtRestCipherTypedFailure, AtRestPreEffectDisposition,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct AdapterSlotFault {
///     slot_generation: u32,
/// }
///
/// impl Display for AdapterSlotFault {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "slot fault generation {}", self.slot_generation)
///     }
/// }
///
/// impl std::error::Error for AdapterSlotFault {}
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::WrappingKey {
///     declared_byte_length: 32,
/// };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: vec![0xA7_u8; 32],
/// })
/// .expect("32-byte wrapping key satisfies SecretWrapper bounds");
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
///     material: SingleUseMaterial::Secret(secret),
/// })
/// .expect("secret-backed single-use wrapper satisfies bounds");
/// let new_params = AtRestCipherErrorNewParams {
///     operation: AtRestCipherOperation::Seal,
///     failure: AtRestCipherTypedFailure::PreEffectMember {
///         disposition: AtRestPreEffectDisposition::PreEffectFailure,
///         member_identifier: AtRestCipherIdentifier::Aes256Gcm,
///         source: Box::new(AdapterSlotFault { slot_generation: 7 }),
///         recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
///             AtRestCustodySubject::SingleUseBuffer(single_use),
///         )),
///     },
/// };
/// let boundary_stripped = AtRestCipherError::try_new(AtRestCipherErrorConstructorParams {
///     disposition: AtRestCipherDisposition::PreEffectFailure,
///     operation: AtRestCipherOperation::Seal,
///     cause: AtRestCipherCause::MemberSource {
///         member_identifier: AtRestCipherIdentifier::Aes256Gcm,
///         source: Box::new(AdapterSlotFault { slot_generation: 7 }),
///     },
///     recoverable_input: None,
/// })
/// .expect("PreEffectFailure without recoverable input satisfies boundary try_new");
///
/// // Act
/// let err = AtRestCipherError::new(new_params);
/// assert!(err.has_single_use_recoverable_subject());
/// let split = err.split_unconsumed_input();
///
/// // Assert
/// assert!(!split.error.has_recoverable_input());
/// assert_eq!(split.error, boundary_stripped);
/// assert_eq!(
///     split.error.downcast_member_source::<AdapterSlotFault>(),
///     Some(&AdapterSlotFault { slot_generation: 7 })
/// );
/// let recovered = split.unconsumed_input.expect("single-use input extracted");
/// assert!(recovered.subject().is_some());
/// ```
pub struct AtRestCipherError {
    pub(super) disposition: AtRestCipherDisposition,
    pub(super) operation: AtRestCipherOperation,
    pub(super) cause: AtRestCipherCause,
    pub(super) recoverable_input: Option<Box<AtRestRecoverableInput>>,
}

/// Vendor-free sample member error for testing opaque [`AtRestCipherCause::MemberSource`] downcasting without concrete-package coupling.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleAtRestMemberError {
    /// Member identifier that raised this sample failure.
    pub member_identifier: AtRestCipherIdentifier,
    /// Cohesive operation during which this sample failure occurred.
    pub operation: AtRestCipherOperation,
    /// Closed slot associated with this sample failure.
    pub offending_slot: AtRestReceiptSlot,
}
