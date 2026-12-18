//! Closed failure-disposition, pre-effect disposition narrowing, refusal-kind, cause-kind, recovery-action, and domain identifiers, refusal detail, narrowed operation causes, and thread-safe [`SignatureError`] types for [`super`] (`CR-03@v2`).

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{ObservedSettlementOutcome, StageIdempotencyKey};

use crate::declaration::{
    SignatureIdentifier, SignatureInputSlot, SignatureOperationKind, SignatureSignInputSlot,
    SignatureVerifyInputSlot, SingleUseSigningMaterial,
};

pub(super) type InternalErrorAdmissionReturn<T> = Result<T, SignatureErrorValidationReason>;

/// Closed identifier naming every closed error-classification domain in [`super`] for typed boundary refusals (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureErrorDomain {
    /// Domain of [`SignatureErrorDomain`] itself (`"domain"`, `1_u8`).
    Domain,
    /// Domain of [`SignatureDisposition`] (`"failure_disposition"`, `2_u8`).
    FailureDisposition,
    /// Domain of [`SignatureRefusalKind`] (`"refusal_kind"`, `3_u8`).
    RefusalKind,
    /// Domain of [`SignatureCauseKind`] (`"cause_kind"`, `4_u8`).
    CauseKind,
    /// Domain of [`SignatureSafeRecoveryAction`] (`"safe_recovery_action"`, `5_u8`).
    SafeRecoveryAction,
}

/// Two-arm boundary admission return type for [`SignatureErrorDomain`].
pub type SignatureErrorDomainAdmissionReturn =
    Result<SignatureErrorDomain, SignatureErrorValidationReason>;

/// Concrete-independent family failure disposition across all `signature-port` members (`CR-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-U8-WIRE-CODE, BRANCH-ERROR-U8-WIRE-CODE-ADMIT-KNOWN, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-NARROWING-AND-PROJECTIONS
/// // Contract: SignatureDisposition maps all four canonical family dispositions to snake-case spellings and nonzero wire codes 1..=4, admits them round-trip, gates single-use recovery strictly to pre-effect dispositions, and narrows exhaustively into SignatureDispositionNarrowing.
/// // Arrange: ValueRefusal and AmbiguousInFlightFailure variants.
/// // Act: inspect name(), wire_code(), admits_single_use_recovery(), into_narrowing(), try_from_name(), and try_from_wire_code().
/// // Assert: ValueRefusal admits single-use recovery at wire code 1 and narrows to SignaturePreEffectDisposition::ValueRefusal, AmbiguousInFlightFailure forbids it at wire code 4 and narrows to ForbidsSingleUseRecovery, and boundary admissions round-trip.
/// use signature_port::error::{
///     SignatureDisposition, SignatureDispositionNarrowing, SignatureErrorValidationReason,
///     SignaturePreEffectDisposition,
/// };
///
/// // Arrange
/// let refusal = SignatureDisposition::ValueRefusal;
/// let in_flight = SignatureDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let admitted_by_name = SignatureDisposition::try_from_name("value_refusal")?;
/// let admitted_by_code = SignatureDisposition::try_from_wire_code(4_u8)?;
/// let narrowed_refusal = refusal.into_narrowing();
/// let narrowed_in_flight = in_flight.into_narrowing();
///
/// // Assert
/// assert_eq!(refusal.name(), "value_refusal");
/// assert_eq!(refusal.wire_code(), 1_u8);
/// assert!(refusal.admits_single_use_recovery());
/// assert_eq!(
///     narrowed_refusal,
///     SignatureDispositionNarrowing::AdmittedForSingleUseRecovery(
///         SignaturePreEffectDisposition::ValueRefusal
///     )
/// );
/// assert_eq!(SignaturePreEffectDisposition::ValueRefusal.name(), "value_refusal");
/// assert_eq!(
///     SignaturePreEffectDisposition::ValueRefusal.into_disposition(),
///     refusal
/// );
/// assert_eq!(in_flight.name(), "ambiguous_in_flight_failure");
/// assert_eq!(in_flight.wire_code(), 4_u8);
/// assert!(!in_flight.admits_single_use_recovery());
/// assert_eq!(
///     narrowed_in_flight,
///     SignatureDispositionNarrowing::ForbidsSingleUseRecovery(in_flight)
/// );
/// assert_eq!(admitted_by_name, refusal);
/// assert_eq!(admitted_by_code, in_flight);
/// # Ok::<(), SignatureErrorValidationReason>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureDisposition {
    /// Payload, verification, context, or receipt refusal with zero irreversible effect performed (`"value_refusal"`, `1_u8`).
    ValueRefusal,
    /// Failure before any irreversible effect enters unsettled in-flight store custody (`"pre_effect_failure"`, `2_u8`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`, `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`SignatureDisposition`].
pub type SignatureDispositionAdmissionReturn =
    Result<SignatureDisposition, SignatureErrorValidationReason>;

/// Closed narrowed pre-effect failure disposition subset admitting single-use signing-material move recovery (`CR-03@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignaturePreEffectDisposition {
    /// Payload, verification, context, or receipt refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before any irreversible effect enters unsettled in-flight store custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Consuming narrowing outcome returned by [`SignatureDisposition::into_narrowing`] (`CR-03@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureDispositionNarrowing {
    /// Pre-effect disposition eligible to return unconsumed [`SingleUseSigningMaterial`] by move.
    AdmittedForSingleUseRecovery(SignaturePreEffectDisposition),
    /// Post-effect or ambiguous in-flight disposition forbidding single-use recovery, returned unchanged.
    ForbidsSingleUseRecovery(SignatureDisposition),
}

/// Closed family-level refusal classification when no live concrete member error exists (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureRefusalKind {
    /// Received product form descriptor was refused for the target input slot (`"receipt_form_refusal"`, `1_u8`).
    ReceiptFormRefusal,
    /// Requested [`SignatureIdentifier`] was absent from the constructed `signature-port` member table (`"unselected_identifier"`, `2_u8`).
    UnselectedIdentifier,
    /// Retried stage replayed a settled data-only [`ObservedSettlementOutcome`] failure observation (`"replayed_failure"`, `3_u8`).
    ReplayedFailure,
    /// Unsettled in-flight lease contention prevented stage execution (`"live_lease_conflict"`, `4_u8`).
    LiveLeaseConflict,
    /// Existing [`StageIdempotencyKey`] disagreed with the candidate [`boundary_wrappers::idempotency_primitives::InputFingerprint`] (`"key_payload_mismatch"`, `5_u8`).
    KeyPayloadMismatch,
    /// Duplicate claim attempted on an already-delivered claim-once output slot (`"already_claimed_single_use_output"`, `6_u8`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return type for [`SignatureRefusalKind`].
pub type SignatureRefusalKindAdmissionReturn =
    Result<SignatureRefusalKind, SignatureErrorValidationReason>;

/// Closed cause-arm classification for [`SignatureErrorCause`] (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureCauseKind {
    /// Uniquely owned opaque concrete or adapter member error (`"member_source"`, `1_u8`).
    MemberSource,
    /// Closed family-level [`SignatureRefusalDetail`] with zero live member error (`"refusal_detail"`, `2_u8`).
    RefusalDetail,
}

/// Two-arm boundary admission return type for [`SignatureCauseKind`].
pub type SignatureCauseKindAdmissionReturn =
    Result<SignatureCauseKind, SignatureErrorValidationReason>;

/// Closed fail-closed recovery-action projection for [`SignatureError`] (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureSafeRecoveryAction {
    /// Fail closed on rejected input and inspect the underlying cause (`"reject_input_and_inspect_cause"`, `1_u8`).
    RejectInputAndInspectCause,
    /// Retry before any irreversible effect using recovered inputs (`"retry_before_effect_with_recovered_input"`, `2_u8`).
    RetryBeforeEffectWithRecoveredInput,
    /// Correct plan wiring or member-table selection before execution (`"correct_wiring_or_plan_selection"`, `3_u8`).
    CorrectWiringOrPlanSelection,
    /// Await lease expiry or reconcile the unsettled in-flight lease (`"await_or_reconcile_in_flight_lease"`, `4_u8`).
    AwaitOrReconcileInFlightLease,
    /// Inspect the settled outcome record without replaying the stage (`"inspect_settled_outcome_without_replay"`, `5_u8`).
    InspectSettledOutcomeWithoutReplay,
}

/// Two-arm boundary admission return type for [`SignatureSafeRecoveryAction`].
pub type SignatureSafeRecoveryActionAdmissionReturn =
    Result<SignatureSafeRecoveryAction, SignatureErrorValidationReason>;

/// Closed family-level refusal detail carried when no live concrete member error exists (`CR-03@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureRefusalDetail {
    /// Received product form descriptor was refused for `expected_slot`.
    ReceiptFormRefusal {
        /// Closed named input slot whose received form descriptor failed acceptance.
        expected_slot: SignatureInputSlot,
    },
    /// Requested `identifier` was absent from the constructed `signature-port` member table.
    UnselectedIdentifier {
        /// Closed member identifier absent from the constructed table.
        identifier: SignatureIdentifier,
    },
    /// Retried stage replayed a settled data-only [`ObservedSettlementOutcome`] failure observation (`CR-03@v2`).
    ReplayedFailure {
        /// Narrowed settled data-only external-service failure observation.
        outcome: ObservedSettlementOutcome,
    },
    /// Unsettled in-flight lease contention prevented stage execution.
    LiveLeaseConflict,
    /// Existing [`StageIdempotencyKey`] disagreed with the candidate [`boundary_wrappers::idempotency_primitives::InputFingerprint`].
    KeyPayloadMismatch,
    /// Duplicate claim attempted on an already-delivered claim-once single-use output slot.
    AlreadyClaimedSingleUseOutput,
}

/// Uniquely owned thread-safe opaque concrete or adapter member error (`CR-03`).
pub type OpaqueSignatureMemberError = Box<dyn Error + Send + Sync + 'static>;

/// Shared reference to an opaque thread-safe concrete or adapter member error (`CR-03`).
pub type BorrowedSignatureMemberError<'a> = &'a (dyn Error + Send + Sync + 'static);

/// Uniquely owned thread-safe cause carried inside [`SignatureError`] (`CR-03`).
#[derive(Debug)]
pub enum SignatureErrorCause {
    /// Concrete or adapter member error carried unchanged behind [`OpaqueSignatureMemberError`].
    MemberSource(OpaqueSignatureMemberError),
    /// Closed family-level refusal detail when no live member error exists.
    RefusalDetail(SignatureRefusalDetail),
}

/// Borrowed view over [`SignatureErrorCause`] returned by [`SignatureError::cause`] (`CR-03`).
#[derive(Clone, Copy, Debug)]
pub enum SignatureErrorCauseRef<'a> {
    /// Shared borrow of the opaque concrete or adapter member error.
    MemberSource(BorrowedSignatureMemberError<'a>),
    /// Shared borrow of the closed family-level [`SignatureRefusalDetail`].
    RefusalDetail(&'a SignatureRefusalDetail),
}

/// Narrowed pre-effect `Sign` cause sum admitting optional [`SingleUseSigningMaterial`] recovery in [`SignatureError::new`] (`CR-03@v2`).
#[derive(Debug)]
pub enum SignatureRecoverableSignCause {
    /// Concrete or adapter member error carried unchanged behind [`OpaqueSignatureMemberError`].
    MemberSource(OpaqueSignatureMemberError),
    /// Received product form descriptor was refused for a [`SignatureSignInputSlot`].
    ReceiptFormRefusal {
        /// Closed `Sign`-scoped input slot whose received form descriptor failed acceptance.
        expected_slot: SignatureSignInputSlot,
    },
    /// Outer `member_identifier` was absent from the constructed `signature-port` member table.
    UnselectedIdentifier,
    /// Unsettled in-flight lease contention prevented stage execution.
    LiveLeaseConflict,
    /// Existing [`StageIdempotencyKey`] disagreed with the candidate [`boundary_wrappers::idempotency_primitives::InputFingerprint`].
    KeyPayloadMismatch,
}

/// Narrowed `Sign` cause sum carrying zero single-use recovery in [`SignatureError::new`] (`CR-03@v2`).
#[derive(Debug)]
pub enum SignatureSignCause {
    /// Concrete or adapter member error carried unchanged behind [`OpaqueSignatureMemberError`].
    MemberSource(OpaqueSignatureMemberError),
    /// Received product form descriptor was refused for a [`SignatureSignInputSlot`].
    ReceiptFormRefusal {
        /// Closed `Sign`-scoped input slot whose received form descriptor failed acceptance.
        expected_slot: SignatureSignInputSlot,
    },
    /// Outer `member_identifier` was absent from the constructed `signature-port` member table.
    UnselectedIdentifier,
    /// Retried stage replayed a settled data-only [`ObservedSettlementOutcome`] failure observation.
    ReplayedFailure {
        /// Narrowed settled data-only external-service failure observation.
        outcome: ObservedSettlementOutcome,
    },
    /// Unsettled in-flight lease contention prevented stage execution.
    LiveLeaseConflict,
    /// Existing [`StageIdempotencyKey`] disagreed with the candidate [`boundary_wrappers::idempotency_primitives::InputFingerprint`].
    KeyPayloadMismatch,
    /// Duplicate claim attempted on an already-delivered claim-once single-use output slot.
    AlreadyClaimedSingleUseOutput,
}

/// Narrowed `Verify` cause sum scoping receipt refusals strictly to [`SignatureVerifyInputSlot`] in [`SignatureError::new`] (`CR-03@v2`).
#[derive(Debug)]
pub enum SignatureVerifyCause {
    /// Concrete or adapter member error carried unchanged behind [`OpaqueSignatureMemberError`].
    MemberSource(OpaqueSignatureMemberError),
    /// Received product form descriptor was refused for a [`SignatureVerifyInputSlot`].
    ReceiptFormRefusal {
        /// Closed `Verify`-scoped input slot whose received form descriptor failed acceptance.
        expected_slot: SignatureVerifyInputSlot,
    },
    /// Outer `member_identifier` was absent from the constructed `signature-port` member table.
    UnselectedIdentifier,
    /// Retried stage replayed a settled data-only [`ObservedSettlementOutcome`] failure observation.
    ReplayedFailure {
        /// Narrowed settled data-only external-service failure observation.
        outcome: ObservedSettlementOutcome,
    },
    /// Unsettled in-flight lease contention prevented stage execution.
    LiveLeaseConflict,
    /// Existing [`StageIdempotencyKey`] disagreed with the candidate [`boundary_wrappers::idempotency_primitives::InputFingerprint`].
    KeyPayloadMismatch,
    /// Duplicate claim attempted on an already-delivered claim-once single-use output slot.
    AlreadyClaimedSingleUseOutput,
}

/// Move-only operation, disposition, cause, and single-use recovery classification for [`SignatureError::new`] (`CR-03@v2`).
#[derive(Debug)]
pub enum SignatureErrorClassification {
    /// Pre-effect `Sign` failure eligible to preserve unconsumed [`SingleUseSigningMaterial`] by move.
    SignPreEffect {
        /// Narrowed pre-effect failure disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: SignaturePreEffectDisposition,
        /// Narrowed pre-effect `Sign` cause excluding `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`.
        cause: SignatureRecoverableSignCause,
        /// Optional unconsumed move-only signing material returned on pre-effect `Sign` refusals.
        unconsumed_signing_material: Option<SingleUseSigningMaterial>,
    },
    /// `Sign` failure carrying no unconsumed single-use signing material.
    SignWithoutRecovery {
        /// Concrete-independent family failure disposition.
        disposition: SignatureDisposition,
        /// Narrowed `Sign` cause.
        cause: SignatureSignCause,
    },
    /// `Verify` failure carrying no single-use signing material.
    Verify {
        /// Concrete-independent family failure disposition.
        disposition: SignatureDisposition,
        /// Narrowed `Verify` cause.
        cause: SignatureVerifyCause,
    },
}

/// Move-only infallible constructor parameters consumed by [`SignatureError::new`] (`CR-03@v2`).
#[derive(Debug)]
pub struct SignatureErrorParams {
    /// Closed `signature-port` member identifier associated with the call.
    pub member_identifier: SignatureIdentifier,
    /// Optional stage or inner-call idempotency key context.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Valid-by-construction operation, disposition, cause, and single-use recovery classification.
    pub classification: SignatureErrorClassification,
}

/// Constructor parameters consumed by [`SignatureError::try_new`] (`CR-03`).
#[derive(Debug)]
pub struct SignatureErrorConstructorParams {
    /// Concrete-independent family failure disposition.
    pub disposition: SignatureDisposition,
    /// Closed `signature-port` member identifier associated with the call.
    pub member_identifier: SignatureIdentifier,
    /// Closed port operation (`Sign` or `Verify`) during which the failure occurred.
    pub operation: SignatureOperationKind,
    /// Optional stage or inner-call idempotency key context.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Uniquely owned opaque member error or closed family-level refusal detail.
    pub cause: SignatureErrorCause,
    /// Optional unconsumed move-only signing material returned on pre-effect `Sign` refusals.
    pub unconsumed_signing_material: Option<SingleUseSigningMaterial>,
}

/// Two-arm constructor return type for [`SignatureError::try_new`].
pub type SignatureErrorTryNewReturn = Result<SignatureError, SignatureErrorBuildError>;

/// Move-only, thread-safe `signature-port` family error carrying opaque member sources and pre-effect unconsumed single-use signing material (`CR-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-TRY-NEW-VALID@v2, BRANCH-ERROR-METADATA-AND-RECOVERY-ACTION-PROJECTIONS, BRANCH-CAUSE-REFUSAL-DETAIL, BRANCH-SINGLE-USE-RECOVERY-PRESENT, BRANCH-SINGLE-USE-RECOVERY-ABSENT, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE@v2
/// // Contract: SignatureError::try_new admits a pre-effect Sign refusal carrying SingleUseSigningMaterial, exposes its RefusalDetail cause with no member source, renders only form descriptors in Display, and extracts unconsumed material once via take_unconsumed_signing_material.
/// // Arrange: valid 32-byte MlDsa87IdentitySeed SingleUseSigningMaterial and a Sign ValueRefusal ReceiptFormRefusal on MessageTranscript.
/// // Act: construct SignatureError via try_new, inspect metadata, cause projections, and Display text, and extract unconsumed signing material in place.
/// // Assert: metadata, RefusalDetail cause projections, and recovery action match, Display contains no raw secret bytes, first take returns Some, and subsequent inspection reports absence.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{
///     ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureIdentifier, SignatureInputSlot,
///     SignatureKeyUsageIsolation, SignatureOperationKind, SigningKeyConstructorParams,
///     SigningKeyFormDescriptor, SigningKeyView, SingleUseSigningMaterial,
/// };
/// use signature_port::error::{
///     SignatureCauseKind, SignatureDisposition, SignatureError, SignatureErrorCause,
///     SignatureErrorConstructorParams, SignatureRefusalDetail, SignatureSafeRecoveryAction,
/// };
///
/// // Arrange
/// let raw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
///     },
///     secret_bytes: b"SECRET-SEED-BYTES-NEVER-IN-ERROR".to_vec(),
/// })?;
/// let material = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         signing_key_material: raw_secret,
///     },
/// })?;
///
/// // Act
/// let mut sig_err = SignatureError::try_new(SignatureErrorConstructorParams {
///     disposition: SignatureDisposition::ValueRefusal,
///     member_identifier: SignatureIdentifier::MlDsa87,
///     operation: SignatureOperationKind::Sign,
///     stage_idempotency_key: None,
///     cause: SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::ReceiptFormRefusal {
///         expected_slot: SignatureInputSlot::MessageTranscript,
///     }),
///     unconsumed_signing_material: Some(material),
/// })?;
/// let rendered = sig_err.to_string();
/// let scheme_before_take = sig_err.unconsumed_signing_scheme_id();
/// let recovered = sig_err.take_unconsumed_signing_material();
///
/// // Assert
/// assert_eq!(sig_err.disposition(), SignatureDisposition::ValueRefusal);
/// assert_eq!(sig_err.member_identifier(), SignatureIdentifier::MlDsa87);
/// assert_eq!(sig_err.operation(), SignatureOperationKind::Sign);
/// assert_eq!(sig_err.cause_kind(), SignatureCauseKind::RefusalDetail);
/// assert_eq!(
///     sig_err.refusal_detail(),
///     Some(&SignatureRefusalDetail::ReceiptFormRefusal {
///         expected_slot: SignatureInputSlot::MessageTranscript,
///     })
/// );
/// assert!(sig_err.member_source().is_none());
/// assert_eq!(
///     sig_err.safe_recovery_action(),
///     SignatureSafeRecoveryAction::RejectInputAndInspectCause
/// );
/// assert_eq!(scheme_before_take, Some(SignatureSchemeId::MlDsa87));
/// assert!(!rendered.contains("SECRET-SEED-BYTES-NEVER-IN-ERROR"));
/// assert!(recovered.is_some());
/// assert!(!sig_err.has_unconsumed_signing_material());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SignatureError {
    pub(super) disposition: SignatureDisposition,
    pub(super) member_identifier: SignatureIdentifier,
    pub(super) operation: SignatureOperationKind,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) cause: SignatureErrorCause,
    pub(super) unconsumed_signing_material: Option<SingleUseSigningMaterial>,
}

/// Closed boundary-admission and [`SignatureError::try_new`] invariant refusal reason (`CR-03@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureErrorValidationReason {
    /// Boundary text matched no declared spelling in `domain`.
    UnknownIdentifierName {
        /// Closed error-classification domain rejecting `unrecognized_name`.
        domain: SignatureErrorDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no declared nonzero code in `domain`.
    UnknownU8WireCode {
        /// Closed error-classification domain rejecting `wire_code`.
        domain: SignatureErrorDomain,
        /// Rejected boundary `u8` wire code (including reserved `0_u8`).
        wire_code: u8,
    },
    /// Outer `member_identifier` disagreed with [`SignatureRefusalDetail::UnselectedIdentifier`] `identifier`.
    UnselectedIdentifierMismatch {
        /// Outer `member_identifier` supplied to [`SignatureError::try_new`].
        member_identifier: SignatureIdentifier,
        /// Inner `identifier` carried by [`SignatureRefusalDetail::UnselectedIdentifier`].
        refusal_identifier: SignatureIdentifier,
    },
    /// [`SignatureRefusalDetail::ReceiptFormRefusal`] named an input slot absent from `operation`.
    SlotDisallowedForOperation {
        /// Port operation supplied to [`SignatureError::try_new`].
        operation: SignatureOperationKind,
        /// Disallowed input slot named by `ReceiptFormRefusal`.
        expected_slot: SignatureInputSlot,
    },
    /// `SignatureOperationKind::Verify` was supplied `Some(SingleUseSigningMaterial)`.
    VerifyOperationRejectsSigningMaterial,
    /// Post-effect or ambiguous in-flight `disposition` was supplied `Some(SingleUseSigningMaterial)`.
    DispositionForbidsSingleUseRecovery {
        /// Non-recoverable disposition rejecting single-use signing material.
        disposition: SignatureDisposition,
    },
    /// `ReplayedFailure` or `AlreadyClaimedSingleUseOutput` was supplied `Some(SingleUseSigningMaterial)`.
    RefusalKindForbidsSingleUseRecovery {
        /// Refusal kind rejecting single-use signing material.
        refusal_kind: SignatureRefusalKind,
    },
}

/// Move-preserving constructor refusal returned when [`SignatureError::try_new`] rejects invalid parameters (`CR-03`).
pub struct SignatureErrorBuildError {
    pub(super) reason: SignatureErrorValidationReason,
    pub(super) unconsumed_signing_material: Option<SingleUseSigningMaterial>,
}
