//! Public closed domain, disposition, recovery-action, refusal-detail, slot-form, cause, constructor-parameter, and thread-safe [`ArtifactVerifierError`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactVerifierIdentifier,
    SignedArtifactBundleFormDescriptor,
};

/// Internal generic two-arm admission return alias for closed identifiers in [`super`].
pub(super) type InternalErrorAdmissionReturn<T> = Result<T, ArtifactVerifierErrorAdmissionError>;

/// Closed domain identifier typing unrecognized-name and invalid-wire-code refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierErrorDomain {
    /// Domain of [`ArtifactVerifierErrorDomain`] itself (`"domain"`, `1_u8`).
    Domain,
    /// Domain of [`ArtifactVerifierDisposition`] (`"disposition"`, `2_u8`).
    Disposition,
    /// Domain of [`PreEffectArtifactVerifierDisposition`] (`"pre_effect_disposition"`, `3_u8`).
    PreEffectDisposition,
    /// Domain of [`PostOrInFlightArtifactVerifierDisposition`] (`"post_or_in_flight_disposition"`, `4_u8`).
    PostOrInFlightDisposition,
    /// Domain of [`ArtifactVerifierRecoveryAction`] (`"recovery_action"`, `5_u8`).
    RecoveryAction,
    /// Domain of [`ArtifactVerifierRefusalDetailKind`] (`"refusal_detail_kind"`, `6_u8`).
    RefusalDetailKind,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierErrorDomain`].
pub type ArtifactVerifierErrorDomainAdmissionReturn =
    Result<ArtifactVerifierErrorDomain, ArtifactVerifierErrorAdmissionError>;

/// Closed concrete-independent failure disposition for `artifact-verifier-port` members and family calls (`SI-04`, `IC-02`, `XA-04`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-DISPOSITION-NARROW-PRE-EFFECT, BRANCH-DISPOSITION-NARROW-POST-OR-IN-FLIGHT
/// // Contract: ArtifactVerifierDisposition maps all four failure dispositions to canonical spellings, wire codes 1..=4, and exhaustive pre-effect vs post-or-in-flight narrowing.
/// // Arrange: ArtifactVerifierDisposition::ValueRefusal and ArtifactVerifierDisposition::SettledPostEffectFailure.
/// // Act: read name/wire_code, admit via try_from_name/try_from_wire_code, and narrow both via into_narrowing.
/// // Assert: ValueRefusal narrows to PreEffect with admits_single_use_recovery == true, while SettledPostEffectFailure narrows to PostOrInFlight with admits_single_use_recovery == false.
/// use artifact_verifier_port::error::{
///     ArtifactVerifierDisposition, ArtifactVerifierDispositionNarrowing,
///     ArtifactVerifierErrorAdmissionError, PostOrInFlightArtifactVerifierDisposition,
///     PreEffectArtifactVerifierDisposition,
/// };
///
/// // Arrange
/// let refusal = ArtifactVerifierDisposition::ValueRefusal;
/// let settled = ArtifactVerifierDisposition::SettledPostEffectFailure;
///
/// // Act
/// let round_trip_name = ArtifactVerifierDisposition::try_from_name(refusal.name())?;
/// let round_trip_code = ArtifactVerifierDisposition::try_from_wire_code(settled.wire_code())?;
/// let refusal_narrowed = refusal.into_narrowing();
/// let settled_narrowed = settled.into_narrowing();
///
/// // Assert
/// assert_eq!(round_trip_name, refusal);
/// assert_eq!(round_trip_code, settled);
/// assert!(refusal.admits_single_use_recovery());
/// assert!(!settled.admits_single_use_recovery());
/// assert_eq!(
///     refusal_narrowed,
///     ArtifactVerifierDispositionNarrowing::PreEffect(
///         PreEffectArtifactVerifierDisposition::ValueRefusal
///     )
/// );
/// assert_eq!(
///     settled_narrowed,
///     ArtifactVerifierDispositionNarrowing::PostOrInFlight(
///         PostOrInFlightArtifactVerifierDisposition::SettledPostEffect
///     )
/// );
/// # Ok::<(), ArtifactVerifierErrorAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierDisposition {
    /// Payload, digest, compatibility, or signing-key refusal with zero irreversible effect performed (`"value_refusal"`, `1_u8`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight store custody (`"pre_effect_failure"`, `2_u8`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`, `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierDisposition`].
pub type ArtifactVerifierDispositionAdmissionReturn =
    Result<ArtifactVerifierDisposition, ArtifactVerifierErrorAdmissionError>;

/// Closed narrowed failure disposition subset admitting unconsumed [`SingleUseWrapper`] recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectArtifactVerifierDisposition {
    /// Payload or policy refusal with zero irreversible effect performed (`"value_refusal"`, `1_u8`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight store custody (`"pre_effect_failure"`, `2_u8`).
    PreEffectFailure,
}

/// Two-arm boundary admission return type for [`PreEffectArtifactVerifierDisposition`].
pub type PreEffectArtifactVerifierDispositionAdmissionReturn =
    Result<PreEffectArtifactVerifierDisposition, ArtifactVerifierErrorAdmissionError>;

/// Closed narrowed failure disposition subset forbidding unconsumed [`SingleUseWrapper`] recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostOrInFlightArtifactVerifierDisposition {
    /// Observed failure after an effect settled (`"settled_post_effect"`, `1_u8`).
    SettledPostEffect,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight"`, `2_u8`).
    AmbiguousInFlight,
}

/// Two-arm boundary admission return type for [`PostOrInFlightArtifactVerifierDisposition`].
pub type PostOrInFlightArtifactVerifierDispositionAdmissionReturn =
    Result<PostOrInFlightArtifactVerifierDisposition, ArtifactVerifierErrorAdmissionError>;

/// Closed consuming sum partitioning [`ArtifactVerifierDisposition`] into pre-effect recoverable vs post-or-in-flight subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierDispositionNarrowing {
    /// Narrowed disposition admitting unconsumed [`SingleUseWrapper`] recovery.
    PreEffect(PreEffectArtifactVerifierDisposition),
    /// Narrowed disposition forbidding unconsumed [`SingleUseWrapper`] recovery.
    PostOrInFlight(PostOrInFlightArtifactVerifierDisposition),
}

/// Closed fail-closed caller and operator recovery action (`XA-04`), never suggesting signature-verification bypasses, downgrade overrides, or revoked-key execution (`SI-04`, `IC-02`, `XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierRecoveryAction {
    /// Acquire an authentic, compatible, non-downgraded artifact signed by a trusted non-revoked key (`"fetch_authentic_compatible_artifact"`, `1_u8`).
    FetchAuthenticCompatibleArtifact,
    /// Verify verifier registration and host configuration before retrying (`"verify_configuration_and_retry"`, `2_u8`).
    VerifyConfigurationAndRetry,
    /// Await or reconcile the active lease before taking further action (`"await_active_lease"`, `3_u8`).
    AwaitActiveLease,
    /// Issue a fresh stage execution idempotency key for the new request payload (`"issue_fresh_execution_key"`, `4_u8`).
    IssueFreshExecutionKey,
    /// Inspect the recorded data-only settlement outcome without re-executing (`"inspect_recorded_settlement"`, `5_u8`).
    InspectRecordedSettlement,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierRecoveryAction`].
pub type ArtifactVerifierRecoveryActionAdmissionReturn =
    Result<ArtifactVerifierRecoveryAction, ArtifactVerifierErrorAdmissionError>;

/// Closed classifier for [`ArtifactVerifierRefusalDetail`] variants without cloning payload records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierRefusalDetailKind {
    /// Boundary receipt-form refusal on a typed input slot (`"receipt_form"`, `1_u8`).
    ReceiptForm,
    /// Selected member identifier not wired into the stage call (`"unselected_identifier"`, `2_u8`).
    UnselectedIdentifier,
    /// Replayed data-only settled failure outcome record (`"replayed_failure"`, `3_u8`).
    ReplayedFailure,
    /// Active lease held by a concurrent execution (`"live_lease_conflict"`, `4_u8`).
    LiveLeaseConflict,
    /// Stage idempotency key reused with a mismatched input fingerprint (`"key_payload_mismatch"`, `5_u8`).
    KeyPayloadMismatch,
    /// Single-use output already claimed under the stage idempotency key (`"already_claimed_output"`, `6_u8`).
    AlreadyClaimedOutput,
}

/// Two-arm boundary admission return type for [`ArtifactVerifierRefusalDetailKind`].
pub type ArtifactVerifierRefusalDetailKindAdmissionReturn =
    Result<ArtifactVerifierRefusalDetailKind, ArtifactVerifierErrorAdmissionError>;

/// Closed per-slot form observation binding each [`crate::declaration::ArtifactVerifierInputSlot`] to its owning closed form descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierSlotForm {
    /// Observed form descriptor on [`crate::declaration::ArtifactVerifierInputSlot::SignedBundle`].
    SignedBundle {
        /// Observed signed-artifact bundle form descriptor.
        received_form: SignedArtifactBundleFormDescriptor,
    },
    /// Observed form descriptor on [`crate::declaration::ArtifactVerifierInputSlot::ProvenanceBundle`].
    ProvenanceBundle {
        /// Observed artifact provenance form descriptor.
        received_form: ArtifactProvenanceFormDescriptor,
    },
    /// Observed form descriptor on [`crate::declaration::ArtifactVerifierInputSlot::CompatibilitySuite`].
    CompatibilitySuite {
        /// Observed compatibility-suite identifier form descriptor.
        received_form: CompatibilitySuiteIdFormDescriptor,
    },
    /// Observed form descriptor on [`crate::declaration::ArtifactVerifierInputSlot::SignerKeyCommitment`].
    SignerKeyCommitment {
        /// Observed signer handshake key-commitment form descriptor.
        received_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Observed optional form descriptor on [`crate::declaration::ArtifactVerifierInputSlot::RotationAnchor`].
    RotationAnchor {
        /// Observed optional post-quantum rotation-anchor form descriptor.
        received_form: Option<PqKeyCommitmentFormDescriptor>,
    },
    /// Observed optional form descriptor on [`crate::declaration::ArtifactVerifierInputSlot::SingleUseTicket`].
    SingleUseTicket {
        /// Observed optional single-use authorization-ticket form descriptor.
        received_form: Option<SingleUseFormDescriptor>,
    },
}

/// Closed concrete-independent family-level refusal detail where no live member error exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactVerifierRefusalDetail {
    /// Received input-slot form descriptor disagreed with the accepted slot form.
    ReceiptFormRefusal {
        /// Verifier member identifier whose receipt validation refused the slot, or `None` when member-independent.
        verifier: Option<ArtifactVerifierIdentifier>,
        /// Typed slot and observed form descriptor refused at the boundary.
        slot_form: ArtifactVerifierSlotForm,
    },
    /// Requested [`ArtifactVerifierIdentifier`] matched no wired verifier member.
    UnselectedIdentifier {
        /// Unselected verifier member identifier.
        identifier: ArtifactVerifierIdentifier,
    },
    /// Durable store replayed a data-only settled failure outcome record with zero stored error objects, strings, or codes.
    ReplayedFailure {
        /// Data-only settled external-service observation record.
        outcome: ObservedSettlementOutcome,
    },
    /// Active lease already held by a concurrent execution under the same idempotency key.
    LiveLeaseConflict,
    /// Stage idempotency key reused with a conflicting input fingerprint.
    KeyPayloadMismatch,
    /// Claim-once single-use output was already delivered and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Narrowed closed refusal-detail subset admitting pre-effect unconsumed [`SingleUseWrapper`] recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoverableArtifactVerifierRefusalDetail {
    /// Received input-slot form descriptor disagreed with the accepted slot form.
    ReceiptFormRefusal {
        /// Verifier member identifier whose receipt validation refused the slot, or `None` when member-independent.
        verifier: Option<ArtifactVerifierIdentifier>,
        /// Typed slot and observed form descriptor refused at the boundary.
        slot_form: ArtifactVerifierSlotForm,
    },
    /// Requested [`ArtifactVerifierIdentifier`] matched no wired verifier member.
    UnselectedIdentifier {
        /// Unselected verifier member identifier.
        identifier: ArtifactVerifierIdentifier,
    },
    /// Active lease already held by a concurrent execution under the same idempotency key.
    LiveLeaseConflict,
    /// Stage idempotency key reused with a conflicting input fingerprint.
    KeyPayloadMismatch,
}

/// Closed consuming narrowing sum partitioning [`ArtifactVerifierRefusalDetail`] into recoverable vs non-recoverable arms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactVerifierRefusalDetailNarrowing {
    /// Refusal detail admitting pre-effect [`SingleUseWrapper`] recovery.
    Recoverable(RecoverableArtifactVerifierRefusalDetail),
    /// Replayed data-only settled failure outcome record forbidding fresh ticket attachment.
    ReplayedSettlement(ObservedSettlementOutcome),
    /// Exhausted claim-once single-use output forbidding fresh ticket attachment.
    AlreadyClaimedOutput,
}

/// Closed parameterized reason classifying why [`ArtifactVerifierError::try_new`] refused an unconsumed [`SingleUseWrapper`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierSingleUseGuardReason {
    /// Disposition narrowed to [`PostOrInFlightArtifactVerifierDisposition`], forbidding unconsumed ticket recovery.
    PostOrInFlightDisposition {
        /// Disallowed post-effect or in-flight disposition.
        disposition: PostOrInFlightArtifactVerifierDisposition,
    },
    /// Refusal detail kind forbids attaching a fresh unconsumed single-use ticket.
    NonRecoverableRefusalDetail {
        /// Disallowed refusal detail kind (`ReplayedFailure` or `AlreadyClaimedOutput`).
        detail_kind: ArtifactVerifierRefusalDetailKind,
    },
}

/// Uniquely owned move-only family error cause pairing either an opaque concrete member error or a closed [`ArtifactVerifierRefusalDetail`] (`S30`).
#[derive(Debug)]
pub enum ArtifactVerifierErrorCause {
    /// Concrete or adapter member error carried intact behind a uniquely owned thread-safe trait object (`S30`).
    MemberSource {
        /// Closed verifier member identifier owning `source`.
        verifier: ArtifactVerifierIdentifier,
        /// Uniquely owned opaque member error recoverable by reference via standard error-trait downcasting.
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail(ArtifactVerifierRefusalDetail),
}

/// Borrowed inspection view over [`ArtifactVerifierErrorCause`].
#[derive(Clone, Copy, Debug)]
pub enum ArtifactVerifierErrorCauseRef<'a> {
    /// Borrowed opaque member error paired with its owning [`ArtifactVerifierIdentifier`].
    MemberSource {
        /// Closed verifier member identifier owning `source`.
        verifier: ArtifactVerifierIdentifier,
        /// Shared reference to the opaque member error.
        source: &'a (dyn std::error::Error + Send + Sync + 'static),
    },
    /// Borrowed closed family-level [`ArtifactVerifierRefusalDetail`].
    RefusalDetail(&'a ArtifactVerifierRefusalDetail),
}

/// Boundary constructor parameters for [`ArtifactVerifierError::try_new`].
#[derive(Debug)]
pub struct ArtifactVerifierErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: ArtifactVerifierDisposition,
    /// Uniquely owned opaque member source or closed family refusal detail.
    pub cause: ArtifactVerifierErrorCause,
    /// Optional unconsumed move-only single-use authorization ticket recovered prior to irreversible effect.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Infallible parameter payload for a pre-effect member-source [`ArtifactVerifierError`].
#[derive(Debug)]
pub struct PreEffectMemberSourceErrorParams {
    /// Narrowed pre-effect failure disposition admitting ticket recovery.
    pub disposition: PreEffectArtifactVerifierDisposition,
    /// Closed verifier member identifier owning `source`.
    pub verifier: ArtifactVerifierIdentifier,
    /// Uniquely owned opaque member error (`S30`).
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
    /// Optional unconsumed move-only single-use authorization ticket.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Infallible parameter payload for a post-effect or in-flight member-source [`ArtifactVerifierError`].
#[derive(Debug)]
pub struct PostOrInFlightMemberSourceErrorParams {
    /// Narrowed post-effect or in-flight disposition carrying zero unconsumed ticket.
    pub disposition: PostOrInFlightArtifactVerifierDisposition,
    /// Closed verifier member identifier owning `source`.
    pub verifier: ArtifactVerifierIdentifier,
    /// Uniquely owned opaque member error (`S30`).
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

/// Infallible parameter payload for a pre-effect recoverable refusal-detail [`ArtifactVerifierError`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PreEffectRefusalDetailErrorParams {
    /// Narrowed pre-effect failure disposition admitting ticket recovery.
    pub disposition: PreEffectArtifactVerifierDisposition,
    /// Narrowed recoverable refusal detail admitting ticket recovery.
    pub detail: RecoverableArtifactVerifierRefusalDetail,
    /// Optional unconsumed move-only single-use authorization ticket.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Infallible parameter payload for a post-effect or in-flight recoverable refusal-detail [`ArtifactVerifierError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostOrInFlightRefusalDetailErrorParams {
    /// Narrowed post-effect or in-flight disposition carrying zero unconsumed ticket.
    pub disposition: PostOrInFlightArtifactVerifierDisposition,
    /// Narrowed recoverable refusal detail.
    pub detail: RecoverableArtifactVerifierRefusalDetail,
}

/// Infallible parameter payload for a replayed-failure [`ArtifactVerifierError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedFailureErrorParams {
    /// Concrete-independent failure disposition for the replayed settlement failure.
    pub disposition: ArtifactVerifierDisposition,
    /// Data-only settled external-service observation record.
    pub outcome: ObservedSettlementOutcome,
}

/// Infallible parameter payload for an already-claimed single-use output [`ArtifactVerifierError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlreadyClaimedOutputErrorParams {
    /// Concrete-independent failure disposition for the exhausted claim-once output.
    pub disposition: ArtifactVerifierDisposition,
}

/// Closed pre-validated specification accepted infallibly by [`ArtifactVerifierError::from_validated`].
#[derive(Debug)]
pub enum ValidatedArtifactVerifierErrorSpec {
    /// Pre-effect member-source failure with optional unconsumed [`SingleUseWrapper`] recovery.
    PreEffectMemberSource(PreEffectMemberSourceErrorParams),
    /// Post-effect or in-flight member-source failure with zero unconsumed ticket.
    PostOrInFlightMemberSource(PostOrInFlightMemberSourceErrorParams),
    /// Pre-effect recoverable refusal detail with optional unconsumed [`SingleUseWrapper`] recovery.
    PreEffectRefusalDetail(PreEffectRefusalDetailErrorParams),
    /// Post-effect or in-flight recoverable refusal detail with zero unconsumed ticket.
    PostOrInFlightRefusalDetail(PostOrInFlightRefusalDetailErrorParams),
    /// Replayed data-only settled failure outcome record with zero unconsumed ticket.
    ReplayedFailure(ReplayedFailureErrorParams),
    /// Exhausted claim-once single-use output refusal with zero unconsumed ticket.
    AlreadyClaimedSingleUseOutput(AlreadyClaimedOutputErrorParams),
}

/// Parameter wrapper accepted infallibly by [`ArtifactVerifierError::from_validated`].
#[derive(Debug)]
pub struct ValidatedArtifactVerifierErrorParams {
    /// Pre-validated closed error specification.
    pub spec: ValidatedArtifactVerifierErrorSpec,
}

/// Result of [`ArtifactVerifierError::split_unconsumed_single_use_ticket`], separating any moved-out [`SingleUseWrapper`] from the intact [`ArtifactVerifierError`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ArtifactVerifierErrorTicketSplit {
    /// Intact [`ArtifactVerifierError`] retaining disposition, cause, and opaque member source with `unconsumed_single_use_ticket: None`.
    pub error_without_ticket: ArtifactVerifierError,
    /// Unconsumed [`SingleUseWrapper`] moved out by value when present.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Two-arm boundary constructor return type for [`ArtifactVerifierError::try_new`].
pub type ArtifactVerifierErrorReturn =
    Result<ArtifactVerifierError, ArtifactVerifierErrorConstructionError>;

/// Uniquely owned thread-safe family error for `artifact-verifier-port` carrying concrete-independent disposition, opaque member source or closed refusal detail, fail-closed recovery classification, and pre-effect single-use input recovery (`SI-04`, `IC-02`, `XA-04`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-ERROR-FROM-VALIDATED-MEMBER-SOURCE, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-DOWNCAST-HIT, BRANCH-RECOVERY-ACTION-VALUE-REFUSAL, BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-MEMBER
/// // Contract: ArtifactVerifierError::from_validated preserves an opaque member error for reference downcasting, classifies ValueRefusal as FetchAuthenticCompatibleArtifact, formats secret-free diagnostics, and splits out unconsumed SingleUseWrapper tickets by value.
/// // Arrange: a local member error, a SecretFormDescriptor::VerificationSecret SingleUseWrapper, and PreEffectMemberSourceErrorParams.
/// // Act: construct ArtifactVerifierError via from_validated, downcast the member source, format Display, and split out the unconsumed ticket.
/// // Assert: downcast recovers the member error, recovery_action equals FetchAuthenticCompatibleArtifact, Display omits secret bytes, and split returns the unconsumed ticket alongside the intact error.
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
/// use artifact_verifier_port::declaration::ArtifactVerifierIdentifier;
/// use artifact_verifier_port::error::{
///     ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
///     PreEffectArtifactVerifierDisposition, PreEffectMemberSourceErrorParams,
///     ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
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
/// struct ExampleAdapterError(u16);
/// impl Display for ExampleAdapterError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "example_adapter_error({})", self.0)
///     }
/// }
/// impl Error for ExampleAdapterError {}
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::VerificationSecret {
///     declared_byte_length: 16,
/// };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: b"SECRET_TICKET_01".to_vec(),
/// })?;
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
///     material: SingleUseMaterial::Secret(secret),
/// })?;
///
/// // Act
/// let error = ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
///     spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
///         PreEffectMemberSourceErrorParams {
///             disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
///             verifier: ArtifactVerifierIdentifier::Sigstore,
///             source: Box::new(ExampleAdapterError(7)),
///             unconsumed_single_use_ticket: Some(ticket),
///         },
///     ),
/// });
/// let display = format!("{error}");
/// let action = error.recovery_action();
/// let split = error.split_unconsumed_single_use_ticket();
/// let recovered_member = split
///     .error_without_ticket
///     .downcast_member_source_ref::<ExampleAdapterError>();
///
/// // Assert
/// assert_eq!(recovered_member, Some(&ExampleAdapterError(7)));
/// assert_eq!(action, ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact);
/// assert!(!display.contains("SECRET_TICKET_01"));
/// assert_eq!(
///     split.error_without_ticket.disposition(),
///     ArtifactVerifierDisposition::ValueRefusal
/// );
/// assert!(split.unconsumed_single_use_ticket.is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ArtifactVerifierError {
    pub(super) disposition: ArtifactVerifierDisposition,
    pub(super) cause: ArtifactVerifierErrorCause,
    pub(super) unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Typed boundary admission error refusing unrecognized closed-identifier spellings and invalid `u8` wire codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactVerifierErrorAdmissionError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedIdentifierName {
        /// Closed domain whose spelling table rejected `unrecognized_name`.
        domain: ArtifactVerifierErrorDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no declared nonzero code in `domain`.
    InvalidWireCode {
        /// Closed domain whose wire-code table rejected `wire_code`.
        domain: ArtifactVerifierErrorDomain,
        /// Unrecognized `u8` wire code (including reserved `0_u8`).
        wire_code: u8,
    },
}

/// Move-only construction validation error returned by [`ArtifactVerifierError::try_new`] when an unconsumed [`SingleUseWrapper`] is refused, preserving the ticket by value for caller recovery.
pub struct ArtifactVerifierErrorConstructionError {
    pub(super) reason: ArtifactVerifierSingleUseGuardReason,
    pub(super) unconsumed_single_use_ticket: SingleUseWrapper,
}
