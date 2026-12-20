//! Public interface types, trait-object aliases, closed-set identifiers, narrowed subsets, failure context, and error structures for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedSettlementOutcome,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{PlatformPathsIdentifier, PlatformPathsSlot, StoreRootKind};

/// Uniquely owned thread-safe opaque member error carried unchanged across the family boundary.
pub type OpaqueMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Borrowed thread-safe opaque member error reference exposed by [`PlatformPathsError::member_source`].
pub type BorrowedMemberError<'a> = &'a (dyn std::error::Error + Send + Sync + 'static);

/// Borrowed standard error reference returned by [`std::error::Error::source`].
pub type BorrowedStdError<'a> = &'a (dyn std::error::Error + 'static);

/// Two-arm boundary admission return type for [`PlatformPathsErrorDomain`].
pub type PlatformPathsErrorDomainAdmissionReturn =
    Result<PlatformPathsErrorDomain, PlatformPathsErrorAdmissionError>;

/// Two-arm boundary admission return type for [`PlatformPathsDisposition`].
pub type PlatformPathsDispositionAdmissionReturn =
    Result<PlatformPathsDisposition, PlatformPathsErrorAdmissionError>;

/// Two-arm boundary admission return type for [`PlatformPathsFailedCapability`].
pub type PlatformPathsFailedCapabilityAdmissionReturn =
    Result<PlatformPathsFailedCapability, PlatformPathsErrorAdmissionError>;

/// Two-arm boundary admission return type for [`PlatformPathsRecoveryAction`].
pub type PlatformPathsRecoveryActionAdmissionReturn =
    Result<PlatformPathsRecoveryAction, PlatformPathsErrorAdmissionError>;

/// Two-arm fallible boundary constructor return type for [`PlatformPathsError::try_new`].
pub type PlatformPathsErrorTryNewReturn =
    Result<PlatformPathsError, PlatformPathsErrorConstructionError>;

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalErrorIdentifierAdmissionReturn<T> =
    Result<T, PlatformPathsErrorAdmissionError>;

/// Closed domain identifier typing unknown-spelling and out-of-range wire-code refusals across [`super`] without holding domain names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsErrorDomain {
    /// Domain for [`PlatformPathsErrorDomain`] (`error_domain`).
    ErrorDomain,
    /// Domain for [`PlatformPathsDisposition`] (`disposition`).
    Disposition,
    /// Domain for [`PlatformPathsFailedCapability`] (`failed_capability`).
    FailedCapability,
    /// Domain for [`PlatformPathsRecoveryAction`] (`recovery_action`).
    RecoveryAction,
}

/// Concrete-independent failure disposition for `platform-paths-port` operations (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-ADMIT-NAME-VALID, BRANCH-ADMIT-WIRE-CODE-VALID, BRANCH-DISPOSITION-PRE-EFFECT-NARROWING, BRANCH-DISPOSITION-NON-RECOVERY-NARROWING
/// // Contract: PlatformPathsDisposition admits canonical spellings and wire codes and narrows losslessly into pre-effect recovery vs non-recovery subsets.
/// // Arrange: PlatformPathsDisposition::PreEffectFailure and PlatformPathsDisposition::SettledPostEffectFailure alongside independent boundary values.
/// // Act: inspect name(), wire_code(), admits_single_use_recovery(), boundary admissions, and into_narrowing() round-trips.
/// // Assert: spellings, wire codes, recovery flags, boundary admissions, and narrowed subset widenings match their exact expected values.
/// use platform_paths_port::error::{
///     NonRecoveryPlatformPathsDisposition, PlatformPathsDisposition,
///     PlatformPathsDispositionNarrowing, PlatformPathsErrorAdmissionError,
///     PreEffectPlatformPathsDisposition,
/// };
///
/// // Arrange
/// let pre_effect = PlatformPathsDisposition::PreEffectFailure;
/// let settled = PlatformPathsDisposition::SettledPostEffectFailure;
///
/// // Act
/// let admitted_by_name = PlatformPathsDisposition::try_from_name("pre_effect_failure")?;
/// let admitted_by_code = PlatformPathsDisposition::try_from_wire_code(3_u8)?;
/// let pre_narrowed = pre_effect.into_narrowing();
/// let settled_narrowed = settled.into_narrowing();
/// let pre_widened = match pre_narrowed {
///     PlatformPathsDispositionNarrowing::PreEffect(narrowed) => narrowed.into_disposition(),
///     PlatformPathsDispositionNarrowing::NonRecovery(narrowed) => narrowed.into_disposition(),
/// };
/// let settled_widened = match settled_narrowed {
///     PlatformPathsDispositionNarrowing::PreEffect(narrowed) => narrowed.into_disposition(),
///     PlatformPathsDispositionNarrowing::NonRecovery(narrowed) => narrowed.into_disposition(),
/// };
///
/// // Assert
/// assert_eq!(pre_effect.name(), "pre_effect_failure");
/// assert_eq!(pre_effect.wire_code(), 2_u8);
/// assert_eq!(settled.name(), "settled_post_effect_failure");
/// assert_eq!(settled.wire_code(), 3_u8);
/// assert!(pre_effect.admits_single_use_recovery());
/// assert!(!settled.admits_single_use_recovery());
/// assert_eq!(admitted_by_name, PlatformPathsDisposition::PreEffectFailure);
/// assert_eq!(admitted_by_code, PlatformPathsDisposition::SettledPostEffectFailure);
/// assert_eq!(
///     pre_narrowed,
///     PlatformPathsDispositionNarrowing::PreEffect(PreEffectPlatformPathsDisposition::PreEffectFailure)
/// );
/// assert_eq!(
///     settled_narrowed,
///     PlatformPathsDispositionNarrowing::NonRecovery(NonRecoveryPlatformPathsDisposition::SettledPostEffect)
/// );
/// assert_eq!(pre_widened, PlatformPathsDisposition::PreEffectFailure);
/// assert_eq!(settled_widened, PlatformPathsDisposition::SettledPostEffectFailure);
/// Ok::<(), PlatformPathsErrorAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsDisposition {
    /// Payload or service refusal with no irreversible effect performed (`value_refusal`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight store custody (`pre_effect_failure`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`settled_post_effect_failure`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`ambiguous_in_flight_failure`).
    AmbiguousInFlightFailure,
}

/// Narrowed pre-effect [`PlatformPathsDisposition`] subset admitting single-use input custody on error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectPlatformPathsDisposition {
    /// Value refusal disposition (`value_refusal`).
    ValueRefusal,
    /// Pre-effect failure disposition (`pre_effect_failure`).
    PreEffectFailure,
}

/// Narrowed non-recovery [`PlatformPathsDisposition`] subset forbidding single-use input custody on error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonRecoveryPlatformPathsDisposition {
    /// Settled post-effect failure disposition (`settled_post_effect_failure`).
    SettledPostEffect,
    /// Ambiguous in-flight failure disposition (`ambiguous_in_flight_failure`).
    AmbiguousInFlight,
}

/// Exhaustive consuming narrowing sum classifying [`PlatformPathsDisposition`] into pre-effect recovery vs non-recovery subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsDispositionNarrowing {
    /// Pre-effect disposition admitting single-use input recovery.
    PreEffect(PreEffectPlatformPathsDisposition),
    /// Settled post-effect or ambiguous in-flight disposition refusing single-use input recovery.
    NonRecovery(NonRecoveryPlatformPathsDisposition),
}

/// Closed identifier naming the failed `platform-paths-port` capability (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsFailedCapability {
    /// Adapter selection or host OS/architecture detection (`adapter_selection_and_host_detection`).
    AdapterSelectionAndHostDetection,
    /// Holder principal scope resolution or permission boundary (`holder_principal_scope`).
    HolderPrincipalScope,
    /// Six-root `ST-02` store-root directory layout invariants (`store_root_directory_layout`).
    StoreRootDirectoryLayout,
    /// Operating-system default directory discovery boundary (`os_directory_discovery_boundary`).
    OsDirectoryDiscoveryBoundary,
    /// Execution idempotency guard or lease custody boundary (`execution_idempotency_guard`).
    ExecutionIdempotencyGuard,
}

/// Closed identifier naming a safe recovery action without suggesting insecure permission or coincidence bypasses (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsRecoveryAction {
    /// Select a supported OS platform-paths member for the host target (`select_supported_platform_member`).
    SelectSupportedPlatformMember,
    /// Verify holder principal identity and exclusive directory permissions (`verify_holder_principal_permissions`).
    VerifyHolderPrincipalPermissions,
    /// Configure distinct bounded paths for all six `ST-02` store roots (`configure_distinct_bounded_store_roots`).
    ConfigureDistinctBoundedStoreRoots,
    /// Retry bounded read-only OS discovery or run host directory repair (`retry_discovery_or_run_repair`).
    RetryDiscoveryOrRunRepair,
    /// Inspect settled execution state and issue a fresh idempotency key (`inspect_execution_state_with_fresh_key`).
    InspectExecutionStateWithFreshKey,
}

/// Closed family-level refusal detail when no live member error exists (`SI-03`, `ST-02`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, ST-02, XA-04, BRANCH-REFUSAL-DETAIL-NARROW-NON-REPLAY
/// // Contract: non-replay PlatformPathsRefusalDetail variants narrow into NonReplayPlatformPathsRefusalDetail and widen back identically.
/// // Arrange: PlatformPathsRefusalDetail::ReceiptFormRefusal targeting StoreRootKind::PlaintextCas.
/// // Act: narrow via into_narrowing() and widen the NonReplay variant via into_refusal_detail().
/// // Assert: narrowing yields NonReplay carrying the expected slot and widening reconstructs the exact original refusal detail.
/// use platform_paths_port::declaration::{PlatformPathsSlot, StoreRootKind};
/// use platform_paths_port::error::{
///     NonReplayPlatformPathsRefusalDetail, PlatformPathsRefusalDetail,
///     PlatformPathsRefusalDetailNarrowing,
/// };
///
/// // Arrange
/// let slot = PlatformPathsSlot::Output(StoreRootKind::PlaintextCas);
/// let detail = PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot: slot };
///
/// // Act
/// let narrowed = detail.clone().into_narrowing();
///
/// // Assert
/// assert_eq!(
///     narrowed,
///     PlatformPathsRefusalDetailNarrowing::NonReplay(
///         NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot: slot }
///     )
/// );
/// if let PlatformPathsRefusalDetailNarrowing::NonReplay(non_replay) = narrowed {
///     assert_eq!(non_replay.into_refusal_detail(), detail);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlatformPathsRefusalDetail {
    /// Input or output receipt failed form conformance for `expected_slot`.
    ReceiptFormRefusal {
        /// Slot whose receipt failed form validation.
        expected_slot: PlatformPathsSlot,
    },
    /// Call targeted a member identifier not admitted by the active selection.
    UnselectedIdentifier {
        /// Unselected platform-paths member identifier.
        identifier: PlatformPathsIdentifier,
    },
    /// Replayed data-only settled-failure outcome from durable execution records.
    ReplayedFailure {
        /// Data-only settled observation carried without reconstructing errors.
        outcome: ObservedSettlementOutcome,
    },
    /// Live lease conflict prevented starting or taking over execution.
    LiveLeaseConflict,
    /// Idempotency key was reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch,
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
}

/// Narrowed non-replay [`PlatformPathsRefusalDetail`] subset permitted on pre-effect single-use recovery constructors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonReplayPlatformPathsRefusalDetail {
    /// Input or output receipt failed form conformance for `expected_slot`.
    ReceiptFormRefusal {
        /// Slot whose receipt failed form validation.
        expected_slot: PlatformPathsSlot,
    },
    /// Call targeted a member identifier not admitted by the active selection.
    UnselectedIdentifier {
        /// Unselected platform-paths member identifier.
        identifier: PlatformPathsIdentifier,
    },
    /// Live lease conflict prevented starting or taking over execution.
    LiveLeaseConflict,
    /// Idempotency key was reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch,
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
}

/// Exhaustive consuming narrowing sum isolating `ReplayedFailure` from non-replay refusal details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlatformPathsRefusalDetailNarrowing {
    /// Non-replay refusal detail eligible for pre-effect single-use recovery.
    NonReplay(NonReplayPlatformPathsRefusalDetail),
    /// Settled replayed-failure observation barred from single-use input recovery.
    ReplayedFailure(ObservedSettlementOutcome),
}

/// Concrete-independent stage and diagnostic context carried by [`PlatformPathsError`] (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsFailureContext {
    /// Optional execution-stage idempotency key associated with the failed stage.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional selected OS platform-paths member identifier.
    pub member: Option<PlatformPathsIdentifier>,
    /// Optional non-secret holder principal form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional `ST-02` store-root kind associated with the failure.
    pub store_root: Option<StoreRootKind>,
    /// Failed platform-paths capability classification.
    pub failed_capability: PlatformPathsFailedCapability,
    /// Safe recovery action classification.
    pub recovery_action: PlatformPathsRecoveryAction,
}

/// Closed cause sum pairing either an opaque uniquely owned member source or a family-level refusal detail.
#[derive(Debug)]
pub enum PlatformPathsErrorCause {
    /// Uniquely owned opaque member error carried unchanged across the family boundary.
    MemberSource(OpaqueMemberError),
    /// Family-level refusal detail where no live member error exists.
    RefusalDetail(PlatformPathsRefusalDetail),
}

/// Parameters for infallible [`PlatformPathsError::from_member_source`] construction with zero single-use recovery inputs.
#[derive(Debug)]
pub struct MemberSourceErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: PlatformPathsDisposition,
    /// Stage and diagnostic failure context.
    pub context: PlatformPathsFailureContext,
    /// Uniquely owned opaque member error.
    pub source: OpaqueMemberError,
}

/// Parameters for infallible [`PlatformPathsError::from_pre_effect_member_source_with_recovery`] construction.
#[derive(Debug)]
pub struct PreEffectMemberSourceRecoveryParams {
    /// Narrowed pre-effect disposition admitting single-use input recovery.
    pub disposition: PreEffectPlatformPathsDisposition,
    /// Stage and diagnostic failure context.
    pub context: PlatformPathsFailureContext,
    /// Uniquely owned opaque member error.
    pub source: OpaqueMemberError,
    /// Unconsumed move-only single-use inputs returned to the caller on pre-effect error.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Parameters for infallible [`PlatformPathsError::from_refusal_detail`] construction with zero single-use recovery inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusalDetailErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: PlatformPathsDisposition,
    /// Stage and diagnostic failure context.
    pub context: PlatformPathsFailureContext,
    /// Family-level refusal detail.
    pub detail: PlatformPathsRefusalDetail,
}

/// Parameters for infallible [`PlatformPathsError::from_pre_effect_refusal_with_recovery`] construction.
#[derive(Debug)]
pub struct PreEffectRefusalRecoveryParams {
    /// Narrowed pre-effect disposition admitting single-use input recovery.
    pub disposition: PreEffectPlatformPathsDisposition,
    /// Stage and diagnostic failure context.
    pub context: PlatformPathsFailureContext,
    /// Narrowed non-replay refusal detail eligible for single-use input recovery.
    pub detail: NonReplayPlatformPathsRefusalDetail,
    /// Unconsumed move-only single-use inputs returned to the caller on pre-effect error.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Parameters for fallible boundary [`PlatformPathsError::try_new`] construction.
#[derive(Debug)]
pub struct PlatformPathsErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: PlatformPathsDisposition,
    /// Stage and diagnostic failure context.
    pub context: PlatformPathsFailureContext,
    /// Closed family cause (opaque member source or family refusal detail).
    pub cause: PlatformPathsErrorCause,
    /// Optional unconsumed move-only single-use inputs subject to pre-effect non-replay validation.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Uniquely owned, move-only, thread-safe family error for `platform-paths-port` (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ERROR-FROM-MEMBER-SOURCE, BRANCH-ERROR-FROM-REFUSAL-DETAIL, BRANCH-INSPECT-MEMBER-SOURCE-AND-DOWNCAST-HIT, BRANCH-INSPECT-REFUSAL-DETAIL, BRANCH-SECRET-SAFE-DISPLAY-AND-DEBUG
/// // Contract: PlatformPathsError carries either a downcastable opaque member error or a family refusal detail and renders canonical secret-free diagnostics.
/// // Arrange: a local Send + Sync member error and a PlatformPathsFailureContext naming capability and safe recovery action.
/// // Act: construct one error via from_member_source and one via from_refusal_detail, then inspect downcasting, refusal_detail, and Display output.
/// // Assert: member_source downcasts to the concrete error with Some Error::source() and zero unconsumed single-use inputs, refusal_detail is exposed on refusal errors with None Error::source(), and Display names capability and recovery action.
/// use std::error::Error as _;
/// use platform_paths_port::declaration::{PlatformPathsIdentifier, StoreRootKind};
/// use platform_paths_port::error::{
///     MemberSourceErrorParams, PlatformPathsDisposition, PlatformPathsError,
///     PlatformPathsFailedCapability, PlatformPathsFailureContext, PlatformPathsRecoveryAction,
///     PlatformPathsRefusalDetail, RefusalDetailErrorParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ExampleHostError;
/// impl std::fmt::Display for ExampleHostError {
///     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         f.write_str("host directory lookup refused")
///     }
/// }
/// impl std::error::Error for ExampleHostError {}
///
/// // Arrange
/// let context = PlatformPathsFailureContext {
///     execution_key: None,
///     member: Some(PlatformPathsIdentifier::Linux),
///     principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///     store_root: Some(StoreRootKind::Config),
///     failed_capability: PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
///     recovery_action: PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
/// };
///
/// // Act
/// let member_err = PlatformPathsError::from_member_source(MemberSourceErrorParams {
///     disposition: PlatformPathsDisposition::PreEffectFailure,
///     context,
///     source: Box::new(ExampleHostError),
/// });
/// let refusal_err = PlatformPathsError::from_refusal_detail(RefusalDetailErrorParams {
///     disposition: PlatformPathsDisposition::ValueRefusal,
///     context,
///     detail: PlatformPathsRefusalDetail::UnselectedIdentifier {
///         identifier: PlatformPathsIdentifier::Windows,
///     },
/// });
/// let rendered = member_err.to_string();
///
/// // Assert
/// assert_eq!(member_err.downcast_member_source::<ExampleHostError>(), Some(&ExampleHostError));
/// assert!(member_err.source().is_some());
/// assert_eq!(member_err.unconsumed_single_use_count(), 0);
/// assert!(rendered.contains("os_directory_discovery_boundary"));
/// assert!(rendered.contains("retry_discovery_or_run_repair"));
/// assert_eq!(
///     refusal_err.refusal_detail(),
///     Some(&PlatformPathsRefusalDetail::UnselectedIdentifier {
///         identifier: PlatformPathsIdentifier::Windows,
///     })
/// );
/// assert!(refusal_err.source().is_none());
/// ```
pub struct PlatformPathsError {
    pub(super) disposition: PlatformPathsDisposition,
    pub(super) context: PlatformPathsFailureContext,
    pub(super) cause: PlatformPathsErrorCause,
    pub(super) unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Leaf admission error returned when boundary text or wire-code admission fails for a closed identifier in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformPathsErrorAdmissionError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedIdentifierName {
        /// Identifier domain whose text admission refused the spelling.
        domain: PlatformPathsErrorDomain,
    },
    /// Boundary wire code (`0_u8` or above the domain maximum) matched no member in `domain`.
    OutOfRangeWireCode {
        /// Identifier domain whose wire-code admission refused the byte.
        domain: PlatformPathsErrorDomain,
        /// Rejected out-of-range wire code byte.
        wire_code: u8,
    },
}

/// Closed reason classifying why [`PlatformPathsError::try_new`] refused single-use input recovery custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsErrorInvalidRecoveryReason {
    /// Non-empty single-use recovery inputs were paired with a settled post-effect or ambiguous in-flight disposition.
    DisallowedDisposition {
        /// Narrowed non-recovery disposition that forbade single-use recovery custody.
        disposition: NonRecoveryPlatformPathsDisposition,
    },
    /// Non-empty single-use recovery inputs were paired with a `ReplayedFailure` refusal detail.
    ReplayedFailureCarry,
}

/// Move-only construction refusal returned by [`PlatformPathsError::try_new`] returning unconsumed single-use inputs unchanged by move.
pub struct PlatformPathsErrorConstructionError {
    pub(super) reason: PlatformPathsErrorInvalidRecoveryReason,
    pub(super) unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}
