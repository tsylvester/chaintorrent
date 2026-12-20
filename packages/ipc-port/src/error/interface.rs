//! Closed-set error identifiers, consuming disposition narrowing sums, boundary admission error, closed family refusal details, and re-exports for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcFrameDirection, IpcIdentifier,
    IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
    IpcSlotIdentifier,
};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_error::SampleIpcMemberError;
pub use super::interface_error::{
    IpcError, IpcErrorCause, IpcErrorCauseParams, IpcErrorCauseRef, IpcErrorConstructionError,
    IpcErrorConstructionErrorParams, IpcErrorConstructorParams, IpcErrorParts, IpcErrorReturn,
    IpcErrorValidationReason, IpcUnconsumedInputs, OpaqueIpcMemberError,
    PostCustodyMemberSourceErrorParams, PostCustodyRefusalErrorParams,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
};

pub(super) type InternalErrorAdmissionReturn<T> = Result<T, IpcErrorAdmissionError>;

/// Closed identifier domain typing boundary text and wire-code admission refusals in [`IpcErrorAdmissionError`] (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcErrorDomain {
    /// Domain of [`IpcErrorDomain`] itself (`"domain"`, `1_u8`).
    Domain,
    /// Domain of [`IpcDisposition`] (`"disposition"`, `2_u8`).
    Disposition,
    /// Domain of [`IpcPreEffectDisposition`] (`"pre_effect_disposition"`, `3_u8`).
    PreEffectDisposition,
    /// Domain of [`IpcPostCustodyDisposition`] (`"post_custody_disposition"`, `4_u8`).
    PostCustodyDisposition,
    /// Domain of [`IpcSettledFailureDisposition`] (`"settled_failure_disposition"`, `5_u8`).
    SettledFailureDisposition,
    /// Domain of [`IpcFailedCapability`] (`"failed_capability"`, `6_u8`).
    FailedCapability,
    /// Domain of [`IpcRecoveryAction`] (`"recovery_action"`, `7_u8`).
    RecoveryAction,
}

/// Two-arm boundary admission return type for [`IpcErrorDomain`].
pub type IpcErrorDomainAdmissionReturn = Result<IpcErrorDomain, IpcErrorAdmissionError>;

/// Concrete-independent failure disposition across all `ipc-port` operations (`1_u8..=4_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04, BRANCH-IDENTIFIER-ADMIT-NAME-VALID, BRANCH-DISPOSITION-ADMITS-RECOVERY-PRE-EFFECT, BRANCH-DISPOSITION-REFUSES-RECOVERY-POST-CUSTODY, BRANCH-DISPOSITION-NARROW-PRE-EFFECT, BRANCH-DISPOSITION-NARROW-POST-CUSTODY, BRANCH-DISPOSITION-REPLAYED-NARROW-SETTLED, BRANCH-DISPOSITION-REPLAYED-NARROW-NON-REPLAYABLE
/// // Contract: IpcDisposition admits canonical spellings, classifies pre-effect input recovery eligibility, and narrows exhaustively for live and replayed handling.
/// // Arrange: admit "value_refusal" and "ambiguous_in_flight_failure" via try_from_name.
/// // Act: inspect admits_input_recovery(), into_narrowing(), and into_replayed_narrowing().
/// // Assert: ValueRefusal admits recovery and narrows to PreEffect/SettledFailure while AmbiguousInFlightFailure refuses recovery and narrows to PostCustody/NonReplayable.
/// use ipc_port::error::{
///     IpcDisposition, IpcDispositionNarrowing, IpcErrorAdmissionError, IpcPostCustodyDisposition,
///     IpcPreEffectDisposition, IpcReplayedDispositionNarrowing, IpcSettledFailureDisposition,
/// };
///
/// // Arrange
/// let value_refusal = IpcDisposition::try_from_name("value_refusal")?;
/// let ambiguous = IpcDisposition::try_from_name("ambiguous_in_flight_failure")?;
///
/// // Act
/// let value_admits = value_refusal.admits_input_recovery();
/// let ambiguous_admits = ambiguous.admits_input_recovery();
/// let value_narrowed = value_refusal.into_narrowing();
/// let ambiguous_narrowed = ambiguous.into_narrowing();
/// let value_replayed = value_refusal.into_replayed_narrowing();
/// let ambiguous_replayed = ambiguous.into_replayed_narrowing();
///
/// // Assert
/// assert!(value_admits);
/// assert!(!ambiguous_admits);
/// assert_eq!(
///     value_narrowed,
///     IpcDispositionNarrowing::PreEffect(IpcPreEffectDisposition::ValueRefusal)
/// );
/// assert_eq!(
///     ambiguous_narrowed,
///     IpcDispositionNarrowing::PostCustody(IpcPostCustodyDisposition::AmbiguousInFlight)
/// );
/// assert_eq!(
///     value_replayed,
///     IpcReplayedDispositionNarrowing::SettledFailure(IpcSettledFailureDisposition::ValueRefusal)
/// );
/// assert_eq!(
///     ambiguous_replayed,
///     IpcReplayedDispositionNarrowing::NonReplayable(IpcDisposition::AmbiguousInFlightFailure)
/// );
/// Ok::<(), IpcErrorAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcDisposition {
    /// Payload, form, authority, or policy refusal with zero effect performed (`"value_refusal"`, `1_u8`).
    ValueRefusal,
    /// Failure prior to entering durable custody (`"pre_effect_failure"`, `2_u8`).
    PreEffectFailure,
    /// Observed failure after settlement (`"settled_post_effect_failure"`, `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an effect remains in flight and unsettled (`"ambiguous_in_flight_failure"`, `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`IpcDisposition`].
pub type IpcDispositionAdmissionReturn = Result<IpcDisposition, IpcErrorAdmissionError>;

/// Narrowed pre-effect subset of [`IpcDisposition`] admitting unconsumed move-only input recovery (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcPreEffectDisposition {
    /// Value, form, authority, or policy refusal (`"value_refusal"`, `1_u8`).
    ValueRefusal,
    /// Pre-custody failure before any irreversible boundary (`"pre_effect_failure"`, `2_u8`).
    PreEffectFailure,
}

/// Two-arm boundary admission return type for [`IpcPreEffectDisposition`].
pub type IpcPreEffectDispositionAdmissionReturn =
    Result<IpcPreEffectDisposition, IpcErrorAdmissionError>;

/// Narrowed post-custody subset of [`IpcDisposition`] forbidding unconsumed single-use wrappers (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcPostCustodyDisposition {
    /// Observed failure after settlement (`"settled_post_effect"`, `1_u8`).
    SettledPostEffect,
    /// Failure while an effect remains in flight and unsettled (`"ambiguous_in_flight"`, `2_u8`).
    AmbiguousInFlight,
}

/// Two-arm boundary admission return type for [`IpcPostCustodyDisposition`].
pub type IpcPostCustodyDispositionAdmissionReturn =
    Result<IpcPostCustodyDisposition, IpcErrorAdmissionError>;

/// Narrowed settled-failure subset of [`IpcDisposition`] admissible on durable `ReplayedFailure` records (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcSettledFailureDisposition {
    /// Settled value refusal (`"value_refusal"`, `1_u8`).
    ValueRefusal,
    /// Settled post-effect failure (`"settled_post_effect"`, `2_u8`).
    SettledPostEffect,
}

/// Two-arm boundary admission return type for [`IpcSettledFailureDisposition`].
pub type IpcSettledFailureDispositionAdmissionReturn =
    Result<IpcSettledFailureDisposition, IpcErrorAdmissionError>;

/// Closed `XA-04` capability identifier deterministically attributed on every IPC failure (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcFailedCapability {
    /// Pre-parse frame bounds, queue depth, and canonical boundary form validation (`"frame_boundary_validation"`, `1_u8`).
    FrameBoundaryValidation,
    /// Platform `IpcIdentifier` adapter wiring and member selection (`"adapter_member_selection"`, `2_u8`).
    AdapterMemberSelection,
    /// Installing-user control-principal authentication and principal binding (`"control_principal_authentication"`, `3_u8`).
    ControlPrincipalAuthentication,
    /// Package-caller isolation and least-authority operation gating (`"caller_authority_isolation"`, `4_u8`).
    CallerAuthorityIsolation,
    /// Daemon-owned interactive `XA-02` local-presence confirmation (`"interactive_presence_confirmation"`, `5_u8`).
    InteractivePresenceConfirmation,
    /// Idempotency-key correlation, lease contention, replay, and claim-once custody (`"idempotency_and_single_use_custody"`, `6_u8`).
    IdempotencyAndSingleUseCustody,
    /// Bounded local Unix socket or Windows named pipe adapter execution (`"local_ipc_adapter_execution"`, `7_u8`).
    LocalIpcAdapterExecution,
}

/// Two-arm boundary admission return type for [`IpcFailedCapability`].
pub type IpcFailedCapabilityAdmissionReturn = Result<IpcFailedCapability, IpcErrorAdmissionError>;

/// Closed `XA-04` safe least-authority recovery guidance free of secret bytes and insecure bypasses (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcRecoveryAction {
    /// Re-encode and send a valid bounded canonical IPC frame (`"send_valid_bounded_ipc_frame"`, `1_u8`).
    SendValidBoundedIpcFrame,
    /// Select a configured platform IPC adapter member (`"select_configured_platform_ipc_adapter"`, `2_u8`).
    SelectConfiguredPlatformIpcAdapter,
    /// Authenticate as the installing control principal (`"authenticate_as_installing_control_principal"`, `3_u8`).
    AuthenticateAsInstallingControlPrincipal,
    /// Invoke only operations permitted for the caller's authority tier (`"invoke_permitted_operation_for_caller_tier"`, `4_u8`).
    InvokePermittedOperationForCallerTier,
    /// Complete interactive confirmation on a daemon-owned local presence surface (`"confirm_on_daemon_owned_presence_surface"`, `5_u8`).
    ConfirmOnDaemonOwnedPresenceSurface,
    /// Reconcile existing settlement state or issue a fresh idempotency key (`"reconcile_or_issue_fresh_idempotency_key"`, `6_u8`).
    ReconcileOrIssueFreshIdempotencyKey,
    /// Verify the local daemon IPC endpoint availability and retry safely (`"verify_local_daemon_endpoint_and_retry"`, `7_u8`).
    VerifyLocalDaemonEndpointAndRetry,
}

/// Two-arm boundary admission return type for [`IpcRecoveryAction`].
pub type IpcRecoveryActionAdmissionReturn = Result<IpcRecoveryAction, IpcErrorAdmissionError>;

/// Consuming disposition narrowing sum partitioning [`IpcDisposition`] into pre-effect vs post-custody subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcDispositionNarrowing {
    /// Pre-effect disposition admitting unconsumed move-only boundary input recovery.
    PreEffect(IpcPreEffectDisposition),
    /// Post-custody disposition forbidding unconsumed single-use wrappers.
    PostCustody(IpcPostCustodyDisposition),
}

/// Consuming disposition narrowing sum partitioning [`IpcDisposition`] into settled replayable failures vs non-replayable wider dispositions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcReplayedDispositionNarrowing {
    /// Settled failure disposition admissible on durable `ReplayedFailure` records.
    SettledFailure(IpcSettledFailureDisposition),
    /// Pre-store or unsettled in-flight disposition preserved unchanged as non-replayable.
    NonReplayable(IpcDisposition),
}

/// Secret-free boundary admission error returned when text or wire-code admission fails (`Send + Sync + 'static`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcErrorAdmissionError {
    /// Boundary text failed to match any canonical spelling in `domain`.
    IdentifierName {
        /// Closed identifier domain rejecting the boundary spelling.
        domain: IpcErrorDomain,
    },
    /// Boundary `u8` wire code (`0_u8` or out-of-range) failed to match any closed member in `domain`.
    WireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: IpcErrorDomain,
        /// Unrecognized or reserved `u8` wire code.
        wire_code: u8,
    },
}

/// Narrowed non-replayed closed family-level refusal enum admissible on live pre-effect and post-custody IPC refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-LIVE-REFUSAL-WIDEN, BRANCH-REFUSAL-DETAIL-NARROW-LIVE, BRANCH-CLASSIFY-PRESENCE-SAME-USER
/// // Contract: IpcLiveRefusalDetail widens infallibly into IpcRefusalDetail, narrows back via into_narrowing(), and classifies capability, safe recovery action, and countered threat.
/// // Arrange: construct PresenceConfirmationRequired for IdentityCreate.
/// // Act: inspect classifications, widen to IpcRefusalDetail, and narrow back to IpcRefusalDetailNarrowing.
/// // Assert: classifications match InteractivePresenceConfirmation, ConfirmOnDaemonOwnedPresenceSurface, and SameUserProcessEscalation, and narrowing recovers the exact live refusal.
/// use ipc_port::declaration::{IpcOperationIdentifier, IpcSupplyChainThreatKind};
/// use ipc_port::error::{
///     IpcFailedCapability, IpcLiveRefusalDetail, IpcRecoveryAction, IpcRefusalDetailNarrowing,
/// };
///
/// // Arrange
/// let live = IpcLiveRefusalDetail::PresenceConfirmationRequired {
///     operation: IpcOperationIdentifier::IdentityCreate,
/// };
///
/// // Act
/// let capability = live.failed_capability();
/// let recovery = live.recovery_action();
/// let threat = live.countered_threat();
/// let widened = live.clone().into_refusal_detail();
/// let narrowed = widened.into_narrowing();
///
/// // Assert
/// assert_eq!(capability, IpcFailedCapability::InteractivePresenceConfirmation);
/// assert_eq!(recovery, IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface);
/// assert_eq!(threat, Some(IpcSupplyChainThreatKind::SameUserProcessEscalation));
/// assert_eq!(narrowed, IpcRefusalDetailNarrowing::Live(live));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcLiveRefusalDetail {
    /// On-receipt form descriptor failed acceptance for `expected_slot`.
    ReceiptFormRefusal {
        /// Closed `ipc-port` input or output slot whose received form failed acceptance.
        expected_slot: IpcSlotIdentifier,
    },
    /// Family call requested `identifier` absent from injected port bindings.
    UnselectedIdentifier {
        /// Unselected [`IpcIdentifier`] requested by the caller.
        identifier: IpcIdentifier,
    },
    /// Concurrent caller holds a live unexpired lease for the stage idempotency key.
    LiveLeaseConflict,
    /// Mutating request presented payload bytes whose fingerprint or key binding mismatched.
    KeyPayloadMismatch,
    /// Repeated claim attempted on a consumed single-use output or presence nonce.
    AlreadyClaimedSingleUseOutput,
    /// Wire frame length exceeded the directional pre-parse bound before parsing (`XA-01`, `XA-09`).
    PreParseFrameBoundExceeded {
        /// Direction (`Inbound` or `Outbound`) of the oversized frame.
        direction: IpcFrameDirection,
        /// Observed or declared wire frame length in bytes.
        actual_bytes: u32,
        /// Maximum permitted pre-parse ceiling in bytes.
        max_bound_bytes: u32,
    },
    /// Bounded outside-fed inbound IPC frame queue reached saturation (`XA-01`, `XA-09`).
    InboundQueueSaturated {
        /// Configured bounded inbound queue depth ceiling.
        max_queue_depth: u16,
    },
    /// Bounded per-call process-boundary deadline elapsed before completion (`XA-01`).
    DeadlineExceeded {
        /// Configured per-call deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Operation is absent from the handle's least-authority `allowed_operations` set (`XA-01`, `XA-02`, `XA-09`).
    OperationNotPermitted {
        /// Disallowed IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Caller authority tier fell short of the operation's required tier (`XA-02`, `XA-09`).
    InsufficientCallerAuthority {
        /// Invoked IPC operation identifier.
        operation: IpcOperationIdentifier,
        /// Minimum authority tier required by `operation`.
        required_tier: IpcCallerAuthorityTier,
        /// Actual authority tier proven by the caller.
        actual_tier: IpcCallerAuthorityTier,
    },
    /// Installing-user control-principal authentication failed (`XA-02`, `XA-04`, `XA-09`).
    ControlPrincipalAuthenticationFailed {
        /// Authentication mechanism that rejected the caller.
        mechanism: IpcPrincipalAuthMechanism,
    },
    /// Control-token `SecretFormDescriptor` disagreed with the handle's accepted form (`XA-02`).
    ControlTokenFormMismatch {
        /// Expected memory-only token `SecretFormDescriptor`.
        expected_form: SecretFormDescriptor,
        /// Actual received token `SecretFormDescriptor`.
        actual_form: SecretFormDescriptor,
    },
    /// Authenticated caller [`PrincipalId`] disagreed with the installing principal (`XA-02`, `XA-09`).
    PrincipalIdentityMismatch {
        /// Expected installing control principal.
        expected_principal: PrincipalId,
        /// Actual authenticated caller principal.
        actual_principal: PrincipalId,
    },
    /// Caller [`PrincipalIdFormDescriptor`] disagreed with the handle's accepted form (`XA-01`, `XA-02`).
    PrincipalFormMismatch {
        /// Expected caller principal form descriptor.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual received caller principal form descriptor.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Presence-nonce [`SingleUseFormDescriptor`] disagreed with the handle's accepted form (`XA-02`, `XA-09`).
    PresenceNonceFormMismatch {
        /// Expected single-use presence-nonce form descriptor.
        expected_form: SingleUseFormDescriptor,
        /// Actual received single-use presence-nonce form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Presence-required operation arrived without interactive `XA-02` confirmation (`XA-02`, `XA-09`).
    PresenceConfirmationRequired {
        /// Presence-required IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Operator declined interactive `XA-02` confirmation on a daemon-owned surface (`XA-02`, `XA-09`).
    PresenceConfirmationRejected {
        /// Presence-required IPC operation identifier.
        operation: IpcOperationIdentifier,
        /// Daemon-owned interactive surface where confirmation was rejected.
        surface: IpcPresenceConfirmationSurface,
    },
    /// Pending `XA-02` presence confirmation nonce expired before observation (`XA-02`, `XA-09`).
    PresenceConfirmationExpired {
        /// Presence-required IPC operation identifier.
        operation: IpcOperationIdentifier,
        /// Nonce expiry Unix timestamp in milliseconds.
        expires_at_unix_millis: u64,
        /// Deterministic observed Unix timestamp in milliseconds.
        observed_at_unix_millis: u64,
    },
    /// Presence nonce binding (operation, correlation, principal, or surface) disagreed with the request (`XA-02`, `XA-09`).
    PresenceBindingMismatch {
        /// Presence-required IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Boundary product conformance failure propagated intact from [`crate::declaration`].
    BoundaryDeclaration(IpcDeclarationError),
}

/// Complete closed family-level refusal enum uniting every [`IpcLiveRefusalDetail`] variant with data-only `ReplayedFailure`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcRefusalDetail {
    /// On-receipt form descriptor failed acceptance for `expected_slot`.
    ReceiptFormRefusal {
        /// Closed `ipc-port` input or output slot whose received form failed acceptance.
        expected_slot: IpcSlotIdentifier,
    },
    /// Family call requested `identifier` absent from injected port bindings.
    UnselectedIdentifier {
        /// Unselected [`IpcIdentifier`] requested by the caller.
        identifier: IpcIdentifier,
    },
    /// Concurrent caller holds a live unexpired lease for the stage idempotency key.
    LiveLeaseConflict,
    /// Mutating request presented payload bytes whose fingerprint or key binding mismatched.
    KeyPayloadMismatch,
    /// Repeated claim attempted on a consumed single-use output or presence nonce.
    AlreadyClaimedSingleUseOutput,
    /// Wire frame length exceeded the directional pre-parse bound before parsing (`XA-01`, `XA-09`).
    PreParseFrameBoundExceeded {
        /// Direction (`Inbound` or `Outbound`) of the oversized frame.
        direction: IpcFrameDirection,
        /// Observed or declared wire frame length in bytes.
        actual_bytes: u32,
        /// Maximum permitted pre-parse ceiling in bytes.
        max_bound_bytes: u32,
    },
    /// Bounded outside-fed inbound IPC frame queue reached saturation (`XA-01`, `XA-09`).
    InboundQueueSaturated {
        /// Configured bounded inbound queue depth ceiling.
        max_queue_depth: u16,
    },
    /// Bounded per-call process-boundary deadline elapsed before completion (`XA-01`).
    DeadlineExceeded {
        /// Configured per-call deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Operation is absent from the handle's least-authority `allowed_operations` set (`XA-01`, `XA-02`, `XA-09`).
    OperationNotPermitted {
        /// Disallowed IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Caller authority tier fell short of the operation's required tier (`XA-02`, `XA-09`).
    InsufficientCallerAuthority {
        /// Invoked IPC operation identifier.
        operation: IpcOperationIdentifier,
        /// Minimum authority tier required by `operation`.
        required_tier: IpcCallerAuthorityTier,
        /// Actual authority tier proven by the caller.
        actual_tier: IpcCallerAuthorityTier,
    },
    /// Installing-user control-principal authentication failed (`XA-02`, `XA-04`, `XA-09`).
    ControlPrincipalAuthenticationFailed {
        /// Authentication mechanism that rejected the caller.
        mechanism: IpcPrincipalAuthMechanism,
    },
    /// Control-token `SecretFormDescriptor` disagreed with the handle's accepted form (`XA-02`).
    ControlTokenFormMismatch {
        /// Expected memory-only token `SecretFormDescriptor`.
        expected_form: SecretFormDescriptor,
        /// Actual received token `SecretFormDescriptor`.
        actual_form: SecretFormDescriptor,
    },
    /// Authenticated caller [`PrincipalId`] disagreed with the installing principal (`XA-02`, `XA-09`).
    PrincipalIdentityMismatch {
        /// Expected installing control principal.
        expected_principal: PrincipalId,
        /// Actual authenticated caller principal.
        actual_principal: PrincipalId,
    },
    /// Caller [`PrincipalIdFormDescriptor`] disagreed with the handle's accepted form (`XA-01`, `XA-02`).
    PrincipalFormMismatch {
        /// Expected caller principal form descriptor.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual received caller principal form descriptor.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Presence-nonce [`SingleUseFormDescriptor`] disagreed with the handle's accepted form (`XA-02`, `XA-09`).
    PresenceNonceFormMismatch {
        /// Expected single-use presence-nonce form descriptor.
        expected_form: SingleUseFormDescriptor,
        /// Actual received single-use presence-nonce form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Presence-required operation arrived without interactive `XA-02` confirmation (`XA-02`, `XA-09`).
    PresenceConfirmationRequired {
        /// Presence-required IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Operator declined interactive `XA-02` confirmation on a daemon-owned surface (`XA-02`, `XA-09`).
    PresenceConfirmationRejected {
        /// Presence-required IPC operation identifier.
        operation: IpcOperationIdentifier,
        /// Daemon-owned interactive surface where confirmation was rejected.
        surface: IpcPresenceConfirmationSurface,
    },
    /// Pending `XA-02` presence confirmation nonce expired before observation (`XA-02`, `XA-09`).
    PresenceConfirmationExpired {
        /// Presence-required IPC operation identifier.
        operation: IpcOperationIdentifier,
        /// Nonce expiry Unix timestamp in milliseconds.
        expires_at_unix_millis: u64,
        /// Deterministic observed Unix timestamp in milliseconds.
        observed_at_unix_millis: u64,
    },
    /// Presence nonce binding (operation, correlation, principal, or surface) disagreed with the request (`XA-02`, `XA-09`).
    PresenceBindingMismatch {
        /// Presence-required IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Boundary product conformance failure propagated intact from [`crate::declaration`].
    BoundaryDeclaration(IpcDeclarationError),
    /// Durable idempotency replay surfaced a previously settled data-only failure observation with zero stored error objects or single-use wrappers.
    ReplayedFailure {
        /// Data-only settled external-service failure observation.
        outcome: ObservedSettlementOutcome,
    },
}

/// Consuming narrowing sum partitioning [`IpcRefusalDetail`] into live refusals vs durable `ReplayedFailure` records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcRefusalDetailNarrowing {
    /// Non-replayed live family-level refusal detail.
    Live(IpcLiveRefusalDetail),
    /// Data-only settled failure observation from `ReplayedFailure`.
    ReplayedFailure(ObservedSettlementOutcome),
}
