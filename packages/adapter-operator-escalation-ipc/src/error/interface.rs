//! Public closed error-classification enums, cause enum, structured `RO-05` diagnostics projection, constructor parameters, and uniquely owned thread-safe [`IpcOperatorEscalationError`] for [`super`] (`XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{FencingToken, ObservedSettlementFactKind};
use clock_port::error::ClockError;
use idempotency_store_port::error::IdempotencyStoreError;
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, OperatorEscalationDeclarationError,
    OperatorEscalationIdentifier, OperatorEscalationReceiptFormDescriptor, OperatorRecoveryAction,
};
use operator_escalation_port::error::OperatorEscalationDisposition;

/// Closed execution phase classifying when a local IPC operator-escalation failure occurred relative to transmission and durable settlement (`XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, RO-05@v2, BRANCH-CLOSED-ENUM-NAME-SPELLING, BRANCH-CALL-PHASE-PRE-DISPATCH, BRANCH-CALL-PHASE-IN-FLIGHT-OR-SETTLEMENT, BRANCH-CALL-PHASE-POST-SETTLEMENT, BRANCH-CALL-PHASE-REPLAY-VERIFICATION
/// // Contract: IpcEscalationCallPhase classifies PreDispatch as pre-effect, InFlightDispatch and OutcomeSettlement as ambiguous in-flight, and PostSettlement and ReplayVerification as settled post-effect failures.
/// // Arrange: all five IpcEscalationCallPhase variants from IpcEscalationCallPhase::ALL.
/// // Act: inspect name(), is_pre_effect(), and default_disposition() across ALL.
/// // Assert: spellings match canonical snake-case names, only PreDispatch is pre-effect, and default_disposition matches each phase.
/// use adapter_operator_escalation_ipc::error::IpcEscalationCallPhase;
/// use operator_escalation_port::error::OperatorEscalationDisposition;
///
/// // Arrange
/// let all = IpcEscalationCallPhase::ALL;
///
/// // Act
/// let names = all.map(IpcEscalationCallPhase::name);
/// let pre_effect_flags = all.map(IpcEscalationCallPhase::is_pre_effect);
/// let dispositions = all.map(IpcEscalationCallPhase::default_disposition);
///
/// // Assert
/// assert_eq!(
///     names,
///     [
///         "pre_dispatch",
///         "in_flight_dispatch",
///         "outcome_settlement",
///         "post_settlement",
///         "replay_verification",
///     ]
/// );
/// assert_eq!(pre_effect_flags, [true, false, false, false, false]);
/// assert_eq!(
///     dispositions,
///     [
///         OperatorEscalationDisposition::PreEffectFailure,
///         OperatorEscalationDisposition::AmbiguousInFlightFailure,
///         OperatorEscalationDisposition::AmbiguousInFlightFailure,
///         OperatorEscalationDisposition::SettledPostEffectFailure,
///         OperatorEscalationDisposition::SettledPostEffectFailure,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcEscalationCallPhase {
    /// Failure occurred before any local IPC frame transmission entered in-flight custody (`"pre_dispatch"`).
    PreDispatch,
    /// Failure occurred during active local IPC frame transmission or reply read (`"in_flight_dispatch"`).
    InFlightDispatch,
    /// Failure occurred while durably settling an acknowledged incident outcome (`"outcome_settlement"`).
    OutcomeSettlement,
    /// Failure occurred after durable outcome settlement (such as settled counterparty rejection or post-settlement notification failure) (`"post_settlement"`).
    PostSettlement,
    /// Failure occurred while reading or verifying an already-settled durable receipt record (`"replay_verification"`).
    ReplayVerification,
}

/// Closed local IPC transport phase narrowing transport I/O errors to pre-transmit connection or active frame exchange (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, BRANCH-CLOSED-ENUM-NAME-SPELLING, BRANCH-TRANSPORT-PHASE-CONNECT-BEFORE-TRANSMIT, BRANCH-TRANSPORT-PHASE-ACTIVE-FRAME-EXCHANGE
/// // Contract: IpcTransportPhase projects ConnectBeforeTransmit onto PreDispatch and ActiveFrameExchange onto InFlightDispatch.
/// // Arrange: both IpcTransportPhase::ALL variants.
/// // Act: inspect name() and to_call_phase().
/// // Assert: spellings equal ["connect_before_transmit", "active_frame_exchange"] and phases equal [PreDispatch, InFlightDispatch].
/// use adapter_operator_escalation_ipc::error::{IpcEscalationCallPhase, IpcTransportPhase};
///
/// // Arrange
/// let all = IpcTransportPhase::ALL;
///
/// // Act
/// let names = all.map(IpcTransportPhase::name);
/// let phases = all.map(IpcTransportPhase::to_call_phase);
///
/// // Assert
/// assert_eq!(names, ["connect_before_transmit", "active_frame_exchange"]);
/// assert_eq!(
///     phases,
///     [
///         IpcEscalationCallPhase::PreDispatch,
///         IpcEscalationCallPhase::InFlightDispatch,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcTransportPhase {
    /// Local IPC endpoint connection failed prior to transmitting any alert frame (`"connect_before_transmit"`).
    ConnectBeforeTransmit,
    /// Local IPC transport failed during active frame write or receipt read (`"active_frame_exchange"`).
    ActiveFrameExchange,
}

/// Closed clock operation identifier narrowing [`clock_port::declaration::ClockOperationKind`] to the two read-only operations admitted by [`crate::declaration::IpcEscalationClockSelection`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, BRANCH-CLOSED-ENUM-NAME-SPELLING, BRANCH-CLOCK-OPERATION-WALL-CLOCK, BRANCH-CLOCK-OPERATION-MONOTONIC
/// // Contract: IpcEscalationClockOperation maps WallClock and Monotonic onto ClockOperationKind::WallClockSample and ClockOperationKind::MonotonicSample.
/// // Arrange: both IpcEscalationClockOperation::ALL variants.
/// // Act: inspect name() and to_clock_operation().
/// // Assert: spellings equal ["wall_clock_sample", "monotonic_sample"] and operations equal [WallClockSample, MonotonicSample].
/// use adapter_operator_escalation_ipc::error::IpcEscalationClockOperation;
/// use clock_port::declaration::ClockOperationKind;
///
/// // Arrange
/// let all = IpcEscalationClockOperation::ALL;
///
/// // Act
/// let names = all.map(IpcEscalationClockOperation::name);
/// let operations = all.map(IpcEscalationClockOperation::to_clock_operation);
///
/// // Assert
/// assert_eq!(names, ["wall_clock_sample", "monotonic_sample"]);
/// assert_eq!(
///     operations,
///     [
///         ClockOperationKind::WallClockSample,
///         ClockOperationKind::MonotonicSample,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcEscalationClockOperation {
    /// Wall-clock Unix timestamp read (`"wall_clock_sample"`).
    WallClock,
    /// Monotonic elapsed-time read for bounded local IPC call deadlines (`"monotonic_sample"`).
    Monotonic,
}

/// Closed secret-free local IPC transport I/O fault identifier confining OS `std::io::ErrorKind` values without leaking endpoints or raw OS messages (`XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, RO-05@v2, BRANCH-IO-KIND-ENDPOINT-MISSING, BRANCH-IO-KIND-CONNECTION-REFUSED, BRANCH-IO-KIND-PEER-DISCONNECTED, BRANCH-IO-KIND-PLATFORM-IO-FAULT
/// // Contract: IpcTransportFailureKind::from_io_error_kind confines std::io::ErrorKind values into closed secret-free failure identifiers.
/// // Arrange: NotFound, ConnectionRefused, BrokenPipe, and Other std::io::ErrorKind values.
/// // Act: classify each via IpcTransportFailureKind::from_io_error_kind.
/// // Assert: returns EndpointMissing, ConnectionRefused, PeerDisconnected, and PlatformIoFault respectively.
/// use std::io::ErrorKind;
///
/// use adapter_operator_escalation_ipc::error::IpcTransportFailureKind;
///
/// // Arrange
/// let kinds = [
///     ErrorKind::NotFound,
///     ErrorKind::ConnectionRefused,
///     ErrorKind::BrokenPipe,
///     ErrorKind::Other,
/// ];
///
/// // Act
/// let confined = kinds.map(IpcTransportFailureKind::from_io_error_kind);
///
/// // Assert
/// assert_eq!(
///     confined,
///     [
///         IpcTransportFailureKind::EndpointMissing,
///         IpcTransportFailureKind::ConnectionRefused,
///         IpcTransportFailureKind::PeerDisconnected,
///         IpcTransportFailureKind::PlatformIoFault,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcTransportFailureKind {
    /// Local Unix socket path or Windows named pipe endpoint was not found (`"endpoint_missing"`).
    EndpointMissing,
    /// Operating system denied access to the configured local IPC endpoint (`"access_denied"`).
    AccessDenied,
    /// Local IPC sink refused the incoming connection (`"connection_refused"`).
    ConnectionRefused,
    /// Local IPC peer reset, aborted, disconnected, or broke the pipe (`"peer_disconnected"`).
    PeerDisconnected,
    /// Length-prefixed local IPC frame ended at premature EOF (`"truncated_stream"`).
    TruncatedStream,
    /// Operating system local IPC I/O channel timed out (`"channel_timeout"`).
    ChannelTimeout,
    /// Non-blocking or signal-interrupted local IPC I/O condition (`"interrupted_io"`).
    InterruptedIo,
    /// Unclassified platform OS I/O failure confined to a closed identifier (`"platform_io_fault"`).
    PlatformIoFault,
}

/// Closed identifier classifying which field of a decoded sink acknowledgement receipt disagreed with the dispatched alert (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcReceiptMismatchKind {
    /// Decoded receipt form descriptor disagreed with the dispatched alert's expected receipt form (`"form_descriptor"`).
    FormDescriptor,
    /// Decoded receipt idempotency key disagreed with the dispatched alert key (`"idempotency_key"`).
    IdempotencyKey,
    /// Decoded receipt fencing token disagreed with the active lease fencing token (`"fencing_token"`).
    FencingToken,
    /// Decoded receipt alert fingerprint disagreed with the dispatched alert fingerprint (`"alert_fingerprint"`).
    AlertFingerprint,
}

/// Closed identifier classifying durable-store receipt-slot corruption at [`crate::declaration::ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX`] (`XA-04`, `RO-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcSettledOutcomeFaultKind {
    /// Settled `StageLeasesAndOutcomes` record omitted the declared receipt slot (`"missing_receipt_slot"`).
    MissingReceiptSlot,
    /// Settled receipt slot carried a custody mode other than `PublicMultiUse` (`"unexpected_custody_mode"`).
    UnexpectedCustodyMode,
    /// Settled receipt slot carried an empty canonical receipt payload (`"empty_receipt_payload"`).
    EmptyReceiptPayload,
}

/// Closed copyable discriminator identifying every [`IpcOperatorEscalationErrorCause`] variant for structured instrumentation (`XA-04`, `RO-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcOperatorEscalationErrorKind {
    /// Inner `idempotency-store-port` failure (`"idempotency_store"`).
    IdempotencyStore,
    /// Inner `clock-port` failure (`"clock"`).
    Clock,
    /// Upstream `operator-escalation-port` declaration or canonical receipt-codec failure (`"product_codec"`).
    ProductCodec,
    /// Confined secret-free local IPC transport I/O failure (`"transport"`).
    Transport,
    /// Admitted local IPC operational call deadline elapsed (`"call_deadline_elapsed"`).
    CallDeadlineElapsed,
    /// Local IPC escalation call was cancelled before completion (`"call_cancelled"`).
    CallCancelled,
    /// Outbound canonical alert frame exceeded admitted `max_alert_frame_bytes` (`"alert_frame_too_large"`).
    AlertFrameTooLarge,
    /// Inbound length-prefixed receipt frame exceeded admitted `max_receipt_frame_bytes` (`"receipt_frame_too_large"`).
    ReceiptFrameTooLarge,
    /// Decoded sink acknowledgement receipt disagreed with the dispatched alert (`"receipt_identity_mismatch"`).
    ReceiptIdentityMismatch,
    /// Settled `StageLeasesAndOutcomes` record violated the declared receipt-slot contract (`"settled_outcome_corrupt"`).
    SettledOutcomeCorrupt,
    /// Local IPC sink refused a `reconcile_incident` call carrying a superseded fencing token (`"superseded_reconcile_token"`).
    SupersededReconcileToken,
    /// Local IPC sink rejected an intake request on sink-side policy prior to effect (`"sink_policy_rejected"`).
    SinkPolicyRejected,
    /// Counterparty or sink rejection was durably settled as a data-only `ObservedSettlementOutcome` (`"observed_rejection_settled"`).
    ObservedRejectionSettled,
    /// Post-settlement operator-surface notification delivery failed after durable commit (`"notification_delivery_failed"`).
    NotificationDeliveryFailed,
}

/// Closed uniquely owned cause carried by [`IpcOperatorEscalationError`], boxing inner callee errors in `Box<...>` with zero `Arc` or `Rc` (`!Clone`, `Send + Sync + 'static`, `XA-04`, `RO-05`).
#[derive(Debug, PartialEq, Eq)]
pub enum IpcOperatorEscalationErrorCause {
    /// Preserved inner `idempotency-store-port` error unchanged.
    IdempotencyStore {
        /// Call phase during which the inner store error occurred.
        phase: IpcEscalationCallPhase,
        /// Uniquely owned inner [`IdempotencyStoreError`].
        source: Box<IdempotencyStoreError>,
    },
    /// Preserved inner `clock-port` error unchanged alongside its narrowed read-only clock operation.
    Clock {
        /// Call phase during which the inner clock error occurred.
        phase: IpcEscalationCallPhase,
        /// Narrowed read-only clock operation attempted when the error occurred.
        operation: IpcEscalationClockOperation,
        /// Uniquely owned inner [`ClockError`].
        source: Box<ClockError>,
    },
    /// Preserved upstream `operator-escalation-port` declaration or canonical receipt-codec error unchanged.
    ProductCodec {
        /// Call phase during which the declaration or receipt-codec error occurred.
        phase: IpcEscalationCallPhase,
        /// Uniquely owned upstream [`OperatorEscalationDeclarationError`].
        source: Box<OperatorEscalationDeclarationError>,
    },
    /// Confined secret-free local IPC transport I/O failure.
    Transport {
        /// Pre-transmit or active-frame-exchange transport phase.
        phase: IpcTransportPhase,
        /// Confined OS transport I/O failure classification.
        failure_kind: IpcTransportFailureKind,
    },
    /// Admitted local IPC operational `call_deadline_millis` elapsed before completion.
    CallDeadlineElapsed {
        /// Call phase during which the operational deadline elapsed.
        phase: IpcEscalationCallPhase,
        /// Admitted operational call deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Local IPC escalation future or cancellation boundary was cancelled before completion.
    CallCancelled {
        /// Call phase during which cancellation was observed.
        phase: IpcEscalationCallPhase,
    },
    /// Outbound canonical alert frame exceeded admitted `max_alert_frame_bytes` ahead of transmission.
    AlertFrameTooLarge {
        /// Encoded alert frame byte length.
        encoded_bytes: usize,
        /// Admitted outbound alert frame byte ceiling.
        max_frame_bytes: usize,
    },
    /// Length-prefixed inbound receipt frame exceeded admitted `max_receipt_frame_bytes` ahead of payload allocation or decode.
    ReceiptFrameTooLarge {
        /// Length-prefixed inbound frame byte count announced by the sink.
        announced_bytes: usize,
        /// Admitted inbound receipt frame byte ceiling.
        max_frame_bytes: usize,
    },
    /// Decoded sink acknowledgement receipt disagreed with the dispatched alert's expected form or identity.
    ReceiptIdentityMismatch {
        /// Closed receipt field classification that mismatched.
        mismatch_kind: IpcReceiptMismatchKind,
        /// Expected acknowledgement receipt form descriptor for the dispatched alert.
        expected_form: OperatorEscalationReceiptFormDescriptor,
    },
    /// Settled `StageLeasesAndOutcomes` durable record violated the declared `PublicCanonical` receipt-slot contract.
    SettledOutcomeCorrupt {
        /// Closed durable receipt-slot corruption classification.
        fault_kind: IpcSettledOutcomeFaultKind,
    },
    /// Local IPC sink refused a `reconcile_incident` request carrying a superseded [`FencingToken`] ahead of effect.
    SupersededReconcileToken {
        /// Superseded fencing token presented on the reconciliation call.
        presented_token: FencingToken,
        /// Active fencing token reported by the sink.
        active_token: FencingToken,
    },
    /// Local IPC sink rejected an escalation or reconciliation intake request on sink-side policy ahead of any effect or settled record.
    SinkPolicyRejected,
    /// Counterparty or sink rejection was durably settled as a data-only observed settlement outcome for subsequent `ReplayedFailure` replay.
    ObservedRejectionSettled {
        /// Closed objective external-service settlement observation classification.
        fact_kind: ObservedSettlementFactKind,
    },
    /// Post-settlement operator-surface notification delivery failed after the escalation incident was durably committed.
    NotificationDeliveryFailed,
}

/// Copyable structured `RO-05` diagnostics projection exposing member identity, failure classification, degraded dependency, compatibility status, recovery action, and optional capability/job state without raw strings or secrets (`XA-04`, `RO-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcOperatorEscalationDiagnostics {
    /// Fixed member identifier ([`OperatorEscalationIdentifier::Ipc`]).
    pub member_identifier: OperatorEscalationIdentifier,
    /// Closed adapter error kind classification.
    pub error_kind: IpcOperatorEscalationErrorKind,
    /// Execution phase during which the error occurred.
    pub call_phase: IpcEscalationCallPhase,
    /// Concrete-independent family failure disposition.
    pub disposition: OperatorEscalationDisposition,
    /// Degraded outside dependency surfaced to the operator (`RO-05`).
    pub degraded_dependency: DegradedDependencyKind,
    /// Active compatibility status at failure time (`RO-05`).
    pub compatibility_status: EscalationCompatibilityStatus,
    /// Safe non-bypass recovery action recommended to the operator (`XA-04`, `RO-05`).
    pub recovery_action: OperatorRecoveryAction,
    /// Optional inner irreversible capability being escalated or reconciled (`XA-04`).
    pub escalated_capability: Option<EscalatedCapabilityKind>,
    /// Optional durable job state classification active at failure time (`RO-05`).
    pub durable_job_state: Option<EscalatedDurableJobState>,
}

/// Constructor parameters consumed by infallible [`IpcOperatorEscalationError::new`] (`!Clone`, `Send + Sync + 'static`, `XA-04`, `RO-05`).
#[derive(Debug, PartialEq, Eq)]
pub struct IpcOperatorEscalationErrorParams {
    /// Closed uniquely owned adapter or preserved inner-port failure cause.
    pub cause: IpcOperatorEscalationErrorCause,
    /// Optional inner irreversible capability being escalated or reconciled (`XA-04`).
    pub escalated_capability: Option<EscalatedCapabilityKind>,
    /// Optional durable job state classification active at failure time (`RO-05`).
    pub durable_job_state: Option<EscalatedDurableJobState>,
}

/// Uniquely owned secret-free thread-safe adapter error for `adapter-operator-escalation-ipc` preserving inner callee errors and deterministic `XA-04` / `RO-05` diagnostics (`!Clone`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, RO-05@v2, BRANCH-ERROR-NEW, BRANCH-ERROR-INSPECT-AND-DIAGNOSTICS, BRANCH-ERROR-INNER-CLOCK, BRANCH-ERROR-INTO-TYPED-FAILURE, BRANCH-ERROR-INTO-FAMILY-ERROR, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// // Contract: IpcOperatorEscalationError::new preserves an inner ClockError unchanged, projects deterministic RO-05 diagnostics and secret-free Display text, and converts into OperatorEscalationError with intact member and nested source recovery.
/// // Arrange: PreDispatch monotonic ClockError wrapped in IpcOperatorEscalationErrorParams with EscalatedCapabilityKind::IdempotencyCustody and EscalatedDurableJobState::LapsedInFlightUnresolvable.
/// // Act: construct IpcOperatorEscalationError::new, inspect diagnostics, Display, and Error::source, then convert via into_family_error and downcast back.
/// // Assert: diagnostics bind OsServiceManager, SuiteAdmitted, and RunGuidedRepair, Display includes canonical identifiers, Error::source downcasts to ClockError, and OperatorEscalationError::downcast_member_source_ref recovers the unchanged IpcOperatorEscalationError and nested ClockError.
/// use std::error::Error;
///
/// use adapter_operator_escalation_ipc::declaration::ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX;
/// use adapter_operator_escalation_ipc::error::{
///     IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationError,
///     IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorKind,
///     IpcOperatorEscalationErrorParams,
/// };
/// use clock_port::declaration::ClockDeclarationError;
/// use clock_port::error::{
///     ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
/// };
/// use operator_escalation_port::declaration::{
///     DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
///     EscalationCompatibilityStatus, OperatorEscalationIdentifier, OperatorRecoveryAction,
/// };
/// use operator_escalation_port::error::OperatorEscalationDisposition;
///
/// // Arrange
/// let inner_clock_error = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::PreEffectFailure,
///     cause: ClockErrorCause::from_member_error(ClockDeclarationError::ZeroWallClockTimestamp),
/// });
/// let error = IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
///     cause: IpcOperatorEscalationErrorCause::Clock {
///         phase: IpcEscalationCallPhase::PreDispatch,
///         operation: IpcEscalationClockOperation::Monotonic,
///         source: Box::new(inner_clock_error),
///     },
///     escalated_capability: Some(EscalatedCapabilityKind::IdempotencyCustody),
///     durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
/// });
///
/// // Act
/// let diagnostics = error.diagnostics();
/// let rendered = error.to_string();
/// let source_is_clock = error
///     .source()
///     .and_then(|source| source.downcast_ref::<ClockError>())
///     .is_some();
/// let family_error = error.into_family_error();
/// let recovered = family_error.downcast_member_source_ref::<IpcOperatorEscalationError>();
///
/// // Assert
/// assert_eq!(
///     IpcOperatorEscalationError::expected_receipt_outcome_slot_index(),
///     ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
/// );
/// assert_eq!(diagnostics.member_identifier, OperatorEscalationIdentifier::Ipc);
/// assert_eq!(diagnostics.error_kind, IpcOperatorEscalationErrorKind::Clock);
/// assert_eq!(diagnostics.call_phase, IpcEscalationCallPhase::PreDispatch);
/// assert_eq!(diagnostics.disposition, OperatorEscalationDisposition::PreEffectFailure);
/// assert_eq!(diagnostics.degraded_dependency, DegradedDependencyKind::OsServiceManager);
/// assert_eq!(diagnostics.compatibility_status, EscalationCompatibilityStatus::SuiteAdmitted);
/// assert_eq!(diagnostics.recovery_action, OperatorRecoveryAction::RunGuidedRepair);
/// assert!(source_is_clock);
/// assert!(rendered.contains("operator_escalation"));
/// assert!(rendered.contains("operator_escalation_ipc"));
/// assert!(rendered.contains("monotonic_sample"));
/// assert!(recovered.and_then(IpcOperatorEscalationError::clock_error).is_some());
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct IpcOperatorEscalationError {
    pub(super) cause: IpcOperatorEscalationErrorCause,
    pub(super) escalated_capability: Option<EscalatedCapabilityKind>,
    pub(super) durable_job_state: Option<EscalatedDurableJobState>,
}
