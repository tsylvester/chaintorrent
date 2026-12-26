//! Uniquely owned secret-free thread-safe `IpcOperatorEscalationError` confining local IPC transport and framing failures while preserving inner `IdempotencyStoreError`, `ClockError`, and `OperatorEscalationDeclarationError` causes with closed `DegradedDependencyKind`, `EscalationCompatibilityStatus`, and safe `OperatorRecoveryAction` bindings.
//!
//! This adapter error folder sits above [`crate::declaration`] inside `adapter-operator-escalation-ipc` with zero OS runtime calls, zero concrete or vendor dependencies, and zero secret or single-use wrappers (`IpcEscalationIdempotencyStoreSelection::requires_single_use_custody` and `requires_secret_custody` in [`crate::declaration`] are both `false` because `operator-escalation-port` boundary products carry only public canonical diagnostics).
//! It cross-references [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`operator_escalation_port::declaration`], and [`operator_escalation_port::error`].
//! Every runtime failure originating in `adapter-operator-escalation-ipc` confines platform I/O faults into closed secret-free identifiers (never echoing raw sink endpoints, OS error strings, or frame payloads), preserves inner `IdempotencyStoreError`, `ClockError`, and `OperatorEscalationDeclarationError` values unchanged inside uniquely owned `Box<...>` handles for standard `std::error::Error::source` and typed reference downcasting, projects every failure deterministically onto `OperatorEscalationDisposition`, `DegradedDependencyKind`, `EscalationCompatibilityStatus`, and a non-bypass `OperatorRecoveryAction`, and converts cleanly into `OperatorEscalationTypedFailure::MemberSource` and `OperatorEscalationError`.
//!
//! Requirements:
//! - `XA-04@v4`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero production `Default` on any production type):
//! - Closed call-phase, transport-phase, clock-operation, transport-failure, receipt-mismatch, settled-outcome-fault, and error-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order, exposing total lowercase snake-case `pub const fn name(self) -> &'static str`, and omitting `std::fmt::Display` so instrumentation and diagnostic rendering route exclusively through `name()` while `Debug` remains diagnostics-only:
//!   - `IpcEscalationCallPhase` (`ALL: [Self; 5]`; `PreDispatch` `"pre_dispatch"`, `InFlightDispatch` `"in_flight_dispatch"`, `OutcomeSettlement` `"outcome_settlement"`, `PostSettlement` `"post_settlement"`, `ReplayVerification` `"replay_verification"`), exposing `pub const fn name(self) -> &'static str`, `pub const fn is_pre_effect(self) -> bool` (`true` solely on `PreDispatch`), and `pub const fn default_disposition(self) -> OperatorEscalationDisposition` (`PreDispatch` -> `PreEffectFailure`, `InFlightDispatch` | `OutcomeSettlement` -> `AmbiguousInFlightFailure`, `PostSettlement` | `ReplayVerification` -> `SettledPostEffectFailure`).
//!     Rationale: tracking the exact execution phase ensures deadlines, cancellations, transport faults, and inner-port errors occurring before IPC transmission stay `PreEffectFailure`, failures after transmission starts become `AmbiguousInFlightFailure` for key-only reconciliation, and failures observed after durable outcome settlement or while reading an already-settled durable record become `SettledPostEffectFailure`.
//!   - `IpcTransportPhase` (`ALL: [Self; 2]`; `ConnectBeforeTransmit` `"connect_before_transmit"`, `ActiveFrameExchange` `"active_frame_exchange"`), exposing `pub const fn name(self) -> &'static str` and `pub const fn to_call_phase(self) -> IpcEscalationCallPhase` (`ConnectBeforeTransmit` -> `PreDispatch`, `ActiveFrameExchange` -> `InFlightDispatch`).
//!     Rationale: narrowing local IPC transport failures to pre-transmit connection and active frame-exchange phases makes transport errors unrepresentable during durable outcome settlement or replay verification.
//!   - `IpcEscalationClockOperation` (`ALL: [Self; 2]`; `WallClock` `"wall_clock_sample"`, `Monotonic` `"monotonic_sample"`), exposing `pub const fn name(self) -> &'static str` and `pub const fn to_clock_operation(self) -> ClockOperationKind` mapping to `ClockOperationKind::WallClockSample` and `ClockOperationKind::MonotonicSample` in [`clock_port::declaration`].
//!     Rationale: narrows `ClockOperationKind` to the exact two read-only operations granted by `IpcEscalationClockSelection` in [`crate::declaration`] (`ClockAuthorityScope::WallAndMonotonicReadOnly`), making out-of-scope `FreshnessWindowCheck` and `RetryBackoffWait` clock errors unrepresentable.
//!   - `IpcTransportFailureKind` (`ALL: [Self; 8]`; `EndpointMissing` `"endpoint_missing"`, `AccessDenied` `"access_denied"`, `ConnectionRefused` `"connection_refused"`, `PeerDisconnected` `"peer_disconnected"`, `TruncatedStream` `"truncated_stream"`, `ChannelTimeout` `"channel_timeout"`, `InterruptedIo` `"interrupted_io"`, `PlatformIoFault` `"platform_io_fault"`), exposing `pub const fn name(self) -> &'static str` and total confinement `pub fn from_io_error_kind(kind: std::io::ErrorKind) -> Self` (using `std::io::ErrorKind` equality checks in an `if`/`else if` chain with zero `match` wildcards).
//!     Rationale: confines non-comparable OS `std::io::Error` handles into closed secret-free facts so `IpcOperatorEscalationError` implements full `PartialEq` and `Eq` and never leaks host socket paths or raw OS error text.
//!   - `IpcReceiptMismatchKind` (`ALL: [Self; 4]`; `FormDescriptor` `"form_descriptor"`, `IdempotencyKey` `"idempotency_key"`, `FencingToken` `"fencing_token"`, `AlertFingerprint` `"alert_fingerprint"`), exposing `pub const fn name(self) -> &'static str`.
//!   - `IpcSettledOutcomeFaultKind` (`ALL: [Self; 3]`; `MissingReceiptSlot` `"missing_receipt_slot"`, `UnexpectedCustodyMode` `"unexpected_custody_mode"`, `EmptyReceiptPayload` `"empty_receipt_payload"`), exposing `pub const fn name(self) -> &'static str` for corrupt settled `StageLeasesAndOutcomes` records at `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` (`0_u16`) from [`crate::declaration`].
//!   - `IpcOperatorEscalationErrorKind` (`ALL: [Self; 14]`; `IdempotencyStore` `"idempotency_store"`, `Clock` `"clock"`, `ProductCodec` `"product_codec"`, `Transport` `"transport"`, `CallDeadlineElapsed` `"call_deadline_elapsed"`, `CallCancelled` `"call_cancelled"`, `AlertFrameTooLarge` `"alert_frame_too_large"`, `ReceiptFrameTooLarge` `"receipt_frame_too_large"`, `ReceiptIdentityMismatch` `"receipt_identity_mismatch"`, `SettledOutcomeCorrupt` `"settled_outcome_corrupt"`, `SupersededReconcileToken` `"superseded_reconcile_token"`, `SinkPolicyRejected` `"sink_policy_rejected"`, `ObservedRejectionSettled` `"observed_rejection_settled"`, `NotificationDeliveryFailed` `"notification_delivery_failed"`), exposing `pub const fn name(self) -> &'static str`.
//! - Closed error cause enum, copyable structured diagnostics projection, constructor params, and uniquely owned member error `IpcOperatorEscalationError`:
//!   - `IpcOperatorEscalationErrorCause` (`!Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, uniquely owned with zero `Arc` or `Rc`; callee errors boxed in `Box<...>` so every enum variant stays within `16` bytes with zero `clippy::large_enum_variant` inflation and zero shared variant prefix or suffix):
//!     - `IdempotencyStore { phase: IpcEscalationCallPhase, source: Box<IdempotencyStoreError> }` — preserves the inner `idempotency-store-port` error from [`idempotency_store_port::error`] unchanged;
//!     - `Clock { phase: IpcEscalationCallPhase, operation: IpcEscalationClockOperation, source: Box<ClockError> }` — preserves the inner `clock-port` error from [`clock_port::error`] unchanged alongside its narrowed `IpcEscalationClockOperation`;
//!     - `ProductCodec { phase: IpcEscalationCallPhase, source: Box<OperatorEscalationDeclarationError> }` — preserves the upstream `operator-escalation-port` declaration or canonical receipt-codec error from [`operator_escalation_port::declaration`] unchanged;
//!     - `Transport { phase: IpcTransportPhase, failure_kind: IpcTransportFailureKind }` — confined secret-free local IPC transport I/O failure;
//!     - `CallDeadlineElapsed { phase: IpcEscalationCallPhase, deadline_millis: u64 }` — admitted local IPC operational `call_deadline_millis` elapsed before completion;
//!     - `CallCancelled { phase: IpcEscalationCallPhase }` — local IPC escalation future or cancellation boundary cancelled before completion;
//!     - `AlertFrameTooLarge { encoded_bytes: usize, max_frame_bytes: usize }` — outbound canonical alert frame exceeds admitted `max_alert_frame_bytes` ahead of transmission;
//!     - `ReceiptFrameTooLarge { announced_bytes: usize, max_frame_bytes: usize }` — length-prefixed inbound receipt frame exceeds admitted `max_receipt_frame_bytes` ahead of payload allocation or decode;
//!     - `ReceiptIdentityMismatch { mismatch_kind: IpcReceiptMismatchKind, expected_form: OperatorEscalationReceiptFormDescriptor }` — decoded sink acknowledgement receipt disagrees with the dispatched alert's expected receipt form, idempotency key, fencing token, or alert fingerprint;
//!     - `SettledOutcomeCorrupt { fault_kind: IpcSettledOutcomeFaultKind }` — settled `StageLeasesAndOutcomes` durable record violates the declared `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` (`0_u16`) `PublicCanonical` receipt-slot contract in [`crate::declaration`];
//!     - `SupersededReconcileToken { presented_token: FencingToken, active_token: FencingToken }` — local IPC sink refused a `reconcile_incident` request carrying a superseded `FencingToken` from [`boundary_wrappers::idempotency_primitives`] ahead of effect;
//!     - `SinkPolicyRejected` — local IPC sink rejected an escalation or reconciliation intake request on sink-side policy ahead of any effect or settled record;
//!     - `ObservedRejectionSettled { fact_kind: ObservedSettlementFactKind }` — counterparty or sink rejection was durably settled as a data-only `ObservedSettlementOutcome` carrying `ObservedSettlementFactKind` from [`boundary_wrappers::idempotency_primitives`] for subsequent `ReplayedFailure` replay;
//!     - `NotificationDeliveryFailed` — post-settlement operator-surface notification delivery failed after the escalation incident was durably committed.
//!     - Exposes `pub const fn kind(&self) -> IpcOperatorEscalationErrorKind`, `pub const fn call_phase(&self) -> IpcEscalationCallPhase`, `pub fn disposition(&self) -> OperatorEscalationDisposition`, `pub fn degraded_dependency(&self) -> DegradedDependencyKind`, `pub fn compatibility_status(&self) -> EscalationCompatibilityStatus`, and `pub fn recovery_action(&self) -> OperatorRecoveryAction`.
//!   - Copyable structured `RO-05` diagnostics projection `IpcOperatorEscalationDiagnostics` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`; public closed-identifier fields `{ pub member_identifier: OperatorEscalationIdentifier, pub error_kind: IpcOperatorEscalationErrorKind, pub call_phase: IpcEscalationCallPhase, pub disposition: OperatorEscalationDisposition, pub degraded_dependency: DegradedDependencyKind, pub compatibility_status: EscalationCompatibilityStatus, pub recovery_action: OperatorRecoveryAction, pub escalated_capability: Option<EscalatedCapabilityKind>, pub durable_job_state: Option<EscalatedDurableJobState> }`), exposing all four `RO-05` dimensions (degraded dependency, compatibility status, optional durable job state, and safe non-bypass recovery action) alongside `XA-04` capability identity without raw strings or secret bytes.
//!   - Constructor parameter struct `IpcOperatorEscalationErrorParams` (`!Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero production `Default`; `{ pub cause: IpcOperatorEscalationErrorCause, pub escalated_capability: Option<EscalatedCapabilityKind>, pub durable_job_state: Option<EscalatedDurableJobState> }`).
//!   - Member error `IpcOperatorEscalationError` (`!Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, private fields, zero `Arc` or `Rc`, zero raw secret bytes, zero raw sink endpoint strings):
//!     - Constructed exclusively via sole total infallible constructor `IpcOperatorEscalationError::new(params: IpcOperatorEscalationErrorParams) -> IpcOperatorEscalationError`.
//!       Rationale: every variant of `IpcOperatorEscalationErrorCause` is closed and valid by construction, and its `OperatorEscalationDisposition`, `DegradedDependencyKind`, `EscalationCompatibilityStatus`, and safe `OperatorRecoveryAction` are derived deterministically from the cause so adapter failure paths construct `IpcOperatorEscalationError` without prohibited `unwrap`/`expect`/`panic!` or unreachable `Result` arms.
//!     - Exposes non-consuming inspectors `pub const fn member_identifier(&self) -> OperatorEscalationIdentifier` (`OperatorEscalationIdentifier::Ipc`), `pub const fn kind(&self) -> IpcOperatorEscalationErrorKind`, `pub const fn call_phase(&self) -> IpcEscalationCallPhase`, `pub const fn cause(&self) -> &IpcOperatorEscalationErrorCause`, `pub fn disposition(&self) -> OperatorEscalationDisposition`, `pub fn degraded_dependency(&self) -> DegradedDependencyKind`, `pub fn compatibility_status(&self) -> EscalationCompatibilityStatus`, `pub fn recovery_action(&self) -> OperatorRecoveryAction`, `pub const fn escalated_capability(&self) -> Option<EscalatedCapabilityKind>`, `pub const fn durable_job_state(&self) -> Option<EscalatedDurableJobState>`, `pub fn diagnostics(&self) -> IpcOperatorEscalationDiagnostics`, and `pub const fn expected_receipt_outcome_slot_index() -> u16` (`ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` from [`crate::declaration`]).
//!     - Exposes unchanged inner-error reference accessors `pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `pub fn clock_error(&self) -> Option<&ClockError>`, and `pub fn declaration_error(&self) -> Option<&OperatorEscalationDeclarationError>`, paired with `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>` exposing the boxed inner error via trait upcasting with zero `as` conversions.
//!     - Exposes consuming family-error conversions `pub fn into_typed_failure(self) -> OperatorEscalationTypedFailure` (boxing `self` unchanged as `OperatorEscalationTypedFailure::MemberSource` with `member_identifier: Some(OperatorEscalationIdentifier::Ipc)` and `self.disposition()`) and `pub fn into_family_error(self) -> OperatorEscalationError` (delegating to `OperatorEscalationError::new` with `self.degraded_dependency()`, `self.recovery_action()`, `self.escalated_capability()`, `idempotency_key: None`, and `self.into_typed_failure()`).
//! - `#[cfg(any(test, feature = "test-support"))]` `Option`-override builders (`*Overrides` deriving `Default` and `Debug` + `build_*` for every owned struct, defaulting `cause` to `IpcOperatorEscalationErrorCause::Transport { phase: IpcTransportPhase::ConnectBeforeTransmit, failure_kind: IpcTransportFailureKind::ConnectionRefused }`, `escalated_capability` to `Some(EscalatedCapabilityKind::IdempotencyCustody)`, and `durable_job_state` to `Some(EscalatedDurableJobState::LapsedInFlightUnresolvable)`, and wrapping optional fields in `Option<Option<T>>` so callers can override to `None`):
//!   - `IpcOperatorEscalationDiagnosticsOverrides` and `build_ipc_operator_escalation_diagnostics`;
//!   - `IpcOperatorEscalationErrorParamsOverrides` and `build_ipc_operator_escalation_error_params`;
//!   - `IpcOperatorEscalationErrorOverrides` and `build_ipc_operator_escalation_error`.
//!
//! Branches (`name` across all 7 closed error enums):
//! - `BRANCH-CLOSED-ENUM-NAME-SPELLING`: Condition: `self` is any variant of `IpcEscalationCallPhase`, `IpcTransportPhase`, `IpcEscalationClockOperation`, `IpcTransportFailureKind`, `IpcReceiptMismatchKind`, `IpcSettledOutcomeFaultKind`, or `IpcOperatorEscalationErrorKind`. Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct lowercase snake-case `&'static str` boundary spelling. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`IpcEscalationCallPhase::is_pre_effect` and `IpcEscalationCallPhase::default_disposition`):
//! - `BRANCH-CALL-PHASE-PRE-DISPATCH`: Condition: `self` is `IpcEscalationCallPhase::PreDispatch`. Decision: exhaustive `match` classifies pre-dispatch failures as occurring before any local IPC frame transmission enters in-flight custody. Dependency: none. Outcome: `is_pre_effect` returns `true` and `default_disposition` returns `OperatorEscalationDisposition::PreEffectFailure`.
//! - `BRANCH-CALL-PHASE-IN-FLIGHT-OR-SETTLEMENT`: Condition: `self` is `IpcEscalationCallPhase::InFlightDispatch` or `IpcEscalationCallPhase::OutcomeSettlement`. Decision: exhaustive `match` classifies failures during active IPC dispatch or post-ack durable settlement as unsettled in-flight failures requiring key-only reconciliation. Dependency: none. Outcome: `is_pre_effect` returns `false` and `default_disposition` returns `OperatorEscalationDisposition::AmbiguousInFlightFailure`.
//! - `BRANCH-CALL-PHASE-POST-SETTLEMENT`: Condition: `self` is `IpcEscalationCallPhase::PostSettlement`. Decision: exhaustive `match` classifies failures observed after durable outcome settlement (including settled counterparty rejections and post-settlement notification delivery failures) as settled post-effect failures. Dependency: none. Outcome: `is_pre_effect` returns `false` and `default_disposition` returns `OperatorEscalationDisposition::SettledPostEffectFailure`.
//! - `BRANCH-CALL-PHASE-REPLAY-VERIFICATION`: Condition: `self` is `IpcEscalationCallPhase::ReplayVerification`. Decision: exhaustive `match` classifies failures observed while verifying an already-settled durable receipt record as settled post-effect failures. Dependency: none. Outcome: `is_pre_effect` returns `false` and `default_disposition` returns `OperatorEscalationDisposition::SettledPostEffectFailure`.
//!
//! Branches (`IpcTransportPhase::to_call_phase`):
//! - `BRANCH-TRANSPORT-PHASE-CONNECT-BEFORE-TRANSMIT`: Condition: `self` is `IpcTransportPhase::ConnectBeforeTransmit`. Decision: exhaustive `match` projects pre-transmit local IPC connection faults onto pre-dispatch call phase. Dependency: none. Outcome: returns `IpcEscalationCallPhase::PreDispatch`.
//! - `BRANCH-TRANSPORT-PHASE-ACTIVE-FRAME-EXCHANGE`: Condition: `self` is `IpcTransportPhase::ActiveFrameExchange`. Decision: exhaustive `match` projects active write/read local IPC faults onto in-flight dispatch call phase. Dependency: none. Outcome: returns `IpcEscalationCallPhase::InFlightDispatch`.
//!
//! Branches (`IpcEscalationClockOperation::to_clock_operation`):
//! - `BRANCH-CLOCK-OPERATION-WALL-CLOCK`: Condition: `self` is `IpcEscalationClockOperation::WallClock`. Decision: exhaustive `match` projects onto `clock-port`'s wall-clock operation identifier admitted by [`crate::declaration`]. Dependency: none. Outcome: returns `ClockOperationKind::WallClockSample`.
//! - `BRANCH-CLOCK-OPERATION-MONOTONIC`: Condition: `self` is `IpcEscalationClockOperation::Monotonic`. Decision: exhaustive `match` projects onto `clock-port`'s monotonic operation identifier admitted by [`crate::declaration`]. Dependency: none. Outcome: returns `ClockOperationKind::MonotonicSample`.
//!
//! Branches (`IpcTransportFailureKind::from_io_error_kind`):
//! - `BRANCH-IO-KIND-ENDPOINT-MISSING`: Condition: `kind == std::io::ErrorKind::NotFound`. Decision: confines missing local Unix socket or Windows named-pipe OS I/O error kind without retaining raw `std::io::Error` or endpoint text. Dependency: none. Outcome: returns `IpcTransportFailureKind::EndpointMissing`.
//! - `BRANCH-IO-KIND-ACCESS-DENIED`: Condition: `kind == std::io::ErrorKind::PermissionDenied`. Decision: confines OS permission-denied I/O error kind without leaking host principals or filesystem paths. Dependency: none. Outcome: returns `IpcTransportFailureKind::AccessDenied`.
//! - `BRANCH-IO-KIND-CONNECTION-REFUSED`: Condition: `kind == std::io::ErrorKind::ConnectionRefused`. Decision: confines local listener-refused OS I/O error kind. Dependency: none. Outcome: returns `IpcTransportFailureKind::ConnectionRefused`.
//! - `BRANCH-IO-KIND-PEER-DISCONNECTED`: Condition: `kind` equals `std::io::ErrorKind::ConnectionReset`, `BrokenPipe`, `ConnectionAborted`, or `NotConnected`. Decision: confines local IPC peer disconnect or broken-pipe OS I/O error kinds. Dependency: none. Outcome: returns `IpcTransportFailureKind::PeerDisconnected`.
//! - `BRANCH-IO-KIND-TRUNCATED-STREAM`: Condition: `kind == std::io::ErrorKind::UnexpectedEof`. Decision: confines premature EOF on a length-prefixed local IPC frame. Dependency: none. Outcome: returns `IpcTransportFailureKind::TruncatedStream`.
//! - `BRANCH-IO-KIND-CHANNEL-TIMEOUT`: Condition: `kind == std::io::ErrorKind::TimedOut`. Decision: confines OS local IPC channel timeout error kind. Dependency: none. Outcome: returns `IpcTransportFailureKind::ChannelTimeout`.
//! - `BRANCH-IO-KIND-INTERRUPTED-IO`: Condition: `kind` equals `std::io::ErrorKind::Interrupted` or `WouldBlock`. Decision: confines interrupted or non-blocking OS I/O error kinds. Dependency: none. Outcome: returns `IpcTransportFailureKind::InterruptedIo`.
//! - `BRANCH-IO-KIND-PLATFORM-IO-FAULT`: Condition: `kind` matches none of the explicit `std::io::ErrorKind` equality comparisons above (evaluated via `if`/`else if` equality checks with zero wildcard `match` arms). Decision: confines remaining `#[non_exhaustive]` platform OS I/O failures into a closed secret-free transport fault identifier. Dependency: none. Outcome: returns `IpcTransportFailureKind::PlatformIoFault`.
//!
//! Branches (`IpcOperatorEscalationErrorCause::kind` and `IpcOperatorEscalationErrorCause::call_phase`):
//! - `BRANCH-CAUSE-KIND-AND-PHASE`: Condition: `self` is any of the 14 closed `IpcOperatorEscalationErrorCause` variants (`IdempotencyStore`, `Clock`, `ProductCodec`, `Transport`, `CallDeadlineElapsed`, `CallCancelled`, `AlertFrameTooLarge`, `ReceiptFrameTooLarge`, `ReceiptIdentityMismatch`, `SettledOutcomeCorrupt`, `SupersededReconcileToken`, `SinkPolicyRejected`, `ObservedRejectionSettled`, or `NotificationDeliveryFailed`).
//!   Decision: exhaustive `match` with zero wildcard arms projects each variant onto its matching `IpcOperatorEscalationErrorKind` and resolves its `IpcEscalationCallPhase` (`phase` directly on `IdempotencyStore`, `Clock`, `ProductCodec`, `CallDeadlineElapsed`, and `CallCancelled`; `phase.to_call_phase()` on `Transport`; fixed `PreDispatch` on `AlertFrameTooLarge`, `SupersededReconcileToken`, and `SinkPolicyRejected`; fixed `InFlightDispatch` on `ReceiptFrameTooLarge` and `ReceiptIdentityMismatch`; fixed `PostSettlement` on `ObservedRejectionSettled` and `NotificationDeliveryFailed`; fixed `ReplayVerification` on `SettledOutcomeCorrupt`).
//!   Dependency: `IpcTransportPhase::to_call_phase`. Outcome: returns the variant's `IpcOperatorEscalationErrorKind` from `kind` and its `IpcEscalationCallPhase` from `call_phase`.
//!
//! Branches (`IpcOperatorEscalationErrorCause::disposition`):
//! - `BRANCH-CAUSE-DISPOSITION-IDEMPOTENCY-STORE`: Condition: `self` is `IpcOperatorEscalationErrorCause::IdempotencyStore { phase, source }`. Decision: exhaustive `match` over `(phase, source.disposition())` with zero wildcard arms preserves `source.disposition()` verbatim on `PreDispatch` (`ValueRefusal` -> `ValueRefusal`, `PreEffectFailure` -> `PreEffectFailure`, `SettledPostEffectFailure` -> `SettledPostEffectFailure`, `AmbiguousInFlightFailure` -> `AmbiguousInFlightFailure`), elevates every inner disposition to `AmbiguousInFlightFailure` on `InFlightDispatch` and `OutcomeSettlement`, and on `PostSettlement` and `ReplayVerification` maps `ValueRefusal` -> `ValueRefusal`, `PreEffectFailure` | `SettledPostEffectFailure` -> `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` -> `AmbiguousInFlightFailure`. Dependency: `IdempotencyStoreError::disposition`. Outcome: returns `OperatorEscalationDisposition`.
//! - `BRANCH-CAUSE-DISPOSITION-CLOCK`: Condition: `self` is `IpcOperatorEscalationErrorCause::Clock { phase, source, .. }`. Decision: exhaustive `match` over `(phase, source.disposition())` with zero wildcard arms preserves `source.disposition()` verbatim on `PreDispatch`, elevates every inner disposition to `AmbiguousInFlightFailure` on `InFlightDispatch` and `OutcomeSettlement`, and on `PostSettlement` and `ReplayVerification` maps `ValueRefusal` -> `ValueRefusal`, `PreEffectFailure` | `SettledPostEffectFailure` -> `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` -> `AmbiguousInFlightFailure`. Dependency: `ClockError::disposition`. Outcome: returns `OperatorEscalationDisposition`.
//! - `BRANCH-CAUSE-DISPOSITION-PRODUCT-CODEC`: Condition: `self` is `IpcOperatorEscalationErrorCause::ProductCodec { phase, .. }`. Decision: exhaustive `match` over `phase` maps `PreDispatch` to `ValueRefusal` (inbound alert decode refusal before dispatch), `InFlightDispatch` and `OutcomeSettlement` to `AmbiguousInFlightFailure` (sink reply decode or post-ack receipt framing failure), and `PostSettlement` and `ReplayVerification` to `SettledPostEffectFailure` (post-settlement notification framing or persisted settled receipt decode failure). Dependency: none. Outcome: returns `OperatorEscalationDisposition`.
//! - `BRANCH-CAUSE-DISPOSITION-ADAPTER-LOCAL`: Condition: `self` is `Transport`, `CallDeadlineElapsed`, `CallCancelled`, `AlertFrameTooLarge`, `ReceiptFrameTooLarge`, `ReceiptIdentityMismatch`, `SettledOutcomeCorrupt`, `SupersededReconcileToken`, `SinkPolicyRejected`, `ObservedRejectionSettled`, or `NotificationDeliveryFailed`.
//!   Decision: exhaustive `match` maps `AlertFrameTooLarge` and `SinkPolicyRejected` to `ValueRefusal`, `SupersededReconcileToken` to `PreEffectFailure`, `ReceiptFrameTooLarge` and `ReceiptIdentityMismatch` to `AmbiguousInFlightFailure`, `SettledOutcomeCorrupt`, `ObservedRejectionSettled`, and `NotificationDeliveryFailed` to `SettledPostEffectFailure`, and delegates `Transport` (via `phase.to_call_phase().default_disposition()`), `CallDeadlineElapsed`, and `CallCancelled` to `IpcEscalationCallPhase::default_disposition`.
//!   Dependency: `IpcTransportPhase::to_call_phase` and `IpcEscalationCallPhase::default_disposition`. Outcome: returns `OperatorEscalationDisposition`.
//!
//! Branches (`IpcOperatorEscalationErrorCause::degraded_dependency`, `compatibility_status`, and `recovery_action`):
//! - `BRANCH-CAUSE-DIAGNOSTICS-IDEMPOTENCY-STORE`: Condition: `self` is `IpcOperatorEscalationErrorCause::IdempotencyStore { source, .. }`. Decision: binds `DegradedDependencyKind::DurableStore` and `EscalationCompatibilityStatus::SuiteAdmitted`, and exhaustively matches `source.cause_kind()` to bind `OperatorRecoveryAction::InspectStoreRootPermissions` on `IdempotencyStoreCauseKind::MemberSource` and `OperatorRecoveryAction::RunGuidedRepair` on `IdempotencyStoreCauseKind::RefusalDetail` (`XA-04`, `RO-05`). Dependency: `IdempotencyStoreError::cause_kind`. Outcome: returns `DegradedDependencyKind::DurableStore`, `EscalationCompatibilityStatus::SuiteAdmitted`, and the matched safe `OperatorRecoveryAction`.
//! - `BRANCH-CAUSE-DIAGNOSTICS-CLOCK`: Condition: `self` is `IpcOperatorEscalationErrorCause::Clock { .. }`. Decision: binds `DegradedDependencyKind::OsServiceManager` (rationale: OS wall-clock and monotonic reads depend on the host OS service runtime rather than the local IPC channel or durable store), `EscalationCompatibilityStatus::SuiteAdmitted`, and `OperatorRecoveryAction::RunGuidedRepair` (`XA-04`, `RO-05`). Dependency: none. Outcome: returns `DegradedDependencyKind::OsServiceManager`, `EscalationCompatibilityStatus::SuiteAdmitted`, and `OperatorRecoveryAction::RunGuidedRepair`.
//! - `BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-UNSUPPORTED-VERSION`: Condition: `self` is `IpcOperatorEscalationErrorCause::ProductCodec { phase, source }` where `source.as_ref()` matches `OperatorEscalationDeclarationError::UnsupportedEncodingVersion { .. }` (evaluated via `if let` with zero wildcard `match` arms). Decision: exhaustive `match` on `phase` binds `DegradedDependencyKind::DurableStore` on `ReplayVerification` and `DegradedDependencyKind::LocalIpcChannel` on `PreDispatch | InFlightDispatch | OutcomeSettlement | PostSettlement`, paired with `EscalationCompatibilityStatus::SchemaVersionUnsupported` and `OperatorRecoveryAction::UpgradeCompatibleRelease` (`XA-04`, `RO-05`). Dependency: none. Outcome: returns the phase-scoped `DegradedDependencyKind`, `EscalationCompatibilityStatus::SchemaVersionUnsupported`, and `OperatorRecoveryAction::UpgradeCompatibleRelease`.
//! - `BRANCH-CAUSE-DIAGNOSTICS-PRODUCT-CODEC-OTHER`: Condition: `self` is `IpcOperatorEscalationErrorCause::ProductCodec { phase, source }` where `source.as_ref()` is not `OperatorEscalationDeclarationError::UnsupportedEncodingVersion { .. }`. Decision: exhaustive `match` on `phase` binds `DegradedDependencyKind::DurableStore` with `OperatorRecoveryAction::InspectStoreRootPermissions` on `ReplayVerification`, and `DegradedDependencyKind::LocalIpcChannel` with `OperatorRecoveryAction::RunGuidedRepair` on `PreDispatch | InFlightDispatch | OutcomeSettlement | PostSettlement`, paired with `EscalationCompatibilityStatus::SuiteAdmitted` (`XA-04`, `RO-05`). Dependency: none. Outcome: returns the phase-scoped `DegradedDependencyKind`, `EscalationCompatibilityStatus::SuiteAdmitted`, and safe `OperatorRecoveryAction`.
//! - `BRANCH-CAUSE-DIAGNOSTICS-LOCAL-IPC-CHANNEL`: Condition: `self` is `Transport`, `CallDeadlineElapsed`, `CallCancelled`, `AlertFrameTooLarge`, `ReceiptFrameTooLarge`, `ReceiptIdentityMismatch`, `SupersededReconcileToken`, `SinkPolicyRejected`, `ObservedRejectionSettled`, or `NotificationDeliveryFailed`. Decision: binds `DegradedDependencyKind::LocalIpcChannel`, `EscalationCompatibilityStatus::SuiteAdmitted`, and `OperatorRecoveryAction::RunGuidedRepair` (`XA-04`, `RO-05`). Dependency: none. Outcome: returns `DegradedDependencyKind::LocalIpcChannel`, `EscalationCompatibilityStatus::SuiteAdmitted`, and `OperatorRecoveryAction::RunGuidedRepair`.
//! - `BRANCH-CAUSE-DIAGNOSTICS-SETTLED-OUTCOME-CORRUPT`: Condition: `self` is `IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt { .. }`. Decision: binds `DegradedDependencyKind::DurableStore`, `EscalationCompatibilityStatus::SuiteAdmitted`, and `OperatorRecoveryAction::InspectStoreRootPermissions` (`XA-04`, `RO-05`). Dependency: none. Outcome: returns `DegradedDependencyKind::DurableStore`, `EscalationCompatibilityStatus::SuiteAdmitted`, and `OperatorRecoveryAction::InspectStoreRootPermissions`.
//!
//! Branches (`IpcOperatorEscalationError::new`, inspection accessors, `diagnostics`, and `expected_receipt_outcome_slot_index`):
//! - `BRANCH-ERROR-NEW`: Condition: caller supplies `params: IpcOperatorEscalationErrorParams` carrying uniquely owned `cause`, optional `escalated_capability`, and optional `durable_job_state`. Decision: moves all three fields directly into private fields of `IpcOperatorEscalationError` with zero runtime validation checks, zero `Arc`/`Rc`, and zero `unwrap`, `expect`, or `panic!`. Dependency: none. Outcome: returns `IpcOperatorEscalationError` (`Send + Sync + 'static`).
//! - `BRANCH-ERROR-INSPECT-AND-DIAGNOSTICS`: Condition: `IpcOperatorEscalationError` borrowed by shared reference (or `expected_receipt_outcome_slot_index()` invoked). Decision: returns `OperatorEscalationIdentifier::Ipc` from `member_identifier`, `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` (`0_u16`) from `expected_receipt_outcome_slot_index`, private `cause`, `escalated_capability`, and `durable_job_state`, delegates `kind`, `call_phase`, `disposition`, `degraded_dependency`, `compatibility_status`, and `recovery_action` to `IpcOperatorEscalationErrorCause`, and assembles copyable `IpcOperatorEscalationDiagnostics` without mutation (`RO-05`). Dependency: `IpcOperatorEscalationErrorCause` projection methods and `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` from [`crate::declaration`]. Outcome: returns each owned identifier, borrowed cause, or `IpcOperatorEscalationDiagnostics` value.
//!
//! Branches (`IpcOperatorEscalationError::idempotency_store_error`, `clock_error`, `declaration_error`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INNER-IDEMPOTENCY-STORE`: Condition: `self.cause` is `IpcOperatorEscalationErrorCause::IdempotencyStore { source, .. }`. Decision: borrows the uniquely owned boxed `IdempotencyStoreError` unchanged by reference and exposes it through `std::error::Error::source` via trait upcasting with zero `as` conversions. Dependency: `Box::as_ref`. Outcome: `idempotency_store_error` returns `Some(&IdempotencyStoreError)`, `clock_error` and `declaration_error` return `None`, and `std::error::Error::source` returns `Some(&**source)`.
//! - `BRANCH-ERROR-INNER-CLOCK`: Condition: `self.cause` is `IpcOperatorEscalationErrorCause::Clock { source, .. }`. Decision: borrows the uniquely owned boxed `ClockError` unchanged by reference and exposes it through `std::error::Error::source` via trait upcasting with zero `as` conversions. Dependency: `Box::as_ref`. Outcome: `clock_error` returns `Some(&ClockError)`, `idempotency_store_error` and `declaration_error` return `None`, and `std::error::Error::source` returns `Some(&**source)`.
//! - `BRANCH-ERROR-INNER-DECLARATION-CODEC`: Condition: `self.cause` is `IpcOperatorEscalationErrorCause::ProductCodec { source, .. }`. Decision: borrows the uniquely owned boxed `OperatorEscalationDeclarationError` unchanged by reference and exposes it through `std::error::Error::source` via trait upcasting with zero `as` conversions. Dependency: `Box::as_ref`. Outcome: `declaration_error` returns `Some(&OperatorEscalationDeclarationError)`, `idempotency_store_error` and `clock_error` return `None`, and `std::error::Error::source` returns `Some(&**source)`.
//! - `BRANCH-ERROR-INNER-NONE`: Condition: `self.cause` is `Transport`, `CallDeadlineElapsed`, `CallCancelled`, `AlertFrameTooLarge`, `ReceiptFrameTooLarge`, `ReceiptIdentityMismatch`, `SettledOutcomeCorrupt`, `SupersededReconcileToken`, `SinkPolicyRejected`, `ObservedRejectionSettled`, or `NotificationDeliveryFailed`. Decision: exhaustive `match` reports no inner callee error because the failure originated directly in `adapter-operator-escalation-ipc`. Dependency: none. Outcome: `idempotency_store_error`, `clock_error`, `declaration_error`, and `std::error::Error::source` each return `None`.
//!
//! Branches (`IpcOperatorEscalationError::into_typed_failure` and `IpcOperatorEscalationError::into_family_error`):
//! - `BRANCH-ERROR-INTO-TYPED-FAILURE`: Condition: `IpcOperatorEscalationError` consumed by value via `into_typed_failure(self)`. Decision: computes `disposition = self.disposition()` and moves `self` unchanged into `Box::new(self)` under `OperatorEscalationTypedFailure::MemberSource` with `member_identifier: Some(OperatorEscalationIdentifier::Ipc)`. Dependency: `IpcOperatorEscalationError::disposition` and `Box::new`. Outcome: returns `OperatorEscalationTypedFailure::MemberSource { disposition, source, member_identifier: Some(OperatorEscalationIdentifier::Ipc) }`.
//! - `BRANCH-ERROR-INTO-FAMILY-ERROR`: Condition: `IpcOperatorEscalationError` consumed by value via `into_family_error(self)`. Decision: captures `degraded_dependency`, `recovery_action`, and `escalated_capability`, converts `self` via `self.into_typed_failure()`, and delegates to `OperatorEscalationError::new` with `idempotency_key: None` so callers can recover `&IpcOperatorEscalationError` via `OperatorEscalationError::downcast_member_source_ref::<IpcOperatorEscalationError>()` and reach preserved `IdempotencyStoreError` or `ClockError` sources intact. Dependency: `IpcOperatorEscalationError::degraded_dependency`, `IpcOperatorEscalationError::recovery_action`, `IpcOperatorEscalationError::escalated_capability`, `IpcOperatorEscalationError::into_typed_failure`, and `OperatorEscalationError::new`. Outcome: returns `OperatorEscalationError` preserving `self` unchanged as its opaque member source.
//!
//! Branches (`IpcOperatorEscalationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: `IpcOperatorEscalationError` formatted through `std::fmt::Display` across any of the 14 closed `IpcOperatorEscalationErrorCause` variants.
//!   Decision: exhaustive `match` with zero wildcard arms renders `OPERATOR_ESCALATION_CAPABILITY_NAME`, `OperatorEscalationIdentifier::Ipc.name()`, `self.kind().name()`, `self.call_phase().name()`, `self.disposition().name()`, `self.degraded_dependency().name()`, `self.compatibility_status().name()`, `self.recovery_action().name()`, and optional `escalated_capability` and `durable_job_state` `name()` spellings.
//!   It appends cause-specific canonical identifiers or numeric bounds (`store_err.operation_kind().name()` / `store_err.disposition().name()`, `operation.name()` / `clock_err.disposition().name()`, `failure_kind.name()`, `deadline_millis`, `encoded_bytes` / `max_frame_bytes`, `announced_bytes` / `max_frame_bytes`, `mismatch_kind.name()` / `expected_form.name()`, `fault_kind.name()` / `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX`, `presented_token.sequence()` / `active_token.sequence()`, `fact_kind.name()`, and canonical-identifier-only formatting for `SinkPolicyRejected` and `NotificationDeliveryFailed`), never echoing sink endpoints, raw OS strings, secrets, raw frame bytes, or insecure bypasses (`XA-04`, `RO-05`).
//!   Dependency: closed identifier `name` methods in `crate::error`, [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], [`clock_port::error`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`operator_escalation_port::declaration`], [`operator_escalation_port::error`], `FencingToken::sequence`, `ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX` from [`crate::declaration`], and `std::fmt::Formatter::write_fmt`. Outcome: writes the secret-free, bypass-free diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (canonical closed-set ordering across all 7 closed error enums and `IpcOperatorEscalationDiagnostics`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values (`IpcEscalationCallPhase`, `IpcTransportPhase`, `IpcEscalationClockOperation`, `IpcTransportFailureKind`, `IpcReceiptMismatchKind`, `IpcSettledOutcomeFaultKind`, `IpcOperatorEscalationErrorKind`, and `IpcOperatorEscalationDiagnostics`) are compared via `PartialOrd` / `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed-set enum strictly in declaration order matching its `ALL` slice and orders `IpcOperatorEscalationDiagnostics` lexicographically across its declared closed-identifier fields. Dependency: none. Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cause;
#[cfg(test)]
mod test_display_and_order;
#[cfg(test)]
mod test_disposition;
#[cfg(test)]
mod test_error;

use std::error::Error;
use std::fmt;

use clock_port::error::ClockError;
use idempotency_store_port::error::IdempotencyStoreError;
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, OperatorEscalationDeclarationError,
    OperatorEscalationIdentifier, OperatorRecoveryAction,
};
use operator_escalation_port::error::{
    OPERATOR_ESCALATION_CAPABILITY_NAME, OperatorEscalationDisposition, OperatorEscalationError,
    OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
};

use crate::declaration::ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX;

pub use self::interface::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationDiagnostics,
    IpcOperatorEscalationError, IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorKind,
    IpcOperatorEscalationErrorParams, IpcReceiptMismatchKind, IpcSettledOutcomeFaultKind,
    IpcTransportFailureKind, IpcTransportPhase,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IpcOperatorEscalationDiagnosticsOverrides, IpcOperatorEscalationErrorOverrides,
    IpcOperatorEscalationErrorParamsOverrides, build_ipc_operator_escalation_diagnostics,
    build_ipc_operator_escalation_error, build_ipc_operator_escalation_error_params,
};

impl IpcOperatorEscalationError {
    /// Infallibly constructs a uniquely owned thread-safe [`IpcOperatorEscalationError`] from closed [`IpcOperatorEscalationErrorParams`].
    #[must_use]
    pub fn new(params: IpcOperatorEscalationErrorParams) -> Self {
        Self {
            cause: params.cause,
            escalated_capability: params.escalated_capability,
            durable_job_state: params.durable_job_state,
        }
    }

    /// Returns the fixed member identifier [`OperatorEscalationIdentifier::Ipc`].
    #[must_use]
    pub const fn member_identifier(&self) -> OperatorEscalationIdentifier {
        OperatorEscalationIdentifier::Ipc
    }

    /// Returns the closed copyable [`IpcOperatorEscalationErrorKind`] for this error.
    #[must_use]
    pub const fn kind(&self) -> IpcOperatorEscalationErrorKind {
        self.cause.kind()
    }

    /// Returns the [`IpcEscalationCallPhase`] during which this error occurred.
    #[must_use]
    pub const fn call_phase(&self) -> IpcEscalationCallPhase {
        self.cause.call_phase()
    }

    /// Borrows the uniquely owned [`IpcOperatorEscalationErrorCause`] of this error.
    #[must_use]
    pub const fn cause(&self) -> &IpcOperatorEscalationErrorCause {
        &self.cause
    }

    /// Returns the concrete-independent [`OperatorEscalationDisposition`] derived from this error's cause.
    #[must_use]
    pub fn disposition(&self) -> OperatorEscalationDisposition {
        self.cause.disposition()
    }

    /// Returns the closed `RO-05` [`DegradedDependencyKind`] derived from this error's cause.
    #[must_use]
    pub fn degraded_dependency(&self) -> DegradedDependencyKind {
        self.cause.degraded_dependency()
    }

    /// Returns the closed `RO-05` [`EscalationCompatibilityStatus`] derived from this error's cause.
    #[must_use]
    pub fn compatibility_status(&self) -> EscalationCompatibilityStatus {
        self.cause.compatibility_status()
    }

    /// Returns the closed safe non-bypass [`OperatorRecoveryAction`] derived from this error's cause (`XA-04`, `RO-05`).
    #[must_use]
    pub fn recovery_action(&self) -> OperatorRecoveryAction {
        self.cause.recovery_action()
    }

    /// Returns the optional inner irreversible [`EscalatedCapabilityKind`] context (`XA-04`).
    #[must_use]
    pub const fn escalated_capability(&self) -> Option<EscalatedCapabilityKind> {
        self.escalated_capability
    }

    /// Returns the optional [`EscalatedDurableJobState`] context active at failure time (`RO-05`).
    #[must_use]
    pub const fn durable_job_state(&self) -> Option<EscalatedDurableJobState> {
        self.durable_job_state
    }

    /// Assembles the copyable structured `RO-05` [`IpcOperatorEscalationDiagnostics`] view without mutation.
    #[must_use]
    pub fn diagnostics(&self) -> IpcOperatorEscalationDiagnostics {
        IpcOperatorEscalationDiagnostics {
            member_identifier: self.member_identifier(),
            error_kind: self.kind(),
            call_phase: self.call_phase(),
            disposition: self.disposition(),
            degraded_dependency: self.degraded_dependency(),
            compatibility_status: self.compatibility_status(),
            recovery_action: self.recovery_action(),
            escalated_capability: self.escalated_capability,
            durable_job_state: self.durable_job_state,
        }
    }

    /// Returns the declared single-slot settled receipt index ([`ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX`], `0_u16`).
    #[must_use]
    pub const fn expected_receipt_outcome_slot_index() -> u16 {
        ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] when this error originated in `idempotency-store-port`.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.cause {
            IpcOperatorEscalationErrorCause::IdempotencyStore { source, .. } => {
                Some(source.as_ref())
            }
            IpcOperatorEscalationErrorCause::Clock { .. }
            | IpcOperatorEscalationErrorCause::ProductCodec { .. }
            | IpcOperatorEscalationErrorCause::Transport { .. }
            | IpcOperatorEscalationErrorCause::CallDeadlineElapsed { .. }
            | IpcOperatorEscalationErrorCause::CallCancelled { .. }
            | IpcOperatorEscalationErrorCause::AlertFrameTooLarge { .. }
            | IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge { .. }
            | IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch { .. }
            | IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt { .. }
            | IpcOperatorEscalationErrorCause::SupersededReconcileToken { .. }
            | IpcOperatorEscalationErrorCause::SinkPolicyRejected
            | IpcOperatorEscalationErrorCause::ObservedRejectionSettled { .. }
            | IpcOperatorEscalationErrorCause::NotificationDeliveryFailed => None,
        }
    }

    /// Borrows the preserved inner [`ClockError`] when this error originated in `clock-port`.
    #[must_use]
    pub fn clock_error(&self) -> Option<&ClockError> {
        match &self.cause {
            IpcOperatorEscalationErrorCause::Clock { source, .. } => Some(source.as_ref()),
            IpcOperatorEscalationErrorCause::IdempotencyStore { .. }
            | IpcOperatorEscalationErrorCause::ProductCodec { .. }
            | IpcOperatorEscalationErrorCause::Transport { .. }
            | IpcOperatorEscalationErrorCause::CallDeadlineElapsed { .. }
            | IpcOperatorEscalationErrorCause::CallCancelled { .. }
            | IpcOperatorEscalationErrorCause::AlertFrameTooLarge { .. }
            | IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge { .. }
            | IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch { .. }
            | IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt { .. }
            | IpcOperatorEscalationErrorCause::SupersededReconcileToken { .. }
            | IpcOperatorEscalationErrorCause::SinkPolicyRejected
            | IpcOperatorEscalationErrorCause::ObservedRejectionSettled { .. }
            | IpcOperatorEscalationErrorCause::NotificationDeliveryFailed => None,
        }
    }

    /// Borrows the preserved upstream [`OperatorEscalationDeclarationError`] when this error originated in declaration or canonical receipt decoding.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&OperatorEscalationDeclarationError> {
        match &self.cause {
            IpcOperatorEscalationErrorCause::ProductCodec { source, .. } => Some(source.as_ref()),
            IpcOperatorEscalationErrorCause::IdempotencyStore { .. }
            | IpcOperatorEscalationErrorCause::Clock { .. }
            | IpcOperatorEscalationErrorCause::Transport { .. }
            | IpcOperatorEscalationErrorCause::CallDeadlineElapsed { .. }
            | IpcOperatorEscalationErrorCause::CallCancelled { .. }
            | IpcOperatorEscalationErrorCause::AlertFrameTooLarge { .. }
            | IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge { .. }
            | IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch { .. }
            | IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt { .. }
            | IpcOperatorEscalationErrorCause::SupersededReconcileToken { .. }
            | IpcOperatorEscalationErrorCause::SinkPolicyRejected
            | IpcOperatorEscalationErrorCause::ObservedRejectionSettled { .. }
            | IpcOperatorEscalationErrorCause::NotificationDeliveryFailed => None,
        }
    }

    /// Consumes this adapter error and boxes it unchanged as [`OperatorEscalationTypedFailure::MemberSource`].
    #[must_use]
    pub fn into_typed_failure(self) -> OperatorEscalationTypedFailure {
        let disposition = self.disposition();
        OperatorEscalationTypedFailure::MemberSource {
            disposition,
            source: Box::new(self),
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        }
    }

    /// Consumes this adapter error and constructs an [`OperatorEscalationError`] preserving `self` unchanged as its opaque member source.
    #[must_use]
    pub fn into_family_error(self) -> OperatorEscalationError {
        let degraded_dependency = self.degraded_dependency();
        let recovery_action = self.recovery_action();
        let escalated_capability = self.escalated_capability();
        let failure = self.into_typed_failure();
        OperatorEscalationError::new(OperatorEscalationErrorParams {
            failure,
            degraded_dependency,
            recovery_action,
            idempotency_key: None,
            escalated_capability,
        })
    }
}

impl fmt::Display for IpcOperatorEscalationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "capability={} member={} kind={} phase={} disposition={} degraded_dependency={} compatibility_status={} recovery_action={}",
            OPERATOR_ESCALATION_CAPABILITY_NAME,
            OperatorEscalationIdentifier::Ipc.name(),
            self.kind().name(),
            self.call_phase().name(),
            self.disposition().name(),
            self.degraded_dependency().name(),
            self.compatibility_status().name(),
            self.recovery_action().name(),
        )?;
        if let Some(capability) = self.escalated_capability {
            write!(f, " escalated_capability={}", capability.name())?;
        }
        if let Some(job_state) = self.durable_job_state {
            write!(f, " durable_job_state={}", job_state.name())?;
        }
        match &self.cause {
            IpcOperatorEscalationErrorCause::IdempotencyStore { source, .. } => write!(
                f,
                " store_operation={} store_disposition={}",
                source.operation_kind().name(),
                source.disposition().name(),
            ),
            IpcOperatorEscalationErrorCause::Clock {
                operation, source, ..
            } => write!(
                f,
                " clock_operation={} clock_disposition={}",
                operation.name(),
                source.disposition().name(),
            ),
            IpcOperatorEscalationErrorCause::ProductCodec { .. }
            | IpcOperatorEscalationErrorCause::CallCancelled { .. }
            | IpcOperatorEscalationErrorCause::SinkPolicyRejected
            | IpcOperatorEscalationErrorCause::NotificationDeliveryFailed => Ok(()),
            IpcOperatorEscalationErrorCause::Transport { failure_kind, .. } => {
                write!(f, " transport_failure={}", failure_kind.name())
            }
            IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                deadline_millis, ..
            } => write!(f, " deadline_millis={deadline_millis}"),
            IpcOperatorEscalationErrorCause::AlertFrameTooLarge {
                encoded_bytes,
                max_frame_bytes,
            } => write!(
                f,
                " encoded_bytes={encoded_bytes} max_frame_bytes={max_frame_bytes}",
            ),
            IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
                announced_bytes,
                max_frame_bytes,
            } => write!(
                f,
                " announced_bytes={announced_bytes} max_frame_bytes={max_frame_bytes}",
            ),
            IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch {
                mismatch_kind,
                expected_form,
            } => write!(
                f,
                " mismatch_kind={} expected_form={}",
                mismatch_kind.name(),
                expected_form.name(),
            ),
            IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt { fault_kind } => write!(
                f,
                " fault_kind={} receipt_slot_index={}",
                fault_kind.name(),
                ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
            ),
            IpcOperatorEscalationErrorCause::SupersededReconcileToken {
                presented_token,
                active_token,
            } => write!(
                f,
                " presented_token={} active_token={}",
                presented_token.sequence(),
                active_token.sequence(),
            ),
            IpcOperatorEscalationErrorCause::ObservedRejectionSettled { fact_kind } => {
                write!(f, " fact_kind={}", fact_kind.name())
            }
        }
    }
}

impl Error for IpcOperatorEscalationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            IpcOperatorEscalationErrorCause::IdempotencyStore { source, .. } => Some(&**source),
            IpcOperatorEscalationErrorCause::Clock { source, .. } => Some(&**source),
            IpcOperatorEscalationErrorCause::ProductCodec { source, .. } => Some(&**source),
            IpcOperatorEscalationErrorCause::Transport { .. }
            | IpcOperatorEscalationErrorCause::CallDeadlineElapsed { .. }
            | IpcOperatorEscalationErrorCause::CallCancelled { .. }
            | IpcOperatorEscalationErrorCause::AlertFrameTooLarge { .. }
            | IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge { .. }
            | IpcOperatorEscalationErrorCause::ReceiptIdentityMismatch { .. }
            | IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt { .. }
            | IpcOperatorEscalationErrorCause::SupersededReconcileToken { .. }
            | IpcOperatorEscalationErrorCause::SinkPolicyRejected
            | IpcOperatorEscalationErrorCause::ObservedRejectionSettled { .. }
            | IpcOperatorEscalationErrorCause::NotificationDeliveryFailed => None,
        }
    }
}
