//! Uniquely owned thread-safe `UnixSocketIpcError` confining OS Unix domain socket handles and raw I/O errors locally, preserving inner `EntropyError` unchanged, classifying `XA-04` capabilities and `XA-09@v2` countered threats, and recovering move-only boundary inputs over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`entropy_port::declaration`], [`entropy_port::error`], [`ipc_port::declaration`], and [`ipc_port::error`].
//!
//! This folder sits directly above [`crate::declaration`] with zero OS socket handles, filesystem I/O, runtime tasks, `tracing`, `telemetry-capture`, `unsafe`, `Arc`, `Rc`, or production `Default` implementations, and owns the concrete adapter error type for `adapter-ipc-unix-socket`.
//! Because [`crate::declaration`] declares `UNIX_SOCKET_PERFORMS_IRREVERSIBLE_EFFECT == false`, every failure raised by `adapter-ipc-unix-socket` occurs prior to any irreversible effect and narrows strictly to `IpcPreEffectDisposition` (`ValueRefusal` or `PreEffectFailure`), making post-custody dispositions structurally unrepresentable on `UnixSocketIpcError`.
//! Keeping raw OS file descriptors, socket paths, and `std::io::Error` values strictly confined inside the adapter prevents OS or vendor transport leakage across `ipc-port`, while preserving inner `EntropyError` from [`entropy_port::error`], `IpcDeclarationError` from [`ipc_port::declaration`], and `IdempotencyPrimitiveError` from [`boundary_wrappers::idempotency_primitives`] intact through `std::error::Error::source`.
//! Move-only unconsumed boundary inputs (`IpcUnconsumedInputs` holding optional `IpcControlPrincipalProduct` with memory-only `VerificationSecret` from [`boundary_wrappers::secret_wrapper`] and optional `SingleUsePresenceNonce` with `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`]) travel by move inside `UnixSocketIpcError` and transfer intact into `IpcError` upon conversion while keeping `UnixSocketIpcError` downcastable via `IpcError::downcast_member_source`.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `XA-02@v2`
//! - `XA-04`
//! - `XA-09@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero `Arc` or `Rc`, zero `unsafe`, zero OS handle or raw `std::io::Error` leakage, and secret-free `Debug` / `Display` formatting):
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each declaring `ALL` in strictly ascending `Ord` order and total canonical lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `UnixSocketIpcErrorDomain` (`ALL: [Self; 3]`): `SocketOperation` (`"socket_operation"`), `OsFailureKind` (`"os_failure_kind"`), and `CauseKind` (`"cause_kind"`).
//!   - `UnixSocketOperation` (`ALL: [Self; 6]`): `RuntimeDirectorySetup` (`"runtime_directory_setup"`), `SocketBindAndListen` (`"socket_bind_and_listen"`), `SocketConnect` (`"socket_connect"`), `PeerCredentialVerification` (`"peer_credential_verification"`), `FrameExchange` (`"frame_exchange"`), and `PresenceNonceGeneration` (`"presence_nonce_generation"`).
//!   - `UnixSocketOsFailureKind` (`ALL: [Self; 8]`):
//!     - Control-principal and POSIX isolation refusals (`ValueRefusal`, `ControlPrincipalAuthentication`, `LocalPrivilegeEscalation`): `PermissionOrOwnershipViolation` (`"permission_or_ownership_violation"`), `PeerCredentialsRejected` (`"peer_credentials_rejected"`), and `TokenFileVerificationFailed` (`"token_file_verification_failed"`).
//!     - Local transport and bounded-deadline execution failures (`PreEffectFailure`, `LocalIpcAdapterExecution`, no threat attribution): `EndpointUnavailable` (`"endpoint_unavailable"`), `ConnectionClosedUnexpectedly` (`"connection_closed_unexpectedly"`), `SocketIoFailed` (`"socket_io_failed"`), `CallDeadlineExceeded` (`"call_deadline_exceeded"`), and `TransportClosed` (`"transport_closed"`).
//!   - `UnixSocketResourceCeiling` (`ALL: [Self; 3]`): `InboundQueueDepth` (`"inbound_queue_depth"`), `ConcurrentConnections` (`"concurrent_connections"`), and `PendingPresenceNonces` (`"pending_presence_nonces"`).
//!   - `UnixSocketIpcCauseKind` (`ALL: [Self; 7]`): `OsTransport` (`"os_transport"`), `PreParseFrameBoundExceeded` (`"pre_parse_frame_bound_exceeded"`), `ResourceCeilingReached` (`"resource_ceiling_reached"`), `PresenceConfirmationDenied` (`"presence_confirmation_denied"`), `InnerEntropy` (`"inner_entropy"`), `BoundaryDeclaration` (`"boundary_declaration"`), and `IdempotencyPrimitive` (`"idempotency_primitive"`).
//! - Closed uniquely owned cause union `UnixSocketIpcErrorCause` (`Debug`, `Display`, `Send + Sync + 'static`, `!Clone`, `!Copy`, zero `Default`, zero OS handles or secret bytes):
//!   - `OsTransport { operation: UnixSocketOperation, failure_kind: UnixSocketOsFailureKind, deadline_millis: Option<u64> }` — classified OS Unix domain socket boundary failure confining raw file descriptors, socket paths, and `std::io::Error` locally.
//!   - `PreParseFrameBoundExceeded { direction: IpcFrameDirection, declared_frame_bytes: u32, max_bound_bytes: u32 }` — untrusted wire frame length prefix exceeding admitted pre-parse frame bounds ahead of buffer allocation or parsing (`XA-01@v2`, `XA-09@v2`).
//!   - `ResourceCeilingReached { ceiling_kind: UnixSocketResourceCeiling, limit: u16 }` — bounded inbound queue depth, concurrent local connection cap, or pending `XA-02@v2` presence-nonce ceiling saturated (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
//!   - `PresenceConfirmationDenied { operation: IpcOperationIdentifier, surface: Option<IpcPresenceConfirmationSurface>, expired: bool }` — missing, interactively declined, or expired daemon-owned `XA-02@v2` local-presence confirmation (`XA-02@v2`, `XA-04`, `XA-09@v2`).
//!   - `InnerEntropy { inner_member_id: EntropyIdentifier, source: EntropyError }` — inner `entropy-port` failure from [`entropy_port::declaration`] and [`entropy_port::error`] preserved unchanged by value during daemon-issued `SingleUsePresenceNonce` generation (`XA-02@v2`, `XA-04`).
//!   - `BoundaryDeclaration(IpcDeclarationError)` — upstream [`ipc_port::declaration`] boundary product or wire-decoding conformance refusal preserved unchanged (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
//!   - `IdempotencyPrimitive(IdempotencyPrimitiveError)` — upstream [`boundary_wrappers::idempotency_primitives`] correlation, `StageIdempotencyKey`, or `InputFingerprint` refusal preserved unchanged (`XA-01@v2`, `XA-04`, `XA-09@v2`).
//!   - Exposes `cause_kind(&self) -> UnixSocketIpcCauseKind`, `pre_effect_disposition(&self) -> IpcPreEffectDisposition`, `failed_capability(&self) -> IpcFailedCapability`, `recovery_action(&self) -> IpcRecoveryAction`, and `countered_threat(&self) -> Option<IpcSupplyChainThreatKind>`.
//!   - Rationale: delegating `BoundaryDeclaration(err)` classification to `IpcLiveRefusalDetail::BoundaryDeclaration(err.clone())` in [`ipc_port::error`] keeps adapter and family capability, recovery, and threat classifications identically aligned without duplicating the upstream decision table.
//! - Move-only parameter, decomposition, and pointer-sized error container types (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero `Default`, form-descriptor-only `Debug` and `Display`):
//!   - `UnixSocketIpcErrorConstructorParams { pub cause: UnixSocketIpcErrorCause, pub unconsumed_inputs: IpcUnconsumedInputs }`.
//!   - `InnerEntropyErrorParams { pub inner_member_id: EntropyIdentifier, pub source: EntropyError, pub unconsumed_inputs: IpcUnconsumedInputs }`.
//!   - `UnixSocketIpcErrorParts { pub cause: UnixSocketIpcErrorCause, pub unconsumed_inputs: IpcUnconsumedInputs }`.
//!   - `UnixSocketIpcError` — boxes private `UnixSocketIpcErrorInner { cause: UnixSocketIpcErrorCause, unconsumed_inputs: IpcUnconsumedInputs }` inside `Box<UnixSocketIpcErrorInner>` so `Result<T, UnixSocketIpcError>` remains pointer-sized below `clippy::result_large_err`:
//!     - Constructors: `UnixSocketIpcError::new(params: UnixSocketIpcErrorConstructorParams) -> Self` and `UnixSocketIpcError::from_inner_entropy(params: InnerEntropyErrorParams) -> Self`.
//!     - Inspection and classification: `const fn member_id(&self) -> IpcIdentifier` (returning `UNIX_SOCKET_IPC_IDENTIFIER` from [`crate::declaration`]), `cause(&self) -> &UnixSocketIpcErrorCause`, `cause_kind(&self) -> UnixSocketIpcCauseKind`, `pre_effect_disposition(&self) -> IpcPreEffectDisposition`, `disposition(&self) -> IpcDisposition`, `inner_entropy_error(&self) -> Option<&EntropyError>`, `failed_capability(&self) -> IpcFailedCapability`, `recovery_action(&self) -> IpcRecoveryAction`, `countered_threat(&self) -> Option<IpcSupplyChainThreatKind>`, `unconsumed_inputs(&self) -> &IpcUnconsumedInputs`, `has_unconsumed_inputs(&self) -> bool`, `unconsumed_control_token_secret_form(&self) -> Option<SecretFormDescriptor>`, and `unconsumed_presence_nonce_single_use_form(&self) -> Option<SingleUseFormDescriptor>`.
//!     - Consuming recovery and family conversion: `into_unconsumed_inputs(self) -> IpcUnconsumedInputs`, `into_parts(self) -> UnixSocketIpcErrorParts`, and `into_ipc_error(self) -> IpcError` (moving `unconsumed_inputs` into `PreEffectMemberSourceErrorParams` and boxing the remaining `UnixSocketIpcError` carrying `IpcUnconsumedInputs::empty()` as `OpaqueIpcMemberError` under `UNIX_SOCKET_IPC_IDENTIFIER` so `IpcError::into_unconsumed_inputs()` recovers the move-only wrappers intact while `IpcError::downcast_member_source::<UnixSocketIpcError>()` remains recoverable by reference).
//!     - Trait implementations: secret-free `std::fmt::Display`, form-descriptor-only `std::fmt::Debug`, lossless `std::error::Error` (`source` returning `Some` for `InnerEntropy`, `BoundaryDeclaration`, and `IdempotencyPrimitive`, and `None` for local adapter causes), and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` on `UnixSocketIpcErrorCause`, `UnixSocketIpcError`, and `UnixSocketIpcErrorParts`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and `build_*` builders for `UnixSocketIpcErrorConstructorParams`, `UnixSocketIpcError`, `InnerEntropyErrorParams`, and `UnixSocketIpcErrorParts`, plus `build_inner_entropy_unix_socket_ipc_error` (zero enum builders on closed sets, zero `Default` bounds on generic parameters).
//!
//! Branches (closed-set identifiers canonical `Ord`, `ALL`, `name`, and `Display` across `UnixSocketIpcErrorDomain`, `UnixSocketOperation`, `UnixSocketOsFailureKind`, `UnixSocketResourceCeiling`, and `UnixSocketIpcCauseKind`):
//! - `BRANCH-ERROR-CLOSED-SET-ORDER-AND-NAME`: Condition: `ALL`, `name(self)`, and `std::fmt::Display` are evaluated across `UnixSocketIpcErrorDomain`, `UnixSocketOperation`, `UnixSocketOsFailureKind`, `UnixSocketResourceCeiling`, and `UnixSocketIpcCauseKind`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending `ALL` order, exhaustive `match` maps every variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Display` writes `self.name()`.
//!   Dependency: `Ord::cmp` and `std::fmt::Formatter::write_str`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name` / `Display` emit each variant's exact canonical spelling.
//!
//! Branches (`UnixSocketIpcErrorCause::cause_kind`, `pre_effect_disposition`, `failed_capability`, `recovery_action`, and `countered_threat`):
//! - `BRANCH-CAUSE-OS-TRANSPORT-AUTH-REFUSAL`: Condition: `self` is `UnixSocketIpcErrorCause::OsTransport { failure_kind, .. }` where `failure_kind` is `PermissionOrOwnershipViolation`, `PeerCredentialsRejected`, or `TokenFileVerificationFailed`.
//!   Decision: exhaustive `match` classifies POSIX `0o600`/`0o700` violations, peer-credential rejections, and user-only token-file authentication failures as pre-effect `ValueRefusal` countering `LocalPrivilegeEscalation` (`XA-02@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: `cause_kind` returns `OsTransport`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, `failed_capability` returns `IpcFailedCapability::ControlPrincipalAuthentication`, `recovery_action` returns `IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation)`.
//! - `BRANCH-CAUSE-OS-TRANSPORT-EXECUTION-FAILURE`: Condition: `self` is `UnixSocketIpcErrorCause::OsTransport { failure_kind, .. }` where `failure_kind` is `EndpointUnavailable`, `ConnectionClosedUnexpectedly`, `SocketIoFailed`, `CallDeadlineExceeded`, or `TransportClosed`.
//!   Decision: exhaustive `match` classifies local socket connectivity, bounded I/O, shutdown, and per-call deadline failures as `PreEffectFailure` under local IPC adapter execution with no supply-chain threat attribution (`XA-04`).
//!   Dependency: none.
//!   Outcome: `cause_kind` returns `OsTransport`, `pre_effect_disposition` returns `IpcPreEffectDisposition::PreEffectFailure`, `failed_capability` returns `IpcFailedCapability::LocalIpcAdapterExecution`, `recovery_action` returns `IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry`, and `countered_threat` returns `None`.
//! - `BRANCH-CAUSE-PRE-PARSE-FRAME-BOUND-EXCEEDED`: Condition: `self` is `UnixSocketIpcErrorCause::PreParseFrameBoundExceeded { .. }`.
//!   Decision: classifies oversized untrusted wire frame prefixes rejected before buffer allocation or parsing under frame-boundary validation countering `UntrustedFrameAbuse` (`XA-01@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: `cause_kind` returns `PreParseFrameBoundExceeded`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, `failed_capability` returns `IpcFailedCapability::FrameBoundaryValidation`, `recovery_action` returns `IpcRecoveryAction::SendValidBoundedIpcFrame`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)`.
//! - `BRANCH-CAUSE-RESOURCE-CEILING-FRAME-OR-CONNECTION`: Condition: `self` is `UnixSocketIpcErrorCause::ResourceCeilingReached { ceiling_kind, .. }` where `ceiling_kind` is `InboundQueueDepth` or `ConcurrentConnections`.
//!   Decision: classifies saturated outside-fed inbound frame queues and local client connection caps under frame-boundary validation countering `UntrustedFrameAbuse` (`XA-01@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: `cause_kind` returns `ResourceCeilingReached`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, `failed_capability` returns `IpcFailedCapability::FrameBoundaryValidation`, `recovery_action` returns `IpcRecoveryAction::SendValidBoundedIpcFrame`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)`.
//! - `BRANCH-CAUSE-RESOURCE-CEILING-PENDING-PRESENCE`: Condition: `self` is `UnixSocketIpcErrorCause::ResourceCeilingReached { ceiling_kind: UnixSocketResourceCeiling::PendingPresenceNonces, .. }`.
//!   Decision: classifies saturation of the bounded pending daemon-owned `XA-02@v2` presence-nonce table under interactive presence confirmation countering `SameUserProcessEscalation` (`XA-02@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: `cause_kind` returns `ResourceCeilingReached`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, `failed_capability` returns `IpcFailedCapability::InteractivePresenceConfirmation`, `recovery_action` returns `IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::SameUserProcessEscalation)`.
//! - `BRANCH-CAUSE-PRESENCE-DENIED-ACTIVE`: Condition: `self` is `UnixSocketIpcErrorCause::PresenceConfirmationDenied { expired: false, .. }`.
//!   Decision: classifies absent or interactively declined daemon-owned `XA-02@v2` local-presence confirmation under interactive presence confirmation countering `SameUserProcessEscalation` (`XA-02@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: `cause_kind` returns `PresenceConfirmationDenied`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, `failed_capability` returns `IpcFailedCapability::InteractivePresenceConfirmation`, `recovery_action` returns `IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::SameUserProcessEscalation)`.
//! - `BRANCH-CAUSE-PRESENCE-DENIED-EXPIRED`: Condition: `self` is `UnixSocketIpcErrorCause::PresenceConfirmationDenied { expired: true, .. }`.
//!   Decision: classifies elapsed `XA-02@v2` presence confirmation TTLs under interactive presence confirmation countering `PresenceReplayOrForgery` (`XA-02@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: `cause_kind` returns `PresenceConfirmationDenied`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, `failed_capability` returns `IpcFailedCapability::InteractivePresenceConfirmation`, `recovery_action` returns `IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::PresenceReplayOrForgery)`.
//! - `BRANCH-CAUSE-INNER-ENTROPY-VALUE-REFUSAL`: Condition: `self` is `UnixSocketIpcErrorCause::InnerEntropy { source, .. }` where `source.disposition() == EntropyDisposition::ValueRefusal`.
//!   Decision: preserves inner `EntropyDisposition::ValueRefusal` as `IpcPreEffectDisposition::ValueRefusal` under interactive presence confirmation with safe endpoint-retry guidance (`XA-02@v2`, `XA-04`).
//!   Dependency: `EntropyError::disposition`.
//!   Outcome: `cause_kind` returns `InnerEntropy`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, `failed_capability` returns `IpcFailedCapability::InteractivePresenceConfirmation`, `recovery_action` returns `IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry`, and `countered_threat` returns `None`.
//! - `BRANCH-CAUSE-INNER-ENTROPY-PRE-EFFECT`: Condition: `self` is `UnixSocketIpcErrorCause::InnerEntropy { source, .. }` where `source.disposition()` is `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`.
//!   Decision: narrows non-refusal inner `entropy-port` failures to `IpcPreEffectDisposition::PreEffectFailure` because no Unix socket IPC irreversible effect occurs (`XA-02@v2`, `XA-04`).
//!   Dependency: `EntropyError::disposition`.
//!   Outcome: `cause_kind` returns `InnerEntropy`, `pre_effect_disposition` returns `IpcPreEffectDisposition::PreEffectFailure`, `failed_capability` returns `IpcFailedCapability::InteractivePresenceConfirmation`, `recovery_action` returns `IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry`, and `countered_threat` returns `None`.
//! - `BRANCH-CAUSE-BOUNDARY-DECLARATION`: Condition: `self` is `UnixSocketIpcErrorCause::BoundaryDeclaration(error)`.
//!   Decision: classifies the preserved `IpcDeclarationError` as `IpcPreEffectDisposition::ValueRefusal` and delegates `failed_capability`, `recovery_action`, and `countered_threat` directly to `IpcLiveRefusalDetail::BoundaryDeclaration(error.clone())` in [`ipc_port::error`] (`XA-01@v2`, `XA-02@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: `IpcLiveRefusalDetail::failed_capability`, `IpcLiveRefusalDetail::recovery_action`, and `IpcLiveRefusalDetail::countered_threat`.
//!   Outcome: `cause_kind` returns `BoundaryDeclaration`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, and capability, recovery, and threat attributions match [`ipc_port::error`] verbatim.
//! - `BRANCH-CAUSE-IDEMPOTENCY-PRIMITIVE`: Condition: `self` is `UnixSocketIpcErrorCause::IdempotencyPrimitive(_)`.
//!   Decision: classifies invalid mutating-frame correlation, `StageIdempotencyKey`, or `InputFingerprint` values as `IpcPreEffectDisposition::ValueRefusal` under idempotency and single-use custody countering `UntrustedFrameAbuse` (`XA-01@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: `cause_kind` returns `IdempotencyPrimitive`, `pre_effect_disposition` returns `IpcPreEffectDisposition::ValueRefusal`, `failed_capability` returns `IpcFailedCapability::IdempotencyAndSingleUseCustody`, `recovery_action` returns `IpcRecoveryAction::ReconcileOrIssueFreshIdempotencyKey`, and `countered_threat` returns `Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)`.
//!
//! Branches (`UnixSocketIpcError` construction, inspection, inner-entropy preservation, and unconsumed-input form accessors):
//! - `BRANCH-ERROR-NEW-AND-FROM-INNER-ENTROPY`: Condition: `UnixSocketIpcError::new(params)` or `UnixSocketIpcError::from_inner_entropy(params)` constructs a `UnixSocketIpcError` and callers query `member_id`, `cause`, `cause_kind`, `pre_effect_disposition`, `disposition`, `failed_capability`, `recovery_action`, or `countered_threat`.
//!   Decision: boxes `cause` and `unconsumed_inputs` into private `UnixSocketIpcErrorInner`, binds `member_id()` to `UNIX_SOCKET_IPC_IDENTIFIER` (`IpcIdentifier::UnixSocket`), delegates cause classification to `UnixSocketIpcErrorCause`, and widens `pre_effect_disposition()` via `IpcPreEffectDisposition::into_disposition`.
//!   Dependency: `UnixSocketIpcErrorCause` classification methods and `IpcPreEffectDisposition::into_disposition`.
//!   Outcome: returns a uniquely owned pointer-sized `UnixSocketIpcError` exposing exact member identity, pre-effect disposition, and `XA-04` / `XA-09@v2` classifications.
//! - `BRANCH-ERROR-INNER-ENTROPY-PRESENT`: Condition: `inner_entropy_error(&self)` is called when `self.cause()` is `UnixSocketIpcErrorCause::InnerEntropy { source, .. }`.
//!   Decision: borrows the preserved `EntropyError` in place without cloning or downcasting.
//!   Dependency: none.
//!   Outcome: returns `Some(&EntropyError)`.
//! - `BRANCH-ERROR-INNER-ENTROPY-ABSENT`: Condition: `inner_entropy_error(&self)` is called when `self.cause()` is any variant other than `InnerEntropy`.
//!   Decision: reports no attached inner `EntropyError`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-UNCONSUMED-INPUTS-INSPECT-AND-FORMS`: Condition: `unconsumed_inputs(&self)`, `has_unconsumed_inputs(&self)`, `unconsumed_control_token_secret_form(&self)`, and `unconsumed_presence_nonce_single_use_form(&self)` are queried across empty and populated `IpcUnconsumedInputs`.
//!   Decision: borrows `unconsumed_inputs` without moving or consuming single-use custody and projects `SecretFormDescriptor` / `SingleUseFormDescriptor` metadata via `IpcUnconsumedInputs` accessors without touching raw secret or nonce bytes.
//!   Dependency: `IpcUnconsumedInputs::is_empty`, `IpcUnconsumedInputs::control_principal_token_secret_form`, and `IpcUnconsumedInputs::presence_nonce_single_use_form`.
//!   Outcome: returns `&IpcUnconsumedInputs`, `bool`, `Option<SecretFormDescriptor>`, and `Option<SingleUseFormDescriptor>`.
//!
//! Branches (`UnixSocketIpcError` consuming recovery `into_unconsumed_inputs`, `into_parts`, and `into_ipc_error`):
//! - `BRANCH-ERROR-INTO-UNCONSUMED-INPUTS-AND-PARTS`: Condition: `into_unconsumed_inputs(self)` or `into_parts(self)` consumes a `UnixSocketIpcError` by value.
//!   Decision: unboxes private `UnixSocketIpcErrorInner` and moves out `unconsumed_inputs` (alone or paired with `cause` in `UnixSocketIpcErrorParts`) intact without cloning or dropping single-use wrappers.
//!   Dependency: none.
//!   Outcome: returns moved `IpcUnconsumedInputs` or `UnixSocketIpcErrorParts`.
//! - `BRANCH-ERROR-INTO-IPC-ERROR`: Condition: `into_ipc_error(self)` converts a `UnixSocketIpcError` into the family error `IpcError` in [`ipc_port::error`].
//!   Decision: computes `disposition = self.pre_effect_disposition()`, unboxes `cause` and `unconsumed_inputs`, re-wraps `cause` with `IpcUnconsumedInputs::empty()` inside a uniquely owned `Box<UnixSocketIpcError>` as `OpaqueIpcMemberError`, and invokes `IpcError::from_pre_effect_member_source` with `member_id: UNIX_SOCKET_IPC_IDENTIFIER` and the moved `unconsumed_inputs`.
//!   Dependency: `UnixSocketIpcError::pre_effect_disposition`, `IpcUnconsumedInputs::empty`, `UnixSocketIpcError::new`, and `IpcError::from_pre_effect_member_source`.
//!   Outcome: returns `IpcError` carrying the exact pre-effect disposition, `Some(IpcIdentifier::UnixSocket)`, intact recoverable `IpcUnconsumedInputs`, and a reference-downcastable `UnixSocketIpcError` member source preserving any inner `EntropyError`, `IpcDeclarationError`, or `IdempotencyPrimitiveError` chain.
//!
//! Branches (`UnixSocketIpcError` and `UnixSocketIpcErrorCause` `Display`, `Debug`, `std::error::Error::source`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq`):
//! - `BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE`: Condition: `UnixSocketIpcError`, `UnixSocketIpcErrorCause`, `UnixSocketIpcErrorConstructorParams`, `InnerEntropyErrorParams`, or `UnixSocketIpcErrorParts` is formatted through `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: renders canonical closed-set `.name()` spellings, numeric bounds, upstream secret-free error displays, and form-descriptor-only `IpcUnconsumedInputs` summaries without emitting raw `VerificationSecret` bytes, raw `SingleUsePresenceNonce` bytes, OS file descriptors, socket paths, or insecure bypass suggestions (`XA-04`).
//!   Dependency: closed-set `name` methods, `IpcUnconsumedInputs` metadata formatting, `std::fmt::Formatter::debug_struct`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free, actionable `XA-04` diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-INNER-ENTROPY`: Condition: `std::error::Error::source(&self)` is called when `self.cause()` is `UnixSocketIpcErrorCause::InnerEntropy { source, .. }`.
//!   Decision: borrows the preserved `EntropyError` as `&(dyn std::error::Error + 'static)` without cloning or losing its lower source chain.
//!   Dependency: none.
//!   Outcome: returns `Some(source)`.
//! - `BRANCH-ERROR-STD-SOURCE-UPSTREAM-PRODUCT`: Condition: `std::error::Error::source(&self)` is called when `self.cause()` is `BoundaryDeclaration(error)` or `IdempotencyPrimitive(error)`.
//!   Decision: borrows the preserved `IpcDeclarationError` or `IdempotencyPrimitiveError` as `&(dyn std::error::Error + 'static)` for lossless error-chain traversal.
//!   Dependency: none.
//!   Outcome: returns `Some(error)`.
//! - `BRANCH-ERROR-STD-SOURCE-LOCAL`: Condition: `std::error::Error::source(&self)` is called when `self.cause()` is `OsTransport`, `PreParseFrameBoundExceeded`, `ResourceCeilingReached`, or `PresenceConfirmationDenied`.
//!   Decision: reports no lower `std::error::Error` source because raw OS socket handles and `std::io::Error` values are confined locally.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-TEST-PARTIAL-EQ`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `UnixSocketIpcErrorCause`, `UnixSocketIpcError`, or `UnixSocketIpcErrorParts` values are compared with `==`.
//!   Decision: compares `cause` structurally (delegating `InnerEntropy` to `EntropyError::eq`) and compares `unconsumed_inputs` via constant-time `IpcUnconsumedInputs::eq`.
//!   Dependency: `EntropyError::eq` and `IpcUnconsumedInputs::eq`.
//!   Outcome: returns `true` when both `cause` and `unconsumed_inputs` match, and `false` otherwise.

mod cause;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_identifiers;

use std::error::Error;
use std::fmt::{Debug, Display, Formatter, Result as FmtResult};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use entropy_port::error::EntropyError;
use ipc_port::declaration::{IpcIdentifier, IpcSupplyChainThreatKind};
use ipc_port::error::{
    IpcDisposition, IpcError, IpcFailedCapability, IpcPreEffectDisposition, IpcRecoveryAction,
    IpcUnconsumedInputs, PreEffectMemberSourceErrorParams,
};

use crate::declaration::UNIX_SOCKET_IPC_IDENTIFIER;

pub use self::interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::*;

impl UnixSocketIpcError {
    /// Constructs a uniquely owned pointer-sized [`UnixSocketIpcError`] from typed constructor parameters.
    #[must_use]
    pub fn new(params: UnixSocketIpcErrorConstructorParams) -> Self {
        Self {
            inner: Box::new(UnixSocketIpcErrorInner {
                cause: params.cause,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Constructs a [`UnixSocketIpcError`] preserving an inner `entropy-port` failure unchanged by value.
    #[must_use]
    pub fn from_inner_entropy(params: InnerEntropyErrorParams) -> Self {
        Self::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::InnerEntropy {
                inner_member_id: params.inner_member_id,
                source: params.source,
            },
            unconsumed_inputs: params.unconsumed_inputs,
        })
    }

    /// Fixed `ipc-port` member identifier for `adapter-ipc-unix-socket` (`IpcIdentifier::UnixSocket`).
    #[must_use]
    pub const fn member_id(&self) -> IpcIdentifier {
        UNIX_SOCKET_IPC_IDENTIFIER
    }

    /// Borrows the closed adapter failure cause.
    #[must_use]
    pub fn cause(&self) -> &UnixSocketIpcErrorCause {
        &self.inner.cause
    }

    /// Closed cause-arm discriminant for `self`.
    #[must_use]
    pub fn cause_kind(&self) -> UnixSocketIpcCauseKind {
        self.inner.cause.cause_kind()
    }

    /// Strictly pre-effect disposition (`ValueRefusal` or `PreEffectFailure`) for `self`.
    #[must_use]
    pub fn pre_effect_disposition(&self) -> IpcPreEffectDisposition {
        self.inner.cause.pre_effect_disposition()
    }

    /// Widened concrete-independent [`IpcDisposition`] for `self`.
    #[must_use]
    pub fn disposition(&self) -> IpcDisposition {
        self.pre_effect_disposition().into_disposition()
    }

    /// Borrows the preserved inner [`EntropyError`] when `self.cause()` is [`UnixSocketIpcErrorCause::InnerEntropy`].
    #[must_use]
    pub fn inner_entropy_error(&self) -> Option<&EntropyError> {
        match &self.inner.cause {
            UnixSocketIpcErrorCause::InnerEntropy { source, .. } => Some(source),
            UnixSocketIpcErrorCause::OsTransport { .. }
            | UnixSocketIpcErrorCause::PreParseFrameBoundExceeded { .. }
            | UnixSocketIpcErrorCause::ResourceCeilingReached { .. }
            | UnixSocketIpcErrorCause::PresenceConfirmationDenied { .. }
            | UnixSocketIpcErrorCause::BoundaryDeclaration(_)
            | UnixSocketIpcErrorCause::IdempotencyPrimitive(_) => None,
        }
    }

    /// Closed `XA-04` capability identifier attributed to `self`.
    #[must_use]
    pub fn failed_capability(&self) -> IpcFailedCapability {
        self.inner.cause.failed_capability()
    }

    /// Closed `XA-04` safe least-authority recovery guidance attributed to `self`.
    #[must_use]
    pub fn recovery_action(&self) -> IpcRecoveryAction {
        self.inner.cause.recovery_action()
    }

    /// Optional `XA-09@v2` developer-machine supply-chain threat countered by `self`.
    #[must_use]
    pub fn countered_threat(&self) -> Option<IpcSupplyChainThreatKind> {
        self.inner.cause.countered_threat()
    }

    /// Borrows the move-only unconsumed boundary inputs without moving or consuming single-use custody.
    #[must_use]
    pub fn unconsumed_inputs(&self) -> &IpcUnconsumedInputs {
        &self.inner.unconsumed_inputs
    }

    /// Returns `true` when at least one move-only boundary input is held in custody.
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        !self.inner.unconsumed_inputs.is_empty()
    }

    /// Projects the memory-only [`SecretFormDescriptor`] of any unconsumed control-principal token without touching secret bytes.
    #[must_use]
    pub fn unconsumed_control_token_secret_form(&self) -> Option<SecretFormDescriptor> {
        self.inner
            .unconsumed_inputs
            .control_principal_token_secret_form()
    }

    /// Projects the [`SingleUseFormDescriptor`] of any unconsumed presence nonce without consuming it or exposing nonce bytes.
    #[must_use]
    pub fn unconsumed_presence_nonce_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.inner
            .unconsumed_inputs
            .presence_nonce_single_use_form()
    }

    /// Consumes `self` and returns the unconsumed move-only boundary inputs intact.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> IpcUnconsumedInputs {
        self.inner.unconsumed_inputs
    }

    /// Consumes `self` and returns the owned cause and unconsumed boundary inputs intact.
    #[must_use]
    pub fn into_parts(self) -> UnixSocketIpcErrorParts {
        let UnixSocketIpcErrorInner {
            cause,
            unconsumed_inputs,
        } = *self.inner;
        UnixSocketIpcErrorParts {
            cause,
            unconsumed_inputs,
        }
    }

    /// Converts `self` into the family error [`IpcError`], transferring unconsumed inputs intact while keeping [`UnixSocketIpcError`] reference-downcastable.
    #[must_use]
    pub fn into_ipc_error(self) -> IpcError {
        let disposition = self.pre_effect_disposition();
        let UnixSocketIpcErrorInner {
            cause,
            unconsumed_inputs,
        } = *self.inner;
        let member_source = Self::new(UnixSocketIpcErrorConstructorParams {
            cause,
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        });
        IpcError::from_pre_effect_member_source(PreEffectMemberSourceErrorParams {
            disposition,
            member_id: UNIX_SOCKET_IPC_IDENTIFIER,
            source: Box::new(member_source),
            unconsumed_inputs,
        })
    }
}

impl Display for UnixSocketIpcErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(
            f,
            "unix socket ipc error params (cause={}, unconsumed_inputs={})",
            self.cause, self.unconsumed_inputs
        )
    }
}

impl Debug for UnixSocketIpcErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("UnixSocketIpcErrorConstructorParams")
            .field("cause", &self.cause)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Display for InnerEntropyErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(
            f,
            "unix socket inner entropy error params (member={}, source={}, unconsumed_inputs={})",
            self.inner_member_id.name(),
            self.source,
            self.unconsumed_inputs
        )
    }
}

impl Debug for InnerEntropyErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("InnerEntropyErrorParams")
            .field("inner_member_id", &self.inner_member_id)
            .field("source", &self.source)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Display for UnixSocketIpcErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(
            f,
            "unix socket ipc error parts (cause={}, unconsumed_inputs={})",
            self.cause, self.unconsumed_inputs
        )
    }
}

impl Debug for UnixSocketIpcErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("UnixSocketIpcErrorParts")
            .field("cause", &self.cause)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Display for UnixSocketIpcError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(
            f,
            "unix socket ipc error [member={}, disposition={}, capability={}, recovery={}]: {} ({})",
            self.member_id().name(),
            self.pre_effect_disposition().name(),
            self.failed_capability().name(),
            self.recovery_action().name(),
            self.inner.cause,
            self.inner.unconsumed_inputs
        )
    }
}

impl Debug for UnixSocketIpcError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("UnixSocketIpcError")
            .field("member_id", &self.member_id())
            .field("pre_effect_disposition", &self.pre_effect_disposition())
            .field("cause", &self.inner.cause)
            .field("unconsumed_inputs", &self.inner.unconsumed_inputs)
            .finish()
    }
}

impl Error for UnixSocketIpcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            UnixSocketIpcErrorCause::InnerEntropy { source, .. } => Some(source),
            UnixSocketIpcErrorCause::BoundaryDeclaration(error) => Some(error),
            UnixSocketIpcErrorCause::IdempotencyPrimitive(error) => Some(error),
            UnixSocketIpcErrorCause::OsTransport { .. }
            | UnixSocketIpcErrorCause::PreParseFrameBoundExceeded { .. }
            | UnixSocketIpcErrorCause::ResourceCeilingReached { .. }
            | UnixSocketIpcErrorCause::PresenceConfirmationDenied { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for UnixSocketIpcErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.cause == other.cause && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for UnixSocketIpcErrorParts {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for UnixSocketIpcError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.cause == other.inner.cause
            && self.inner.unconsumed_inputs == other.inner.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for UnixSocketIpcError {}
