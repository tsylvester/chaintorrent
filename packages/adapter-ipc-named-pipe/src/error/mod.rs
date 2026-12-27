//! Thread-safe uniquely owned `NamedPipeIpcError` confining Win32 named-pipe handles locally, preserving inner `EntropyError` unchanged, classifying `XA-04` capabilities and `XA-09@v2` threats, and recovering move-only `IpcControlPrincipalProduct` and `SingleUsePresenceNonce` inputs over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`entropy_port::declaration`], [`entropy_port::error`], [`ipc_port::declaration`], and [`ipc_port::error`].
//!
//! This folder sits directly above [`crate::declaration`] with zero Win32 pipe handles, `SECURITY_DESCRIPTOR` pointers, `OVERLAPPED` structures, or `std::io::Error` types exposed on its public surface and owns the member error type boxed into `OpaqueIpcMemberError` by `adapter-ipc-named-pipe`'s sibling `adapter` folder and downcast by reference in composition roots and contract tests.
//! Every `NamedPipeIpcError` binds to `NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER` (`IpcIdentifier::NamedPipe`) from [`crate::declaration`], confines OS failures to secret-free numeric Win32 status codes paired with a closed `NamedPipeOperationKind`, and preserves inner [`entropy_port::error`] `EntropyError` values (drawn under `NAMED_PIPE_INNER_ENTROPY_IDENTIFIER` / `EntropyIdentifier::Os` from [`entropy_port::declaration`]) and [`crate::declaration`] `NamedPipeIpcDeclarationError` values unchanged for `std::error::Error::source` traversal.
//! Because `NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT` is `false`, every `NamedPipeIpcError` maps deterministically to a pre-effect `IpcPreEffectDisposition` (`ValueRefusal` or `PreEffectFailure`), retains unconsumed move-only `IpcUnconsumedInputs` (`IpcControlPrincipalProduct` holding optional memory-only `SecretFormDescriptor` tokens from [`boundary_wrappers::secret_wrapper`] and `SingleUsePresenceNonce` holding `SingleUseFormDescriptor` nonces from [`boundary_wrappers::single_use_wrapper`]) by move, and moves those inputs cleanly into `IpcError` via `into_ipc_error` while boxing the input-stripped `NamedPipeIpcError` as `OpaqueIpcMemberError` without duplicating wrappers or leaking raw secret, nonce, or frame bytes (`XA-01@v2`, `XA-02@v2`, `XA-04`, `XA-09@v2`).
//!
//! Requirements:
//! - `XA-01@v2`
//! - `XA-02@v2`
//! - `XA-04`
//! - `XA-09@v2`
//!
//! Architectural surface and owned types:
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default` impls), each declaring `ALL` in strictly ascending `Ord` and nonzero `wire_code` (`1_u8..=N_u8`) order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn wire_code(self) -> u8`:
//!   - `NamedPipeOperationKind` (`ALL: [Self; 9]`, wire codes `1_u8..=9_u8`): `CreatePipeInstance` (`"create_pipe_instance"` `1_u8`), `ConnectClient` (`"connect_client"` `2_u8`), `VerifyClientAcl` (`"verify_client_acl"` `3_u8`), `ReadFrame` (`"read_frame"` `4_u8`), `WriteFrame` (`"write_frame"` `5_u8`), `ReadTokenFile` (`"read_token_file"` `6_u8`), `IssuePresenceNonce` (`"issue_presence_nonce"` `7_u8`), `ConfirmLocalPresence` (`"confirm_local_presence"` `8_u8`), and `ClosePipeInstance` (`"close_pipe_instance"` `9_u8`) — names the Win32 named-pipe boundary step where a failure occurred without exposing OS handles.
//!   - `NamedPipeErrorKind` (`ALL: [Self; 9]`, wire codes `1_u8..=9_u8`): `Win32PipeIo` (`"win32_pipe_io"` `1_u8`), `PipeAccessDeniedOrDaclViolation` (`"pipe_access_denied_or_dacl_violation"` `2_u8`), `RemoteClientRejected` (`"remote_client_rejected"` `3_u8`), `FirstInstanceSquattingDetected` (`"first_instance_squatting_detected"` `4_u8`), `TokenFileAccessOrPermissionViolation` (`"token_file_access_or_permission_violation"` `5_u8`), `FrameEncodingOrBoundaryViolation` (`"frame_encoding_or_boundary_violation"` `6_u8`), `PipeDeadlineExceeded` (`"pipe_deadline_exceeded"` `7_u8`), `InnerEntropyFailure` (`"inner_entropy_failure"` `8_u8`), and `DeclarationFailure` (`"declaration_failure"` `9_u8`) — closed classification of `NamedPipeIpcErrorCause` arms.
//! - Closed member error cause union `NamedPipeIpcErrorCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug` and `Display`):
//!   - `Win32PipeIo { operation: NamedPipeOperationKind, win32_error_code: Option<u32> }` — confined Win32 named-pipe I/O or handle-lifecycle failure carrying only the closed operation step and optional raw Win32 status code.
//!   - `PipeAccessDeniedOrDaclViolation { operation: NamedPipeOperationKind, win32_error_code: Option<u32> }` — client or server principal failed protected owner-only DACL (`D:P(A;;GA;;;OW)`) enforcement (`XA-02@v2`, `XA-09@v2`).
//!   - `RemoteClientRejected { operation: NamedPipeOperationKind, win32_error_code: Option<u32> }` — remote SMB/network client refused under `PIPE_REJECT_REMOTE_CLIENTS` (`XA-02@v2`, `XA-09@v2`).
//!   - `FirstInstanceSquattingDetected { win32_error_code: Option<u32> }` — `FILE_FLAG_FIRST_PIPE_INSTANCE` detected an existing squatted pipe instance under `\\.\pipe\` (`XA-09@v2`).
//!   - `TokenFileAccessOrPermissionViolation { win32_error_code: Option<u32> }` — holder-permissioned `UserOnlyTokenFile` could not be opened or failed owner-only ACL inspection (`XA-02@v2`, `XA-09@v2`).
//!   - `FrameEncodingOrBoundaryViolation { direction: IpcFrameDirection, detail: IpcDeclarationError }` — untrusted wire frame or boundary product failed [`ipc_port::declaration`] framing, pre-parse size bound, idempotency-scope ([`boundary_wrappers::idempotency_primitives`]), or presence-product conformance (`XA-01@v2`, `XA-09@v2`).
//!   - `PipeDeadlineExceeded { operation: NamedPipeOperationKind, deadline_millis: u64 }` — bounded named-pipe I/O or interactive confirmation wait exceeded the admitted call deadline (`XA-01@v2`).
//!   - `InnerEntropyFailure { entropy_member_id: EntropyIdentifier, source: EntropyError }` — inner [`entropy_port::error`] `EntropyError` raised while drawing a daemon-owned `XA-02@v2` `SingleUsePresenceNonce`, preserved unchanged for reference downcasting.
//!   - `DeclarationFailure(NamedPipeIpcDeclarationError)` — propagates [`crate::declaration`] `NamedPipeIpcDeclarationError` unchanged via `std::error::Error::source`.
//! - Typed parameter structs and split-recovery return (`!Clone` where carrying move-only inputs, zero `Default` impls):
//!   - `NamedPipeIpcErrorConstructorParams { pub cause: NamedPipeIpcErrorCause, pub unconsumed_inputs: IpcUnconsumedInputs }`.
//!   - `NamedPipeWin32IoErrorParams { pub operation: NamedPipeOperationKind, pub win32_error_code: Option<u32>, pub unconsumed_inputs: IpcUnconsumedInputs }`.
//!   - `NamedPipeInnerEntropyErrorParams { pub source: EntropyError, pub unconsumed_inputs: IpcUnconsumedInputs }` (binds `entropy_member_id` to `NAMED_PIPE_INNER_ENTROPY_IDENTIFIER` / `EntropyIdentifier::Os`).
//!   - `NamedPipeIpcErrorSplit { pub error: NamedPipeIpcError, pub unconsumed_inputs: IpcUnconsumedInputs }` — returned by `NamedPipeIpcError::take_unconsumed_inputs(self)` so `into_ipc_error` strips move-only wrappers before boxing `error` into `OpaqueIpcMemberError`.
//! - Uniquely owned, thread-safe, move-only adapter member error `NamedPipeIpcError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, boxing private `cause: NamedPipeIpcErrorCause` and `unconsumed_inputs: IpcUnconsumedInputs` inside private `Box<NamedPipeIpcErrorInner>` to stay pointer-sized below `clippy::result_large_err`):
//!   - Infallible constructors: `NamedPipeIpcError::new(params: NamedPipeIpcErrorConstructorParams) -> Self`, `NamedPipeIpcError::win32_pipe_io(params: NamedPipeWin32IoErrorParams) -> Self`, and `NamedPipeIpcError::from_inner_entropy(params: NamedPipeInnerEntropyErrorParams) -> Self`.
//!   - Inspection and classification: `const fn member_id(&self) -> IpcIdentifier` (always `NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER` / `IpcIdentifier::NamedPipe`), `const fn kind(&self) -> NamedPipeErrorKind`, `const fn cause(&self) -> &NamedPipeIpcErrorCause`, `const fn operation(&self) -> Option<NamedPipeOperationKind>`, `const fn win32_error_code(&self) -> Option<u32>`, `const fn inner_entropy_error(&self) -> Option<&EntropyError>`, `const fn declaration_error(&self) -> Option<&NamedPipeIpcDeclarationError>`, `const fn pre_effect_disposition(&self) -> IpcPreEffectDisposition`, `const fn failed_capability(&self) -> IpcFailedCapability`, `const fn recovery_action(&self) -> IpcRecoveryAction`, and `const fn countered_threat(&self) -> Option<IpcSupplyChainThreatKind>`.
//!   - Unconsumed move-only input inspection and consuming recovery: `const fn unconsumed_inputs(&self) -> &IpcUnconsumedInputs`, `const fn has_unconsumed_inputs(&self) -> bool`, `control_principal_token_secret_form(&self) -> Option<SecretFormDescriptor>`, `presence_nonce_single_use_form(&self) -> Option<SingleUseFormDescriptor>`, `take_unconsumed_inputs(self) -> NamedPipeIpcErrorSplit`, `into_unconsumed_inputs(self) -> IpcUnconsumedInputs`, and `into_ipc_error(self) -> IpcError` (constructing `IpcError::from_pre_effect_member_source` over `PreEffectMemberSourceErrorParams` with `NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER`, the stripped boxed `NamedPipeIpcError`, and the recovered `IpcUnconsumedInputs`).
//!   - Implements secret-free `Display` and form-descriptor-only `Debug` (`XA-04`), `std::error::Error` (`source` returning `Some` for `InnerEntropyFailure`, `DeclarationFailure`, and `FrameEncodingOrBoundaryViolation`, and `None` otherwise), and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` over `NamedPipeIpcErrorCause` (comparing `EntropyError` via its outer `PartialEq`) and constant-time `IpcUnconsumedInputs` equality.
//! - `#[cfg(any(test, feature = "test-support"))]` builders in `mock.rs` (zero enum builders on closed sets and zero `Default` bounds):
//!   - `NamedPipeIpcErrorConstructorParamsOverrides`, `build_named_pipe_ipc_error_constructor_params`, and `build_named_pipe_ipc_error`.
//!   - `NamedPipeWin32IoErrorParamsOverrides`, `build_named_pipe_win32_io_error_params`, and `build_named_pipe_win32_io_error`.
//!   - `NamedPipeInnerEntropyErrorParamsOverrides`, `build_named_pipe_inner_entropy_error_params`, and `build_named_pipe_inner_entropy_error` (taking handed `source: EntropyError` ahead of `overrides`).
//!
//! Branches (`NamedPipeOperationKind` and `NamedPipeErrorKind` canonical `Ord`, `ALL`, `name`, and `wire_code`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `NamedPipeOperationKind::ALL` and `NamedPipeErrorKind::ALL` are inspected across adjacent pairs and inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every variant of both closed sets in strictly ascending `ALL` and nonzero `wire_code` (`1_u8..=9_u8`) order.
//!   Dependency: `Ord::cmp`, `NamedPipeOperationKind::wire_code`, and `NamedPipeErrorKind::wire_code`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders agree identically in strictly ascending order.
//! - `BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE`: Condition: `name(self)` and `wire_code(self)` are invoked on any variant of `NamedPipeOperationKind` or `NamedPipeErrorKind`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`1_u8..=9_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`NamedPipeIpcError::new`, `win32_pipe_io`, `from_inner_entropy`, and read-only inspection accessors):
//! - `BRANCH-ERROR-NEW`: Condition: `NamedPipeIpcError::new(params)` receives any `NamedPipeIpcErrorCause` and `IpcUnconsumedInputs`.
//!   Decision: moves `params.cause` and `params.unconsumed_inputs` into private boxed `NamedPipeIpcErrorInner` custody without copying secret or single-use wrappers.
//!   Dependency: `Box::new`.
//!   Outcome: returns `NamedPipeIpcError` bound to `NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER` (`IpcIdentifier::NamedPipe`).
//! - `BRANCH-ERROR-WIN32-PIPE-IO`: Condition: `NamedPipeIpcError::win32_pipe_io(params)` receives a closed `NamedPipeOperationKind`, optional numeric `win32_error_code: Option<u32>`, and `IpcUnconsumedInputs`.
//!   Decision: constructs `NamedPipeIpcErrorCause::Win32PipeIo { operation: params.operation, win32_error_code: params.win32_error_code }` with zero leaked Win32 handle types and delegates to `NamedPipeIpcError::new`.
//!   Dependency: `NamedPipeIpcError::new`.
//!   Outcome: returns `NamedPipeIpcError` with `kind() == NamedPipeErrorKind::Win32PipeIo`, `operation() == Some(params.operation)`, and `win32_error_code() == params.win32_error_code`.
//! - `BRANCH-ERROR-FROM-INNER-ENTROPY`: Condition: `NamedPipeIpcError::from_inner_entropy(params)` receives an inner `EntropyError` from `entropy-port` and `IpcUnconsumedInputs`.
//!   Decision: wraps `params.source` unchanged inside `NamedPipeIpcErrorCause::InnerEntropyFailure { entropy_member_id: NAMED_PIPE_INNER_ENTROPY_IDENTIFIER, source: params.source }` and delegates to `NamedPipeIpcError::new`.
//!   Dependency: `NamedPipeIpcError::new`.
//!   Outcome: returns `NamedPipeIpcError` with `kind() == NamedPipeErrorKind::InnerEntropyFailure` and `inner_entropy_error() == Some(&EntropyError)`.
//! - `BRANCH-ERROR-INSPECT-ACCESSORS`: Condition: `member_id`, `kind`, `cause`, `operation`, `win32_error_code`, `inner_entropy_error`, or `declaration_error` is called on any `NamedPipeIpcError`.
//!   Decision: exhaustive `match` over `&self.inner.cause` returns `NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER` for `member_id`, the matching `NamedPipeErrorKind` for `kind`, `&self.inner.cause` for `cause`, `Some(operation)` for operation-bearing variants (`Win32PipeIo`, `PipeAccessDeniedOrDaclViolation`, `RemoteClientRejected`, `PipeDeadlineExceeded`) and `None` otherwise, `win32_error_code` for Win32-backed variants and `None` otherwise, `Some(source)` for `InnerEntropyFailure` and `None` otherwise, and `Some(err)` for `DeclarationFailure` and `None` otherwise.
//!   Dependency: none.
//!   Outcome: returns the exact typed metadata or borrowed inner error without cloning or exposing raw OS handles.
//!
//! Branches (`NamedPipeIpcError::pre_effect_disposition`, `failed_capability`, `recovery_action`, and `countered_threat`):
//! - `BRANCH-CLASSIFY-WIN32-PIPE-IO-AND-DEADLINE`: Condition: `self.inner.cause` is `Win32PipeIo { .. }` or `PipeDeadlineExceeded { .. }`.
//!   Decision: exhaustive `match` classifies confined Win32 pipe I/O and bounded deadline timeouts as pre-effect adapter execution failures (`IpcPreEffectDisposition::PreEffectFailure`) with no external supply-chain threat attribution.
//!   Dependency: none.
//!   Outcome: returns `IpcPreEffectDisposition::PreEffectFailure`, `IpcFailedCapability::LocalIpcAdapterExecution`, `IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry`, and `countered_threat() == None`.
//! - `BRANCH-CLASSIFY-DACL-REMOTE-AND-TOKEN-FILE`: Condition: `self.inner.cause` is `PipeAccessDeniedOrDaclViolation { .. }`, `RemoteClientRejected { .. }`, or `TokenFileAccessOrPermissionViolation { .. }`.
//!   Decision: exhaustive `match` classifies owner-only DACL rejections, remote SMB client rejections (`PIPE_REJECT_REMOTE_CLIENTS`), and user-only token-file permission violations as value refusals (`IpcPreEffectDisposition::ValueRefusal`) under control-principal authentication countering `LocalPrivilegeEscalation` (`XA-02@v2`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: returns `IpcPreEffectDisposition::ValueRefusal`, `IpcFailedCapability::ControlPrincipalAuthentication`, `IpcRecoveryAction::AuthenticateAsInstallingControlPrincipal`, and `Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation)`.
//! - `BRANCH-CLASSIFY-FIRST-INSTANCE-SQUATTING`: Condition: `self.inner.cause` is `FirstInstanceSquattingDetected { .. }`.
//!   Decision: exhaustive `match` classifies `FILE_FLAG_FIRST_PIPE_INSTANCE` pipe-squatting detection as `IpcPreEffectDisposition::PreEffectFailure` under local IPC adapter execution countering `LocalPrivilegeEscalation` (`XA-09@v2`).
//!   Dependency: none.
//!   Outcome: returns `IpcPreEffectDisposition::PreEffectFailure`, `IpcFailedCapability::LocalIpcAdapterExecution`, `IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry`, and `Some(IpcSupplyChainThreatKind::LocalPrivilegeEscalation)`.
//! - `BRANCH-CLASSIFY-FRAME-BOUNDARY-AND-DECLARATION`: Condition: `self.inner.cause` is `FrameEncodingOrBoundaryViolation { .. }` or `DeclarationFailure(_)`.
//!   Decision: exhaustive `match` classifies untrusted wire frame, pre-parse size bound, idempotency-scope, and declaration conformance violations as `IpcPreEffectDisposition::ValueRefusal` under frame-boundary validation countering `UntrustedFrameAbuse` (`XA-01@v2`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: returns `IpcPreEffectDisposition::ValueRefusal`, `IpcFailedCapability::FrameBoundaryValidation`, `IpcRecoveryAction::SendValidBoundedIpcFrame`, and `Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse)`.
//! - `BRANCH-CLASSIFY-INNER-ENTROPY`: Condition: `self.inner.cause` is `InnerEntropyFailure { source, .. }`.
//!   Decision: exhaustive `match` maps `source.disposition() == EntropyDisposition::ValueRefusal` to `IpcPreEffectDisposition::ValueRefusal` and all other `EntropyDisposition` variants (`PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) to `IpcPreEffectDisposition::PreEffectFailure` (since `NAMED_PIPE_PERFORMS_IRREVERSIBLE_EFFECT` is `false`), classifying daemon-owned nonce-generation failures under interactive presence confirmation with `None` threat attribution (`XA-02@v2`).
//!   Dependency: `EntropyError::disposition`.
//!   Outcome: returns `IpcPreEffectDisposition` (`ValueRefusal` or `PreEffectFailure`), `IpcFailedCapability::InteractivePresenceConfirmation`, `IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface`, and `countered_threat() == None`.
//!
//! Branches (`NamedPipeIpcError` unconsumed-input inspection, split/move recovery, and `into_ipc_error` boundary conversion):
//! - `BRANCH-UNCONSUMED-INPUTS-INSPECT-AND-FORMS`: Condition: `unconsumed_inputs`, `has_unconsumed_inputs`, `control_principal_token_secret_form`, or `presence_nonce_single_use_form` is called on `NamedPipeIpcError`.
//!   Decision: borrows `&self.inner.unconsumed_inputs` and delegates emptiness and form-descriptor inspection to `IpcUnconsumedInputs` without consuming move-only wrappers or touching raw secret/nonce bytes.
//!   Dependency: `IpcUnconsumedInputs::is_empty`, `IpcUnconsumedInputs::control_principal_token_secret_form`, and `IpcUnconsumedInputs::presence_nonce_single_use_form`.
//!   Outcome: returns `&IpcUnconsumedInputs`, `!is_empty()`, `Option<SecretFormDescriptor>`, or `Option<SingleUseFormDescriptor>`.
//! - `BRANCH-TAKE-AND-INTO-UNCONSUMED-INPUTS`: Condition: `take_unconsumed_inputs(self)` or `into_unconsumed_inputs(self)` is called on `NamedPipeIpcError`.
//!   Decision: moves `self.inner.unconsumed_inputs` out by value; `take_unconsumed_inputs` replaces the inner slot with `IpcUnconsumedInputs::empty()` and returns `NamedPipeIpcErrorSplit { error, unconsumed_inputs }`, while `into_unconsumed_inputs` drops `self.inner.cause` and returns `IpcUnconsumedInputs`.
//!   Dependency: `IpcUnconsumedInputs::empty`.
//!   Outcome: recovers the move-only `IpcControlPrincipalProduct` and `SingleUsePresenceNonce` with zero wrapper duplication.
//! - `BRANCH-INTO-IPC-ERROR`: Condition: `into_ipc_error(self)` converts a `NamedPipeIpcError` to the concrete-independent `ipc-port` family error.
//!   Decision: computes `disposition = self.pre_effect_disposition()`, splits `self` via `self.take_unconsumed_inputs()` so the boxed member source holds `IpcUnconsumedInputs::empty()`, boxes `split.error` into `OpaqueIpcMemberError` via implicit unsized coercion (zero `as` casts, zero `Arc`/`Rc`), and constructs `IpcError::from_pre_effect_member_source` with `member_id: NAMED_PIPE_DECLARATION_MEMBER_IDENTIFIER` (`IpcIdentifier::NamedPipe`) and `split.unconsumed_inputs`.
//!   Dependency: `NamedPipeIpcError::pre_effect_disposition`, `NamedPipeIpcError::take_unconsumed_inputs`, `Box::new`, and `IpcError::from_pre_effect_member_source`.
//!   Outcome: returns `IpcError` carrying the pre-effect disposition, `Some(IpcIdentifier::NamedPipe)`, downcast-recoverable `NamedPipeIpcError` (preserving any inner `EntropyError`), and moved `IpcUnconsumedInputs`.
//!
//! Branches (`NamedPipeIpcError` `Display`, `Debug`, `std::error::Error::source`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq`):
//! - `BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE`: Condition: `NamedPipeIpcError` is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: exhaustive `match` over `&self.inner.cause` writes closed `NamedPipeErrorKind::name`, `NamedPipeOperationKind::name`, numeric Win32 codes, deadlines, or delegated secret-free inner error `Display`/`Debug`, plus form-descriptor-only `IpcUnconsumedInputs` rendering (`XA-04`), never emitting raw secret token bytes, nonce bytes, or Win32 handle pointers.
//!   Dependency: `NamedPipeErrorKind::name`, `NamedPipeOperationKind::name`, `IpcFrameDirection::name`, `EntropyIdentifier::name`, `IpcDeclarationError::fmt`, `EntropyError::fmt`, `NamedPipeIpcDeclarationError::fmt`, and `IpcUnconsumedInputs` metadata formatting.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-CHAIN`: Condition: `std::error::Error::source(&self)` is called on `NamedPipeIpcError`.
//!   Decision: exhaustive `match` returns `Some(source)` for `InnerEntropyFailure { source, .. }`, `Some(err)` for `DeclarationFailure(err)`, `Some(detail)` for `FrameEncodingOrBoundaryViolation { detail, .. }`, and `None` for Win32-code and deadline variants without leaking `std::io::Error` or OS handles.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>` enabling reference downcasting to `EntropyError`, `NamedPipeIpcDeclarationError`, or `IpcDeclarationError`.
//! - `BRANCH-TEST-PARTIAL-EQ`: Condition: two `NamedPipeIpcError` values are compared under `#[cfg(any(test, feature = "test-support"))]` `PartialEq::eq`.
//!   Decision: compares `self.inner.cause` structurally (delegating `InnerEntropyFailure` to `EntropyError::eq`) and `self.inner.unconsumed_inputs` via constant-time `IpcUnconsumedInputs::eq`.
//!   Dependency: `EntropyError::eq` and `IpcUnconsumedInputs::eq`.
//!   Outcome: returns `true` iff both cause variants and unconsumed-input wrappers match.
