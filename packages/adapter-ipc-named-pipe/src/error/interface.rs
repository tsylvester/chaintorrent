//! Public closed-set identifiers, member error cause union, constructor parameters, split-recovery return, and uniquely owned [`NamedPipeIpcError`] surface for [`super`].

use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::EntropyError;
use ipc_port::declaration::{IpcDeclarationError, IpcFrameDirection};
use ipc_port::error::IpcUnconsumedInputs;

use crate::declaration::NamedPipeIpcDeclarationError;

/// Closed Win32 named-pipe boundary step identifier naming where a failure occurred without exposing OS handles (`1_u8..=9_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE
/// // Contract: NamedPipeOperationKind::ALL is ordered in strictly ascending Ord and nonzero wire_code order with canonical snake-case names.
/// // Arrange: iterate over NamedPipeOperationKind::ALL.
/// // Act: inspect name() and wire_code() across adjacent elements.
/// // Assert: first and last variants match canonical spellings and wire codes 1..=9 in ascending order.
/// use adapter_ipc_named_pipe::error::NamedPipeOperationKind;
///
/// // Arrange
/// let all = NamedPipeOperationKind::ALL;
///
/// // Act
/// let first = (all[0].name(), all[0].wire_code());
/// let last = (all[8].name(), all[8].wire_code());
///
/// // Assert
/// assert_eq!(first, ("create_pipe_instance", 1_u8));
/// assert_eq!(last, ("close_pipe_instance", 9_u8));
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code()));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamedPipeOperationKind {
    /// Creating a local Windows named-pipe server instance (`"create_pipe_instance"`, `1_u8`).
    CreatePipeInstance,
    /// Connecting a local client handle to the named-pipe instance (`"connect_client"`, `2_u8`).
    ConnectClient,
    /// Verifying protected owner-only DACL and caller ACL posture (`"verify_client_acl"`, `3_u8`).
    VerifyClientAcl,
    /// Reading a bounded canonical IPC wire frame from the named pipe (`"read_frame"`, `4_u8`).
    ReadFrame,
    /// Writing a bounded canonical IPC wire frame to the named pipe (`"write_frame"`, `5_u8`).
    WriteFrame,
    /// Reading and validating the holder-permissioned user-only token file (`"read_token_file"`, `6_u8`).
    ReadTokenFile,
    /// Drawing a daemon-owned `XA-02@v2` single-use local-presence nonce (`"issue_presence_nonce"`, `7_u8`).
    IssuePresenceNonce,
    /// Observing interactive `XA-02@v2` confirmation on a daemon-owned surface (`"confirm_local_presence"`, `8_u8`).
    ConfirmLocalPresence,
    /// Closing a local Windows named-pipe handle during teardown (`"close_pipe_instance"`, `9_u8`).
    ClosePipeInstance,
}

/// Closed classification of [`NamedPipeIpcErrorCause`] arms (`1_u8..=9_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE
/// // Contract: NamedPipeErrorKind::ALL is ordered in strictly ascending Ord and nonzero wire_code order with canonical snake-case names.
/// // Arrange: iterate over NamedPipeErrorKind::ALL.
/// // Act: inspect name() and wire_code() across adjacent elements.
/// // Assert: first and last variants match canonical spellings and wire codes 1..=9 in ascending order.
/// use adapter_ipc_named_pipe::error::NamedPipeErrorKind;
///
/// // Arrange
/// let all = NamedPipeErrorKind::ALL;
///
/// // Act
/// let first = (all[0].name(), all[0].wire_code());
/// let last = (all[8].name(), all[8].wire_code());
///
/// // Assert
/// assert_eq!(first, ("win32_pipe_io", 1_u8));
/// assert_eq!(last, ("declaration_failure", 9_u8));
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code()));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamedPipeErrorKind {
    /// Confined Win32 named-pipe I/O or handle-lifecycle failure (`"win32_pipe_io"`, `1_u8`).
    Win32PipeIo,
    /// Protected owner-only DACL or pipe access-denied rejection (`"pipe_access_denied_or_dacl_violation"`, `2_u8`).
    PipeAccessDeniedOrDaclViolation,
    /// Remote SMB/network client refusal under `PIPE_REJECT_REMOTE_CLIENTS` (`"remote_client_rejected"`, `3_u8`).
    RemoteClientRejected,
    /// First-instance pipe-squatting detection under `FILE_FLAG_FIRST_PIPE_INSTANCE` (`"first_instance_squatting_detected"`, `4_u8`).
    FirstInstanceSquattingDetected,
    /// Holder-permissioned user-only token-file access or ACL violation (`"token_file_access_or_permission_violation"`, `5_u8`).
    TokenFileAccessOrPermissionViolation,
    /// Untrusted wire frame, pre-parse size bound, idempotency-scope, or boundary product violation (`"frame_encoding_or_boundary_violation"`, `6_u8`).
    FrameEncodingOrBoundaryViolation,
    /// Bounded named-pipe I/O or presence-confirmation deadline timeout (`"pipe_deadline_exceeded"`, `7_u8`).
    PipeDeadlineExceeded,
    /// Inner `entropy-port` failure while drawing a daemon-owned presence nonce (`"inner_entropy_failure"`, `8_u8`).
    InnerEntropyFailure,
    /// Static `adapter-ipc-named-pipe/declaration` failure propagated unchanged (`"declaration_failure"`, `9_u8`).
    DeclarationFailure,
}

/// Closed member error cause union confining Win32 handles locally and preserving inner errors unchanged (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum NamedPipeIpcErrorCause {
    /// Confined Win32 named-pipe I/O or handle-lifecycle failure carrying only the closed operation step and optional raw Win32 status code.
    Win32PipeIo {
        /// Closed named-pipe operation step that failed.
        operation: NamedPipeOperationKind,
        /// Optional raw Win32 numeric error code without leaking `std::io::Error` or OS handles.
        win32_error_code: Option<u32>,
    },
    /// Client or server principal failed protected owner-only DACL (`D:P(A;;GA;;;OW)`) enforcement (`XA-02@v2`, `XA-09@v2`).
    PipeAccessDeniedOrDaclViolation {
        /// Closed named-pipe operation step where ACL enforcement failed.
        operation: NamedPipeOperationKind,
        /// Optional raw Win32 numeric error code.
        win32_error_code: Option<u32>,
    },
    /// Remote SMB/network client refused under `PIPE_REJECT_REMOTE_CLIENTS` (`XA-02@v2`, `XA-09@v2`).
    RemoteClientRejected {
        /// Closed named-pipe operation step where the remote client was rejected.
        operation: NamedPipeOperationKind,
        /// Optional raw Win32 numeric error code.
        win32_error_code: Option<u32>,
    },
    /// `FILE_FLAG_FIRST_PIPE_INSTANCE` detected an existing squatted pipe instance under `\\.\pipe\` (`XA-09@v2`).
    FirstInstanceSquattingDetected {
        /// Optional raw Win32 numeric error code.
        win32_error_code: Option<u32>,
    },
    /// Holder-permissioned `UserOnlyTokenFile` could not be opened or failed owner-only ACL inspection (`XA-02@v2`, `XA-09@v2`).
    TokenFileAccessOrPermissionViolation {
        /// Optional raw Win32 numeric error code.
        win32_error_code: Option<u32>,
    },
    /// Untrusted wire frame or boundary product failed [`ipc_port::declaration`] framing, pre-parse size bound, idempotency-scope, or presence-product conformance (`XA-01@v2`, `XA-09@v2`).
    FrameEncodingOrBoundaryViolation {
        /// Direction (`Inbound` or `Outbound`) of the non-conforming frame.
        direction: IpcFrameDirection,
        /// Propagated [`IpcDeclarationError`] preserved unchanged for `std::error::Error::source`.
        detail: IpcDeclarationError,
    },
    /// Bounded named-pipe I/O or interactive confirmation wait exceeded the admitted call deadline (`XA-01@v2`).
    PipeDeadlineExceeded {
        /// Closed named-pipe operation step that timed out.
        operation: NamedPipeOperationKind,
        /// Admitted call deadline in milliseconds that elapsed.
        deadline_millis: u64,
    },
    /// Inner [`entropy_port::error`] `EntropyError` raised while drawing a daemon-owned `XA-02@v2` `SingleUsePresenceNonce`, preserved unchanged for reference downcasting.
    InnerEntropyFailure {
        /// Selected inner `entropy-port` member identifier (`EntropyIdentifier::Os`).
        entropy_member_id: EntropyIdentifier,
        /// Inner [`EntropyError`] preserved unchanged for reference downcasting.
        source: EntropyError,
    },
    /// Propagates [`NamedPipeIpcDeclarationError`] unchanged via `std::error::Error::source`.
    DeclarationFailure(NamedPipeIpcDeclarationError),
}

/// Constructor parameters for [`NamedPipeIpcError::new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NamedPipeIpcErrorConstructorParams {
    /// Closed named-pipe error cause.
    pub cause: NamedPipeIpcErrorCause,
    /// Unconsumed move-only boundary inputs retained for pre-effect recovery.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Constructor parameters for [`NamedPipeIpcError::win32_pipe_io`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NamedPipeWin32IoErrorParams {
    /// Closed named-pipe operation step that failed.
    pub operation: NamedPipeOperationKind,
    /// Optional raw Win32 numeric status code.
    pub win32_error_code: Option<u32>,
    /// Unconsumed move-only boundary inputs retained for pre-effect recovery.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Constructor parameters for [`NamedPipeIpcError::from_inner_entropy`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NamedPipeInnerEntropyErrorParams {
    /// Inner [`EntropyError`] preserved unchanged for `std::error::Error::source` downcasting.
    pub source: EntropyError,
    /// Unconsumed move-only boundary inputs retained for pre-effect recovery.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Split-recovery return value produced by [`NamedPipeIpcError::take_unconsumed_inputs`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NamedPipeIpcErrorSplit {
    /// Input-stripped [`NamedPipeIpcError`] ready to be boxed into `OpaqueIpcMemberError`.
    pub error: NamedPipeIpcError,
    /// Unconsumed move-only boundary inputs extracted by move without duplicating wrappers.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

pub(super) struct NamedPipeIpcErrorInner {
    pub(super) cause: NamedPipeIpcErrorCause,
    pub(super) unconsumed_inputs: IpcUnconsumedInputs,
}

/// Uniquely owned, thread-safe, move-only `adapter-ipc-named-pipe` member error confining Win32 handles locally and carrying pre-effect unconsumed boundary inputs (`!Clone`, `!Copy`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-ERROR-WIN32-PIPE-IO, BRANCH-ERROR-INSPECT-ACCESSORS, BRANCH-CLASSIFY-WIN32-PIPE-IO-AND-DEADLINE, BRANCH-INTO-IPC-ERROR, BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE
/// // Contract: NamedPipeIpcError::win32_pipe_io confines Win32 status codes locally and converts via into_ipc_error into a downcast-recoverable IpcError with secret-free Display.
/// // Arrange: NamedPipeWin32IoErrorParams for CreatePipeInstance with Win32 code 5 and empty unconsumed inputs.
/// // Act: construct NamedPipeIpcError, inspect metadata and classification, convert via into_ipc_error, and downcast the boxed member source.
/// // Assert: member_id is NamedPipe, classification is PreEffectFailure/LocalIpcAdapterExecution, and IpcError downcasts back to NamedPipeIpcError with Win32PipeIo kind and code 5.
/// use adapter_ipc_named_pipe::error::{
///     NamedPipeErrorKind, NamedPipeIpcError, NamedPipeOperationKind, NamedPipeWin32IoErrorParams,
/// };
/// use ipc_port::declaration::IpcIdentifier;
/// use ipc_port::error::{
///     IpcDisposition, IpcFailedCapability, IpcPreEffectDisposition, IpcRecoveryAction,
///     IpcUnconsumedInputs,
/// };
///
/// // Arrange
/// let params = NamedPipeWin32IoErrorParams {
///     operation: NamedPipeOperationKind::CreatePipeInstance,
///     win32_error_code: Some(5),
///     unconsumed_inputs: IpcUnconsumedInputs::empty(),
/// };
///
/// // Act
/// let error = NamedPipeIpcError::win32_pipe_io(params);
/// let display = format!("{error}");
/// let member_id = error.member_id();
/// let disposition = error.pre_effect_disposition();
/// let capability = error.failed_capability();
/// let recovery = error.recovery_action();
/// let ipc_error = error.into_ipc_error();
/// let downcast = ipc_error.downcast_member_source::<NamedPipeIpcError>();
///
/// // Assert
/// assert_eq!(member_id, IpcIdentifier::NamedPipe);
/// assert_eq!(disposition, IpcPreEffectDisposition::PreEffectFailure);
/// assert_eq!(capability, IpcFailedCapability::LocalIpcAdapterExecution);
/// assert_eq!(recovery, IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry);
/// assert!(display.contains("win32_pipe_io"));
/// assert!(display.contains("create_pipe_instance"));
/// assert_eq!(ipc_error.disposition(), IpcDisposition::PreEffectFailure);
/// assert_eq!(ipc_error.member_id(), Some(IpcIdentifier::NamedPipe));
/// assert_eq!(downcast.map(NamedPipeIpcError::kind), Some(NamedPipeErrorKind::Win32PipeIo));
/// assert_eq!(downcast.and_then(NamedPipeIpcError::win32_error_code), Some(5));
/// ```
///
/// ```
/// // Covers: XA-02@v2, XA-04, BRANCH-ERROR-FROM-INNER-ENTROPY, BRANCH-CLASSIFY-INNER-ENTROPY, BRANCH-ERROR-SOURCE-CHAIN
/// // Contract: NamedPipeIpcError::from_inner_entropy preserves inner EntropyError unchanged for std::error::Error::source traversal and maps ValueRefusal to IpcPreEffectDisposition::ValueRefusal.
/// // Arrange: a ValueRefusal EntropyError and empty IpcUnconsumedInputs.
/// // Act: construct NamedPipeIpcError::from_inner_entropy and inspect inner_entropy_error(), source(), and pre_effect_disposition().
/// // Assert: kind is InnerEntropyFailure, disposition is ValueRefusal, capability is InteractivePresenceConfirmation, and Error::source downcasts to EntropyError.
/// use std::error::Error;
/// use adapter_ipc_named_pipe::error::{
///     NamedPipeErrorKind, NamedPipeInnerEntropyErrorParams, NamedPipeIpcError,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams, EntropySlot,
/// };
/// use ipc_port::error::{
///     IpcFailedCapability, IpcPreEffectDisposition, IpcRecoveryAction, IpcUnconsumedInputs,
/// };
///
/// // Arrange
/// let entropy_err = EntropyError::from_refusal_detail(EntropyRefusalParams {
///     disposition: EntropyDisposition::ValueRefusal,
///     detail: EntropyRefusalDetail::ReceiptFormRefusal {
///         expected_slot: EntropySlot::RandomBytes,
///     },
/// });
///
/// // Act
/// let error = NamedPipeIpcError::from_inner_entropy(NamedPipeInnerEntropyErrorParams {
///     source: entropy_err,
///     unconsumed_inputs: IpcUnconsumedInputs::empty(),
/// });
/// let downcast_source = error.source().and_then(|src| src.downcast_ref::<EntropyError>());
///
/// // Assert
/// assert_eq!(error.kind(), NamedPipeErrorKind::InnerEntropyFailure);
/// assert_eq!(error.pre_effect_disposition(), IpcPreEffectDisposition::ValueRefusal);
/// assert_eq!(error.failed_capability(), IpcFailedCapability::InteractivePresenceConfirmation);
/// assert_eq!(error.recovery_action(), IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface);
/// assert_eq!(error.countered_threat(), None);
/// assert!(error.inner_entropy_error().is_some());
/// assert_eq!(downcast_source.map(EntropyError::disposition), Some(EntropyDisposition::ValueRefusal));
/// ```
pub struct NamedPipeIpcError {
    pub(super) inner: Box<NamedPipeIpcErrorInner>,
}
