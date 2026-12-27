//! Public constants, closed error identifiers, bounded engine diagnostic summary, error cause,
//! typed constructor parameter structs, [`RqbitTransportError`], and
//! [`RqbitTransportErrorValidationError`] for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::HashingError;
use transport_port::declaration::TransportOperationKind;
use transport_port::error::{
    TransportDisposition, TransportInterruptionReason, TransportNetworkOperationKind,
    TransportObjectErrorScope, TransportResumableWindowProgress,
};

use crate::declaration::RqbitTransportDeclarationError;

/// Maximum UTF-8 byte length for a trimmed secret-free engine diagnostic summary (`512` bytes,
/// `XA-04@v4`).
pub const MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES: usize = 512;

/// Closed identifier naming every closed identifier domain in [`super`] for typed unknown-name
/// and invalid-wire-code boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitErrorDomain {
    /// Closed [`RqbitErrorDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`RqbitFailureCategory`] domain (`"category"`, wire code `2`).
    Category,
    /// Closed [`RqbitRecoveryAction`] domain (`"recovery"`, wire code `3`).
    Recovery,
    /// Closed [`RqbitEngineFaultKind`] domain (`"engine_fault"`, wire code `4`).
    EngineFault,
    /// Closed [`RqbitVerificationDefectKind`] domain (`"verification_defect"`, wire code `5`).
    VerificationDefect,
}

/// Two-arm boundary admission return type for [`RqbitErrorDomain`].
pub type RqbitErrorDomainAdmissionReturn =
    Result<RqbitErrorDomain, RqbitTransportErrorValidationError>;

/// Closed identifier naming the exact failed capability across adapter boundaries (`XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitFailureCategory {
    /// Pre-call declaration, holder-scope, or stage-plan admission refusal (`"declaration_refusal"`, wire code `1`).
    DeclarationRefusal,
    /// Inner `hashing-port` call failure (`"hashing_failure"`, wire code `2`).
    HashingFailure,
    /// Inner `clock-port` call failure (`"clock_fault"`, wire code `3`).
    ClockFault,
    /// Post-SHA-1 streaming Merkle piece or root-leaf verification refusal (`"merkle_verification"`, wire code `4`).
    MerkleVerification,
    /// Confined private transport-engine runtime failure (`"engine_operation"`, wire code `5`).
    EngineOperation,
    /// Clean resumable network transfer interruption (`"transfer_interruption"`, wire code `6`).
    TransferInterruption,
}

/// Two-arm boundary admission return type for [`RqbitFailureCategory`].
pub type RqbitFailureCategoryAdmissionReturn =
    Result<RqbitFailureCategory, RqbitTransportErrorValidationError>;

/// Closed identifier naming the safe secret-free recovery action with zero insecure bypass
/// suggestions (`XA-04@v4`, `SW-06@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitRecoveryAction {
    /// Reconcile static declaration, holder scope, or metadata inputs (`"reconcile_declaration"`, wire code `1`).
    ReconcileDeclaration,
    /// Resume acquisition or staging over the remaining missing-piece window (`"resume_missing_window"`, wire code `2`).
    ResumeMissingWindow,
    /// Refresh candidate peer list from discovery before retrying (`"refresh_peer_candidates"`, wire code `3`).
    RefreshPeerCandidates,
    /// Discard unverified piece or slice bytes without writing to storage (`"discard_unverified_piece"`, wire code `4`).
    DiscardUnverifiedPiece,
    /// Inspect inner `clock-port` service health and authority scope (`"inspect_clock_service"`, wire code `5`).
    InspectClockService,
    /// Restart the private transport session before retrying (`"restart_transport_session"`, wire code `6`).
    RestartTransportSession,
}

/// Two-arm boundary admission return type for [`RqbitRecoveryAction`].
pub type RqbitRecoveryActionAdmissionReturn =
    Result<RqbitRecoveryAction, RqbitTransportErrorValidationError>;

/// Closed identifier classifying confined private transport-engine failures without exposing
/// vendor types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitEngineFaultKind {
    /// Transport session is closed or unavailable (`"session_unavailable"`, wire code `1`).
    SessionUnavailable,
    /// Listening socket bind port was refused (`"bind_port_refused"`, wire code `2`).
    BindPortRefused,
    /// Torrent metadata framing failed validation (`"torrent_metadata_invalid"`, wire code `3`).
    TorrentMetadataInvalid,
    /// Required peer transport encryption could not be negotiated (`"peer_encryption_required"`, wire code `4`).
    PeerEncryptionRequired,
    /// Local storage I/O was blocked during transfer (`"storage_io_blocked"`, wire code `5`).
    StorageIoBlocked,
    /// Unexpected runtime trap was contained at the engine boundary (`"runtime_trap_contained"`, wire code `6`).
    RuntimeTrapContained,
}

/// Two-arm boundary admission return type for [`RqbitEngineFaultKind`].
pub type RqbitEngineFaultKindAdmissionReturn =
    Result<RqbitEngineFaultKind, RqbitTransportErrorValidationError>;

/// Closed identifier classifying post-SHA-1 streaming Merkle piece and `EmptyObjectRootLeaf`
/// verification failures before storage (`SW-01@v3`, `EC-02@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitVerificationDefectKind {
    /// Streaming Merkle inclusion or Bao proof failed against the authenticated `MerkleRoot` (`"merkle_proof_mismatch"`, wire code `1`).
    MerkleProofMismatch,
    /// Trailing or `0`-byte `EmptyObjectRootLeaf` length disagreed with committed extent (`"empty_leaf_length_invalid"`, wire code `2`).
    EmptyLeafLengthInvalid,
    /// Verified slices failed to cover the exact piece byte span (`"piece_span_divergence"`, wire code `3`).
    PieceSpanDivergence,
    /// Outboard header disagreed with target object root or byte extent (`"outboard_header_disagreement"`, wire code `4`).
    OutboardHeaderDisagreement,
    /// Commitment scheme alignment broke between verifier and target object (`"scheme_alignment_broken"`, wire code `5`).
    SchemeAlignmentBroken,
}

/// Two-arm boundary admission return type for [`RqbitVerificationDefectKind`].
pub type RqbitVerificationDefectKindAdmissionReturn =
    Result<RqbitVerificationDefectKind, RqbitTransportErrorValidationError>;

/// Boundary constructor parameters for [`RqbitEngineDiagnosticSummary::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RqbitEngineDiagnosticSummaryParams<'a> {
    /// Raw unvalidated diagnostic summary text to trim and bound.
    pub raw_summary: &'a str,
}

/// Two-arm boundary admission return type for [`RqbitEngineDiagnosticSummary::try_new`].
pub type RqbitEngineDiagnosticSummaryTryNewReturn =
    Result<RqbitEngineDiagnosticSummary, RqbitTransportErrorValidationError>;

/// Bounded secret-free engine diagnostic summary (`1..=MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES`
/// trimmed UTF-8 bytes, `XA-04@v4`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RqbitEngineDiagnosticSummary {
    pub(super) summary: String,
}

/// Closed adapter error cause confining private transport-engine failures while preserving inner
/// `HashingError`, `ClockError`, and `RqbitTransportDeclarationError` causes unchanged.
#[derive(Debug, PartialEq, Eq)]
pub enum RqbitTransportErrorCause {
    /// Pre-call declaration, holder-scope, or stage-plan admission failure preserved unchanged.
    Declaration(RqbitTransportDeclarationError),
    /// Inner `hashing-port` call failure carrying operation kind and boxed [`HashingError`] unchanged.
    Hashing {
        /// Inner `hashing-port` operation that failed.
        operation: HashingOperationKind,
        /// Intact boxed [`HashingError`].
        source: Box<HashingError>,
    },
    /// Inner `clock-port` call failure carrying operation kind and boxed [`ClockError`] unchanged.
    Clock {
        /// Inner `clock-port` operation that failed.
        operation: ClockOperationKind,
        /// Intact boxed [`ClockError`].
        source: Box<ClockError>,
    },
    /// Post-SHA-1 streaming Merkle piece or `EmptyObjectRootLeaf` verification refusal before storage (`SW-01@v3`, `EC-02@v3`).
    Verification {
        /// Closed streaming Merkle verification defect kind.
        defect: RqbitVerificationDefectKind,
        /// Target ciphertext or independent header-sidecar identity scope.
        object_scope: Box<TransportObjectErrorScope>,
        /// Offending piece index (`None` for `0`-byte `EmptyObjectRootLeaf`, `Some(piece_index)` for a piece).
        offending_piece_index: Option<u64>,
    },
    /// Private transport-engine runtime failure confined behind closed fault kind and bounded summary.
    Engine {
        /// Closed private transport-engine fault kind.
        fault: RqbitEngineFaultKind,
        /// Bounded secret-free diagnostic summary.
        summary: RqbitEngineDiagnosticSummary,
    },
    /// Clean network acquisition or seed-staging interruption preserving verified resumable window progress (`SW-06@v2`).
    Interruption {
        /// Narrowed network transport operation that was interrupted.
        network_operation: TransportNetworkOperationKind,
        /// Target ciphertext or independent header-sidecar identity scope.
        object_scope: Box<TransportObjectErrorScope>,
        /// Closed network interruption reason.
        reason: TransportInterruptionReason,
        /// Validated resumable piece-window progress snapshot.
        progress: TransportResumableWindowProgress,
    },
}

/// Boundary constructor parameters for [`RqbitTransportError::try_new`].
#[derive(Debug, PartialEq, Eq)]
pub struct RqbitTransportErrorConstructorParams {
    /// Optional transport operation kind active when the failure occurred.
    pub operation_kind: Option<TransportOperationKind>,
    /// Concrete-independent transport failure disposition.
    pub disposition: TransportDisposition,
    /// Safe secret-free recovery action for callers.
    pub recovery_action: RqbitRecoveryAction,
    /// Closed adapter error cause.
    pub cause: RqbitTransportErrorCause,
}

/// Two-arm boundary admission return type for [`RqbitTransportError::try_new`].
pub type RqbitTransportErrorTryNewReturn =
    Result<RqbitTransportError, RqbitTransportErrorValidationError>;

/// Typed parameters for [`RqbitTransportError::from_declaration_error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RqbitDeclarationErrorParams {
    /// Optional transport operation kind active when declaration validation failed.
    pub operation_kind: Option<TransportOperationKind>,
    /// Intact [`RqbitTransportDeclarationError`] preserved unchanged.
    pub error: RqbitTransportDeclarationError,
}

/// Typed parameters for [`RqbitTransportError::from_hashing_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct RqbitHashingErrorParams {
    /// Optional transport operation kind invoking inner `hashing-port`.
    pub transport_operation: Option<TransportOperationKind>,
    /// Inner `hashing-port` operation that failed.
    pub hashing_operation: HashingOperationKind,
    /// Intact [`HashingError`] preserved unchanged.
    pub source: HashingError,
}

/// Typed parameters for [`RqbitTransportError::from_clock_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct RqbitClockErrorParams {
    /// Optional transport operation kind invoking inner `clock-port`.
    pub transport_operation: Option<TransportOperationKind>,
    /// Inner `clock-port` operation that failed.
    pub clock_operation: ClockOperationKind,
    /// Intact [`ClockError`] preserved unchanged.
    pub source: ClockError,
}

/// Typed parameters for [`RqbitTransportError::from_verification_defect`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RqbitVerificationDefectParams {
    /// Optional transport operation kind performing streaming Merkle verification.
    pub operation_kind: Option<TransportOperationKind>,
    /// Closed streaming Merkle verification defect kind.
    pub defect: RqbitVerificationDefectKind,
    /// Target ciphertext or independent header-sidecar identity scope.
    pub object_scope: TransportObjectErrorScope,
    /// Offending piece index (`None` for `0`-byte `EmptyObjectRootLeaf`, `Some(piece_index)` for a piece).
    pub offending_piece_index: Option<u64>,
}

/// Typed parameters for [`RqbitTransportError::from_engine_fault`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RqbitEngineFaultParams {
    /// Optional transport operation kind active when the engine fault occurred.
    pub operation_kind: Option<TransportOperationKind>,
    /// Closed private transport-engine fault kind.
    pub fault: RqbitEngineFaultKind,
    /// Bounded secret-free diagnostic summary.
    pub summary: RqbitEngineDiagnosticSummary,
}

/// Typed parameters for [`RqbitTransportError::from_transfer_interruption`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RqbitTransferInterruptionParams {
    /// Narrowed network transport operation that was interrupted.
    pub network_operation: TransportNetworkOperationKind,
    /// Target ciphertext or independent header-sidecar identity scope.
    pub object_scope: TransportObjectErrorScope,
    /// Closed network interruption reason.
    pub reason: TransportInterruptionReason,
    /// Validated resumable piece-window progress snapshot.
    pub progress: TransportResumableWindowProgress,
}

/// Uniquely owned thread-safe member error for `adapter-transport-rqbit`
/// (`TransportIdentifier::Rqbit`, `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`,
/// zero raw secret bytes, zero production `Default`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4, BRANCH-ERR-FROM-ENGINE-FAULT, BRANCH-ERR-INTO-TRANSPORT-ERROR, BRANCH-ERR-INSPECT-METADATA-AND-INNER-SOURCES, BRANCH-ENGINE-SUMMARY-ADMITTED
/// // Contract: RqbitTransportError::from_engine_fault confines private engine faults behind bounded secret-free summaries and lifts unchanged into TransportError recoverable by downcast_member_source_ref.
/// // Arrange: a bounded engine diagnostic summary and RqbitEngineFaultParams for RqbitEngineFaultKind::SessionUnavailable.
/// // Act: construct RqbitTransportError via from_engine_fault, inspect metadata, lift via into_transport_error, and downcast.
/// // Assert: disposition is PreEffectFailure, recovery_action is RestartTransportSession, and downcast recovers the exact RqbitTransportError.
/// use adapter_transport_rqbit::error::{
///     RqbitEngineDiagnosticSummary, RqbitEngineDiagnosticSummaryParams, RqbitEngineFaultKind,
///     RqbitEngineFaultParams, RqbitFailureCategory, RqbitRecoveryAction, RqbitTransportError,
///     RqbitTransportErrorValidationError,
/// };
/// use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
/// use transport_port::error::TransportDisposition;
///
/// // Arrange
/// let summary = RqbitEngineDiagnosticSummary::try_new(RqbitEngineDiagnosticSummaryParams {
///     raw_summary: "  session closed cleanly  ",
/// })?;
/// let expected = RqbitTransportError::from_engine_fault(RqbitEngineFaultParams {
///     operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
///     fault: RqbitEngineFaultKind::SessionUnavailable,
///     summary: summary.clone(),
/// });
///
/// // Act
/// let err = RqbitTransportError::from_engine_fault(RqbitEngineFaultParams {
///     operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
///     fault: RqbitEngineFaultKind::SessionUnavailable,
///     summary,
/// });
/// let category = err.category();
/// let disposition = err.disposition();
/// let recovery_action = err.recovery_action();
/// let lifted = err.into_transport_error();
/// let recovered = lifted.downcast_member_source_ref::<RqbitTransportError>();
///
/// // Assert
/// assert_eq!(category, RqbitFailureCategory::EngineOperation);
/// assert_eq!(disposition, TransportDisposition::PreEffectFailure);
/// assert_eq!(recovery_action, RqbitRecoveryAction::RestartTransportSession);
/// assert_eq!(lifted.member_identifier(), Some(TransportIdentifier::Rqbit));
/// assert_eq!(recovered, Some(&expected));
/// # Ok::<(), RqbitTransportErrorValidationError>(())
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct RqbitTransportError {
    pub(super) operation_kind: Option<TransportOperationKind>,
    pub(super) disposition: TransportDisposition,
    pub(super) recovery_action: RqbitRecoveryAction,
    pub(super) cause: RqbitTransportErrorCause,
}

/// Distinct boundary validation error for closed identifier admission, engine diagnostic summary
/// bounding, and [`RqbitTransportError::try_new`] consistency checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RqbitTransportErrorValidationError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedName {
        /// Closed identifier domain whose spelling table rejected `unrecognized_name`.
        domain: RqbitErrorDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no nonzero variant in `domain`.
    InvalidWireCode {
        /// Closed identifier domain whose wire-code table rejected `wire_code`.
        domain: RqbitErrorDomain,
        /// Unrecognized `u8` wire code (`0_u8` or out-of-range).
        wire_code: u8,
    },
    /// Trimmed engine diagnostic summary was empty (`XA-04@v4`).
    BlankEngineMessage,
    /// Trimmed engine diagnostic summary exceeded [`MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES`].
    OversizedDiagnostic {
        /// Maximum admitted UTF-8 byte length (`512`).
        max_bytes: usize,
        /// Observed trimmed UTF-8 byte length.
        actual_bytes: usize,
    },
    /// Interruption constructor received a conflicting or non-network [`TransportOperationKind`].
    NonNetworkInterruption {
        /// Conflicting or non-network operation kind supplied at the boundary.
        operation_kind: TransportOperationKind,
    },
    /// Boundary constructor paired `category` with an incompatible [`TransportDisposition`].
    IncompatibleDisposition {
        /// Failure category of the supplied cause.
        category: RqbitFailureCategory,
        /// Incompatible disposition supplied at the boundary.
        disposition: TransportDisposition,
    },
}
