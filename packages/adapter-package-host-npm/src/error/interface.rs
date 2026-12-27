//! Closed diagnostic and classification identifiers, adapter-local pre-effect cause, four-arm error cause and borrowed view, infallible constructor-params records, recovery split, decomposition parts, and pointer-sized thread-safe [`NpmPackageHostError`] for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::error::CasError;
use hashing_port::error::HashingError;
use package_host_port::declaration::{
    AliasEvidencePolicy, CompetingAssetRoots, PackageAliasKey, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostInputSlot, PackageHostOperationKind, PackageName,
    PreParseRequestCeiling, UpstreamRegistryAvailability,
};
use package_host_port::error::{PackageHostAuthorityViolation, PackumentSynthesisFailureReason};
use storage_port::error::StorageError;

use crate::declaration::NpmPackageHostDeclarationError;

/// Closed 14-variant in-memory diagnostic failure category for `adapter-package-host-npm` (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-IDENTIFIER-SPELLING-AND-INNER-SELECTION
/// // Contract: NpmPackageHostFailureCategory::ALL is strictly ascending in Ord and maps every variant to its canonical snake-case spelling.
/// // Arrange: NpmPackageHostFailureCategory::ALL.
/// // Act: check adjacent Ord order and collect canonical names.
/// // Assert: ALL has 14 strictly ascending variants matching their declared snake-case names.
/// use adapter_package_host_npm::error::NpmPackageHostFailureCategory;
///
/// // Arrange
/// let all = NpmPackageHostFailureCategory::ALL;
///
/// // Act
/// let names = all.map(NpmPackageHostFailureCategory::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(names[0], "loopback_transport");
/// assert_eq!(names[13], "inner_cas");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmPackageHostFailureCategory {
    /// Loopback TCP bind, listener, or socket I/O transport failure (`"loopback_transport"`).
    LoopbackTransport,
    /// Per-call operational deadline exceeded before completion (`"call_deadline_exceeded"`).
    CallDeadlineExceeded,
    /// Bounded loopback concurrency permit limit reached (`"concurrency_limit_reached"`).
    ConcurrencyLimitReached,
    /// Raw inbound loopback request breached the pre-parse byte ceiling (`"pre_parse_request_bounds"`).
    PreParseRequestBounds,
    /// Inbound loopback HTTP request failed strict read-only framing/parse checks (`"malformed_http_request"`).
    MalformedHttpRequest,
    /// Caller violated read-only least-authority capability bounds (`"least_authority_refusal"`).
    LeastAuthorityRefusal,
    /// Adapter or port declaration validation refusal (`"declaration_refusal"`).
    DeclarationRefusal,
    /// Fail-closed client-evidence competing or unverified alias roots refusal (`"competing_alias_roots"`).
    CompetingAliasRoots,
    /// Requested package alias is absent from the ledger (`"unregistered_alias"`).
    UnregisteredAlias,
    /// Verified tarball payload root disagreed with the expected Option C1 root (`"verified_tarball_mismatch"`).
    VerifiedTarballMismatch,
    /// Zero-metadata-store portable packument synthesis refusal (`"packument_synthesis"`).
    PackumentSynthesis,
    /// Preserved inner `hashing-port` family error (`"inner_hashing"`).
    InnerHashing,
    /// Preserved inner `storage-port` family error (`"inner_storage"`).
    InnerStorage,
    /// Preserved inner `cas-port` family error (`"inner_cas"`).
    InnerCas,
}

/// Closed 6-variant loopback transport failure classification confining OS socket and `std::io::Error` details inside `adapter-package-host-npm/adapter` (`XA-01`, `XA-02`, `PR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoopbackTransportFailureKind {
    /// Loopback bind address/port is already in use (`"bind_address_in_use"`).
    BindAddressInUse,
    /// Process lacked permission to bind the configured loopback port (`"bind_permission_denied"`).
    BindPermissionDenied,
    /// Loopback listener closed before accepting or serving the request (`"listener_closed"`).
    ListenerClosed,
    /// Peer reset the loopback TCP connection (`"connection_reset"`).
    ConnectionReset,
    /// Peer closed the stream before completing the framed loopback exchange (`"unexpected_eof"`).
    UnexpectedEof,
    /// Other confined loopback I/O transport failure (`"io_failure"`).
    IoFailure,
}

/// Closed 3-variant upstream inner family identifier for preserved inner family errors (`XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-IDENTIFIER-SPELLING-AND-INNER-SELECTION
/// // Contract: NpmPackageHostInnerFamily::ALL is strictly ascending and maps onto PackageHostInnerSelection::{Hashing, Storage, Cas}.
/// // Arrange: NpmPackageHostInnerFamily::ALL.
/// // Act: project canonical names and PackageHostInnerSelection variants.
/// // Assert: names are ["hashing", "storage", "cas"] and inner selections match identically.
/// use adapter_package_host_npm::error::NpmPackageHostInnerFamily;
/// use package_host_port::declaration::PackageHostInnerSelection;
///
/// // Arrange
/// let all = NpmPackageHostInnerFamily::ALL;
///
/// // Act
/// let names = all.map(NpmPackageHostInnerFamily::name);
/// let selections = all.map(NpmPackageHostInnerFamily::into_inner_selection);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(names, ["hashing", "storage", "cas"]);
/// assert_eq!(
///     selections,
///     [
///         PackageHostInnerSelection::Hashing,
///         PackageHostInnerSelection::Storage,
///         PackageHostInnerSelection::Cas,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmPackageHostInnerFamily {
    /// Upstream `hashing-port` family (`"hashing"`).
    Hashing,
    /// Upstream `storage-port` family (`"storage"`).
    Storage,
    /// Upstream `cas-port` family (`"cas"`).
    Cas,
}

/// Closed 12-variant adapter-local strictly pre-effect failure cause carrying zero raw secret bytes and zero OS or vendor handles (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmPackageHostLocalCause {
    /// Confined loopback TCP bind, listener, or connection I/O failure (`PreEffectFailure`).
    LoopbackTransport {
        /// Package-host operation encountering the loopback transport failure.
        operation: PackageHostOperationKind,
        /// Closed loopback transport failure classification.
        kind: LoopbackTransportFailureKind,
        /// Configured loopback bind port.
        bind_port: u16,
    },
    /// Per-call operational deadline exceeded before completion (`PreEffectFailure`).
    CallDeadlineExceeded {
        /// Package-host operation whose deadline elapsed.
        operation: PackageHostOperationKind,
        /// Enforced call deadline in milliseconds.
        deadline_millis: u32,
    },
    /// Bounded loopback concurrency permit limit reached (`PreEffectFailure`).
    ConcurrencyLimitReached {
        /// Package-host operation refused due to concurrency saturation.
        operation: PackageHostOperationKind,
        /// Enforced maximum concurrent loopback request limit.
        max_concurrent_requests: u16,
    },
    /// Raw inbound loopback request breached the pre-parse byte ceiling (`ValueRefusal`, `XA-01`, `XA-02`).
    PreParseRequestBounds {
        /// Observed raw inbound request byte count.
        actual_bytes: usize,
        /// Enforced pre-parse request byte ceiling.
        ceiling: PreParseRequestCeiling,
    },
    /// Inbound loopback HTTP request failed strict read-only parsing (`ValueRefusal`, `XA-01`, `PR-01`).
    MalformedHttpRequest {
        /// Package-host operation receiving the malformed loopback request.
        operation: PackageHostOperationKind,
        /// Observed raw byte length of the rejected request.
        raw_byte_length: usize,
    },
    /// Caller violated the `XA-02` read-only package-host least-authority boundary (`ValueRefusal`).
    LeastAuthorityViolation {
        /// Enforced read-only package-host authority scope.
        scope: PackageHostAuthorityScope,
        /// Closed least-authority boundary violation descriptor.
        violation: PackageHostAuthorityViolation,
    },
    /// Pre-fold adapter declaration error surfaced unchanged via `std::error::Error::source` (`ValueRefusal`).
    AdapterDeclaration(NpmPackageHostDeclarationError),
    /// Port declaration or boundary product validation error surfaced unchanged via `std::error::Error::source` (`ValueRefusal`).
    PortDeclaration(PackageHostDeclarationError),
    /// Fail-closed `PR-02` client-evidence alias refusal across competing or unverified asset roots (`ValueRefusal`).
    CompetingAliasRoots {
        /// Target package alias key whose resolution failed closed.
        alias_key: PackageAliasKey,
        /// Enforced client-held alias evidence policy.
        evidence_policy: AliasEvidencePolicy,
        /// Deterministic ascending `CompetingAssetRoots` from `package-host-port`.
        competing_roots: CompetingAssetRoots,
    },
    /// Requested package alias has no registered append-only ledger entry (`ValueRefusal`, `PR-01`, `PR-02`).
    UnregisteredAlias {
        /// Unregistered package alias key.
        alias_key: PackageAliasKey,
    },
    /// Verified tarball payload root disagreed with the expected Option C1 commitment (`ValueRefusal`, `PR-01`, `PR-02`).
    VerifiedTarballMismatch {
        /// Target package alias key whose verified tarball root mismatched.
        alias_key: PackageAliasKey,
    },
    /// Zero-metadata-store portable packument synthesis refusal (`ValueRefusal`, `PR-09`).
    PackumentSynthesis {
        /// Target canonical npm package name.
        package_name: PackageName,
        /// Observed upstream registry availability posture.
        upstream_availability: UpstreamRegistryAvailability,
        /// Closed packument synthesis failure reason.
        reason: PackumentSynthesisFailureReason,
    },
}

/// Closed four-arm uniquely owned move-only cause carried by [`NpmPackageHostError`] and [`NpmPackageHostErrorParts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
pub enum NpmPackageHostErrorCause {
    /// Adapter-local pre-effect cause.
    Local(NpmPackageHostLocalCause),
    /// Preserved inner `hashing-port` error unchanged.
    Hashing(HashingError),
    /// Preserved inner `storage-port` error unchanged.
    Storage(StorageError),
    /// Preserved inner `cas-port` error unchanged.
    Cas(CasError),
}

/// Borrowed four-arm cause view returned by [`NpmPackageHostError::cause`].
#[derive(Clone, Copy, Debug)]
pub enum NpmPackageHostErrorCauseRef<'a> {
    /// Borrowed adapter-local pre-effect cause.
    Local(&'a NpmPackageHostLocalCause),
    /// Borrowed preserved inner `hashing-port` error.
    Hashing(&'a HashingError),
    /// Borrowed preserved inner `storage-port` error.
    Storage(&'a StorageError),
    /// Borrowed preserved inner `cas-port` error.
    Cas(&'a CasError),
}

/// Infallible constructor parameters for [`NpmPackageHostError::from_local`].
pub struct LocalNpmPackageHostErrorParams {
    /// Strictly pre-effect adapter-local failure cause.
    pub cause: NpmPackageHostLocalCause,
    /// Unconsumed misrouted move-only single-use inputs keyed by [`PackageHostInputSlot`] (`0..=3` entries).
    pub misrouted_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

/// Infallible constructor parameters for [`NpmPackageHostError::from_misrouted_single_use`].
pub struct MisroutedSingleUseErrorParams {
    /// Read-only [`PackageHostInputSlot`] on which `wrapper` was misrouted.
    pub slot: PackageHostInputSlot,
    /// Unconsumed move-only [`SingleUseWrapper`] returned intact without reading raw bytes.
    pub wrapper: SingleUseWrapper,
}

/// Closed infallible constructor-parameter sum consumed by [`NpmPackageHostError::new`].
pub enum NpmPackageHostErrorConstructorParams {
    /// Adapter-local pre-effect failure with optional misrouted single-use inputs.
    Local(LocalNpmPackageHostErrorParams),
    /// `XA-02` least-authority refusal for a misrouted single-use wrapper on a read-only slot.
    MisroutedSingleUse(MisroutedSingleUseErrorParams),
    /// Preserved inner `hashing-port` error with zero misrouted single-use inputs.
    Hashing(HashingError),
    /// Preserved inner `storage-port` error with zero misrouted single-use inputs.
    Storage(StorageError),
    /// Preserved inner `cas-port` error with zero misrouted single-use inputs.
    Cas(CasError),
}

/// Consuming recovery split returned by [`NpmPackageHostError::into_recovery_split`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct NpmPackageHostErrorRecoverySplit {
    /// Intact [`NpmPackageHostError`] carrying the exact cause with empty `misrouted_single_use_inputs`.
    pub error: NpmPackageHostError,
    /// Unconsumed move-only single-use wrappers moved out for caller recovery.
    pub misrouted_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

/// Consuming decomposition record returned by [`NpmPackageHostError::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct NpmPackageHostErrorParts {
    /// Uniquely owned four-arm cause moved out of [`NpmPackageHostError`].
    pub cause: NpmPackageHostErrorCause,
    /// Unconsumed move-only single-use wrappers moved out of [`NpmPackageHostError`].
    pub misrouted_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

pub(super) struct NpmPackageHostErrorInner {
    pub(super) cause: NpmPackageHostErrorCause,
    pub(super) misrouted_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

/// Pointer-sized, uniquely owned, move-only thread-safe `adapter-package-host-npm` member error preserving inner `HashingError`, `StorageError`, and `CasError` unchanged and recovering misrouted `SingleUseWrapper` inputs by move (`!Clone`, `!Copy`, `Send + Sync + 'static`, `size_of == size_of::<usize>() < 128`, zero `Arc`/`Rc`, zero raw secret bytes; `XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04@v2, PR-01, BRANCH-CONSTRUCT-LOCAL-ERROR, BRANCH-INSPECT-LOCAL-CAUSE-AND-SOURCE, BRANCH-LIFT-PRE-EFFECT-INTO-PACKAGE-HOST-ERROR
/// // Contract: NpmPackageHostError::from_local returns a pointer-sized boxed error whose into_package_host_error lifts into PackageHostError and downcasts back to &NpmPackageHostError.
/// // Arrange: LocalNpmPackageHostErrorParams carrying LoopbackTransport and an empty misrouted single-use map.
/// // Act: construct NpmPackageHostError, inspect size, member_identifier, disposition, category, and lift via into_package_host_error.
/// // Assert: size_of equals size_of::<usize>(), disposition is PreEffectFailure, category is LoopbackTransport, and downcast_member_source recovers the exact NpmPackageHostError.
/// use std::collections::BTreeMap;
///
/// use adapter_package_host_npm::error::{
///     LocalNpmPackageHostErrorParams, LoopbackTransportFailureKind, NpmPackageHostError,
///     NpmPackageHostFailureCategory, NpmPackageHostLocalCause,
/// };
/// use package_host_port::declaration::{PackageHostIdentifier, PackageHostOperationKind};
/// use package_host_port::error::PackageHostDisposition;
///
/// // Arrange
/// let params = LocalNpmPackageHostErrorParams {
///     cause: NpmPackageHostLocalCause::LoopbackTransport {
///         operation: PackageHostOperationKind::ServeLoopbackRequest,
///         kind: LoopbackTransportFailureKind::BindAddressInUse,
///         bind_port: 4873,
///     },
///     misrouted_single_use_inputs: BTreeMap::new(),
/// };
///
/// // Act
/// let error = NpmPackageHostError::from_local(params);
/// let member = error.member_identifier();
/// let disposition = error.disposition();
/// let category = error.category();
/// let lifted = error.into_package_host_error();
/// let recovered = lifted.downcast_member_source::<NpmPackageHostError>();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<NpmPackageHostError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert!(std::mem::size_of::<NpmPackageHostError>() < 128);
/// assert_eq!(member, PackageHostIdentifier::Npm);
/// assert_eq!(disposition, PackageHostDisposition::PreEffectFailure);
/// assert_eq!(category, NpmPackageHostFailureCategory::LoopbackTransport);
/// assert_eq!(lifted.member_identifier(), Some(PackageHostIdentifier::Npm));
/// assert_eq!(lifted.disposition(), PackageHostDisposition::PreEffectFailure);
/// assert_eq!(
///     recovered.map(NpmPackageHostError::category),
///     Some(NpmPackageHostFailureCategory::LoopbackTransport)
/// );
/// ```
pub struct NpmPackageHostError {
    pub(super) inner: Box<NpmPackageHostErrorInner>,
}
