//! Public constants, closed telemetry and HTTP status identifiers, inner collaborator bundle, adapter types, wire parser/formatter records, listener types, and `Resolutions` `V1` index entry record for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use cas_port::call::CasCallDeps;
use cas_port::declaration::{CasIdentifier, CasRootFormDescriptor};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use package_host_port::declaration::{
    AliasStatementRecord, DistTagName, LoopbackHttpMethod, LoopbackOutboundResponseView,
    LoopbackRegistryProduct, MAX_LOOPBACK_REGISTRY_ENCODED_BYTES, PackageAliasKey,
    PackageHostAuthorityScope, PackageHostStagePlanParams, PackageIntegrityDigest,
    PackageNamespaceIdentifier, PreParseRequestCeiling,
};
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleCodecKind};
use storage_port::call::StorageCallDeps;
use storage_port::declaration::{
    StorageIdentifier, StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;

use crate::declaration::NpmPackageHostDeclarationBundle;
use crate::error::NpmPackageHostError;

/// Direct `tracing` target for all spans and structured events emitted by `adapter-package-host-npm/adapter` (`RO-04`, `RO-05@v2`).
pub const NPM_PACKAGE_HOST_TRACE_TARGET: &str = "adapter_package_host_npm::adapter";

/// Fixed loopback-only IPv4 bind address (`127.0.0.1`) making external network exposure unrepresentable (`XA-02`, `PR-01`).
pub const NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// Maximum serialized HTTP/1.1 response header byte length (`4_096`, `XA-01`, `PR-01`).
pub const MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 4_096;

/// Maximum serialized loopback HTTP/1.1 raw response byte length (`790_528`, `XA-01`, `PR-01`).
pub const MAX_LOOPBACK_RAW_HTTP_RESPONSE_BYTES: usize =
    MAX_HTTP_RESPONSE_HEADER_BYTES + MAX_LOOPBACK_REGISTRY_ENCODED_BYTES;

/// Fixed inner `storage-port` `Resolutions` `V1` table schema (`PR-02`, `PR-09`).
pub const NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA: StorageTableSchemaForm =
    StorageTableSchemaForm::Resolutions {
        schema_version: StorageSchemaVersion::V1,
    };

/// Fixed inner `storage-port` read-only snapshot transaction form (`PR-02`, `PR-09`).
pub const NPM_PACKAGE_HOST_RESOLUTION_TX_FORM: StorageTransactionForm =
    StorageTransactionForm::ReadSnapshot {
        table_schema: NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA,
    };

/// Fixed inner `cas-port` Option C1 `FieldFrame` public plaintext root form (`PR-01`, `PR-02`).
pub const NPM_PACKAGE_HOST_CAS_ROOT_FORM: CasRootFormDescriptor =
    CasRootFormDescriptor::CtMerkle512PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };

/// Leading wire version byte (`1_u8`) framing local `Resolutions` `V1` storage index entries (`PR-09`).
pub const RESOLUTION_INDEX_RECORD_VERSION_V1: u8 = 1_u8;

/// Domain-separation prefix framing local `Resolutions` `V1` storage lookup keys without deriving any asset identity from a package name (`PR-02`).
pub const RESOLUTION_STORAGE_KEY_DOMAIN_TAG: &[u8] =
    b"chaintorrent.adapter-package-host-npm.resolution-key.v1";

/// Closed structured outcome identifier emitted inside every adapter `tracing` span (`RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: RO-04, RO-05@v2, BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: NpmPackageHostOutcomeKind::ALL ascends strictly in Ord and maps every variant to its canonical snake-case name.
/// // Arrange: NpmPackageHostOutcomeKind::ALL.
/// // Act: check adjacent Ord order and map name() across all variants.
/// // Assert: ALL is strictly ascending and names equal ["succeeded", "refused"].
/// use adapter_package_host_npm::adapter::NpmPackageHostOutcomeKind;
///
/// // Arrange
/// let all = NpmPackageHostOutcomeKind::ALL;
///
/// // Act
/// let names = all.map(NpmPackageHostOutcomeKind::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(names, ["succeeded", "refused"]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmPackageHostOutcomeKind {
    /// Call completed and returned a verified boundary output (`"succeeded"`).
    Succeeded,
    /// Call failed closed or hit an operational bound or inner error (`"refused"`).
    Refused,
}

impl NpmPackageHostOutcomeKind {
    /// Complete closed set in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Succeeded, Self::Refused];

    /// Returns the canonical lowercase snake-case telemetry spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Refused => "refused",
        }
    }
}

/// Closed governing [`crate::settings`] parameter identifier emitted on reached-bound and elapsed-deadline events (`RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: RO-04, RO-05@v2, BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: NpmPackageHostBoundSettingKind::ALL ascends strictly in Ord and maps every variant to its canonical settings key spelling.
/// // Arrange: NpmPackageHostBoundSettingKind::ALL.
/// // Act: check adjacent Ord order and collect canonical names.
/// // Assert: ALL is strictly ascending and names match the three declared settings parameters.
/// use adapter_package_host_npm::adapter::NpmPackageHostBoundSettingKind;
///
/// // Arrange
/// let all = NpmPackageHostBoundSettingKind::ALL;
///
/// // Act
/// let names = all.map(NpmPackageHostBoundSettingKind::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "pre_parse_request_ceiling_bytes",
///         "call_deadline_millis",
///         "max_concurrent_loopback_requests",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmPackageHostBoundSettingKind {
    /// Raw inbound loopback request byte ceiling (`"pre_parse_request_ceiling_bytes"`).
    PreParseRequestCeilingBytes,
    /// Per-call operational deadline in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Bounded concurrent loopback request semaphore limit (`"max_concurrent_loopback_requests"`).
    MaxConcurrentLoopbackRequests,
}

impl NpmPackageHostBoundSettingKind {
    /// Complete closed set in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::PreParseRequestCeilingBytes,
        Self::CallDeadlineMillis,
        Self::MaxConcurrentLoopbackRequests,
    ];

    /// Returns the canonical lowercase snake-case settings parameter spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreParseRequestCeilingBytes => "pre_parse_request_ceiling_bytes",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxConcurrentLoopbackRequests => "max_concurrent_loopback_requests",
        }
    }
}

/// Closed loopback HTTP/1.1 response status code identifier (`PR-01`, `XA-01`, `XA-02`).
///
/// # Examples
///
/// ```
/// // Covers: PR-01, XA-01, BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: LoopbackHttpStatusCode::ALL ascends strictly in Ord and maps every status to its canonical name, numeric status code, and HTTP/1.1 reason phrase.
/// // Arrange: LoopbackHttpStatusCode::ALL.
/// // Act: inspect name(), status_code(), and reason_phrase() across ALL.
/// // Assert: ALL has 7 strictly ascending statuses matching 200, 400, 404, 405, 409, 413, and 503.
/// use adapter_package_host_npm::adapter::LoopbackHttpStatusCode;
///
/// // Arrange
/// let all = LoopbackHttpStatusCode::ALL;
///
/// // Act
/// let codes = all.map(LoopbackHttpStatusCode::status_code);
/// let names = all.map(LoopbackHttpStatusCode::name);
/// let phrases = all.map(LoopbackHttpStatusCode::reason_phrase);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(codes, [200, 400, 404, 405, 409, 413, 503]);
/// assert_eq!(names[0], "200_ok");
/// assert_eq!(names[6], "503_service_unavailable");
/// assert_eq!(phrases[0], "OK");
/// assert_eq!(phrases[6], "Service Unavailable");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoopbackHttpStatusCode {
    /// `200 OK` (`"200_ok"`).
    Ok200,
    /// `400 Bad Request` (`"400_bad_request"`).
    BadRequest400,
    /// `404 Not Found` (`"404_not_found"`).
    NotFound404,
    /// `405 Method Not Allowed` (`"405_method_not_allowed"`).
    MethodNotAllowed405,
    /// `409 Conflict` (`"409_conflict"`).
    Conflict409,
    /// `413 Payload Too Large` (`"413_payload_too_large"`).
    PayloadTooLarge413,
    /// `503 Service Unavailable` (`"503_service_unavailable"`).
    ServiceUnavailable503,
}

impl LoopbackHttpStatusCode {
    /// Complete closed set in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::Ok200,
        Self::BadRequest400,
        Self::NotFound404,
        Self::MethodNotAllowed405,
        Self::Conflict409,
        Self::PayloadTooLarge413,
        Self::ServiceUnavailable503,
    ];

    /// Returns the canonical lowercase snake-case status spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok200 => "200_ok",
            Self::BadRequest400 => "400_bad_request",
            Self::NotFound404 => "404_not_found",
            Self::MethodNotAllowed405 => "405_method_not_allowed",
            Self::Conflict409 => "409_conflict",
            Self::PayloadTooLarge413 => "413_payload_too_large",
            Self::ServiceUnavailable503 => "503_service_unavailable",
        }
    }

    /// Returns the numeric HTTP/1.1 status code.
    #[must_use]
    pub const fn status_code(self) -> u16 {
        match self {
            Self::Ok200 => 200,
            Self::BadRequest400 => 400,
            Self::NotFound404 => 404,
            Self::MethodNotAllowed405 => 405,
            Self::Conflict409 => 409,
            Self::PayloadTooLarge413 => 413,
            Self::ServiceUnavailable503 => 503,
        }
    }

    /// Returns the standard HTTP/1.1 reason phrase.
    #[must_use]
    pub const fn reason_phrase(self) -> &'static str {
        match self {
            Self::Ok200 => "OK",
            Self::BadRequest400 => "Bad Request",
            Self::NotFound404 => "Not Found",
            Self::MethodNotAllowed405 => "Method Not Allowed",
            Self::Conflict409 => "Conflict",
            Self::PayloadTooLarge413 => "Payload Too Large",
            Self::ServiceUnavailable503 => "Service Unavailable",
        }
    }
}

/// Inner-family collaborator bundle owning `hashing-port`, `storage-port`, and `cas-port` call dependency tables (`!Clone`, `!Copy`, `Send + Sync + 'static`; `XA-01`, `XA-02`).
#[derive(Debug)]
pub struct NpmPackageHostInnerDeps {
    /// Selected inner `hashing-port` member identifier.
    pub hashing_identifier: HashingIdentifier,
    /// Inner `hashing-port` family call dependency table.
    pub hashing_deps: HashingCallDeps,
    /// Selected inner `storage-port` member identifier.
    pub storage_identifier: StorageIdentifier,
    /// Inner `storage-port` family call dependency table.
    pub storage_deps: StorageCallDeps,
    /// Selected inner `cas-port` member identifier.
    pub cas_identifier: CasIdentifier,
    /// Inner `cas-port` family call dependency table.
    pub cas_deps: CasCallDeps,
}

/// Constructor parameters for [`NpmPackageHostAdapter::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug)]
pub struct NpmPackageHostAdapterConstructorParams {
    /// Validated pre-fold declaration bundle sealing settings and static `PackageHostMemberDeclaration`.
    pub declaration_bundle: NpmPackageHostDeclarationBundle,
    /// Inner `hashing`, `storage`, and `cas` family call dependency bundle.
    pub inner_deps: NpmPackageHostInnerDeps,
}

/// Two-arm return alias for [`NpmPackageHostAdapter::try_new`].
pub type NpmPackageHostAdapterReturn = Result<NpmPackageHostAdapter, NpmPackageHostError>;

/// Loopback read-only npm registry `IPackageHostPort` process-boundary adapter (`Send + Sync + 'static`; `XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`, `RO-04`, `RO-05@v2`).
pub struct NpmPackageHostAdapter {
    pub(super) declaration_bundle: NpmPackageHostDeclarationBundle,
    pub(super) inner_deps: NpmPackageHostInnerDeps,
    pub(super) concurrency_limiter: Arc<Semaphore>,
}

/// Handle-free parameters for [`super::parse_loopback_http_request`] (`XA-01`, `XA-02`, `PR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParseLoopbackHttpRequestParams {
    /// Enforced pre-parse raw request byte ceiling.
    pub pre_parse_ceiling: PreParseRequestCeiling,
    /// Enforced read-only package-host authority scope.
    pub authority_scope: PackageHostAuthorityScope,
    /// Target package namespace identifier.
    pub namespace: PackageNamespaceIdentifier,
}

/// Two-arm return alias for [`super::parse_loopback_http_request`].
pub type ParseLoopbackHttpRequestReturn = Result<LoopbackRegistryProduct, NpmPackageHostError>;

/// Handle-free parameters for [`super::format_loopback_http_response`] (`PR-01`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatLoopbackHttpResponseParams {
    /// Admitted read-only HTTP method (`GET` or `HEAD`).
    pub method: LoopbackHttpMethod,
    /// Outbound response view to serialize into bounded HTTP/1.1 bytes.
    pub response: LoopbackOutboundResponseView,
}

/// Bounded serialized loopback HTTP/1.1 response carrying closed status and raw wire bytes (`PR-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormattedLoopbackHttpResponse {
    /// Closed HTTP/1.1 status code.
    pub status: LoopbackHttpStatusCode,
    /// Complete HTTP/1.1 status line, headers, and body (empty body on `HEAD`).
    pub raw_bytes: Vec<u8>,
}

/// Parameters for [`NpmPackageHostAdapter::start_loopback_listener`] (`PR-01`, `XA-01`, `XA-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StartLoopbackListenerParams {
    /// Stage plan parameters applied to inbound loopback requests.
    pub plan_params: PackageHostStagePlanParams,
    /// Base execution-scoped idempotency key used to dispatch loopback calls.
    pub base_execution_key: ExecutionStageIdempotencyKey,
}

/// Private-socket handle to a running `127.0.0.1` loopback npm registry HTTP/1.1 server (`Send + Sync + 'static`; `XA-02`, `PR-01`).
pub struct NpmPackageHostLoopbackServer {
    pub(super) bound_port: u16,
    pub(super) shutdown_tx: Option<oneshot::Sender<()>>,
    pub(super) task_handle: Option<JoinHandle<()>>,
}

/// Two-arm return alias for [`NpmPackageHostAdapter::start_loopback_listener`].
pub type StartLoopbackListenerReturn = Result<NpmPackageHostLoopbackServer, NpmPackageHostError>;

/// Heap-allocated `Send` future returned by [`NpmPackageHostAdapter::start_loopback_listener`].
pub type StartLoopbackListenerFuture<'a> =
    Pin<Box<dyn Future<Output = StartLoopbackListenerReturn> + Send + 'a>>;

/// Heap-allocated `Send` future returned by [`NpmPackageHostLoopbackServer::shutdown`].
pub type ShutdownLoopbackServerFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Local `Resolutions` `V1` storage index entry storing zero `package.json` metadata (`PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmResolutionIndexEntry {
    /// Canonical `(namespace, package_name, version)` package alias key.
    pub alias_key: PackageAliasKey,
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Canonical `64`-byte deployment identifier bound to `asset_root`.
    pub deployment_id: DeploymentId,
    /// Verified W3C SRI `sha512` tarball integrity digest.
    pub integrity: PackageIntegrityDigest,
    /// Signed upstream release statement or recorded absence.
    pub statement: AliasStatementRecord,
    /// Best-effort mutable `dist-tags` referencing this version (pruned on `Outage` if non-decryptable).
    pub dist_tags: BTreeSet<DistTagName>,
}
