//! Validated `ST-02` store-root paths and sets, remote HTTPS and loopback HTTP endpoint URLs, bounded RPC/tracker/schedule lists, and firewall port selections in [`super`].

use std::collections::BTreeMap;

use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};

use crate::declaration::{SeedingScheduleWindow, SettingIdentifier, SettingsLoopbackPort};

use super::interface_identifiers::LoopbackHostKind;

/// Boundary constructor parameters for [`ValidatedStoreRootPath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedStoreRootPathConstructorParams {
    /// Target `ST-02` store root used for authoritative setting error attribution.
    pub store_root: StoreRootKind,
    /// Host path syntax (`PosixAbsolute` or `WindowsAbsolute`) governing validation and normalization.
    pub path_syntax: PathSyntaxKind,
    /// Candidate absolute directory path string bounded to `1..=MAX_STORE_ROOT_PATH_BYTES`.
    pub raw_path: String,
}

/// Validated absolute `ST-02` store-root directory path with canonical normalized comparison key (`ST-02`, `ST-03`).
///
/// # Examples
///
/// ```
/// // Covers: ST-02, ST-03@v2, BRANCH-STORE-ROOT-PATH-VALID-NORMALIZED, BRANCH-STORE-ROOT-PATH-INVALID-SYNTAX-OR-TRAVERSAL
/// // Contract: ValidatedStoreRootPath admits valid absolute paths with canonical normalized_key and refuses traversal segments.
/// // Arrange: a valid POSIX path "/var/chaintorrent//cas/" and a traversal path "/var/chaintorrent/../cas".
/// // Act: call ValidatedStoreRootPath::try_new on both candidates.
/// // Assert: valid path succeeds with normalized_key "/var/chaintorrent/cas" and traversal path returns InvalidStoreRootPath.
/// use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
/// use settings_catalogue::admission::{
///     ValidatedStoreRootPath, ValidatedStoreRootPathConstructorParams,
/// };
/// use settings_catalogue::declaration::{SettingIdentifier, SettingValueDomainKind};
/// use settings_catalogue::error::{
///     LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
///     SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
///     SettingsConstraintViolationKind, SettingsLocalRefusalCause,
/// };
///
/// // Arrange
/// let valid = ValidatedStoreRootPathConstructorParams {
///     store_root: StoreRootKind::PlaintextCas,
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     raw_path: "/var/chaintorrent//cas/".to_owned(),
/// };
/// let traversal = ValidatedStoreRootPathConstructorParams {
///     store_root: StoreRootKind::PlaintextCas,
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     raw_path: "/var/chaintorrent/../cas".to_owned(),
/// };
/// let expected_err = SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
///     cause: SettingsLocalRefusalCause::ConstraintViolation {
///         setting: SettingIdentifier::PlaintextCasRoot,
///         violation: SettingsConstraintViolationKind::InvalidStoreRootPath,
///         expected_domain: Some(SettingValueDomainKind::StoreRootPath),
///         bound_field: None,
///     },
///     context: Some(SettingsCatalogueFailureContext::from_scope(
///         ScopedSettingsCatalogueFailureContextParams {
///             scope: SettingsCatalogueFailureScope::Setting(SettingIdentifier::PlaintextCasRoot),
///             surface: None,
///             consent_operation: None,
///             table_id: None,
///             stage_idempotency_key: None,
///             fencing_token: None,
///         },
///     )),
///     unconsumed_single_use_input: None,
/// });
///
/// // Act
/// let admitted = ValidatedStoreRootPath::try_new(valid)?;
/// let rejected = ValidatedStoreRootPath::try_new(traversal);
///
/// // Assert
/// assert_eq!(admitted.path_syntax(), PathSyntaxKind::PosixAbsolute);
/// assert_eq!(admitted.raw_path(), "/var/chaintorrent//cas/");
/// assert_eq!(admitted.normalized_key(), "/var/chaintorrent/cas");
/// assert_eq!(rejected, Err(expected_err));
/// # Ok::<(), settings_catalogue::error::SettingsCatalogueError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedStoreRootPath {
    pub(super) path_syntax: PathSyntaxKind,
    pub(super) raw_path: String,
    pub(super) normalized_key: String,
}

/// Boundary constructor parameters for [`ValidatedStoreRootSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedStoreRootSetConstructorParams {
    /// Expected [`PathSyntaxKind`] shared across all six `ST-02` store roots.
    pub path_syntax: PathSyntaxKind,
    /// Map supplying all six `StoreRootKind::ALL` validated store-root paths.
    pub roots: BTreeMap<StoreRootKind, ValidatedStoreRootPath>,
}

/// Parameters for incremental validated store-root repointing via [`ValidatedStoreRootSet::with_updated_root`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpdateStoreRootPathParams {
    /// Target `ST-02` store root being repointed.
    pub root: StoreRootKind,
    /// Validated candidate replacement directory path.
    pub new_path: ValidatedStoreRootPath,
}

/// Validated pairwise-distinct set of all six `ST-02` repointable store roots (`ST-02`, `ST-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedStoreRootSet {
    pub(super) path_syntax: PathSyntaxKind,
    pub(super) config: ValidatedStoreRootPath,
    pub(super) plaintext_cas: ValidatedStoreRootPath,
    pub(super) ciphertext_store: ValidatedStoreRootPath,
    pub(super) job_store: ValidatedStoreRootPath,
    pub(super) logs_and_metrics: ValidatedStoreRootPath,
    pub(super) temporary: ValidatedStoreRootPath,
}

/// Boundary constructor parameters for [`ValidatedHttpsEndpointUrl::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedHttpsEndpointUrlConstructorParams {
    /// Target catalogue setting attributed on refusal.
    pub setting: SettingIdentifier,
    /// Candidate remote `"https://..."` endpoint URL string.
    pub raw_url: String,
}

/// Validated remote HTTPS endpoint URL refusing embedded credentials, control bytes, fragments, and non-HTTPS schemes (`ST-03`, `ST-08`, `XA-11`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedHttpsEndpointUrl {
    pub(super) url: String,
}

/// Boundary constructor parameters for [`ValidatedLoopbackHttpUrl::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedLoopbackHttpUrlConstructorParams {
    /// Target catalogue setting attributed on refusal.
    pub setting: SettingIdentifier,
    /// Candidate loopback `"http://(127.0.0.1|[::1]|localhost):<unprivileged-port>..."` URL string.
    pub raw_url: String,
}

/// Typed infallible constructor parameters for [`ValidatedLoopbackHttpUrl::from_loopback_port`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoopbackHttpFromPortParams {
    /// Closed loopback host literal (`127.0.0.1`, `[::1]`, or `localhost`).
    pub host: LoopbackHostKind,
    /// Validated unprivileged loopback TCP port (`1_024..=65_535`).
    pub port: SettingsLoopbackPort,
}

/// Validated loopback HTTP endpoint URL restricted to local loopback hosts and unprivileged ports (`ST-03`, `ST-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedLoopbackHttpUrl {
    pub(super) host: LoopbackHostKind,
    pub(super) port: SettingsLoopbackPort,
    pub(super) url: String,
}

/// Closed union distinguishing validated remote HTTPS endpoints from validated local loopback HTTP endpoints.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedServiceEndpointKind {
    /// Remote HTTPS service endpoint URL.
    HttpsRemote(ValidatedHttpsEndpointUrl),
    /// Local loopback HTTP service endpoint URL.
    LoopbackHttp(ValidatedLoopbackHttpUrl),
}

/// Boundary constructor parameters for [`ValidatedServiceEndpointUrl::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedServiceEndpointUrlConstructorParams {
    /// Target catalogue setting attributed on refusal.
    pub setting: SettingIdentifier,
    /// Candidate `"https://..."` or loopback `"http://..."` service endpoint URL string.
    pub raw_url: String,
}

/// Typed infallible constructor parameters for [`ValidatedServiceEndpointUrl::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedServiceEndpointFromKindParams {
    /// Already-validated remote HTTPS or loopback HTTP endpoint kind.
    pub kind: ValidatedServiceEndpointKind,
}

/// Typed infallible constructor parameters for [`ValidatedServiceEndpointUrl::from_https`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpsServiceEndpointParams {
    /// Already-validated remote HTTPS endpoint URL.
    pub url: ValidatedHttpsEndpointUrl,
}

/// Validated optional service endpoint URL admitting either remote HTTPS or local loopback HTTP (`ST-03`, `ST-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedServiceEndpointUrl {
    pub(super) kind: ValidatedServiceEndpointKind,
}

/// Boundary constructor parameters for [`ValidatedRpcEndpointList::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedRpcEndpointListConstructorParams {
    /// Candidate distinct remote HTTPS quorum RPC endpoints (`3..=16`).
    pub endpoints: Vec<ValidatedHttpsEndpointUrl>,
}

/// Validated canonically sorted distinct quorum RPC endpoint list enforcing the 2-of-3 minimum floor (`ST-03`, `ST-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedRpcEndpointList {
    pub(super) endpoints: Vec<ValidatedHttpsEndpointUrl>,
}

/// Boundary constructor parameters for [`ValidatedTrackerUrlList::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedTrackerUrlListConstructorParams {
    /// Candidate distinct remote HTTPS discovery tracker URLs (`0..=32`).
    pub urls: Vec<ValidatedHttpsEndpointUrl>,
}

/// Typed infallible constructor parameters for [`ValidatedTrackerUrlList::from_single`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleTrackerUrlParams {
    /// Single validated remote HTTPS discovery tracker URL.
    pub url: ValidatedHttpsEndpointUrl,
}

/// Validated canonically sorted distinct discovery tracker URL list (`0..=32`, `ST-03`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedTrackerUrlList {
    pub(super) urls: Vec<ValidatedHttpsEndpointUrl>,
}

/// Boundary constructor parameters for [`ValidatedScheduleWindowList::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedScheduleWindowListConstructorParams {
    /// Candidate strictly ascending non-overlapping per-day seeding schedule windows (`0..=16`).
    pub windows: Vec<SeedingScheduleWindow>,
}

/// Typed infallible constructor parameters for [`ValidatedScheduleWindowList::from_single`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleScheduleWindowParams {
    /// Single validated per-day seeding schedule window.
    pub window: SeedingScheduleWindow,
}

/// Validated strictly ascending non-overlapping per-day seeding schedule window list (`0..=16`, `ST-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedScheduleWindowList {
    pub(super) windows: Vec<SeedingScheduleWindow>,
}

/// Boundary constructor parameters for [`ValidatedExplicitFirewallPortRange::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedExplicitFirewallPortRangeConstructorParams {
    /// Inclusive lower bound unprivileged listening port.
    pub start_port: SettingsLoopbackPort,
    /// Inclusive upper bound unprivileged listening port (`span <= MAX_EXPLICIT_FIREWALL_PORT_SPAN`).
    pub end_port: SettingsLoopbackPort,
}

/// Typed infallible constructor parameters for [`ValidatedExplicitFirewallPortRange::from_single_port`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleFirewallPortRangeParams {
    /// Single validated unprivileged listening port forming a 1-port range.
    pub port: SettingsLoopbackPort,
}

/// Validated explicit unprivileged firewall listening port range bounded to `1..=64` ports (`ST-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedExplicitFirewallPortRange {
    pub(super) start_port: SettingsLoopbackPort,
    pub(super) end_port: SettingsLoopbackPort,
}

/// Closed validated swarm listening port selection projecting onto [`firewall_port::declaration::FirewallPortSelectionMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedFirewallPortSelection {
    /// Random unprivileged listening port chosen by the host.
    Random,
    /// Single explicit unprivileged listening port.
    ExplicitPort {
        /// Validated explicit unprivileged port.
        port: SettingsLoopbackPort,
    },
    /// Bounded explicit range of unprivileged listening ports.
    ExplicitRange {
        /// Validated explicit port range (`1..=64` ports).
        range: ValidatedExplicitFirewallPortRange,
    },
}
