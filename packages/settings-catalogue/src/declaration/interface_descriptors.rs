//! Bounded `RO-07` limit descriptors, validated operational value objects, catalogue metadata entry, typed secret-free default union, and standalone function type aliases in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::declaration::{ArtifactUpdateChannel, ArtifactVerifierIdentifier};
use cas_port::declaration::CasQuotaMode;
use custody_port::declaration::{CustodyIdentifier, CustodyRecoveryMode, DeviceRole};
use discovery_port::declaration::DiscoveryIdentifier;
use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
    FirewallPortSelectionMode,
};
use platform_paths_port::declaration::StoreRootKind;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::{RedirectIdentifier, RedirectScope};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostIdentifier, SeedHostQuotaMode, VoluntaryHoldingPolicy,
};
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use super::interface_constants::{SETTINGS_CATALOGUE_COUNT, SettingsDeclarationError};
use super::interface_identifiers::{
    ChainNetworkProfileIdentifier, ConsentItemIdentifier, InstrumentationLevelIdentifier,
    LogLevelIdentifier, SettingApplyModeIdentifier, SettingCategoryIdentifier,
    SettingExposureIdentifier, SettingScopeIdentifier, TraceExportTargetIdentifier,
};
use super::interface_setting_identifiers::{
    SettingIdentifier, SettingValueDomainKind, ShippedDefaultKind,
};

/// Constructor payload for [`BytesPerSecondLimit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BytesPerSecondLimitConstructorParams {
    /// Maximum upload or download rate in bytes per second.
    pub max_bytes_per_second: u64,
}

/// Validated `RO-07` bandwidth ceiling bounded to `MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC..=MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC`.
///
/// # Examples
///
/// ```
/// // Covers: RO-07, BRANCH-BANDWIDTH-LIMIT-VALID, BRANCH-BANDWIDTH-LIMIT-BELOW-MIN
/// use settings_catalogue::declaration::{
///     BytesPerSecondLimit, BytesPerSecondLimitConstructorParams, MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC,
///     SettingsBoundFieldKind, SettingsDeclarationError,
/// };
///
/// let admitted = BytesPerSecondLimit::try_new(BytesPerSecondLimitConstructorParams {
///     max_bytes_per_second: MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC,
/// });
/// assert_eq!(admitted.map(BytesPerSecondLimit::get), Ok(MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC));
/// assert_eq!(
///     BytesPerSecondLimit::try_new(BytesPerSecondLimitConstructorParams {
///         max_bytes_per_second: 0,
///     }),
///     Err(SettingsDeclarationError::BoundBelowMinimum {
///         field: SettingsBoundFieldKind::BandwidthBytesPerSecond,
///         actual: 0,
///         min_allowed: MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BytesPerSecondLimit {
    pub(super) max_bytes_per_second: u64,
}

/// Two-arm constructor return type for [`BytesPerSecondLimit`].
pub type BytesPerSecondLimitReturn = Result<BytesPerSecondLimit, SettingsDeclarationError>;

/// Closed `RO-07` bandwidth limit descriptor pairing unlimited mode with a validated bytes-per-second ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BandwidthLimitDescriptor {
    /// No bandwidth ceiling enforced.
    Unlimited,
    /// Active bytes-per-second ceiling enforced by the seeding subsystem.
    BoundedBytesPerSecond {
        /// Validated upper bound in bytes per second.
        max_bytes_per_second: BytesPerSecondLimit,
    },
}

/// Constructor payload for [`IdleCpuPercentLimit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdleCpuPercentLimitConstructorParams {
    /// Maximum idle-CPU integer percentage (`1..=100`).
    pub max_percent: u8,
}

/// Validated `RO-07` idle-CPU ceiling bounded to `MIN_IDLE_CPU_PERCENT..=MAX_IDLE_CPU_PERCENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdleCpuPercentLimit {
    pub(super) max_percent: u8,
}

/// Two-arm constructor return type for [`IdleCpuPercentLimit`].
pub type IdleCpuPercentLimitReturn = Result<IdleCpuPercentLimit, SettingsDeclarationError>;

/// Closed `RO-07` idle-CPU limit descriptor pairing unlimited mode with a validated percentage ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdleCpuLimitDescriptor {
    /// No idle-CPU ceiling enforced.
    Unlimited,
    /// Active integer percentage ceiling enforced by the seeding subsystem.
    BoundedPercent {
        /// Validated upper bound percentage.
        max_percent: IdleCpuPercentLimit,
    },
}

/// Constructor payload for [`SeedingScheduleWindow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedingScheduleWindowConstructorParams {
    /// Inclusive window start minute of day (`0..1_440`).
    pub start_minute_of_day: u16,
    /// Exclusive window end minute of day (`1..=1_440`).
    pub end_minute_of_day: u16,
}

/// Validated per-day seeding schedule window satisfying `start_minute_of_day < end_minute_of_day <= MINUTES_PER_DAY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedingScheduleWindow {
    pub(super) start_minute_of_day: u16,
    pub(super) end_minute_of_day: u16,
}

/// Two-arm constructor return type for [`SeedingScheduleWindow`].
pub type SeedingScheduleWindowReturn = Result<SeedingScheduleWindow, SettingsDeclarationError>;

/// Constructor payload for [`SettingsLoopbackPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsLoopbackPortConstructorParams {
    /// Unprivileged loopback TCP port (`1_024..=65_535`).
    pub port: u16,
}

/// Validated unprivileged loopback TCP port aligned with [`redirect_port::declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsLoopbackPort {
    pub(super) port: u16,
}

/// Two-arm constructor return type for [`SettingsLoopbackPort`].
pub type SettingsLoopbackPortReturn = Result<SettingsLoopbackPort, SettingsDeclarationError>;

/// Constructor payload for [`SettingsQuorumEndpointCount`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsQuorumEndpointCountConstructorParams {
    /// Number of configured quorum RPC endpoints (`3..=16`).
    pub endpoint_count: u8,
}

/// Validated quorum RPC endpoint count aligned with `MIN_QUORUM_ENDPOINT_COUNT` in [`chain_port::declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsQuorumEndpointCount {
    pub(super) endpoint_count: u8,
}

/// Two-arm constructor return type for [`SettingsQuorumEndpointCount`].
pub type SettingsQuorumEndpointCountReturn =
    Result<SettingsQuorumEndpointCount, SettingsDeclarationError>;

/// Constructor payload for [`HedgedResolutionTimingConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HedgedResolutionTimingConfigConstructorParams {
    /// Per-stage hedged resolution delay in milliseconds.
    pub stage_delay_millis: u64,
    /// Per-source hedged resolution deadline in milliseconds.
    pub source_deadline_millis: u64,
    /// Stage-5 bounded grant wait in milliseconds when `ingest-port` is unavailable.
    pub stage_five_grant_wait_millis: u64,
}

/// Validated strict five-stage hedged `PR-03` timing parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HedgedResolutionTimingConfig {
    pub(super) stage_delay_millis: u64,
    pub(super) source_deadline_millis: u64,
    pub(super) stage_five_grant_wait_millis: u64,
}

/// Two-arm constructor return type for [`HedgedResolutionTimingConfig`].
pub type HedgedResolutionTimingConfigReturn =
    Result<HedgedResolutionTimingConfig, SettingsDeclarationError>;

/// Constructor payload for [`PeerConnectionLimitsConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerConnectionLimitsConfigConstructorParams {
    /// Maximum global peer connections across all swarms.
    pub max_global_peers: u16,
    /// Maximum peer connections per individual swarm.
    pub max_peers_per_swarm: u16,
}

/// Validated swarm peer connection limits satisfying `max_peers_per_swarm <= max_global_peers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerConnectionLimitsConfig {
    pub(super) max_global_peers: u16,
    pub(super) max_peers_per_swarm: u16,
}

/// Two-arm constructor return type for [`PeerConnectionLimitsConfig`].
pub type PeerConnectionLimitsConfigReturn =
    Result<PeerConnectionLimitsConfig, SettingsDeclarationError>;

/// Constructor payload for [`WorkerPoolSizesConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkerPoolSizesConfigConstructorParams {
    /// Worker thread count for delivery attempts.
    pub attempt_workers: u16,
    /// Worker thread count for verified decryption.
    pub decryption_workers: u16,
    /// Maximum concurrent daemon jobs.
    pub max_concurrent_jobs: u16,
}

/// Validated worker pool thread counts and job concurrency ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkerPoolSizesConfig {
    pub(super) attempt_workers: u16,
    pub(super) decryption_workers: u16,
    pub(super) max_concurrent_jobs: u16,
}

/// Two-arm constructor return type for [`WorkerPoolSizesConfig`].
pub type WorkerPoolSizesConfigReturn = Result<WorkerPoolSizesConfig, SettingsDeclarationError>;

/// Constructor payload for [`PreParseIntakeBoundsConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreParseIntakeBoundsConfigConstructorParams {
    /// Maximum pre-parse JSON settings document byte size.
    pub settings_document_max_bytes: u32,
    /// Maximum pre-parse IPC frame byte size aligned with [`ipc_port::declaration`].
    pub ipc_frame_max_bytes: u32,
    /// Maximum pre-parse loopback package-host request byte size aligned with [`package_host_port::declaration`].
    pub loopback_request_max_bytes: u32,
}

/// Validated pre-parse intake byte ceilings across JSON settings, IPC frames, and loopback requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreParseIntakeBoundsConfig {
    pub(super) settings_document_max_bytes: u32,
    pub(super) ipc_frame_max_bytes: u32,
    pub(super) loopback_request_max_bytes: u32,
}

/// Two-arm constructor return type for [`PreParseIntakeBoundsConfig`].
pub type PreParseIntakeBoundsConfigReturn =
    Result<PreParseIntakeBoundsConfig, SettingsDeclarationError>;

/// Constructor payload for [`AdapterDeadlinesAndRetriesConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdapterDeadlinesAndRetriesConfigConstructorParams {
    /// Per-adapter call deadline in milliseconds.
    pub adapter_deadline_millis: u64,
    /// Maximum bounded retry attempts (`0..=MAX_RETRY_ATTEMPTS`).
    pub max_retry_attempts: u8,
    /// Base retry backoff in milliseconds.
    pub retry_base_backoff_millis: u64,
    /// Graceful shutdown drain deadline in milliseconds.
    pub shutdown_drain_deadline_millis: u64,
}

/// Validated adapter deadline, retry budget, base backoff, and shutdown drain ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdapterDeadlinesAndRetriesConfig {
    pub(super) adapter_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_base_backoff_millis: u64,
    pub(super) shutdown_drain_deadline_millis: u64,
}

/// Two-arm constructor return type for [`AdapterDeadlinesAndRetriesConfig`].
pub type AdapterDeadlinesAndRetriesConfigReturn =
    Result<AdapterDeadlinesAndRetriesConfig, SettingsDeclarationError>;

/// Closed metadata record describing one setting declared in the unified catalogue (`ST-01`, `ST-02`, `ST-07`, `SI-19`, `SI-20`, `IC-04`, `RO-07`, `PCN-CACHE-ONLY-MODE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingCatalogueEntry {
    /// Unique closed setting identifier.
    pub identifier: SettingIdentifier,
    /// Catalogue category owning this setting.
    pub category: SettingCategoryIdentifier,
    /// Scope (`machine`, `identity`, or `project`).
    pub scope: SettingScopeIdentifier,
    /// Lifecycle apply mode declaring live, migration, restart, informational, or reserved status.
    pub apply_mode: SettingApplyModeIdentifier,
    /// MVP control-surface exposure tier.
    pub exposure: SettingExposureIdentifier,
    /// Whether `XA-02` local presence confirmation is required irrespective of scope.
    pub presence_required: bool,
    /// Closed value-domain classification (zero raw-secret domain).
    pub value_domain: SettingValueDomainKind,
    /// Linked `SI-19`/`SI-20` consent item, if any.
    pub linked_consent_item: Option<ConsentItemIdentifier>,
    /// Linked `ST-02` repointable store root, if any.
    pub linked_store_root: Option<StoreRootKind>,
}

/// Secret-free typed catalogue default union referencing upstream `*-port` identifiers directly (zero raw secrets, zero `SecretWrapper`, zero `SingleUseWrapper`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingDefaultValue {
    /// Platform-derived `ST-02` store-root directory default.
    StoreRootDefault(StoreRootKind),
    /// Plaintext CAS quota mode default.
    CasQuotaMode(CasQuotaMode),
    /// Ciphertext store quota mode default.
    SeedHostQuotaMode(SeedHostQuotaMode),
    /// Boolean toggle default.
    Bool(bool),
    /// Voluntary holding retention policy default.
    VoluntaryHoldingPolicy(VoluntaryHoldingPolicy),
    /// Chain network profile default.
    ChainNetworkProfile(ChainNetworkProfileIdentifier),
    /// Optional stricter local settlement tier default.
    StricterSettlementTier(Option<SettlementTierIdentifier>),
    /// Package-manager redirect scope default.
    RedirectScope(RedirectScope),
    /// Redirected package-manager member set default.
    RedirectMembers(BTreeSet<RedirectIdentifier>),
    /// `RO-07` upload/download bandwidth limit default.
    BandwidthLimit(BandwidthLimitDescriptor),
    /// `RO-07` idle-CPU limit default.
    IdleCpuLimit(IdleCpuLimitDescriptor),
    /// Empty per-day seeding schedule window list default.
    EmptyScheduleWindows,
    /// Swarm listening port selection mode default.
    FirewallPortSelection(FirewallPortSelectionMode),
    /// Host network interface binding scope default.
    FirewallInterfaceScope(FirewallInterfaceScope),
    /// Port-mapping policy default.
    FirewallPortMappingPolicy(FirewallPortMappingPolicy),
    /// Host firewall rule consent policy default.
    FirewallConsentPolicy(FirewallConsentPolicy),
    /// Seed-host member default.
    SeedHostMember(SeedHostIdentifier),
    /// No external `rqbit` HTTP endpoint configured in owned default mode.
    NoRqbitEndpoint,
    /// Per-object seeding directive default.
    ObjectSeedingDirective(ObjectSeedingDirective),
    /// Enabled transport member set default.
    TransportMembers(BTreeSet<TransportIdentifier>),
    /// Enabled discovery member set default.
    DiscoveryMembers(BTreeSet<DiscoveryIdentifier>),
    /// Custody member default.
    CustodyMember(CustodyIdentifier),
    /// Device role default.
    DeviceRole(DeviceRole),
    /// Optional external wallet provider default.
    ExternalWallet(Option<WalletIdentifier>),
    /// Custody recovery mode default.
    CustodyRecoveryMode(CustodyRecoveryMode),
    /// Publisher proof-class preference default.
    PublisherProofPreference(PublisherProofIdentifier),
    /// Privacy instrumentation level default.
    InstrumentationLevel(InstrumentationLevelIdentifier),
    /// Software update channel default.
    UpdateChannel(ArtifactUpdateChannel),
    /// Required artifact verifier member set default.
    ArtifactVerifierMembers(BTreeSet<ArtifactVerifierIdentifier>),
    /// Diagnostic log level default.
    LogLevel(LogLevelIdentifier),
    /// Trace export target default.
    TraceExportTarget(TraceExportTargetIdentifier),
    /// Non-mutating informational replay action default.
    InformationalAction,
    /// Reserved unavailable MVP consent item default.
    ReservedUnavailable,
    /// Shipped default resolved at installation or composition time.
    ShippedDefault(ShippedDefaultKind),
}

/// Function signature returning all `70` declared [`SettingCatalogueEntry`] records in canonical order.
pub type CatalogueEntriesFn = fn() -> &'static [SettingCatalogueEntry; SETTINGS_CATALOGUE_COUNT];

/// Function signature building the complete secret-free default settings snapshot (`ST-07`).
pub type BuildDefaultSettingsCatalogueSnapshotFn =
    fn() -> BTreeMap<SettingIdentifier, SettingDefaultValue>;
