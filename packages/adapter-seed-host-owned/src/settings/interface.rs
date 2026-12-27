//! Public constants, closed-set identifiers, validated settings value types, four-slot admission signature, and typed refusal surface for [`super`].

use std::collections::BTreeSet;

use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostAuthorityScope, SeedHostCapacityQuota, SeedHostEvictionPolicy,
    VoluntaryHoldingPolicy,
};

pub use super::interface_error::OwnedSeedHostSettingsError;

/// Maximum untrusted JSON nesting depth permitted prior to field decoding (`8`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 8;

/// Maximum untrusted JSON values visited across objects and arrays prior to field decoding (`256`).
pub const MAX_SETTINGS_JSON_NODES: usize = 256;

/// Maximum UTF-8 byte length permitted for any JSON string or [`CiphertextStoreRoot`] (`4_096`).
pub const MAX_SETTINGS_STRING_BYTES: usize = 4_096;

/// Maximum JSON array length permitted during pre-admission traversal (`64`).
pub const MAX_SETTINGS_ARRAY_LEN: usize = 64;

/// Minimum active bandwidth ceiling (`1 KiB/s`) preventing zero or sub-KiB ceilings from aliasing pause mode (`1_024`).
pub const MIN_BANDWIDTH_BYTES_PER_SEC: u64 = 1_024;

/// Maximum active bandwidth ceiling (`10 GiB/s`) keeping token-bucket rate arithmetic free of `u64` overflow (`10_737_418_240`).
pub const MAX_BANDWIDTH_BYTES_PER_SEC: u64 = 10_737_418_240;

/// Minimum active `RO-07` idle-CPU throttling percentage (`1`).
pub const MIN_IDLE_CPU_PERCENT: u8 = 1;

/// Maximum active `RO-07` idle-CPU throttling percentage (`100`).
pub const MAX_IDLE_CPU_PERCENT: u8 = 100;

/// Total UTC minutes per calendar day (`1_440`).
pub const MINUTES_PER_DAY: u16 = 1_440;

/// Maximum UTC seeding schedule windows permitted (at most two intervals per weekday, `14`).
pub const MAX_SCHEDULE_WINDOWS: usize = 14;

/// Minimum per-call adapter deadline in milliseconds (`100`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Maximum per-call adapter deadline in milliseconds (`300_000`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 300_000;

/// Declared default per-call adapter deadline in milliseconds when omitted (`30_000`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 30_000;

/// Declared default battery-pause flag matching catalogue defaults (`true`).
pub const DEFAULT_PAUSE_ON_BATTERY: bool = true;

/// Declared default metered-connection pause flag matching catalogue defaults (`true`).
pub const DEFAULT_PAUSE_ON_METERED_CONNECTION: bool = true;

/// Closed identifier classifying every closed-set identifier domain in [`super`] so boundary refusals carry no domain text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedSeedHostSettingsDomain {
    /// Closed [`OwnedSeedHostSettingsDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`OwnedSeedHostSettingsSchemaVersion`] domain (`"schema_version"`, wire code `2_u8`).
    SchemaVersion,
    /// Closed [`OwnedSeedHostSettingsField`] domain (`"field"`, wire code `3_u8`).
    Field,
    /// Closed [`ScheduleDayOfWeek`] domain (`"schedule_day"`, wire code `4_u8`).
    ScheduleDay,
    /// Closed [`BandwidthLimitMode`] domain (`"bandwidth_limit_mode"`, wire code `5_u8`).
    BandwidthLimitMode,
    /// Closed [`IdleCpuLimitMode`] domain (`"idle_cpu_limit_mode"`, wire code `6_u8`).
    IdleCpuLimitMode,
}

/// Two-arm boundary admission return alias for [`OwnedSeedHostSettingsDomain`].
pub type OwnedSeedHostSettingsDomainAdmissionReturn =
    Result<OwnedSeedHostSettingsDomain, OwnedSeedHostSettingsError>;

/// Closed additive schema-version identifier for owned seed-host configuration documents (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: OwnedSeedHostSettingsSchemaVersion maps V1 to canonical spelling "v1", nonzero wire code 1, and round-trips through boundary admissions.
/// // Arrange: OwnedSeedHostSettingsSchemaVersion::V1.
/// // Act: inspect name and wire_code and admit via try_from_name and try_from_wire_code.
/// // Assert: V1 has ("v1", 1) and both boundary admissions return Ok(V1).
/// use adapter_seed_host_owned::settings::{
///     OwnedSeedHostSettingsError, OwnedSeedHostSettingsSchemaVersion,
/// };
///
/// // Arrange
/// let v1 = OwnedSeedHostSettingsSchemaVersion::V1;
///
/// // Act
/// let from_name = OwnedSeedHostSettingsSchemaVersion::try_from_name("v1")?;
/// let from_wire = OwnedSeedHostSettingsSchemaVersion::try_from_wire_code(1_u8)?;
///
/// // Assert
/// assert_eq!((v1.name(), v1.wire_code()), ("v1", 1_u8));
/// assert_eq!(from_name, v1);
/// assert_eq!(from_wire, v1);
/// # Ok::<(), OwnedSeedHostSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedSeedHostSettingsSchemaVersion {
    /// Initial owned seed-host configuration schema version (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return alias for [`OwnedSeedHostSettingsSchemaVersion`].
pub type OwnedSeedHostSettingsSchemaVersionAdmissionReturn =
    Result<OwnedSeedHostSettingsSchemaVersion, OwnedSeedHostSettingsError>;

/// Closed configuration JSON key identifier typing missing-field, wrong-type, duplicate-element, and bound-violation refusals without carrying field names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedSeedHostSettingsField {
    /// Root schema version key (`"schema_version"`, wire code `1_u8`).
    SchemaVersion,
    /// Optional nested authority-scope override object (`"authority_scope"`, wire code `2_u8`).
    AuthorityScope,
    /// Nested authority-scope operations array (`"admitted_operations"`, wire code `3_u8`).
    AdmittedOperations,
    /// Nested authority-scope object roles array (`"admitted_object_roles"`, wire code `4_u8`).
    AdmittedObjectRoles,
    /// Nested authority-scope holding kinds array (`"admitted_holding_kinds"`, wire code `5_u8`).
    AdmittedHoldingKinds,
    /// Nested authority-scope maximum capacity quota object (`"max_capacity_quota"`, wire code `6_u8`).
    MaxCapacityQuota,
    /// Required ciphertext store root path string (`"ciphertext_store_root"`, wire code `7_u8`).
    CiphertextStoreRoot,
    /// Optional capacity quota object (`"capacity_quota"`, wire code `8_u8`).
    CapacityQuota,
    /// Nested quota mode key (`"quota_mode"`, wire code `9_u8`).
    QuotaMode,
    /// Nested quota byte ceiling key (`"quota_max_bytes"`, wire code `10_u8`).
    QuotaMaxBytes,
    /// Optional over-quota eviction policy key (`"eviction_policy"`, wire code `11_u8`).
    EvictionPolicy,
    /// Optional voluntary holding policy key (`"voluntary_holding_policy"`, wire code `12_u8`).
    VoluntaryHoldingPolicy,
    /// Optional default seeding directive key (`"default_seeding_directive"`, wire code `13_u8`).
    DefaultSeedingDirective,
    /// Optional upload bandwidth limit object (`"upload_bandwidth_limit"`, wire code `14_u8`).
    UploadBandwidthLimit,
    /// Optional download bandwidth limit object (`"download_bandwidth_limit"`, wire code `15_u8`).
    DownloadBandwidthLimit,
    /// Nested bandwidth limit mode key (`"bandwidth_mode"`, wire code `16_u8`).
    BandwidthMode,
    /// Nested bandwidth byte-per-second ceiling key (`"bandwidth_bytes_per_sec"`, wire code `17_u8`).
    BandwidthBytesPerSec,
    /// Optional idle-CPU limit object (`"idle_cpu_limit"`, wire code `18_u8`).
    IdleCpuLimit,
    /// Nested idle-CPU limit mode key (`"idle_cpu_mode"`, wire code `19_u8`).
    IdleCpuMode,
    /// Nested idle-CPU max percentage key (`"idle_cpu_max_percent"`, wire code `20_u8`).
    IdleCpuMaxPercent,
    /// Optional UTC seeding schedule windows array (`"schedule_windows"`, wire code `21_u8`).
    ScheduleWindows,
    /// Nested schedule window weekday array (`"schedule_days"`, wire code `22_u8`).
    ScheduleDays,
    /// Nested schedule window UTC start minute (`"schedule_start_minute_utc"`, wire code `23_u8`).
    ScheduleStartMinuteUtc,
    /// Nested schedule window UTC end minute (`"schedule_end_minute_utc"`, wire code `24_u8`).
    ScheduleEndMinuteUtc,
    /// Optional pause-on-battery flag (`"pause_on_battery"`, wire code `25_u8`).
    PauseOnBattery,
    /// Optional pause-on-metered-connection flag (`"pause_on_metered_connection"`, wire code `26_u8`).
    PauseOnMeteredConnection,
    /// Optional per-call adapter deadline in milliseconds (`"call_deadline_millis"`, wire code `27_u8`).
    CallDeadlineMillis,
}

/// Two-arm boundary admission return alias for [`OwnedSeedHostSettingsField`].
pub type OwnedSeedHostSettingsFieldAdmissionReturn =
    Result<OwnedSeedHostSettingsField, OwnedSeedHostSettingsError>;

/// Closed UTC weekday identifier for [`SeedingScheduleWindow`] (`ST-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduleDayOfWeek {
    /// Monday (`"monday"`, wire code `1_u8`).
    Monday,
    /// Tuesday (`"tuesday"`, wire code `2_u8`).
    Tuesday,
    /// Wednesday (`"wednesday"`, wire code `3_u8`).
    Wednesday,
    /// Thursday (`"thursday"`, wire code `4_u8`).
    Thursday,
    /// Friday (`"friday"`, wire code `5_u8`).
    Friday,
    /// Saturday (`"saturday"`, wire code `6_u8`).
    Saturday,
    /// Sunday (`"sunday"`, wire code `7_u8`).
    Sunday,
}

/// Two-arm boundary admission return alias for [`ScheduleDayOfWeek`].
pub type ScheduleDayOfWeekAdmissionReturn = Result<ScheduleDayOfWeek, OwnedSeedHostSettingsError>;

/// Closed bandwidth-throttling mode for [`BandwidthLimit`] (`ST-06`, `RO-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BandwidthLimitMode {
    /// Unbounded bandwidth rate (`"unlimited"`, wire code `1_u8`).
    Unlimited,
    /// Explicit byte-per-second ceiling (`"bounded_bytes_per_sec"`, wire code `2_u8`).
    BoundedBytesPerSec,
}

/// Two-arm boundary admission return alias for [`BandwidthLimitMode`].
pub type BandwidthLimitModeAdmissionReturn = Result<BandwidthLimitMode, OwnedSeedHostSettingsError>;

/// Closed idle-CPU throttling mode for [`IdleCpuLimit`] (`RO-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdleCpuLimitMode {
    /// Unbounded idle CPU usage (`"unlimited"`, wire code `1_u8`).
    Unlimited,
    /// Explicit percentage ceiling (`"bounded_percent"`, wire code `2_u8`).
    BoundedPercent,
}

/// Two-arm boundary admission return alias for [`IdleCpuLimitMode`].
pub type IdleCpuLimitModeAdmissionReturn = Result<IdleCpuLimitMode, OwnedSeedHostSettingsError>;

/// Constructor parameters for [`CiphertextStoreRoot::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CiphertextStoreRootConstructorParams {
    /// Separate ciphertext store root path resolved outside the adapter.
    pub path: String,
}

/// Validated non-empty ciphertext store root path free of control characters, edge whitespace, and `..` traversal segments (`SW-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-05@v2, BRANCH-STORE-ROOT-TRY-NEW-VALID
/// // Contract: CiphertextStoreRoot::try_new admits a clean bounded store root path and exposes it via as_str.
/// // Arrange: CiphertextStoreRootConstructorParams with a clean path "/var/lib/chaintorrent/ciphertext-store".
/// // Act: construct CiphertextStoreRoot::try_new and read as_str.
/// // Assert: as_str returns the exact admitted path.
/// use adapter_seed_host_owned::settings::{
///     CiphertextStoreRoot, CiphertextStoreRootConstructorParams, OwnedSeedHostSettingsError,
/// };
///
/// // Arrange
/// let params = CiphertextStoreRootConstructorParams {
///     path: String::from("/var/lib/chaintorrent/ciphertext-store"),
/// };
///
/// // Act
/// let root = CiphertextStoreRoot::try_new(params)?;
///
/// // Assert
/// assert_eq!(root.as_str(), "/var/lib/chaintorrent/ciphertext-store");
/// # Ok::<(), OwnedSeedHostSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CiphertextStoreRoot {
    pub(super) path: String,
}

/// Two-arm return alias for [`CiphertextStoreRoot::try_new`].
pub type CiphertextStoreRootTryNewReturn = Result<CiphertextStoreRoot, OwnedSeedHostSettingsError>;

/// Constructor parameters for [`BandwidthLimit::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BandwidthLimitConstructorParams {
    /// Configuration field (`UploadBandwidthLimit` or `DownloadBandwidthLimit`) attributed on refusal.
    pub field: OwnedSeedHostSettingsField,
    /// Selected bandwidth mode (`Unlimited` or `BoundedBytesPerSec`).
    pub mode: BandwidthLimitMode,
    /// Byte-per-second ceiling (`Some` within bounds under `BoundedBytesPerSec`, `None` under `Unlimited`).
    pub bytes_per_sec: Option<u64>,
}

/// Validated upload or download bandwidth ceiling (`ST-06`, `RO-07`).
///
/// # Examples
///
/// ```
/// // Covers: RO-07, BRANCH-BANDWIDTH-LIMIT-TRY-NEW-VALID
/// // Contract: BandwidthLimit::try_new admits BoundedBytesPerSec within MIN..=MAX and exposes mode and bytes_per_sec.
/// // Arrange: BoundedBytesPerSec with 1_048_576 bytes/sec on UploadBandwidthLimit.
/// // Act: construct BandwidthLimit::try_new and inspect mode and bytes_per_sec.
/// // Assert: mode equals BoundedBytesPerSec and bytes_per_sec equals Some(1_048_576).
/// use adapter_seed_host_owned::settings::{
///     BandwidthLimit, BandwidthLimitConstructorParams, BandwidthLimitMode,
///     OwnedSeedHostSettingsError, OwnedSeedHostSettingsField,
/// };
///
/// // Arrange
/// let params = BandwidthLimitConstructorParams {
///     field: OwnedSeedHostSettingsField::UploadBandwidthLimit,
///     mode: BandwidthLimitMode::BoundedBytesPerSec,
///     bytes_per_sec: Some(1_048_576),
/// };
///
/// // Act
/// let limit = BandwidthLimit::try_new(params)?;
///
/// // Assert
/// assert_eq!(limit.mode(), BandwidthLimitMode::BoundedBytesPerSec);
/// assert_eq!(limit.bytes_per_sec(), Some(1_048_576));
/// # Ok::<(), OwnedSeedHostSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BandwidthLimit {
    pub(super) mode: BandwidthLimitMode,
    pub(super) bytes_per_sec: Option<u64>,
}

/// Two-arm return alias for [`BandwidthLimit::try_new`].
pub type BandwidthLimitTryNewReturn = Result<BandwidthLimit, OwnedSeedHostSettingsError>;

/// Constructor parameters for [`IdleCpuLimit::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdleCpuLimitConstructorParams {
    /// Selected idle-CPU throttling mode (`Unlimited` or `BoundedPercent`).
    pub mode: IdleCpuLimitMode,
    /// Percentage ceiling (`Some` within `1..=100` under `BoundedPercent`, `None` under `Unlimited`).
    pub max_percent: Option<u8>,
}

/// Validated active idle-CPU throttling ceiling (`RO-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdleCpuLimit {
    pub(super) mode: IdleCpuLimitMode,
    pub(super) max_percent: Option<u8>,
}

/// Two-arm return alias for [`IdleCpuLimit::try_new`].
pub type IdleCpuLimitTryNewReturn = Result<IdleCpuLimit, OwnedSeedHostSettingsError>;

/// Constructor parameters for [`SeedingScheduleWindow::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedingScheduleWindowConstructorParams {
    /// Non-empty set of UTC weekdays covered by this window.
    pub days: BTreeSet<ScheduleDayOfWeek>,
    /// Inclusive UTC start minute (`0..MINUTES_PER_DAY`, strictly less than `end_minute_utc`).
    pub start_minute_utc: u16,
    /// Exclusive UTC end minute (`start_minute_utc < end_minute_utc <= MINUTES_PER_DAY`).
    pub end_minute_utc: u16,
}

/// Validated non-empty half-open UTC seeding schedule interval `[start_minute_utc, end_minute_utc)` (`ST-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedingScheduleWindow {
    pub(super) days: BTreeSet<ScheduleDayOfWeek>,
    pub(super) start_minute_utc: u16,
    pub(super) end_minute_utc: u16,
}

/// Two-arm return alias for [`SeedingScheduleWindow::try_new`].
pub type SeedingScheduleWindowTryNewReturn =
    Result<SeedingScheduleWindow, OwnedSeedHostSettingsError>;

/// Validated immutable operational settings for `adapter-seed-host-owned`, constructible exclusively through [`super::admit_owned_seed_host_settings`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-05@v2, ST-06, RO-07, BRANCH-INTAKE-ADMIT-VALID-SETTINGS
/// // Contract: admit_owned_seed_host_settings admits a minimal v1 document with required ciphertext_store_root and applies all declared operational defaults.
/// // Arrange: an unbounded holder_authority_scope and a minimal v1 JSON object carrying ciphertext_store_root.
/// // Act: call admit_owned_seed_host_settings(&deps, params, payload).
/// // Assert: returns Ok with V1, inherited scope, default call_deadline_millis, and battery/metered pause flags true.
/// use std::collections::BTreeSet;
///
/// use adapter_seed_host_owned::settings::{
///     AdmitOwnedSeedHostSettingsDeps, AdmitOwnedSeedHostSettingsParams, BandwidthLimitMode,
///     DEFAULT_CALL_DEADLINE_MILLIS, IdleCpuLimitMode, OwnedSeedHostSettingsError,
///     OwnedSeedHostSettingsSchemaVersion, admit_owned_seed_host_settings,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use seed_host_port::declaration::{
///     ObjectSeedingDirective, SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams,
///     SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostEvictionPolicy,
///     SeedHostHoldingKind, SeedHostObjectRole, SeedHostOperationKind, SeedHostQuotaMode,
///     VoluntaryHoldingPolicy,
/// };
///
/// // Arrange
/// let unbounded_quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })
/// .map_err(OwnedSeedHostSettingsError::Declaration)?;
/// let holder_scope = SeedHostAuthorityScope::try_new(SeedHostAuthorityScopeConstructorParams {
///     admitted_operations: BTreeSet::from(SeedHostOperationKind::ALL),
///     admitted_object_roles: BTreeSet::from(SeedHostObjectRole::ALL),
///     admitted_holding_kinds: BTreeSet::from(SeedHostHoldingKind::ALL),
///     admitted_commitment_schemes: BTreeSet::from(CommitmentSchemeId::ALL),
///     max_capacity_quota: unbounded_quota,
/// })
/// .map_err(OwnedSeedHostSettingsError::Declaration)?;
/// let deps = AdmitOwnedSeedHostSettingsDeps {};
/// let params = AdmitOwnedSeedHostSettingsParams {
///     holder_authority_scope: holder_scope.clone(),
/// };
/// let payload = serde_json::json!({
///     "schema_version": "v1",
///     "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext"
/// });
///
/// // Act
/// let settings = admit_owned_seed_host_settings(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(settings.schema_version(), OwnedSeedHostSettingsSchemaVersion::V1);
/// assert_eq!(settings.authority_scope(), &holder_scope);
/// assert_eq!(settings.ciphertext_store_root().as_str(), "/var/lib/chaintorrent/ciphertext");
/// assert_eq!(settings.eviction_policy(), SeedHostEvictionPolicy::EvictVoluntaryLru);
/// assert_eq!(settings.voluntary_holding_policy(), VoluntaryHoldingPolicy::OwnClosure);
/// assert_eq!(settings.default_seeding_directive(), ObjectSeedingDirective::Seed);
/// assert_eq!(settings.upload_bandwidth_limit().mode(), BandwidthLimitMode::Unlimited);
/// assert_eq!(settings.download_bandwidth_limit().mode(), BandwidthLimitMode::Unlimited);
/// assert_eq!(settings.idle_cpu_limit().mode(), IdleCpuLimitMode::Unlimited);
/// assert!(settings.schedule_windows().is_empty());
/// assert!(settings.pause_on_battery());
/// assert!(settings.pause_on_metered_connection());
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// # Ok::<(), OwnedSeedHostSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnedSeedHostSettings {
    pub(super) schema_version: OwnedSeedHostSettingsSchemaVersion,
    pub(super) authority_scope: SeedHostAuthorityScope,
    pub(super) ciphertext_store_root: CiphertextStoreRoot,
    pub(super) capacity_quota: SeedHostCapacityQuota,
    pub(super) eviction_policy: SeedHostEvictionPolicy,
    pub(super) voluntary_holding_policy: VoluntaryHoldingPolicy,
    pub(super) default_seeding_directive: ObjectSeedingDirective,
    pub(super) upload_bandwidth_limit: BandwidthLimit,
    pub(super) download_bandwidth_limit: BandwidthLimit,
    pub(super) idle_cpu_limit: IdleCpuLimit,
    pub(super) schedule_windows: Vec<SeedingScheduleWindow>,
    pub(super) pause_on_battery: bool,
    pub(super) pause_on_metered_connection: bool,
    pub(super) call_deadline_millis: u64,
}

/// Pure pre-fold dependency bundle for [`super::admit_owned_seed_host_settings`] (calls no external port).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitOwnedSeedHostSettingsDeps {}

/// Pre-fold admission parameters carrying the composition root's granted least-authority scope ceiling.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitOwnedSeedHostSettingsParams {
    /// Granted holder-scoped least-authority capability ceiling from [`seed_host_port::declaration`].
    pub holder_authority_scope: SeedHostAuthorityScope,
}

/// Two-arm return alias for [`super::admit_owned_seed_host_settings`].
pub type AdmitOwnedSeedHostSettingsReturn =
    Result<OwnedSeedHostSettings, OwnedSeedHostSettingsError>;

/// Standalone four-slot validating admission function-pointer type for owned seed-host settings.
pub type AdmitOwnedSeedHostSettingsFn = fn(
    &AdmitOwnedSeedHostSettingsDeps,
    AdmitOwnedSeedHostSettingsParams,
    serde_json::Value,
) -> AdmitOwnedSeedHostSettingsReturn;
