//! Public constants, closed identifiers, validated settings objects, parameter/plan records, return aliases, and secret-free error surface for [`super`].

use identity_stage_port::declaration::{IdentitySubmissionMode, MIN_CUSTODY_ADAPTER_VERSION};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::SettlementTierIdentifier;

/// `16 KiB` pre-parse ceiling on raw JSON bytes enforced ahead of `serde_json` allocation (`XA-01`).
pub const MAX_SETTINGS_JSON_BYTES: usize = 16_384;
/// Maximum JSON container nesting depth enclosing the top-level settings object and `argon2id_override` (`XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4;
/// Maximum total visited JSON object keys across the configuration document (`XA-01`).
pub const MAX_SETTINGS_JSON_KEY_COUNT: usize = 32;

/// `Argon2id` algorithm version tag (`v0x13`, `IW-05`, `NF-M13`).
pub const ARGON2ID_VERSION_TAG: u32 = 0x13;
/// Required `Argon2id` salt byte length (`32`, `IW-05`, `NF-M13`).
pub const ARGON2ID_SALT_BYTE_LENGTH: usize = 32;
/// Required `Argon2id` derived-key output byte length (`32`, `IW-05`, `NF-M13`).
pub const ARGON2ID_OUTPUT_BYTE_LENGTH: usize = 32;

/// Minimum admitted `Argon2id` memory cost in KiB (`19 MiB`, `XA-01`, `IW-05`, `NF-M13`).
pub const MIN_ARGON2ID_MEMORY_KIB: u32 = 19_456;
/// Maximum admitted `Argon2id` memory cost in KiB (`256 MiB`, `XA-01`, `IW-05`, `NF-M13`).
pub const MAX_ARGON2ID_MEMORY_KIB: u32 = 262_144;
/// Minimum admitted `Argon2id` time cost iterations (`2`, `XA-01`, `IW-05`, `NF-M13`).
pub const MIN_ARGON2ID_TIME_COST: u32 = 2;
/// Maximum admitted `Argon2id` time cost iterations (`16`, `XA-01`, `IW-05`, `NF-M13`).
pub const MAX_ARGON2ID_TIME_COST: u32 = 16;
/// Minimum admitted `Argon2id` parallelism lane count (`1`, `XA-01`, `IW-05`, `NF-M13`).
pub const MIN_ARGON2ID_LANES: u32 = 1;
/// Maximum admitted `Argon2id` parallelism lane count (`8`, `XA-01`, `IW-05`, `NF-M13`).
pub const MAX_ARGON2ID_LANES: u32 = 8;
/// Minimum `Argon2id` KiB per parallelism lane (`m >= 8 * p`, `XA-01`, `NF-M13`).
pub const ARGON2ID_MIN_MEMORY_PER_LANE_KIB: u32 = 8;
/// Minimum admitted `Argon2id` work-factor product `m * t` in KiB (`38_912`, `XA-01`, `NF-M13`).
pub const MIN_ARGON2ID_MEMORY_TIME_PRODUCT_KIB: u64 = 38_912;
/// Maximum admitted `Argon2id` work-factor product `m * t` in KiB (`1_048_576`, `XA-01`, `NF-M13`).
pub const MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB: u64 = 1_048_576;

/// `Standard64MiB` preset `Argon2id` memory cost in KiB (`65_536`).
pub const STANDARD_64MIB_MEMORY_KIB: u32 = 65_536;
/// `Standard64MiB` preset `Argon2id` time cost (`3`).
pub const STANDARD_64MIB_TIME_COST: u32 = 3;
/// `Standard64MiB` preset `Argon2id` parallelism lanes (`4`).
pub const STANDARD_64MIB_LANES: u32 = 4;
/// `LowRam19MiB` preset `Argon2id` memory cost in KiB (`19_456`).
pub const LOW_RAM_19MIB_MEMORY_KIB: u32 = 19_456;
/// `LowRam19MiB` preset `Argon2id` time cost (`4`).
pub const LOW_RAM_19MIB_TIME_COST: u32 = 4;
/// `LowRam19MiB` preset `Argon2id` parallelism lanes (`1`).
pub const LOW_RAM_19MIB_LANES: u32 = 1;
/// `HighAssurance256MiB` preset `Argon2id` memory cost in KiB (`262_144`).
pub const HIGH_ASSURANCE_256MIB_MEMORY_KIB: u32 = 262_144;
/// `HighAssurance256MiB` preset `Argon2id` time cost (`3`).
pub const HIGH_ASSURANCE_256MIB_TIME_COST: u32 = 3;
/// `HighAssurance256MiB` preset `Argon2id` parallelism lanes (`4`).
pub const HIGH_ASSURANCE_256MIB_LANES: u32 = 4;

/// Minimum admitted `XA-06` `τ_soft` quorum freshness window in seconds (`1`).
pub const MIN_TAU_SOFT_FRESHNESS_SECONDS: u32 = 1;
/// Maximum admitted `XA-06` `τ_soft` quorum freshness window in seconds (`86_400`).
pub const MAX_TAU_SOFT_FRESHNESS_SECONDS: u32 = MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
/// Default `XA-06` `τ_soft` quorum freshness window in seconds (`300`).
pub const DEFAULT_TAU_SOFT_FRESHNESS_SECONDS: u32 = 300;
/// Minimum configured `XA-06` quorum endpoint count (`3`).
pub const MIN_QUORUM_ENDPOINT_COUNT: u16 = 3;
/// Maximum configured `XA-06` quorum endpoint count (`15`).
pub const MAX_QUORUM_ENDPOINT_COUNT: u16 = 15;
/// Default configured `XA-06` quorum endpoint count (`3`).
pub const DEFAULT_QUORUM_ENDPOINT_COUNT: u16 = 3;
/// Minimum `XA-06` quorum agreement threshold (`2`).
pub const MIN_QUORUM_AGREEMENT_THRESHOLD: u16 = 2;
/// Default `XA-06` quorum agreement threshold (`2`).
pub const DEFAULT_QUORUM_AGREEMENT_THRESHOLD: u16 = 2;
/// Minimum admitted `EC-04` revocation-view age ceiling in seconds (`1`).
pub const MIN_REVOCATION_VIEW_AGE_SECONDS: u32 = 1;
/// Default `EC-04` revocation-view age ceiling in seconds (`300`).
pub const DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS: u32 = 300;

/// Inline entitlement-envelope capacity of `ICustodyPort::invoke(RecoverRootFromHolderSeed)` (`256`, `IW-05`).
pub const RECOVER_ROOT_INLINE_ENVELOPE_CAP: u16 = 256;
/// Minimum `PersistEntitlementEnvelope` overflow backfill chunk size (`1`, `IW-05`).
pub const MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE: u16 = 1;
/// Maximum `PersistEntitlementEnvelope` overflow backfill chunk size (`256`, `IW-05`).
pub const MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE: u16 = 256;
/// Default `PersistEntitlementEnvelope` overflow backfill chunk size (`64`, `IW-05`).
pub const DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE: u16 = 64;
/// Minimum configured overflow backfill chunk count ceiling (`1`, `IW-05`).
pub const MIN_OVERFLOW_ENVELOPE_CHUNKS: u16 = 1;
/// Maximum configured overflow backfill chunk count ceiling (`64`, `IW-05`).
pub const MAX_OVERFLOW_ENVELOPE_CHUNKS: u16 = 64;
/// Default configured overflow backfill chunk count ceiling (`16`, `IW-05`).
pub const DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS: u16 = 16;

/// Maximum admitted `IW-02` custody adapter schema version (`1_024`).
pub const MAX_CUSTODY_ADAPTER_VERSION: u32 = 1_024;
/// Default minimum admitted `IW-02` custody adapter schema version (`1`).
pub const DEFAULT_MIN_CUSTODY_ADAPTER_VERSION: u32 = MIN_CUSTODY_ADAPTER_VERSION;
/// Default maximum target `IW-02` custody adapter schema version (`16`).
pub const DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION: u32 = 16;

/// Minimum admitted `XA-03` checkpoint lease TTL in seconds (`5`).
pub const MIN_CHECKPOINT_LEASE_TTL_SECONDS: u32 = 5;
/// Maximum admitted `XA-03` checkpoint lease TTL in seconds (`3_600`).
pub const MAX_CHECKPOINT_LEASE_TTL_SECONDS: u32 = 3_600;
/// Default `XA-03` checkpoint lease TTL in seconds (`60`).
pub const DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS: u32 = 60;

/// Closed domain identifier typing unknown-spelling refusals across every closed enum in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageSettingsDomain {
    /// Domain of [`IdentityStageSettingsDomain`] itself (`"domain"`).
    Domain,
    /// Domain of [`IdentityStageSettingsSchemaVersion`] (`"schema_version"`).
    SchemaVersion,
    /// Domain of [`Argon2idPresetIdentifier`] (`"argon2id_preset"`).
    Argon2idPreset,
    /// Domain of [`CustodyUpgradeVersionPolicy`] (`"custody_upgrade_policy"`).
    CustodyUpgradePolicy,
    /// Domain of [`IdentityStageSettingsField`] (`"settings_field"`).
    SettingsField,
    /// Domain of [`Argon2idOverrideField`] (`"argon2id_field"`).
    Argon2idField,
}

/// Two-arm boundary admission return type for [`IdentityStageSettingsDomain`].
pub type IdentityStageSettingsDomainAdmissionReturn =
    Result<IdentityStageSettingsDomain, IdentityStageSettingsError>;

/// Closed additive configuration document schema version identifier (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageSettingsSchemaVersion {
    /// Schema version `1` (`"v1"`).
    V1,
}

/// Two-arm boundary admission return type for [`IdentityStageSettingsSchemaVersion`].
pub type IdentityStageSettingsSchemaVersionAdmissionReturn =
    Result<IdentityStageSettingsSchemaVersion, IdentityStageSettingsError>;

/// Closed `Argon2id` `v0x13` parameter preset identifier (`IW-05`, `XA-01`, `NF-M13`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-01, NF-M13, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-ARGON2ID-PRESET-PARAMETERS
/// // Contract: Argon2idPresetIdentifier round-trips its spelling and maps Standard64MiB to (65_536, 3, 4) with product 196_608.
/// // Arrange: Argon2idPresetIdentifier::Standard64MiB.
/// // Act: admit via try_from_name(preset.name()) and project parameter_set().
/// // Assert: spelling is "standard_64mib", admitted equals Standard64MiB, and parameter_set() returns (65_536, 3, 4, product 196_608).
/// use concrete_identity_stage::settings::{
///     Argon2idPresetIdentifier, IdentityStageSettingsError,
/// };
///
/// // Arrange
/// let preset = Argon2idPresetIdentifier::Standard64MiB;
///
/// // Act
/// let admitted = Argon2idPresetIdentifier::try_from_name(preset.name())?;
/// let params = admitted.parameter_set();
///
/// // Assert
/// assert_eq!(preset.name(), "standard_64mib");
/// assert_eq!(admitted, Argon2idPresetIdentifier::Standard64MiB);
/// assert_eq!(params.memory_kib(), 65_536);
/// assert_eq!(params.time_cost(), 3);
/// assert_eq!(params.lanes(), 4);
/// assert_eq!(params.memory_time_product_kib(), 196_608);
/// # Ok::<(), IdentityStageSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Argon2idPresetIdentifier {
    /// Standard `64 MiB` preset (`"standard_64mib"`, `m = 65_536`, `t = 3`, `p = 4`).
    Standard64MiB,
    /// Low-RAM `19 MiB` preset (`"low_ram_19mib"`, `m = 19_456`, `t = 4`, `p = 1`).
    LowRam19MiB,
    /// High-assurance `256 MiB` preset (`"high_assurance_256mib"`, `m = 262_144`, `t = 3`, `p = 4`).
    HighAssurance256MiB,
}

/// Two-arm boundary admission return type for [`Argon2idPresetIdentifier`].
pub type Argon2idPresetIdentifierAdmissionReturn =
    Result<Argon2idPresetIdentifier, IdentityStageSettingsError>;

/// Closed `IW-02` custody-upgrade version progression policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyUpgradeVersionPolicy {
    /// Require single-step sequential upgrade `target_version == previous_version + 1` (`"strict_next_version"`).
    StrictNextVersion,
    /// Admit any strictly advancing target within `[min_custody_adapter_version, max_target_custody_adapter_version]` (`"any_strictly_advancing"`).
    AnyStrictlyAdvancing,
}

/// Two-arm boundary admission return type for [`CustodyUpgradeVersionPolicy`].
pub type CustodyUpgradeVersionPolicyAdmissionReturn =
    Result<CustodyUpgradeVersionPolicy, IdentityStageSettingsError>;

/// Closed top-level JSON configuration key identifier (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageSettingsField {
    /// `"schema_version"`
    SchemaVersion,
    /// `"argon2id_preset"`
    Argon2idPreset,
    /// `"argon2id_override"`
    Argon2idOverride,
    /// `"tau_soft_freshness_seconds"`
    TauSoftFreshnessSeconds,
    /// `"quorum_endpoint_count"`
    QuorumEndpointCount,
    /// `"quorum_agreement_threshold"`
    QuorumAgreementThreshold,
    /// `"overflow_envelope_chunk_size"`
    OverflowEnvelopeChunkSize,
    /// `"max_overflow_envelope_chunks"`
    MaxOverflowEnvelopeChunks,
    /// `"max_revocation_view_age_seconds"`
    MaxRevocationViewAgeSeconds,
    /// `"minimum_revocation_tier"`
    MinimumRevocationTier,
    /// `"custody_upgrade_policy"`
    CustodyUpgradePolicy,
    /// `"min_custody_adapter_version"`
    MinCustodyAdapterVersion,
    /// `"max_target_custody_adapter_version"`
    MaxTargetCustodyAdapterVersion,
    /// `"default_checkpoint_lease_ttl_seconds"`
    DefaultCheckpointLeaseTtlSeconds,
    /// `"default_submission_mode"`
    DefaultSubmissionMode,
}

/// Two-arm boundary admission return type for [`IdentityStageSettingsField`].
pub type IdentityStageSettingsFieldAdmissionReturn =
    Result<IdentityStageSettingsField, IdentityStageSettingsError>;

/// Closed nested `"argon2id_override"` JSON key identifier (`XA-01`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Argon2idOverrideField {
    /// `"memory_kib"`
    MemoryKib,
    /// `"time_cost"`
    TimeCost,
    /// `"lanes"`
    Lanes,
}

/// Two-arm boundary admission return type for [`Argon2idOverrideField`].
pub type Argon2idOverrideFieldAdmissionReturn =
    Result<Argon2idOverrideField, IdentityStageSettingsError>;

/// Constructor parameters for [`Argon2idParameterSet::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Argon2idParameterSetConstructorParams {
    /// Memory cost in KiB (`19_456..=262_144` and `>= 8 * lanes`).
    pub memory_kib: u32,
    /// Time cost iterations (`2..=16`).
    pub time_cost: u32,
    /// Parallelism lanes (`1..=8`).
    pub lanes: u32,
}

/// Two-arm admission return type for [`Argon2idParameterSet::try_new`] and [`IdentityStageSettings::validate_argon2id_intake`].
pub type Argon2idParameterSetReturn = Result<Argon2idParameterSet, IdentityStageSettingsError>;

/// Validated `Argon2id` `v0x13` parameter triple sealed behind private fields (`IW-05`, `XA-01`, `NF-M13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Argon2idParameterSet {
    pub(super) memory_kib: u32,
    pub(super) time_cost: u32,
    pub(super) lanes: u32,
}

/// Constructor parameters for [`IdentityStageSettings::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageSettingsConstructorParams {
    /// Admitted configuration document schema version.
    pub schema_version: IdentityStageSettingsSchemaVersion,
    /// Selected `Argon2id` preset identifier.
    pub argon2id_preset: Argon2idPresetIdentifier,
    /// Validated `Argon2id` parameter triple (preset or validated override).
    pub argon2id_params: Argon2idParameterSet,
    /// `XA-06` `τ_soft` quorum freshness window in seconds (`1..=86_400`).
    pub tau_soft_freshness_seconds: u32,
    /// Configured `XA-06` quorum endpoint count (`3..=15`).
    pub quorum_endpoint_count: u16,
    /// Strict-majority `XA-06` quorum agreement threshold (`>= 2`, `<= count`, `2 * threshold > count`).
    pub quorum_agreement_threshold: u16,
    /// `IW-05` `PersistEntitlementEnvelope` overflow backfill chunk size (`1..=256`).
    pub overflow_envelope_chunk_size: u16,
    /// `IW-05` maximum overflow backfill chunk count (`1..=64`).
    pub max_overflow_envelope_chunks: u16,
    /// `EC-04` revocation-view age ceiling in seconds (`1..=86_400`).
    pub max_revocation_view_age_seconds: u32,
    /// Minimum settlement finality tier accepted for `EC-04` revocation views.
    pub minimum_revocation_tier: SettlementTierIdentifier,
    /// `IW-02` custody-upgrade version progression policy.
    pub custody_upgrade_policy: CustodyUpgradeVersionPolicy,
    /// Minimum admitted `IW-02` custody adapter schema version (`>= 1`).
    pub min_custody_adapter_version: u32,
    /// Maximum admitted `IW-02` custody adapter target version (`> min`, `<= 1_024`).
    pub max_target_custody_adapter_version: u32,
    /// Default `XA-03` checkpoint lease TTL in seconds (`5..=3_600`).
    pub default_checkpoint_lease_ttl_seconds: u32,
    /// Default `LC-13` on-chain submission funding mode.
    pub default_submission_mode: IdentitySubmissionMode,
}

/// Two-arm admission return type for [`IdentityStageSettings`].
pub type IdentityStageSettingsReturn = Result<IdentityStageSettings, IdentityStageSettingsError>;

/// Validated pre-fold configuration for `concrete-identity-stage` (`IdentityStageIdentifier::AccountLifecycle`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, XA-06, NF-M13, X33, BRANCH-SETTINGS-DEFAULTS-AND-ACCESSORS, BRANCH-JSON-BYTES-DELEGATE-VALUE, BRANCH-JSON-VALUE-ADMITTED
/// // Contract: admit_json_bytes admits a minimal v1 document to the canonical defaults bound to AccountLifecycle.
/// // Arrange: raw JSON bytes `br#"{"schema_version":"v1"}"#`.
/// // Act: call IdentityStageSettings::admit_json_bytes and compare against IdentityStageSettings::defaults().
/// // Assert: admitted settings equal defaults() with AccountLifecycle member identifier and 2-of-3 quorum.
/// use concrete_identity_stage::settings::{
///     IdentityStageSettings, IdentityStageSettingsError,
/// };
/// use identity_stage_port::declaration::IdentityStageIdentifier;
///
/// // Arrange
/// let raw = br#"{"schema_version":"v1"}"#;
///
/// // Act
/// let admitted = IdentityStageSettings::admit_json_bytes(raw)?;
/// let defaults = IdentityStageSettings::defaults();
///
/// // Assert
/// assert_eq!(admitted, defaults);
/// assert_eq!(admitted.member_identifier(), IdentityStageIdentifier::AccountLifecycle);
/// assert_eq!(admitted.quorum_endpoint_count(), 3);
/// assert_eq!(admitted.quorum_agreement_threshold(), 2);
/// # Ok::<(), IdentityStageSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityStageSettings {
    pub(super) schema_version: IdentityStageSettingsSchemaVersion,
    pub(super) argon2id_preset: Argon2idPresetIdentifier,
    pub(super) argon2id_params: Argon2idParameterSet,
    pub(super) tau_soft_freshness_seconds: u32,
    pub(super) quorum_endpoint_count: u16,
    pub(super) quorum_agreement_threshold: u16,
    pub(super) overflow_envelope_chunk_size: u16,
    pub(super) max_overflow_envelope_chunks: u16,
    pub(super) max_revocation_view_age_seconds: u32,
    pub(super) minimum_revocation_tier: SettlementTierIdentifier,
    pub(super) custody_upgrade_policy: CustodyUpgradeVersionPolicy,
    pub(super) min_custody_adapter_version: u32,
    pub(super) max_target_custody_adapter_version: u32,
    pub(super) default_checkpoint_lease_ttl_seconds: u32,
    pub(super) default_submission_mode: IdentitySubmissionMode,
}

/// Parameters for [`IdentityStageSettings::validate_custody_upgrade_versions`] (`IW-02`, `IW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyUpgradeVersionCheckParams {
    /// Current persisted custody adapter version before upgrade.
    pub previous_version: u32,
    /// Requested target custody adapter version after upgrade.
    pub target_version: u32,
}

/// Two-arm return type for [`IdentityStageSettings::validate_custody_upgrade_versions`].
pub type CustodyUpgradeVersionCheckReturn = Result<(), IdentityStageSettingsError>;

/// Computed inline-versus-overflow entitlement-envelope recovery plan (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OverflowEnvelopeChunkPlan {
    /// Count passed inline to `RecoverRootFromHolderSeed` (`<= 256`).
    pub inline_count: u16,
    /// Remaining envelopes backfilled via checkpointed `PersistEntitlementEnvelope` (`4_u8`) chunks.
    pub overflow_count: usize,
    /// Configured maximum envelopes per overflow chunk (`1..=256`).
    pub chunk_size: u16,
    /// Number of overflow backfill chunks (`0` when `overflow_count == 0`).
    pub chunk_count: u16,
}

/// Two-arm return type for [`IdentityStageSettings::plan_overflow_envelope_chunks`].
pub type OverflowEnvelopeChunkPlanReturn =
    Result<OverflowEnvelopeChunkPlan, IdentityStageSettingsError>;

/// Secret-free, uniquely owned, thread-safe configuration admission error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStageSettingsError {
    /// Raw JSON input exceeded `MAX_SETTINGS_JSON_BYTES` ahead of decoding (`XA-01`).
    JsonBytesExceedMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Raw JSON input was not valid UTF-8 (`XA-01`).
    InvalidUtf8Json,
    /// JSON container nesting depth exceeded `MAX_SETTINGS_JSON_DEPTH` (`XA-01`).
    JsonDepthExceedsMaximum { max_depth: usize },
    /// Total visited JSON object keys exceeded `MAX_SETTINGS_JSON_KEY_COUNT` (`XA-01`).
    JsonKeyCountExceedsMaximum { actual_keys: usize, max_keys: usize },
    /// Duplicate JSON object key detected within a single object scope (`XA-01`).
    DuplicateJsonKey { key: String },
    /// Raw JSON input failed syntax parsing without echoing untrusted payload bytes (`XA-01`).
    MalformedJsonSyntax,
    /// Top-level JSON document was not a JSON object (`XA-01`).
    ExpectedJsonObject,
    /// Required top-level configuration field was absent (`XA-01`).
    MissingRequiredField { field: IdentityStageSettingsField },
    /// Required nested `argon2id_override` field was absent (`XA-01`, `IW-05`).
    MissingRequiredArgon2idField { field: Argon2idOverrideField },
    /// Unrecognized top-level JSON configuration key (`XA-01`).
    UnknownTopLevelField { field_name: String },
    /// Unrecognized nested `argon2id_override` JSON key (`XA-01`, `IW-05`).
    UnknownArgon2idField { field_name: String },
    /// Top-level JSON field carried an incompatible JSON value type (`XA-01`).
    InvalidFieldType { field: IdentityStageSettingsField },
    /// Nested `argon2id_override` field carried an incompatible JSON value type (`XA-01`, `IW-05`).
    InvalidArgon2idFieldType { field: Argon2idOverrideField },
    /// Top-level unsigned integer field overflowed its target width (`XA-01`).
    IntegerOutOfRange { field: IdentityStageSettingsField },
    /// Nested `argon2id_override` unsigned integer field overflowed `u32` (`XA-01`, `IW-05`).
    Argon2idIntegerOutOfRange { field: Argon2idOverrideField },
    /// Unrecognized boundary spelling for a closed settings identifier (`XA-01`).
    UnknownIdentifierName {
        domain: IdentityStageSettingsDomain,
        unrecognized_name: String,
    },
    /// Unrecognized configuration schema version spelling (`XA-01`).
    UnsupportedSchemaVersion { version_text: String },
    /// Unrecognized `SettlementTierIdentifier` spelling in `minimum_revocation_tier` (`EC-04`).
    InvalidMinimumRevocationTier { unrecognized_name: String },
    /// Unrecognized `IdentitySubmissionMode` spelling in `default_submission_mode` (`LC-13`).
    InvalidDefaultSubmissionMode { unrecognized_name: String },
    /// `Argon2id` memory cost lay outside `19_456..=262_144` KiB (`XA-01`, `IW-05`, `NF-M13`).
    Argon2idMemoryOutOfBounds {
        memory_kib: u32,
        min_kib: u32,
        max_kib: u32,
    },
    /// `Argon2id` time cost lay outside `2..=16` (`XA-01`, `IW-05`, `NF-M13`).
    Argon2idTimeCostOutOfBounds {
        time_cost: u32,
        min_time: u32,
        max_time: u32,
    },
    /// `Argon2id` parallelism lanes lay outside `1..=8` (`XA-01`, `IW-05`, `NF-M13`).
    Argon2idLanesOutOfBounds {
        lanes: u32,
        min_lanes: u32,
        max_lanes: u32,
    },
    /// `Argon2id` memory cost violated `m >= 8 * p` (`XA-01`, `IW-05`, `NF-M13`).
    Argon2idMemoryBelowLaneMinimum {
        memory_kib: u32,
        lanes: u32,
        min_required_kib: u32,
    },
    /// `Argon2id` work-factor product `m * t` lay outside `38_912..=1_048_576` KiB (`XA-01`, `IW-05`, `NF-M13`).
    Argon2idMemoryTimeProductOutOfBounds {
        product_kib: u64,
        min_product_kib: u64,
        max_product_kib: u64,
    },
    /// `XA-06` `τ_soft` freshness window lay outside `1..=86_400` seconds.
    TauSoftFreshnessOutOfBounds {
        seconds: u32,
        min_seconds: u32,
        max_seconds: u32,
    },
    /// `XA-06` quorum endpoint count lay outside `3..=15`.
    QuorumEndpointCountOutOfBounds {
        count: u16,
        min_count: u16,
        max_count: u16,
    },
    /// `XA-06` quorum agreement threshold violated `>= 2`, `<= count`, or strict majority `2 * threshold > count`.
    QuorumAgreementThresholdInvalid { threshold: u16, endpoint_count: u16 },
    /// `IW-05` overflow envelope chunk size lay outside `1..=256`.
    OverflowChunkSizeOutOfBounds {
        chunk_size: u16,
        min_size: u16,
        max_size: u16,
    },
    /// `IW-05` maximum overflow envelope chunks lay outside `1..=64`.
    MaxOverflowChunksOutOfBounds {
        requested_chunks: u16,
        min_chunks: u16,
        max_chunks: u16,
    },
    /// Overflow envelope count exceeded `max_overflow_envelope_chunks * overflow_envelope_chunk_size` (`IW-05`, `XA-01`).
    OverflowEnvelopeCountExceedsCapacity {
        overflow_count: usize,
        max_overflow_capacity: usize,
    },
    /// `EC-04` revocation-view age ceiling lay outside `1..=86_400` seconds.
    RevocationViewAgeOutOfBounds {
        seconds: u32,
        min_seconds: u32,
        max_seconds: u32,
    },
    /// `XA-03` checkpoint lease TTL lay outside `5..=3_600` seconds.
    CheckpointLeaseTtlOutOfBounds {
        seconds: u32,
        min_seconds: u32,
        max_seconds: u32,
    },
    /// `IW-02` custody adapter version window violated `[1, 1_024]` or `max_target_version <= min_version`.
    CustodyAdapterVersionBoundsInvalid {
        min_version: u32,
        max_target_version: u32,
        floor_version: u32,
        ceiling_version: u32,
    },
    /// `IW-02` / `IW-04` custody upgrade version transition violated configured policy or bounds.
    CustodyUpgradeVersionRefused {
        policy: CustodyUpgradeVersionPolicy,
        previous_version: u32,
        target_version: u32,
        min_version: u32,
        max_target_version: u32,
    },
}

/// Persisted regression fixture replayed deterministically by unit tests and fuzz startup (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsRegressionCase {
    /// Descriptive regression identifier.
    pub case_name: String,
    /// Raw untrusted configuration bytes replayed through [`IdentityStageSettings::admit_json_bytes`].
    pub raw_json_bytes: Vec<u8>,
    /// Exact expected [`IdentityStageSettingsError`] refusal.
    pub expected_error: IdentityStageSettingsError,
}

/// Named `proptest` boxed strategy alias for valid `IdentityStageSettings` JSON byte documents.
#[cfg(any(test, feature = "test-support"))]
pub type ValidIdentityStageSettingsJsonStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` boxed strategy alias for malformed `IdentityStageSettings` JSON byte documents.
#[cfg(any(test, feature = "test-support"))]
pub type MalformedIdentityStageSettingsJsonStrategy = BoxedStrategy<Vec<u8>>;
