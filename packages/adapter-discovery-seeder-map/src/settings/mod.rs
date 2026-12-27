//! Layer-2 `seeder_map` peer-discovery configuration admission (`DiscoveryIdentifier::SeederMap`) over [`discovery_port::declaration`] and [`protocol_products::deployment_identity`].
//!
//! This leaf folder owns the pre-fold configuration intake boundary for `adapter-discovery-seeder-map`: narrowing untrusted `serde_json::Value` documents at entry (`XA-01`) and enforcing explicit document size, key-count, and field-length ceilings before parsing.
//! It admits bounded deployment-locator query limits (`1..=16` matching `MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY` from [`discovery_port::declaration`] for authenticated `Hash-Card` magnet-sufficient `Deployment.locators` lookups `BS20@v2`), minimum settlement-tier floor (`SettlementTierIdentifier` from [`protocol_products::deployment_identity`] gating Layer-2 `seeder_map` chain-read finality `BS16@v2`), per-query candidate limits (`1..=256` via `DiscoveryPerSourceCandidateLimit` from [`discovery_port::declaration`], whose own declaration satisfies `SW-02@v2`, `BS16@v2`, and `BS20@v2`), per-query call deadlines, and `XA-10@v3` exponential retry-backoff bounds with declared defaults, returning a distinct pre-fold configuration refusal separate from `DiscoveryError` and `SeederMapDiscoveryError`.
//! Keeping every operational bound, default, and closed identifier inside this leaf folder ensures the composition root validates untrusted `seeder_map` settings before the DAG fold with zero chain RPC, network, clock, or runtime side effects, while `adapter-discovery-seeder-map/declaration` and `adapter-discovery-seeder-map/adapter` consume only already-admitted `SeederMapDiscoverySettings`.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-02@v3`
//! - `BS16@v2`
//! - `BS20@v2`
//! - `XA-10@v3`
//!
//! Architectural surface and owned types:
//! - Pre-admission document and string intake ceilings (`XA-01`):
//!   - `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096` bytes serialized JSON ceiling), `MAX_SETTINGS_DOCUMENT_KEYS` (`16` top-level object keys), and `MAX_SETTINGS_STRING_BYTES` (`64` bytes per string field value), rejecting oversized untrusted documents before key or value decoding so malformed configuration inputs cannot amplify memory or CPU at intake.
//! - Operational bounds and declared defaults (`SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`):
//!   - `MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY` (`1`), `MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY` (`16`, matching `MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY` from [`discovery_port::declaration`]), and `DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY` (`8`, bounding per-query multi-homed `Deployment.locators` `SwarmLocatorProduct` resolution amplification while covering typical multi-locator deployments).
//!   - `DEFAULT_MINIMUM_SETTLEMENT_TIER` (`SettlementTierIdentifier::Soft` from [`protocol_products::deployment_identity`], gating read-only Layer-2 `seeder_map` chain reads against unconfirmed `Included` chain-head churn by default while admitting explicit `Included`, `Soft`, `Hard`, or `Settled` overrides).
//!   - `DEFAULT_MAX_CANDIDATES_PER_QUERY` (`64`, within `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` = `1..=256` from [`discovery_port::declaration`], capping `seeder_map` candidate-peer amplification well below the family ceiling while covering typical swarm peer sets).
//!   - `MIN_CALL_DEADLINE_MILLIS` (`100`), `MAX_CALL_DEADLINE_MILLIS` (`60_000`), and `DEFAULT_CALL_DEADLINE_MILLIS` (`5_000` ms, accommodating WAN read-only `chain-port` `Deployment.locators` queries while preventing zero-timeout thrashing and unbounded waits).
//!   - `MIN_RETRY_INITIAL_BACKOFF_MILLIS` (`50`), `MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`10_000`), and `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS` (`250` ms).
//!   - `MIN_RETRY_BACKOFF_CEILING_MILLIS` (`100`), `MAX_RETRY_BACKOFF_CEILING_MILLIS` (`60_000`), and `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS` (`5_000` ms), paired with the cross-field invariant `retry_backoff_ceiling_millis >= retry_initial_backoff_millis`.
//!   - `MIN_MAX_RETRY_ATTEMPTS` (`0`), `MAX_MAX_RETRY_ATTEMPTS` (`8`), and `DEFAULT_MAX_RETRY_ATTEMPTS` (`3`, allowing single-shot `0`-retry discovery while bounding exponential retry loops).
//! - Closed setting identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`):
//!   - `SeederMapDiscoverySettingsSchemaVersion` (`V1`, spelling `"v1"`, returning `Result<Self, SeederMapDiscoverySettingsRefusal>` with `UnsupportedSchemaVersion` on unknown versions).
//!   - `SeederMapDiscoverySettingField` (`SchemaVersion`, `MaxDeploymentLocatorsPerQuery`, `MinimumSettlementTier`, `MaxCandidatesPerQuery`, `CallDeadlineMillis`, `RetryInitialBackoffMillis`, `RetryBackoffCeilingMillis`, `MaxRetryAttempts`; spellings `"schema_version"`, `"max_deployment_locators_per_query"`, `"minimum_settlement_tier"`, `"max_candidates_per_query"`, `"call_deadline_millis"`, `"retry_initial_backoff_millis"`, `"retry_backoff_ceiling_millis"`, `"max_retry_attempts"`, typing `InvalidFieldType` refusals without holding closed-set field names as text).
//!   - Reuses `SettlementTierIdentifier` (`Included`, `Soft`, `Hard`, `Settled`; spellings `"included"`, `"soft"`, `"hard"`, `"settled"`) directly from [`protocol_products::deployment_identity`] without redeclaration, mapping unrecognized tier spellings to `SeederMapDiscoverySettingsRefusal::UnknownMinimumSettlementTier`.
//! - Admitted settings value object (`SeederMapDiscoverySettings`: `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!   - Holds private validated `schema_version: SeederMapDiscoverySettingsSchemaVersion`, `max_deployment_locators_per_query: u8`, `minimum_settlement_tier: SettlementTierIdentifier`, `max_candidates_per_query: DiscoveryPerSourceCandidateLimit`, `call_deadline_millis: u64`, `retry_initial_backoff_millis: u64`, `retry_backoff_ceiling_millis: u64`, and `max_retry_attempts: u8`.
//!   - Exposes infallible `const fn defaults() -> Self`, `const fn member_identifier(&self) -> DiscoveryIdentifier` (`DiscoveryIdentifier::SeederMap` from [`discovery_port::declaration`]), and read-only `const fn` field accessors for every setting.
//! - Standalone four-slot validating function surface:
//!   - `AdmitSeederMapDiscoverySettingsDeps` (fieldless struct; pure pre-fold admission calls zero injected ports), `AdmitSeederMapDiscoverySettingsParams` (fieldless struct), `AdmitSeederMapDiscoverySettingsReturn = Result<SeederMapDiscoverySettings, SeederMapDiscoverySettingsRefusal>`, `AdmitSeederMapDiscoverySettingsFn = fn(&AdmitSeederMapDiscoverySettingsDeps, AdmitSeederMapDiscoverySettingsParams, serde_json::Value) -> AdmitSeederMapDiscoverySettingsReturn`, and `pub fn admit_seeder_map_discovery_settings(deps: &AdmitSeederMapDiscoverySettingsDeps, params: AdmitSeederMapDiscoverySettingsParams, payload: serde_json::Value) -> AdmitSeederMapDiscoverySettingsReturn`.
//! - Distinct pre-fold configuration refusal error (`SeederMapDiscoverySettingsRefusal`: `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, returning `None` from `std::error::Error::source`, holding zero secrets and distinct from `DiscoveryError` and `SeederMapDiscoveryError`):
//!   - Document intake refusals: `DocumentExceedsSizeLimit { actual_bytes: usize, max_bytes: usize }`, `DocumentNotObject`, `TooManyDocumentKeys { actual_keys: usize, max_keys: usize }`, `UnknownSettingKey { key: String }`, and `InvalidFieldType { field: SeederMapDiscoverySettingField }`.
//!   - Schema and settlement-tier refusals: `UnsupportedSchemaVersion { version: String }` and `UnknownMinimumSettlementTier { tier: String }`.
//!   - Operational bound refusals: `MaxDeploymentLocatorsPerQueryOutOfBounds { actual: u64, min: u8, max: u8 }`, `MaxCandidatesPerQueryOutOfBounds { actual: u64, min: usize, max: usize }`, `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryInitialBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBackoffCeilingOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `BackoffCeilingBelowInitialDelay { initial_millis: u64, ceiling_millis: u64 }`, and `MaxRetryAttemptsOutOfBounds { actual: u64, min: u8, max: u8 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, paired with coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `AdmitSeederMapDiscoverySettingsDeps`, `AdmitSeederMapDiscoverySettingsParams`, and `SeederMapDiscoverySettings`, plus `build_valid_seeder_map_discovery_settings_json` constructing valid untrusted JSON documents and `mock_admit_seeder_map_discovery_settings`.
//!   - Shrinking malformed-settings generator `arb_malformed_seeder_map_discovery_settings_json` and valid generator `arb_valid_seeder_map_discovery_settings_json` (covering non-object roots, oversized documents, excess keys, unknown keys, wrong field types, oversized strings, unsupported schema versions, unknown minimum settlement-tier spellings, out-of-bounds deployment-locator query limits, candidate limits, deadlines, backoffs, and retry counts, and inverted backoff windows) seeding `fuzz/fuzz_targets/settings.rs` with persisted `SeederMapDiscoverySettingsRegressionCase` fixtures replayed in unit tests.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` on `SeederMapDiscoverySettingsSchemaVersion`, `SeederMapDiscoverySettingField`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`: Condition: any closed variant of `SeederMapDiscoverySettingsSchemaVersion` or `SeederMapDiscoverySettingField` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name` matches the declared spelling of one variant in the target identifier's `ALL` slice. Decision: total scan over `ALL` selects the unique matching variant.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name` matches no variant in the target identifier's `ALL` slice. Decision: scan over `ALL` exhausts without a match and fails closed.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::UnsupportedSchemaVersion { version })` or `Err(SeederMapDiscoverySettingsRefusal::UnknownSettingKey { key })`.
//!
//! Branches (`SeederMapDiscoverySettings::defaults`):
//! - `BRANCH-SETTINGS-DEFAULTS`: Condition: `SeederMapDiscoverySettings::defaults()` is called. Decision: constructs the canonical admitted default configuration (`V1`, `DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY`, `DEFAULT_MINIMUM_SETTLEMENT_TIER`, `DEFAULT_MAX_CANDIDATES_PER_QUERY`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS`, `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS`, `DEFAULT_MAX_RETRY_ATTEMPTS`) with zero runtime validation.
//!   Dependency: none. Outcome: returns `SeederMapDiscoverySettings` bound to `DiscoveryIdentifier::SeederMap`.
//!
//! Branches (`admit_seeder_map_discovery_settings`):
//! - `BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE`: Condition: serialized byte length of untrusted `payload` exceeds `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096`). Decision: pre-admission byte-length guard refuses oversized documents ahead of object traversal (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::DocumentExceedsSizeLimit { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-SETTINGS-NOT-OBJECT`: Condition: `payload` satisfies the byte-length ceiling and is not `serde_json::Value::Object`. Decision: top-level JSON shape guard fails closed (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::DocumentNotObject)`.
//! - `BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS`: Condition: `payload` is a JSON object with `map.len() > MAX_SETTINGS_DOCUMENT_KEYS` (`16`). Decision: key-count ceiling guard refuses oversized key maps ahead of field admission (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::TooManyDocumentKeys { actual_keys, max_keys: MAX_SETTINGS_DOCUMENT_KEYS })`.
//! - `BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY`: Condition: `payload` is a bounded JSON object containing any key refused by `SeederMapDiscoverySettingField::try_from_name`. Decision: fails closed on the first unrecognized key in deterministic `BTreeMap` iteration order so undeclared settings are never silently ignored (`XA-01`).
//!   Dependency: `SeederMapDiscoverySettingField::try_from_name`. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::UnknownSettingKey { key })`.
//! - `BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE`: Condition: all keys are recognized, and a present field value has the wrong JSON type (non-string or string length exceeding `MAX_SETTINGS_STRING_BYTES` for `schema_version` or `minimum_settlement_tier`; non-`u64` JSON value for `max_deployment_locators_per_query`, `max_candidates_per_query`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, or `max_retry_attempts`). Decision: per-field type and string-length narrowing guard fails closed identifying the offending `SeederMapDiscoverySettingField` (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` is present as a bounded string refused by `SeederMapDiscoverySettingsSchemaVersion::try_from_name`. Decision: version admission fails closed on undeclared schema versions.
//!   Dependency: `SeederMapDiscoverySettingsSchemaVersion::try_from_name`. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::UnsupportedSchemaVersion { version })`.
//! - `BRANCH-ADMIT-SETTINGS-UNKNOWN-SETTLEMENT-TIER`: Condition: `minimum_settlement_tier` is present as a bounded string refused by `SettlementTierIdentifier::try_from_name` from [`protocol_products::deployment_identity`]. Decision: settlement-tier admission fails closed on undeclared tier spellings (`BS16@v2`, `BS20@v2`).
//!   Dependency: `SettlementTierIdentifier::try_from_name` from [`protocol_products::deployment_identity`]. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::UnknownMinimumSettlementTier { tier })`.
//! - `BRANCH-ADMIT-SETTINGS-DEPLOYMENT-LOCATOR-LIMIT-OUT-OF-BOUNDS`: Condition: `max_deployment_locators_per_query` is present as a `u64` outside `MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY..=MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY` (`1..=16`). Decision: explicit range guard enforces the per-query `Deployment.locators` lookup ceiling fail-closed (`SW-02@v3`, `BS20@v2`).
//!   Dependency: none. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::MaxDeploymentLocatorsPerQueryOutOfBounds { actual, min: MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, max: MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY })`.
//! - `BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS`: Condition: `max_candidates_per_query` is present as a `u64` outside `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` (`1..=256`). Decision: explicit range guard checks the declared per-source candidate ceiling fail-closed before constructing `DiscoveryPerSourceCandidateLimit` (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds { actual, min: MIN_CANDIDATES_PER_SOURCE_LIMIT, max: MAX_CANDIDATES_PER_SOURCE_LIMIT })`.
//! - `BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS`: Condition: `call_deadline_millis` lies outside `100..=60_000`, `retry_initial_backoff_millis` lies outside `50..=10_000`, `retry_backoff_ceiling_millis` lies outside `100..=60_000`, or `max_retry_attempts` lies outside `0..=8`. Decision: explicit range checks enforce declared per-adapter deadline and `XA-10@v3` retry-backoff ceilings fail-closed.
//!   Dependency: none. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::CallDeadlineOutOfBounds { actual_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`, `Err(SeederMapDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds { actual_millis, min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS, max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS })`, `Err(SeederMapDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds { actual_millis, min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS, max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS })`, or `Err(SeederMapDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds { actual, min: MIN_MAX_RETRY_ATTEMPTS, max: MAX_MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL`: Condition: all individual fields are within their declared ranges, and `retry_backoff_ceiling_millis < retry_initial_backoff_millis`. Decision: cross-field monotonic backoff-window guard refuses inverted backoff ranges so exponential backoff always has a non-empty bounded ceiling (`XA-10@v3`).
//!   Dependency: none. Outcome: returns `Err(SeederMapDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay { initial_millis, ceiling_millis })`.
//! - `BRANCH-ADMIT-SETTINGS-ADMITTED`: Condition: `payload` is a bounded JSON object with zero unknown keys, valid field types, admitted `schema_version` and `minimum_settlement_tier`, in-bounds `max_deployment_locators_per_query`, `max_candidates_per_query`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts`, and `retry_backoff_ceiling_millis >= retry_initial_backoff_millis` (applying declared defaults for any omitted optional fields). Decision: constructs `SeederMapDiscoverySettings` bound to `DiscoveryIdentifier::SeederMap` with all private fields validated (`XA-01`, `SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`).
//!   Dependency: `SeederMapDiscoverySettingsSchemaVersion::try_from_name`, `SettlementTierIdentifier::try_from_name` from [`protocol_products::deployment_identity`], `DiscoveryPerSourceCandidateLimit::from_non_zero_u8` / `DiscoveryPerSourceCandidateLimit::MAX` from [`discovery_port::declaration`]. Outcome: returns `Ok(SeederMapDiscoverySettings)`.

mod error_fmt;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_admit_bounds;
#[cfg(test)]
mod test_proptest;

use std::io::{self, Write};
use std::num::NonZeroU8;

use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, NonZeroU8PerSourceCandidateLimitParams,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use serde_json::{Map, Value};

pub use self::interface::{
    AdmitSeederMapDiscoverySettingsDeps, AdmitSeederMapDiscoverySettingsFn,
    AdmitSeederMapDiscoverySettingsParams, AdmitSeederMapDiscoverySettingsReturn,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY,
    DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MINIMUM_SETTLEMENT_TIER, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, MAX_CALL_DEADLINE_MILLIS,
    MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    SeederMapDiscoverySettingField, SeederMapDiscoverySettings, SeederMapDiscoverySettingsRefusal,
    SeederMapDiscoverySettingsSchemaVersion,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    SeederMapDiscoverySettingsJsonStrategy, SeederMapDiscoverySettingsRegressionCase,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitSeederMapDiscoverySettingsDepsOverrides, AdmitSeederMapDiscoverySettingsParamsOverrides,
    SeederMapDiscoverySettingsJsonOverrides, SeederMapDiscoverySettingsOverrides,
    SeederMapDiscoverySettingsRegressionCaseOverrides,
    arb_malformed_seeder_map_discovery_settings_json, arb_valid_seeder_map_discovery_settings_json,
    build_admit_seeder_map_discovery_settings_deps,
    build_admit_seeder_map_discovery_settings_params, build_seeder_map_discovery_settings,
    build_seeder_map_discovery_settings_regression_case,
    build_valid_seeder_map_discovery_settings_json, mock_admit_seeder_map_discovery_settings,
    seeder_map_discovery_settings_regression_cases,
};

const DEFAULT_CANDIDATE_LIMIT_U8: NonZeroU8 = match NonZeroU8::new(64) {
    Some(value) => value,
    None => NonZeroU8::MIN,
};

impl SeederMapDiscoverySettings {
    /// Constructs the canonical admitted default Layer-2 `seeder_map` discovery settings bound to [`DiscoveryIdentifier::SeederMap`].
    #[must_use]
    pub const fn defaults() -> Self {
        Self {
            schema_version: SeederMapDiscoverySettingsSchemaVersion::V1,
            max_deployment_locators_per_query: DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
            minimum_settlement_tier: DEFAULT_MINIMUM_SETTLEMENT_TIER,
            max_candidates_per_query: DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
                NonZeroU8PerSourceCandidateLimitParams {
                    limit: DEFAULT_CANDIDATE_LIMIT_U8,
                },
            ),
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            retry_initial_backoff_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
            retry_backoff_ceiling_millis: DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
            max_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
        }
    }

    /// Returns the fixed [`DiscoveryIdentifier::SeederMap`] member identifier for this adapter.
    #[must_use]
    pub const fn member_identifier(&self) -> DiscoveryIdentifier {
        DiscoveryIdentifier::SeederMap
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> SeederMapDiscoverySettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the admitted per-query `Deployment.locators` limit (`1..=16`).
    #[must_use]
    pub const fn max_deployment_locators_per_query(&self) -> u8 {
        self.max_deployment_locators_per_query
    }

    /// Returns the admitted minimum settlement finality tier gating Layer-2 `seeder_map` chain reads.
    #[must_use]
    pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        self.minimum_settlement_tier
    }

    /// Returns the admitted per-query candidate peer limit (`1..=256`).
    #[must_use]
    pub const fn max_candidates_per_query(&self) -> DiscoveryPerSourceCandidateLimit {
        self.max_candidates_per_query
    }

    /// Returns the admitted per-query call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the admitted initial exponential retry backoff in milliseconds.
    #[must_use]
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Returns the admitted exponential retry backoff ceiling in milliseconds.
    #[must_use]
    pub const fn retry_backoff_ceiling_millis(&self) -> u64 {
        self.retry_backoff_ceiling_millis
    }

    /// Returns the admitted maximum retry attempt count (`0..=8`).
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }
}

struct SerializedByteCounter {
    bytes: usize,
}

impl Write for SerializedByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn measure_serialized_json_bytes(payload: &Value) -> usize {
    let mut counter = SerializedByteCounter { bytes: 0 };
    if serde_json::to_writer(&mut counter, payload).is_ok() {
        counter.bytes
    } else {
        usize::MAX
    }
}

fn extract_bounded_string(
    map: &Map<String, Value>,
    field: SeederMapDiscoverySettingField,
) -> Result<Option<&str>, SeederMapDiscoverySettingsRefusal> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    match value {
        Value::String(text) if text.len() <= MAX_SETTINGS_STRING_BYTES => Ok(Some(text.as_str())),
        Value::String(_)
        | Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::Array(_)
        | Value::Object(_) => Err(SeederMapDiscoverySettingsRefusal::InvalidFieldType { field }),
    }
}

fn extract_u64(
    map: &Map<String, Value>,
    field: SeederMapDiscoverySettingField,
) -> Result<Option<u64>, SeederMapDiscoverySettingsRefusal> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    match value {
        Value::Number(number) => match number.as_u64() {
            Some(parsed) => Ok(Some(parsed)),
            None => Err(SeederMapDiscoverySettingsRefusal::InvalidFieldType { field }),
        },
        Value::Null | Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_) => {
            Err(SeederMapDiscoverySettingsRefusal::InvalidFieldType { field })
        }
    }
}

fn admit_deployment_locator_limit(actual: u64) -> Result<u8, SeederMapDiscoverySettingsRefusal> {
    let min_u64 = u64::from(MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY);
    let max_u64 = u64::from(MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY);
    if !(min_u64..=max_u64).contains(&actual) {
        return Err(
            SeederMapDiscoverySettingsRefusal::MaxDeploymentLocatorsPerQueryOutOfBounds {
                actual,
                min: MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
                max: MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
            },
        );
    }
    match u8::try_from(actual) {
        Ok(limit) => Ok(limit),
        Err(_) => Err(
            SeederMapDiscoverySettingsRefusal::MaxDeploymentLocatorsPerQueryOutOfBounds {
                actual,
                min: MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
                max: MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
            },
        ),
    }
}

fn admit_candidate_limit(
    actual: u64,
) -> Result<DiscoveryPerSourceCandidateLimit, SeederMapDiscoverySettingsRefusal> {
    let min_u64 = u64::try_from(MIN_CANDIDATES_PER_SOURCE_LIMIT).unwrap_or(1);
    let max_u64 = u64::try_from(MAX_CANDIDATES_PER_SOURCE_LIMIT).unwrap_or(256);
    if actual < min_u64 || actual > max_u64 {
        return Err(
            SeederMapDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual,
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            },
        );
    }
    if actual == max_u64 {
        return Ok(DiscoveryPerSourceCandidateLimit::MAX);
    }
    match u8::try_from(actual).ok().and_then(NonZeroU8::new) {
        Some(limit) => Ok(DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
            NonZeroU8PerSourceCandidateLimitParams { limit },
        )),
        None => Err(
            SeederMapDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual,
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            },
        ),
    }
}

/// Pure pre-fold settings admission narrowing an untrusted `serde_json::Value` document into [`SeederMapDiscoverySettings`] (`XA-01`, `SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-02@v3, BS16@v2, BS20@v2, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
/// // Contract: admit_seeder_map_discovery_settings admits a bounded JSON settings object and applies declared defaults for omitted fields.
/// // Arrange: fieldless deps/params and a JSON object overriding max_deployment_locators_per_query, minimum_settlement_tier, and max_candidates_per_query.
/// // Act: call admit_seeder_map_discovery_settings.
/// // Assert: returns Ok(SeederMapDiscoverySettings) with the overridden values and declared defaults for omitted fields.
/// use adapter_discovery_seeder_map::settings::{
///     AdmitSeederMapDiscoverySettingsDeps, AdmitSeederMapDiscoverySettingsParams,
///     DEFAULT_CALL_DEADLINE_MILLIS, admit_seeder_map_discovery_settings,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use serde_json::json;
///
/// // Arrange
/// let deps = AdmitSeederMapDiscoverySettingsDeps {};
/// let params = AdmitSeederMapDiscoverySettingsParams {};
/// let payload = json!({
///     "schema_version": "v1",
///     "max_deployment_locators_per_query": 4,
///     "minimum_settlement_tier": "hard",
///     "max_candidates_per_query": 256
/// });
///
/// // Act
/// let settings = admit_seeder_map_discovery_settings(&deps, params, payload)
///     .expect("valid settings JSON must be admitted");
///
/// // Assert
/// assert_eq!(settings.member_identifier(), DiscoveryIdentifier::SeederMap);
/// assert_eq!(settings.max_deployment_locators_per_query(), 4);
/// assert_eq!(settings.minimum_settlement_tier(), SettlementTierIdentifier::Hard);
/// assert_eq!(settings.max_candidates_per_query().get(), 256);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// ```
pub fn admit_seeder_map_discovery_settings(
    deps: &AdmitSeederMapDiscoverySettingsDeps,
    params: AdmitSeederMapDiscoverySettingsParams,
    payload: Value,
) -> AdmitSeederMapDiscoverySettingsReturn {
    let AdmitSeederMapDiscoverySettingsDeps {} = *deps;
    let AdmitSeederMapDiscoverySettingsParams {} = params;

    let actual_bytes = measure_serialized_json_bytes(&payload);
    if actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(
            SeederMapDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
                actual_bytes,
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            },
        );
    }

    let map = match payload {
        Value::Object(map) => map,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return Err(SeederMapDiscoverySettingsRefusal::DocumentNotObject);
        }
    };

    if map.len() > MAX_SETTINGS_DOCUMENT_KEYS {
        return Err(SeederMapDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: map.len(),
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        });
    }

    for key in map.keys() {
        let _ = SeederMapDiscoverySettingField::try_from_name(key)?;
    }

    let raw_schema_version =
        extract_bounded_string(&map, SeederMapDiscoverySettingField::SchemaVersion)?;
    let raw_max_locators = extract_u64(
        &map,
        SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery,
    )?;
    let raw_min_settlement_tier =
        extract_bounded_string(&map, SeederMapDiscoverySettingField::MinimumSettlementTier)?;
    let raw_max_candidates =
        extract_u64(&map, SeederMapDiscoverySettingField::MaxCandidatesPerQuery)?;
    let raw_call_deadline = extract_u64(&map, SeederMapDiscoverySettingField::CallDeadlineMillis)?;
    let raw_initial_backoff = extract_u64(
        &map,
        SeederMapDiscoverySettingField::RetryInitialBackoffMillis,
    )?;
    let raw_backoff_ceiling = extract_u64(
        &map,
        SeederMapDiscoverySettingField::RetryBackoffCeilingMillis,
    )?;
    let raw_max_retry_attempts =
        extract_u64(&map, SeederMapDiscoverySettingField::MaxRetryAttempts)?;

    let defaults = SeederMapDiscoverySettings::defaults();

    let schema_version = match raw_schema_version {
        Some(text) => SeederMapDiscoverySettingsSchemaVersion::try_from_name(text)?,
        None => defaults.schema_version,
    };

    let max_deployment_locators_per_query = match raw_max_locators {
        Some(actual) => admit_deployment_locator_limit(actual)?,
        None => defaults.max_deployment_locators_per_query,
    };

    let minimum_settlement_tier = match raw_min_settlement_tier {
        Some(text) => SettlementTierIdentifier::try_from_name(text).map_err(|_| {
            SeederMapDiscoverySettingsRefusal::UnknownMinimumSettlementTier {
                tier: text.to_owned(),
            }
        })?,
        None => defaults.minimum_settlement_tier,
    };

    let max_candidates_per_query = match raw_max_candidates {
        Some(actual) => admit_candidate_limit(actual)?,
        None => defaults.max_candidates_per_query,
    };

    let call_deadline_millis = match raw_call_deadline {
        Some(actual_millis) => {
            if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).contains(&actual_millis) {
                return Err(SeederMapDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                    actual_millis,
                    min_millis: MIN_CALL_DEADLINE_MILLIS,
                    max_millis: MAX_CALL_DEADLINE_MILLIS,
                });
            }
            actual_millis
        }
        None => defaults.call_deadline_millis,
    };

    let retry_initial_backoff_millis = match raw_initial_backoff {
        Some(actual_millis) => {
            if !(MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
                .contains(&actual_millis)
            {
                return Err(
                    SeederMapDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                        actual_millis,
                        min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                        max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
                    },
                );
            }
            actual_millis
        }
        None => defaults.retry_initial_backoff_millis,
    };

    let retry_backoff_ceiling_millis = match raw_backoff_ceiling {
        Some(actual_millis) => {
            if !(MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
                .contains(&actual_millis)
            {
                return Err(
                    SeederMapDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                        actual_millis,
                        min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                        max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
                    },
                );
            }
            actual_millis
        }
        None => defaults.retry_backoff_ceiling_millis,
    };

    let max_retry_attempts = match raw_max_retry_attempts {
        Some(actual) => {
            let min_u64 = u64::from(MIN_MAX_RETRY_ATTEMPTS);
            let max_u64 = u64::from(MAX_MAX_RETRY_ATTEMPTS);
            if !(min_u64..=max_u64).contains(&actual) {
                return Err(
                    SeederMapDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
                        actual,
                        min: MIN_MAX_RETRY_ATTEMPTS,
                        max: MAX_MAX_RETRY_ATTEMPTS,
                    },
                );
            }
            match u8::try_from(actual) {
                Ok(attempts) => attempts,
                Err(_) => {
                    return Err(
                        SeederMapDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
                            actual,
                            min: MIN_MAX_RETRY_ATTEMPTS,
                            max: MAX_MAX_RETRY_ATTEMPTS,
                        },
                    );
                }
            }
        }
        None => defaults.max_retry_attempts,
    };

    if retry_backoff_ceiling_millis < retry_initial_backoff_millis {
        return Err(
            SeederMapDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: retry_initial_backoff_millis,
                ceiling_millis: retry_backoff_ceiling_millis,
            },
        );
    }

    Ok(SeederMapDiscoverySettings {
        schema_version,
        max_deployment_locators_per_query,
        minimum_settlement_tier,
        max_candidates_per_query,
        call_deadline_millis,
        retry_initial_backoff_millis,
        retry_backoff_ceiling_millis,
        max_retry_attempts,
    })
}
