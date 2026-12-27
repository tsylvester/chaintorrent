//! Peer-exchange (PEX) peer-discovery configuration admission (`DiscoveryIdentifier::Pex`) over [`discovery_port::declaration`].
//!
//! This leaf folder owns the pre-fold configuration intake boundary for `adapter-discovery-pex`: narrowing untrusted `serde_json::Value` documents at entry (`XA-01`), enforcing explicit document size, key-count, and field-length ceilings before parsing, admitting bounded PEX observation fan-out, round-count, and message-size limits, per-query candidate limits (`1..=256` via `DiscoveryPerSourceCandidateLimit` from [`discovery_port::declaration`], whose own declaration satisfies `SW-02@v2`), per-query call deadlines, and `XA-10@v3` exponential retry-backoff bounds with declared defaults, and returning a distinct pre-fold configuration refusal separate from `DiscoveryError` and `PexDiscoveryError`.
//! Keeping every operational bound, default, and closed identifier inside this leaf folder ensures the composition root validates untrusted PEX settings before the DAG fold with zero network, socket, clock, or runtime handles, while `adapter-discovery-pex/declaration` and `adapter-discovery-pex/adapter` consume only already-admitted `PexDiscoverySettings`.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-02@v3`
//! - `XA-10@v3`
//!
//! Architectural surface and owned types:
//! - Pre-admission document and string intake ceilings (`XA-01`):
//!   - `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096` bytes serialized JSON ceiling), `MAX_SETTINGS_DOCUMENT_KEYS` (`16` top-level object keys), and `MAX_SETTINGS_STRING_BYTES` (`64` bytes per string field value), rejecting oversized untrusted documents before key or value decoding so malformed configuration inputs cannot amplify memory or CPU at intake.
//! - Operational bounds and declared defaults (`SW-02@v3`, `XA-10@v3`):
//!   - `MIN_MAX_PEER_FAN_OUT` (`1`), `MAX_MAX_PEER_FAN_OUT` (`32`), and `DEFAULT_MAX_PEER_FAN_OUT` (`8`, bounding concurrent peer-exchange partner observations per query to prevent connection amplification while maintaining multi-peer coverage).
//!   - `MIN_MAX_OBSERVATION_ROUNDS` (`1`), `MAX_MAX_OBSERVATION_ROUNDS` (`16`), and `DEFAULT_MAX_OBSERVATION_ROUNDS` (`3`, bounding sequential BEP-11 PEX exchange rounds per query so a single lookup cannot spin indefinitely).
//!   - `MIN_MAX_PEX_MESSAGE_BYTES` (`512`), `MAX_MAX_PEX_MESSAGE_BYTES` (`16_384`), and `DEFAULT_MAX_PEX_MESSAGE_BYTES` (`4_096` bytes, bounding per-message BEP-11 `ut_pex` bencoded payload intake against oversized peer-exchange frame amplification).
//!   - `DEFAULT_MAX_CANDIDATES_PER_QUERY` (`64`, within `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` = `1..=256` from [`discovery_port::declaration`], capping PEX response amplification well below the family ceiling while covering typical swarm peer sets).
//!   - `MIN_CALL_DEADLINE_MILLIS` (`100`), `MAX_CALL_DEADLINE_MILLIS` (`60_000`), and `DEFAULT_CALL_DEADLINE_MILLIS` (`5_000` ms, accommodating WAN peer-exchange handshakes and observation rounds while preventing zero-timeout thrashing and unbounded waits).
//!   - `MIN_RETRY_INITIAL_BACKOFF_MILLIS` (`50`), `MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`10_000`), and `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS` (`250` ms).
//!   - `MIN_RETRY_BACKOFF_CEILING_MILLIS` (`100`), `MAX_RETRY_BACKOFF_CEILING_MILLIS` (`60_000`), and `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS` (`5_000` ms), paired with the cross-field invariant `retry_backoff_ceiling_millis >= retry_initial_backoff_millis`.
//!   - `MIN_MAX_RETRY_ATTEMPTS` (`0`), `MAX_MAX_RETRY_ATTEMPTS` (`8`), and `DEFAULT_MAX_RETRY_ATTEMPTS` (`3`, allowing single-shot `0`-retry discovery while bounding exponential retry loops).
//! - Closed setting identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`):
//!   - `PexDiscoverySettingsSchemaVersion` (`V1`, spelling `"v1"`, returning `Result<Self, PexDiscoverySettingsRefusal>` with `UnsupportedSchemaVersion` on unknown versions).
//!   - `PexDiscoverySettingField` (`SchemaVersion`, `MaxPeerFanOut`, `MaxObservationRounds`, `MaxPexMessageBytes`, `MaxCandidatesPerQuery`, `CallDeadlineMillis`, `RetryInitialBackoffMillis`, `RetryBackoffCeilingMillis`, `MaxRetryAttempts`; spellings `"schema_version"`, `"max_peer_fan_out"`, `"max_observation_rounds"`, `"max_pex_message_bytes"`, `"max_candidates_per_query"`, `"call_deadline_millis"`, `"retry_initial_backoff_millis"`, `"retry_backoff_ceiling_millis"`, `"max_retry_attempts"`, typing `InvalidFieldType` refusals without holding closed-set field names as text).
//! - Admitted settings value object (`PexDiscoverySettings`: `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!   - Holds private validated `schema_version: PexDiscoverySettingsSchemaVersion`, `max_peer_fan_out: u8`, `max_observation_rounds: u8`, `max_pex_message_bytes: u16`, `max_candidates_per_query: DiscoveryPerSourceCandidateLimit`, `call_deadline_millis: u64`, `retry_initial_backoff_millis: u64`, `retry_backoff_ceiling_millis: u64`, and `max_retry_attempts: u8`.
//!   - Exposes infallible `const fn defaults() -> Self`, `const fn member_identifier(&self) -> DiscoveryIdentifier` (`DiscoveryIdentifier::Pex` from [`discovery_port::declaration`]), and read-only `const fn` field accessors for every setting.
//! - Standalone four-slot validating function surface:
//!   - `AdmitPexDiscoverySettingsDeps` (fieldless struct; pure pre-fold admission calls zero injected ports), `AdmitPexDiscoverySettingsParams` (fieldless struct), `AdmitPexDiscoverySettingsReturn = Result<PexDiscoverySettings, PexDiscoverySettingsRefusal>`, `AdmitPexDiscoverySettingsFn = fn(&AdmitPexDiscoverySettingsDeps, AdmitPexDiscoverySettingsParams, serde_json::Value) -> AdmitPexDiscoverySettingsReturn`, and `pub fn admit_pex_discovery_settings(deps: &AdmitPexDiscoverySettingsDeps, params: AdmitPexDiscoverySettingsParams, payload: serde_json::Value) -> AdmitPexDiscoverySettingsReturn`.
//! - Distinct pre-fold configuration refusal error (`PexDiscoverySettingsRefusal`: `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, returning `None` from `std::error::Error::source`, holding zero secrets and distinct from `DiscoveryError` and `PexDiscoveryError`):
//!   - Document intake refusals: `DocumentExceedsSizeLimit { actual_bytes: usize, max_bytes: usize }`, `DocumentNotObject`, `TooManyDocumentKeys { actual_keys: usize, max_keys: usize }`, `UnknownSettingKey { key: String }`, and `InvalidFieldType { field: PexDiscoverySettingField }`.
//!   - Schema refusal: `UnsupportedSchemaVersion { version: String }`.
//!   - Operational bound refusals: `MaxPeerFanOutOutOfBounds { actual: u64, min: u8, max: u8 }`, `MaxObservationRoundsOutOfBounds { actual: u64, min: u8, max: u8 }`, `MaxPexMessageBytesOutOfBounds { actual: u64, min: u16, max: u16 }`, `MaxCandidatesPerQueryOutOfBounds { actual: u64, min: usize, max: usize }`, `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryInitialBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBackoffCeilingOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `BackoffCeilingBelowInitialDelay { initial_millis: u64, ceiling_millis: u64 }`, and `MaxRetryAttemptsOutOfBounds { actual: u64, min: u8, max: u8 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, paired with coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `AdmitPexDiscoverySettingsDeps`, `AdmitPexDiscoverySettingsParams`, and `PexDiscoverySettings`, plus `build_valid_pex_discovery_settings_json` constructing valid untrusted JSON documents and `mock_admit_pex_discovery_settings`.
//!   - Shrinking malformed-settings generator `arb_malformed_pex_discovery_settings_json` and valid generator `arb_valid_pex_discovery_settings_json` (covering non-object roots, oversized documents, excess keys, unknown keys, wrong field types, oversized strings, unsupported schema versions, out-of-bounds fan-out/rounds/message-bytes/candidate-limit/deadline/backoff/retry values, and inverted backoff windows) seeding `fuzz/fuzz_targets/settings.rs` with persisted regression fixtures replayed in unit tests.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` on `PexDiscoverySettingsSchemaVersion`, `PexDiscoverySettingField`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`: Condition: any closed variant of `PexDiscoverySettingsSchemaVersion` or `PexDiscoverySettingField` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name` matches the declared spelling of one variant in the target identifier's `ALL` slice. Decision: total scan over `ALL` selects the unique matching variant.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name` matches no variant in the target identifier's `ALL` slice. Decision: scan over `ALL` exhausts without a match and fails closed.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Err(PexDiscoverySettingsRefusal::UnsupportedSchemaVersion { version })` or `Err(PexDiscoverySettingsRefusal::UnknownSettingKey { key })`.
//!
//! Branches (`PexDiscoverySettings::defaults`):
//! - `BRANCH-SETTINGS-DEFAULTS`: Condition: `PexDiscoverySettings::defaults()` is called. Decision: constructs the canonical admitted default configuration (`V1`, `DEFAULT_MAX_PEER_FAN_OUT`, `DEFAULT_MAX_OBSERVATION_ROUNDS`, `DEFAULT_MAX_PEX_MESSAGE_BYTES`, `DEFAULT_MAX_CANDIDATES_PER_QUERY`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS`, `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS`, `DEFAULT_MAX_RETRY_ATTEMPTS`) with zero runtime validation.
//!   Dependency: none. Outcome: returns `PexDiscoverySettings` bound to `DiscoveryIdentifier::Pex`.
//!
//! Branches (`admit_pex_discovery_settings`):
//! - `BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE`: Condition: serialized byte length of untrusted `payload` exceeds `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096`). Decision: pre-admission byte-length guard refuses oversized documents ahead of object traversal (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(PexDiscoverySettingsRefusal::DocumentExceedsSizeLimit { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-SETTINGS-NOT-OBJECT`: Condition: `payload` satisfies the byte-length ceiling and is not `serde_json::Value::Object`. Decision: top-level JSON shape guard fails closed (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(PexDiscoverySettingsRefusal::DocumentNotObject)`.
//! - `BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS`: Condition: `payload` is a JSON object with `map.len() > MAX_SETTINGS_DOCUMENT_KEYS` (`16`). Decision: key-count ceiling guard refuses oversized key maps ahead of field admission (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(PexDiscoverySettingsRefusal::TooManyDocumentKeys { actual_keys, max_keys: MAX_SETTINGS_DOCUMENT_KEYS })`.
//! - `BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY`: Condition: `payload` is a bounded JSON object containing any key refused by `PexDiscoverySettingField::try_from_name`. Decision: fails closed on the first unrecognized key in deterministic `BTreeMap` iteration order so undeclared settings are never silently ignored (`XA-01`).
//!   Dependency: `PexDiscoverySettingField::try_from_name`. Outcome: returns `Err(PexDiscoverySettingsRefusal::UnknownSettingKey { key })`.
//! - `BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE`: Condition: all keys are recognized, and a present field value has the wrong JSON type (non-string or string length exceeding `MAX_SETTINGS_STRING_BYTES` for `schema_version`; non-`u64` JSON value for `max_peer_fan_out`, `max_observation_rounds`, `max_pex_message_bytes`, `max_candidates_per_query`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, or `max_retry_attempts`). Decision: per-field type and string-length narrowing guard fails closed identifying the offending `PexDiscoverySettingField` (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(PexDiscoverySettingsRefusal::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` is present as a bounded string refused by `PexDiscoverySettingsSchemaVersion::try_from_name`. Decision: version admission fails closed on undeclared schema versions.
//!   Dependency: `PexDiscoverySettingsSchemaVersion::try_from_name`. Outcome: returns `Err(PexDiscoverySettingsRefusal::UnsupportedSchemaVersion { version })`.
//! - `BRANCH-ADMIT-SETTINGS-OBSERVATION-BOUNDS-OUT-OF-BOUNDS`: Condition: `max_peer_fan_out` lies outside `MIN_MAX_PEER_FAN_OUT..=MAX_MAX_PEER_FAN_OUT` (`1..=32`), `max_observation_rounds` lies outside `MIN_MAX_OBSERVATION_ROUNDS..=MAX_MAX_OBSERVATION_ROUNDS` (`1..=16`), or `max_pex_message_bytes` lies outside `MIN_MAX_PEX_MESSAGE_BYTES..=MAX_MAX_PEX_MESSAGE_BYTES` (`512..=16_384`). Decision: explicit range checks enforce declared PEX observation fan-out, round-count, and `ut_pex` payload-size ceilings fail-closed (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(PexDiscoverySettingsRefusal::MaxPeerFanOutOutOfBounds { actual, min: MIN_MAX_PEER_FAN_OUT, max: MAX_MAX_PEER_FAN_OUT })`, `Err(PexDiscoverySettingsRefusal::MaxObservationRoundsOutOfBounds { actual, min: MIN_MAX_OBSERVATION_ROUNDS, max: MAX_MAX_OBSERVATION_ROUNDS })`, or `Err(PexDiscoverySettingsRefusal::MaxPexMessageBytesOutOfBounds { actual, min: MIN_MAX_PEX_MESSAGE_BYTES, max: MAX_MAX_PEX_MESSAGE_BYTES })`.
//! - `BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS`: Condition: `max_candidates_per_query` is present as a `u64` outside `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` (`1..=256`). Decision: explicit range guard checks the declared per-source candidate ceiling fail-closed before constructing `DiscoveryPerSourceCandidateLimit` (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(PexDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds { actual, min: MIN_CANDIDATES_PER_SOURCE_LIMIT, max: MAX_CANDIDATES_PER_SOURCE_LIMIT })`.
//! - `BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS`: Condition: `call_deadline_millis` lies outside `100..=60_000`, `retry_initial_backoff_millis` lies outside `50..=10_000`, `retry_backoff_ceiling_millis` lies outside `100..=60_000`, or `max_retry_attempts` lies outside `0..=8`. Decision: explicit range checks enforce declared per-adapter deadline and `XA-10@v3` retry-backoff ceilings fail-closed.
//!   Dependency: none. Outcome: returns `Err(PexDiscoverySettingsRefusal::CallDeadlineOutOfBounds { actual_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`, `Err(PexDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds { actual_millis, min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS, max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS })`, `Err(PexDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds { actual_millis, min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS, max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS })`, or `Err(PexDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds { actual, min: MIN_MAX_RETRY_ATTEMPTS, max: MAX_MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL`: Condition: all individual fields are within their declared ranges, and `retry_backoff_ceiling_millis < retry_initial_backoff_millis`. Decision: cross-field monotonic backoff-window guard refuses inverted backoff ranges so exponential backoff always has a non-empty bounded ceiling (`XA-10@v3`).
//!   Dependency: none. Outcome: returns `Err(PexDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay { initial_millis, ceiling_millis })`.
//! - `BRANCH-ADMIT-SETTINGS-ADMITTED`: Condition: `payload` is a bounded JSON object with zero unknown keys, valid field types, admitted `schema_version`, in-bounds `max_peer_fan_out`, `max_observation_rounds`, `max_pex_message_bytes`, `max_candidates_per_query`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts`, and `retry_backoff_ceiling_millis >= retry_initial_backoff_millis` (applying declared defaults for any omitted optional fields). Decision: constructs `PexDiscoverySettings` bound to `DiscoveryIdentifier::Pex` with all private fields validated (`XA-01`, `SW-02@v3`, `XA-10@v3`).
//!   Dependency: `PexDiscoverySettingsSchemaVersion::try_from_name`, `DiscoveryPerSourceCandidateLimit::from_non_zero_u8` / `DiscoveryPerSourceCandidateLimit::MAX` from [`discovery_port::declaration`]. Outcome: returns `Ok(PexDiscoverySettings)`.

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
use serde_json::{Map, Value};

pub use self::interface::{
    AdmitPexDiscoverySettingsDeps, AdmitPexDiscoverySettingsFn, AdmitPexDiscoverySettingsParams,
    AdmitPexDiscoverySettingsReturn, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_OBSERVATION_ROUNDS, DEFAULT_MAX_PEER_FAN_OUT,
    DEFAULT_MAX_PEX_MESSAGE_BYTES, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_OBSERVATION_ROUNDS, MAX_MAX_PEER_FAN_OUT,
    MAX_MAX_PEX_MESSAGE_BYTES, MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS,
    MAX_SETTINGS_STRING_BYTES, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_OBSERVATION_ROUNDS,
    MIN_MAX_PEER_FAN_OUT, MIN_MAX_PEX_MESSAGE_BYTES, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, PexDiscoverySettingField,
    PexDiscoverySettings, PexDiscoverySettingsRefusal, PexDiscoverySettingsSchemaVersion,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{PexDiscoverySettingsJsonStrategy, PexDiscoverySettingsRegressionCase};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitPexDiscoverySettingsDepsOverrides, AdmitPexDiscoverySettingsParamsOverrides,
    PexDiscoverySettingsJsonOverrides, PexDiscoverySettingsOverrides,
    PexDiscoverySettingsRegressionCaseOverrides, arb_malformed_pex_discovery_settings_json,
    arb_valid_pex_discovery_settings_json, build_admit_pex_discovery_settings_deps,
    build_admit_pex_discovery_settings_params, build_pex_discovery_settings,
    build_pex_discovery_settings_regression_case, build_valid_pex_discovery_settings_json,
    mock_admit_pex_discovery_settings, pex_discovery_settings_regression_cases,
};

const DEFAULT_CANDIDATE_LIMIT_U8: NonZeroU8 = match NonZeroU8::new(64) {
    Some(value) => value,
    None => NonZeroU8::MIN,
};

impl PexDiscoverySettings {
    /// Constructs the canonical admitted default PEX-discovery settings bound to [`DiscoveryIdentifier::Pex`].
    #[must_use]
    pub const fn defaults() -> Self {
        Self {
            schema_version: PexDiscoverySettingsSchemaVersion::V1,
            max_peer_fan_out: DEFAULT_MAX_PEER_FAN_OUT,
            max_observation_rounds: DEFAULT_MAX_OBSERVATION_ROUNDS,
            max_pex_message_bytes: DEFAULT_MAX_PEX_MESSAGE_BYTES,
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

    /// Returns the fixed [`DiscoveryIdentifier::Pex`] member identifier for this adapter.
    #[must_use]
    pub const fn member_identifier(&self) -> DiscoveryIdentifier {
        DiscoveryIdentifier::Pex
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> PexDiscoverySettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the admitted concurrent peer-exchange partner fan-out per query (`1..=32`).
    #[must_use]
    pub const fn max_peer_fan_out(&self) -> u8 {
        self.max_peer_fan_out
    }

    /// Returns the admitted sequential BEP-11 PEX observation rounds per query (`1..=16`).
    #[must_use]
    pub const fn max_observation_rounds(&self) -> u8 {
        self.max_observation_rounds
    }

    /// Returns the admitted per-message BEP-11 `ut_pex` payload byte ceiling (`512..=16_384`).
    #[must_use]
    pub const fn max_pex_message_bytes(&self) -> u16 {
        self.max_pex_message_bytes
    }

    /// Returns the admitted per-query candidate peer limit (`1..=256`).
    #[must_use]
    pub const fn max_candidates_per_query(&self) -> DiscoveryPerSourceCandidateLimit {
        self.max_candidates_per_query
    }

    /// Returns the admitted per-query call deadline in milliseconds (`100..=60_000`).
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the admitted initial exponential retry backoff in milliseconds (`50..=10_000`).
    #[must_use]
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Returns the admitted exponential retry backoff ceiling in milliseconds (`100..=60_000`).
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
    field: PexDiscoverySettingField,
) -> Result<Option<&str>, PexDiscoverySettingsRefusal> {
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
        | Value::Object(_) => Err(PexDiscoverySettingsRefusal::InvalidFieldType { field }),
    }
}

fn extract_u64(
    map: &Map<String, Value>,
    field: PexDiscoverySettingField,
) -> Result<Option<u64>, PexDiscoverySettingsRefusal> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    match value {
        Value::Number(number) => match number.as_u64() {
            Some(parsed) => Ok(Some(parsed)),
            None => Err(PexDiscoverySettingsRefusal::InvalidFieldType { field }),
        },
        Value::Null | Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_) => {
            Err(PexDiscoverySettingsRefusal::InvalidFieldType { field })
        }
    }
}

fn admit_bounded_u8(
    actual: u64,
    min: u8,
    max: u8,
    on_err: fn(u64, u8, u8) -> PexDiscoverySettingsRefusal,
) -> Result<u8, PexDiscoverySettingsRefusal> {
    let min_u64 = u64::from(min);
    let max_u64 = u64::from(max);
    if !(min_u64..=max_u64).contains(&actual) {
        return Err(on_err(actual, min, max));
    }
    match u8::try_from(actual) {
        Ok(value) => Ok(value),
        Err(_) => Err(on_err(actual, min, max)),
    }
}

fn admit_bounded_u16(
    actual: u64,
    min: u16,
    max: u16,
    on_err: fn(u64, u16, u16) -> PexDiscoverySettingsRefusal,
) -> Result<u16, PexDiscoverySettingsRefusal> {
    let min_u64 = u64::from(min);
    let max_u64 = u64::from(max);
    if !(min_u64..=max_u64).contains(&actual) {
        return Err(on_err(actual, min, max));
    }
    match u16::try_from(actual) {
        Ok(value) => Ok(value),
        Err(_) => Err(on_err(actual, min, max)),
    }
}

fn admit_candidate_limit(
    actual: u64,
) -> Result<DiscoveryPerSourceCandidateLimit, PexDiscoverySettingsRefusal> {
    let min_u64 = u64::try_from(MIN_CANDIDATES_PER_SOURCE_LIMIT).unwrap_or(1);
    let max_u64 = u64::try_from(MAX_CANDIDATES_PER_SOURCE_LIMIT).unwrap_or(256);
    if actual < min_u64 || actual > max_u64 {
        return Err(
            PexDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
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
            PexDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual,
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            },
        ),
    }
}

/// Pure pre-fold settings admission narrowing an untrusted `serde_json::Value` document into [`PexDiscoverySettings`] (`XA-01`, `SW-02@v3`, `XA-10@v3`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
/// // Contract: admit_pex_discovery_settings admits a bounded JSON settings object and applies declared defaults for omitted fields.
/// // Arrange: fieldless deps/params and a JSON object overriding max_peer_fan_out and max_candidates_per_query.
/// // Act: call admit_pex_discovery_settings.
/// // Assert: returns Ok(PexDiscoverySettings) with the overridden values and declared defaults for omitted fields.
/// use adapter_discovery_pex::settings::{
///     AdmitPexDiscoverySettingsDeps, AdmitPexDiscoverySettingsParams,
///     DEFAULT_CALL_DEADLINE_MILLIS, admit_pex_discovery_settings,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
/// use serde_json::json;
///
/// // Arrange
/// let deps = AdmitPexDiscoverySettingsDeps {};
/// let params = AdmitPexDiscoverySettingsParams {};
/// let payload = json!({
///     "schema_version": "v1",
///     "max_peer_fan_out": 16,
///     "max_candidates_per_query": 256
/// });
///
/// // Act
/// let settings = admit_pex_discovery_settings(&deps, params, payload)
///     .expect("valid settings JSON must be admitted");
///
/// // Assert
/// assert_eq!(settings.member_identifier(), DiscoveryIdentifier::Pex);
/// assert_eq!(settings.max_peer_fan_out(), 16);
/// assert_eq!(settings.max_candidates_per_query().get(), 256);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// ```
pub fn admit_pex_discovery_settings(
    deps: &AdmitPexDiscoverySettingsDeps,
    params: AdmitPexDiscoverySettingsParams,
    payload: Value,
) -> AdmitPexDiscoverySettingsReturn {
    let AdmitPexDiscoverySettingsDeps {} = *deps;
    let AdmitPexDiscoverySettingsParams {} = params;

    let actual_bytes = measure_serialized_json_bytes(&payload);
    if actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(PexDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }

    let map = match payload {
        Value::Object(map) => map,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return Err(PexDiscoverySettingsRefusal::DocumentNotObject);
        }
    };

    if map.len() > MAX_SETTINGS_DOCUMENT_KEYS {
        return Err(PexDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: map.len(),
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        });
    }

    for key in map.keys() {
        let _ = PexDiscoverySettingField::try_from_name(key)?;
    }

    let raw_schema_version = extract_bounded_string(&map, PexDiscoverySettingField::SchemaVersion)?;
    let raw_max_peer_fan_out = extract_u64(&map, PexDiscoverySettingField::MaxPeerFanOut)?;
    let raw_max_observation_rounds =
        extract_u64(&map, PexDiscoverySettingField::MaxObservationRounds)?;
    let raw_max_pex_message_bytes =
        extract_u64(&map, PexDiscoverySettingField::MaxPexMessageBytes)?;
    let raw_max_candidates = extract_u64(&map, PexDiscoverySettingField::MaxCandidatesPerQuery)?;
    let raw_call_deadline = extract_u64(&map, PexDiscoverySettingField::CallDeadlineMillis)?;
    let raw_initial_backoff =
        extract_u64(&map, PexDiscoverySettingField::RetryInitialBackoffMillis)?;
    let raw_backoff_ceiling =
        extract_u64(&map, PexDiscoverySettingField::RetryBackoffCeilingMillis)?;
    let raw_max_retry_attempts = extract_u64(&map, PexDiscoverySettingField::MaxRetryAttempts)?;

    let defaults = PexDiscoverySettings::defaults();

    let schema_version = match raw_schema_version {
        Some(text) => PexDiscoverySettingsSchemaVersion::try_from_name(text)?,
        None => defaults.schema_version,
    };

    let max_peer_fan_out = match raw_max_peer_fan_out {
        Some(actual) => admit_bounded_u8(
            actual,
            MIN_MAX_PEER_FAN_OUT,
            MAX_MAX_PEER_FAN_OUT,
            |actual, min, max| PexDiscoverySettingsRefusal::MaxPeerFanOutOutOfBounds {
                actual,
                min,
                max,
            },
        )?,
        None => defaults.max_peer_fan_out,
    };

    let max_observation_rounds = match raw_max_observation_rounds {
        Some(actual) => admit_bounded_u8(
            actual,
            MIN_MAX_OBSERVATION_ROUNDS,
            MAX_MAX_OBSERVATION_ROUNDS,
            |actual, min, max| PexDiscoverySettingsRefusal::MaxObservationRoundsOutOfBounds {
                actual,
                min,
                max,
            },
        )?,
        None => defaults.max_observation_rounds,
    };

    let max_pex_message_bytes = match raw_max_pex_message_bytes {
        Some(actual) => admit_bounded_u16(
            actual,
            MIN_MAX_PEX_MESSAGE_BYTES,
            MAX_MAX_PEX_MESSAGE_BYTES,
            |actual, min, max| PexDiscoverySettingsRefusal::MaxPexMessageBytesOutOfBounds {
                actual,
                min,
                max,
            },
        )?,
        None => defaults.max_pex_message_bytes,
    };

    let max_candidates_per_query = match raw_max_candidates {
        Some(actual) => admit_candidate_limit(actual)?,
        None => defaults.max_candidates_per_query,
    };

    let call_deadline_millis = match raw_call_deadline {
        Some(actual_millis) => {
            if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).contains(&actual_millis) {
                return Err(PexDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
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
                    PexDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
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
                    PexDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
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
        Some(actual) => admit_bounded_u8(
            actual,
            MIN_MAX_RETRY_ATTEMPTS,
            MAX_MAX_RETRY_ATTEMPTS,
            |actual, min, max| PexDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
                actual,
                min,
                max,
            },
        )?,
        None => defaults.max_retry_attempts,
    };

    if retry_backoff_ceiling_millis < retry_initial_backoff_millis {
        return Err(
            PexDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: retry_initial_backoff_millis,
                ceiling_millis: retry_backoff_ceiling_millis,
            },
        );
    }

    Ok(PexDiscoverySettings {
        schema_version,
        max_peer_fan_out,
        max_observation_rounds,
        max_pex_message_bytes,
        max_candidates_per_query,
        call_deadline_millis,
        retry_initial_backoff_millis,
        retry_backoff_ceiling_millis,
        max_retry_attempts,
    })
}
