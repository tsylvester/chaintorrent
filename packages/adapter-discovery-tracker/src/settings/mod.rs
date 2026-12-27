//! HTTP/UDP tracker peer-discovery configuration admission (`DiscoveryIdentifier::Tracker`) over [`discovery_port::declaration`].
//!
//! This leaf folder owns the pre-fold configuration intake boundary for `adapter-discovery-tracker`: narrowing untrusted `serde_json::Value` documents at entry (`XA-01`), enforcing explicit document size, key-count, and field-length ceilings before parsing, and admitting a bounded list of `http://` and `udp://` tracker endpoint URLs via bounded manual ASCII URL parsing (refusing unsupported schemes including `https://` because this adapter operates over non-blocking TCP/UDP sockets without a TLS transport or external URL-parser dependency).
//! It also admits announce fan-out and HTTP/UDP response-size bounds, per-query candidate limits (`1..=256` via `DiscoveryPerSourceCandidateLimit` from [`discovery_port::declaration`], whose own declaration satisfies `SW-02@v2`), per-query call deadlines, and `XA-10@v3` exponential retry-backoff bounds with declared defaults, returning a distinct pre-fold configuration refusal separate from `DiscoveryError` and `TrackerDiscoveryError`.
//! Keeping every operational bound, scheme restriction, default, and closed identifier inside this leaf folder ensures the composition root validates untrusted tracker settings before the DAG fold with zero network, socket, or clock side effects and zero leaked vendor or runtime handles, while `adapter-discovery-tracker/declaration` and `adapter-discovery-tracker/adapter` consume only already-admitted `TrackerDiscoverySettings`.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-02@v3`
//! - `XA-10@v3`
//!
//! Architectural surface and owned types:
//! - Pre-admission document and string intake ceilings (`XA-01`):
//!   - `MAX_SETTINGS_DOCUMENT_BYTES` (`8_192` bytes serialized JSON ceiling), `MAX_SETTINGS_DOCUMENT_KEYS` (`16` top-level object keys), and `MAX_SETTINGS_STRING_BYTES` (`512` bytes per string field value, accommodating HTTP/UDP tracker announce URLs with hostnames, explicit ports, and `/announce` paths while rejecting oversized untrusted strings before parsing).
//! - Operational bounds and declared defaults (`SW-02@v3`, `XA-10@v3`):
//!   - `MIN_TRACKER_ENDPOINTS` (`1`), `MAX_TRACKER_ENDPOINTS` (`16`), and `DEFAULT_TRACKER_URLS` (`["udp://tracker.chaintorrent.org:6969/announce", "http://tracker.chaintorrent.org:6969/announce"]`, providing a non-empty project tracker endpoint list covering both admitted schemes while bounding tracker fan-out amplification).
//!   - `MIN_ANNOUNCE_FAN_OUT` (`1`), `MAX_ANNOUNCE_FAN_OUT` (`8`), and `DEFAULT_ANNOUNCE_FAN_OUT` (`2`, bounding simultaneous outbound tracker announces per discovery query).
//!   - `MIN_MAX_HTTP_RESPONSE_BYTES` (`4_096`), `MAX_MAX_HTTP_RESPONSE_BYTES` (`262_144`, `256 KiB`), and `DEFAULT_MAX_HTTP_RESPONSE_BYTES` (`65_536` bytes, `64 KiB`, capping untrusted HTTP tracker bencoded response bodies ahead of decoding).
//!   - `MIN_MAX_UDP_DATAGRAM_BYTES` (`512`), `MAX_MAX_UDP_DATAGRAM_BYTES` (`4_096`), and `DEFAULT_MAX_UDP_DATAGRAM_BYTES` (`1_500` bytes, matching standard Ethernet MTU and bounding per-packet BEP-15 UDP tracker receive buffers).
//!   - `DEFAULT_MAX_CANDIDATES_PER_QUERY` (`64`, within `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` = `1..=256` from [`discovery_port::declaration`], capping per-query tracker peer amplification well below the family ceiling while covering typical swarm peer sets).
//!   - `MIN_CALL_DEADLINE_MILLIS` (`100`), `MAX_CALL_DEADLINE_MILLIS` (`60_000`), and `DEFAULT_CALL_DEADLINE_MILLIS` (`5_000` ms, accommodating WAN TCP/UDP tracker round-trips while preventing zero-timeout thrashing and unbounded waits).
//!   - `MIN_RETRY_INITIAL_BACKOFF_MILLIS` (`50`), `MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`10_000`), and `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS` (`250` ms).
//!   - `MIN_RETRY_BACKOFF_CEILING_MILLIS` (`100`), `MAX_RETRY_BACKOFF_CEILING_MILLIS` (`60_000`), and `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS` (`5_000` ms), paired with the cross-field invariant `retry_backoff_ceiling_millis >= retry_initial_backoff_millis`.
//!   - `MIN_MAX_RETRY_ATTEMPTS` (`0`), `MAX_MAX_RETRY_ATTEMPTS` (`8`), and `DEFAULT_MAX_RETRY_ATTEMPTS` (`3`, allowing single-shot `0`-retry announces while bounding exponential retry loops).
//! - Closed setting identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`):
//!   - `TrackerDiscoverySettingsSchemaVersion` (`V1`, spelling `"v1"`, returning `Result<Self, TrackerDiscoverySettingsRefusal>` with `UnsupportedSchemaVersion` on unknown versions).
//!   - `TrackerEndpointScheme` (`Http`, `Udp`; spellings `"http"`, `"udp"`, exposing `const fn default_port(self) -> Option<u16>` returning `Some(80)` for `Http` and `None` for `Udp` because BEP-15 UDP tracker endpoints require an explicit nonzero port while HTTP defaults to port `80`; returning `Result<Self, TrackerDiscoverySettingsRefusal>` with `UnknownTrackerScheme` on any scheme outside `{http, udp}`, including `https`).
//!   - `TrackerDiscoverySettingField` (`SchemaVersion`, `TrackerUrls`, `AnnounceFanOut`, `MaxHttpResponseBytes`, `MaxUdpDatagramBytes`, `MaxCandidatesPerQuery`, `CallDeadlineMillis`, `RetryInitialBackoffMillis`, `RetryBackoffCeilingMillis`, `MaxRetryAttempts`; spellings `"schema_version"`, `"tracker_urls"`, `"announce_fan_out"`, `"max_http_response_bytes"`, `"max_udp_datagram_bytes"`, `"max_candidates_per_query"`, `"call_deadline_millis"`, `"retry_initial_backoff_millis"`, `"retry_backoff_ceiling_millis"`, `"max_retry_attempts"`, typing `InvalidFieldType` refusals without holding closed-set field names as text).
//! - Validated tracker endpoint URL value object (`TrackerEndpointUrl`: `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private validated `scheme: TrackerEndpointScheme` (`Http` or `Udp` only), `host: String` (non-empty lowercase ASCII hostname, IPv4 literal, or bracket-stripped IPv6 literal with zero whitespace, control bytes, embedded credentials, or query/fragment delimiters), `port: u16` (`1..=65_535`, nonzero), and `path: String` (validated ASCII path beginning with `'/'` for `Http`, defaulting to `"/announce"` when omitted, or optional validated ASCII path beginning with `'/'` for `Udp`).
//!   - Exposes bounded manual parser `try_from_url(url: &str, index: usize) -> Result<Self, TrackerDiscoverySettingsRefusal>` (refusing unsupported schemes including `https://` with `UnsupportedTrackerScheme { index, url, scheme }`, and refusing empty strings, oversized strings `> MAX_SETTINGS_STRING_BYTES`, missing `"://"` delimiter, non-ASCII/whitespace/control bytes, embedded userinfo `@`, query strings `?`, fragments `#`, backslashes `\`, missing/unparseable/zero ports on `udp://` or malformed ports on `http://`, malformed IPv6 brackets, or invalid host/path characters with `InvalidTrackerUrl { index, url }`), `pub const fn scheme(&self) -> TrackerEndpointScheme`, `pub fn host(&self) -> &str`, `pub const fn port(&self) -> u16`, `pub fn path(&self) -> &str`, and `pub fn canonical_url(&self) -> String`.
//! - Admitted settings value object (`TrackerDiscoverySettings`: `Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!   - Holds private validated `schema_version: TrackerDiscoverySettingsSchemaVersion`, `tracker_urls: Vec<TrackerEndpointUrl>` (`MIN_TRACKER_ENDPOINTS..=MAX_TRACKER_ENDPOINTS`), `announce_fan_out: u8`, `max_http_response_bytes: u32`, `max_udp_datagram_bytes: u16`, `max_candidates_per_query: DiscoveryPerSourceCandidateLimit`, `call_deadline_millis: u64`, `retry_initial_backoff_millis: u64`, `retry_backoff_ceiling_millis: u64`, and `max_retry_attempts: u8`.
//!   - Exposes infallible `pub fn defaults() -> Self`, `pub const fn member_identifier(&self) -> DiscoveryIdentifier` (`DiscoveryIdentifier::Tracker` from [`discovery_port::declaration`]), and read-only field accessors for every setting (returning `&[TrackerEndpointUrl]` for `tracker_urls`).
//! - Standalone four-slot validating function surface:
//!   - `AdmitTrackerDiscoverySettingsDeps` (fieldless struct; pure pre-fold admission calls zero injected ports), `AdmitTrackerDiscoverySettingsParams` (fieldless struct), `AdmitTrackerDiscoverySettingsReturn = Result<TrackerDiscoverySettings, TrackerDiscoverySettingsRefusal>`, `AdmitTrackerDiscoverySettingsFn = fn(&AdmitTrackerDiscoverySettingsDeps, AdmitTrackerDiscoverySettingsParams, serde_json::Value) -> AdmitTrackerDiscoverySettingsReturn`, and `pub fn admit_tracker_discovery_settings(deps: &AdmitTrackerDiscoverySettingsDeps, params: AdmitTrackerDiscoverySettingsParams, payload: serde_json::Value) -> AdmitTrackerDiscoverySettingsReturn`.
//! - Distinct pre-fold configuration refusal error (`TrackerDiscoverySettingsRefusal`: `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, returning `None` from `std::error::Error::source`, holding zero secrets and distinct from `DiscoveryError` and `TrackerDiscoveryError`):
//!   - Document intake refusals: `DocumentExceedsSizeLimit { actual_bytes: usize, max_bytes: usize }`, `DocumentNotObject`, `TooManyDocumentKeys { actual_keys: usize, max_keys: usize }`, `UnknownSettingKey { key: String }`, and `InvalidFieldType { field: TrackerDiscoverySettingField }`.
//!   - Schema and closed-scheme refusals: `UnsupportedSchemaVersion { version: String }` and `UnknownTrackerScheme { scheme: String }`.
//!   - Tracker endpoint URL refusals: `EmptyTrackerUrls`, `TooManyTrackerUrls { actual_count: usize, max_count: usize }`, `UnsupportedTrackerScheme { index: usize, url: String, scheme: String }`, and `InvalidTrackerUrl { index: usize, url: String }`.
//!   - Operational bound refusals: `AnnounceFanOutOutOfBounds { actual: u64, min: u8, max: u8 }`, `MaxHttpResponseBytesOutOfBounds { actual: u64, min: u32, max: u32 }`, `MaxUdpDatagramBytesOutOfBounds { actual: u64, min: u16, max: u16 }`, `MaxCandidatesPerQueryOutOfBounds { actual: u64, min: usize, max: usize }`, `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryInitialBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBackoffCeilingOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `BackoffCeilingBelowInitialDelay { initial_millis: u64, ceiling_millis: u64 }`, and `MaxRetryAttemptsOutOfBounds { actual: u64, min: u8, max: u8 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, paired with coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `TrackerEndpointUrl`, `AdmitTrackerDiscoverySettingsDeps`, `AdmitTrackerDiscoverySettingsParams`, and `TrackerDiscoverySettings`, plus `build_valid_tracker_discovery_settings_json` constructing valid untrusted JSON documents.
//!   - Shrinking malformed-settings generator `arb_malformed_tracker_discovery_settings_json` (covering non-object roots, oversized documents, excess keys, unknown keys, wrong field types, oversized strings, unsupported schema versions, empty/oversized tracker URL lists, unsupported schemes including `https://`, malformed tracker URLs with embedded credentials/queries/fragments/invalid hosts/ports/paths, out-of-bounds fan-out/HTTP-response/UDP-datagram/candidate-limit/deadline/backoff/retry values, and inverted backoff windows) seeding `fuzz/fuzz_targets/settings.rs` with persisted regression fixtures replayed in unit tests.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` on `TrackerDiscoverySettingsSchemaVersion`, `TrackerEndpointScheme`, `TrackerDiscoverySettingField`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`: Condition: any closed variant of `TrackerDiscoverySettingsSchemaVersion`, `TrackerEndpointScheme`, or `TrackerDiscoverySettingField` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name` matches the declared spelling of one variant in the target identifier's `ALL` slice. Decision: total scan over `ALL` selects the unique matching variant.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name` matches no variant in the target identifier's `ALL` slice (including `"https"` on `TrackerEndpointScheme`). Decision: scan over `ALL` exhausts without a match and fails closed.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::UnsupportedSchemaVersion { version })`, `Err(TrackerDiscoverySettingsRefusal::UnknownTrackerScheme { scheme })`, or `Err(TrackerDiscoverySettingsRefusal::UnknownSettingKey { key })`.
//!
//! Branches (`TrackerEndpointScheme::default_port`):
//! - `BRANCH-TRACKER-SCHEME-DEFAULT-PORT`: Condition: `TrackerEndpointScheme::default_port(self)` inspects `Http` or `Udp`. Decision: exhaustive `match` returns `Some(80)` for `Http` and `None` for `Udp` because BEP-15 UDP tracker endpoints carry no implicit default port.
//!   Dependency: none. Outcome: returns `Some(80)` for `Http` and `None` for `Udp`.
//!
//! Branches (`TrackerEndpointUrl::try_from_url`):
//! - `BRANCH-TRACKER-URL-REFUSE-UNSUPPORTED-SCHEME`: Condition: `url` satisfies `1..=MAX_SETTINGS_STRING_BYTES` and printable ASCII bounds, splits on `"://"` with a non-empty ASCII scheme token, and `TrackerEndpointScheme::try_from_name` refuses the lowercased scheme (including `"https"`, `"wss"`, and any scheme outside `{http, udp}`). Decision: scheme admission fails closed before authority or path parsing so unsupported transports are refused explicitly (`XA-01`, `SW-02@v3`).
//!   Dependency: `TrackerEndpointScheme::try_from_name`. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::UnsupportedTrackerScheme { index, url, scheme })`.
//! - `BRANCH-TRACKER-URL-REFUSE-INVALID`: Condition: `url` is empty, exceeds `MAX_SETTINGS_STRING_BYTES`, contains non-ASCII/whitespace/control characters, lacks `"://"` or has an empty scheme, contains embedded userinfo `@`, query `?`, fragment `#`, or backslash `\`, has an empty or invalid host or malformed IPv6 brackets, omits a port on `udp://`, specifies port `0` or an unparseable/out-of-range port, or carries an invalid path. Decision: bounded manual URL validation fails closed on the offending tracker URL (`XA-01`, `SW-02@v3`).
//!   Dependency: `TrackerEndpointScheme::try_from_name`, `TrackerEndpointScheme::default_port`. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::InvalidTrackerUrl { index, url })`.
//! - `BRANCH-TRACKER-URL-ADMIT-VALID`: Condition: `url` is within `1..=MAX_SETTINGS_STRING_BYTES`, uses an admitted `http://` or `udp://` scheme, carries a valid ASCII hostname/IPv4/bracketed-IPv6 authority with a nonzero `u16` port (defaulting omitted `http://` port to `80`), carries a valid optional ASCII path without query/fragment/credentials (defaulting omitted `http://` path to `"/announce"`), and contains no disallowed characters. Decision: extracts normalized `scheme`, `host`, `port`, and `path` into private fields.
//!   Dependency: `TrackerEndpointScheme::try_from_name`, `TrackerEndpointScheme::default_port`. Outcome: returns `Ok(TrackerEndpointUrl)`.
//!
//! Branches (`TrackerDiscoverySettings::defaults`):
//! - `BRANCH-SETTINGS-DEFAULTS`: Condition: `TrackerDiscoverySettings::defaults()` is called. Decision: constructs the canonical admitted default configuration (`V1`, `DEFAULT_TRACKER_URLS`, `DEFAULT_ANNOUNCE_FAN_OUT`, `DEFAULT_MAX_HTTP_RESPONSE_BYTES`, `DEFAULT_MAX_UDP_DATAGRAM_BYTES`, `DEFAULT_MAX_CANDIDATES_PER_QUERY`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS`, `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS`, `DEFAULT_MAX_RETRY_ATTEMPTS`) with zero runtime validation.
//!   Dependency: none. Outcome: returns `TrackerDiscoverySettings` bound to `DiscoveryIdentifier::Tracker`.
//!
//! Branches (`admit_tracker_discovery_settings`):
//! - `BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE`: Condition: serialized byte length of untrusted `payload` exceeds `MAX_SETTINGS_DOCUMENT_BYTES` (`8_192`). Decision: pre-admission byte-length guard refuses oversized documents ahead of object traversal (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::DocumentExceedsSizeLimit { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-SETTINGS-NOT-OBJECT`: Condition: `payload` satisfies the byte-length ceiling and is not `serde_json::Value::Object`. Decision: top-level JSON shape guard fails closed (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::DocumentNotObject)`.
//! - `BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS`: Condition: `payload` is a JSON object with `map.len() > MAX_SETTINGS_DOCUMENT_KEYS` (`16`). Decision: key-count ceiling guard refuses oversized key maps ahead of field admission (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::TooManyDocumentKeys { actual_keys, max_keys: MAX_SETTINGS_DOCUMENT_KEYS })`.
//! - `BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY`: Condition: `payload` is a bounded JSON object containing any key refused by `TrackerDiscoverySettingField::try_from_name`. Decision: fails closed on the first unrecognized key in deterministic `BTreeMap` iteration order so undeclared settings are never silently ignored (`XA-01`).
//!   Dependency: `TrackerDiscoverySettingField::try_from_name`. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::UnknownSettingKey { key })`.
//! - `BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE`: Condition: all keys are recognized, and a present field value has the wrong JSON type (non-string or string length exceeding `MAX_SETTINGS_STRING_BYTES` for `schema_version`; non-array or array containing any non-string element for `tracker_urls`; non-`u64` JSON value for `announce_fan_out`, `max_http_response_bytes`, `max_udp_datagram_bytes`, `max_candidates_per_query`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, or `max_retry_attempts`). Decision: per-field type and string-length narrowing guard fails closed identifying the offending `TrackerDiscoverySettingField` (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` is present as a bounded string refused by `TrackerDiscoverySettingsSchemaVersion::try_from_name`. Decision: version admission fails closed on undeclared schema versions.
//!   Dependency: `TrackerDiscoverySettingsSchemaVersion::try_from_name`. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::UnsupportedSchemaVersion { version })`.
//! - `BRANCH-ADMIT-SETTINGS-TRACKER-URL-COUNT-OUT-OF-BOUNDS`: Condition: `tracker_urls` is present as a JSON string array whose length is `0` or exceeds `MAX_TRACKER_ENDPOINTS` (`16`). Decision: tracker-list cardinality guard fails closed before URL parsing (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::EmptyTrackerUrls)` or `Err(TrackerDiscoverySettingsRefusal::TooManyTrackerUrls { actual_count, max_count: MAX_TRACKER_ENDPOINTS })`.
//! - `BRANCH-ADMIT-SETTINGS-TRACKER-URL-UNSUPPORTED-SCHEME`: Condition: `tracker_urls` has `1..=16` string entries and an element at `index` is refused by `TrackerEndpointUrl::try_from_url` with `UnsupportedTrackerScheme` (including `https://`). Decision: URL admission fails closed on the first unsupported-scheme entry (`XA-01`, `SW-02@v3`).
//!   Dependency: `TrackerEndpointUrl::try_from_url`. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::UnsupportedTrackerScheme { index, url, scheme })`.
//! - `BRANCH-ADMIT-SETTINGS-TRACKER-URL-INVALID`: Condition: `tracker_urls` has `1..=16` string entries and an element at `index` is refused by `TrackerEndpointUrl::try_from_url` with `InvalidTrackerUrl`. Decision: URL admission fails closed on the first structurally invalid tracker URL (`XA-01`, `SW-02@v3`).
//!   Dependency: `TrackerEndpointUrl::try_from_url`. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::InvalidTrackerUrl { index, url })`.
//! - `BRANCH-ADMIT-SETTINGS-ANNOUNCE-OR-RESPONSE-BOUNDS-OUT-OF-BOUNDS`: Condition: `announce_fan_out` lies outside `MIN_ANNOUNCE_FAN_OUT..=MAX_ANNOUNCE_FAN_OUT` (`1..=8`), `max_http_response_bytes` lies outside `MIN_MAX_HTTP_RESPONSE_BYTES..=MAX_MAX_HTTP_RESPONSE_BYTES` (`4_096..=262_144`), or `max_udp_datagram_bytes` lies outside `MIN_MAX_UDP_DATAGRAM_BYTES..=MAX_MAX_UDP_DATAGRAM_BYTES` (`512..=4_096`). Decision: explicit range checks enforce declared announce fan-out and HTTP/UDP response-size ceilings fail-closed (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::AnnounceFanOutOutOfBounds { actual, min: MIN_ANNOUNCE_FAN_OUT, max: MAX_ANNOUNCE_FAN_OUT })`, `Err(TrackerDiscoverySettingsRefusal::MaxHttpResponseBytesOutOfBounds { actual, min: MIN_MAX_HTTP_RESPONSE_BYTES, max: MAX_MAX_HTTP_RESPONSE_BYTES })`, or `Err(TrackerDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds { actual, min: MIN_MAX_UDP_DATAGRAM_BYTES, max: MAX_MAX_UDP_DATAGRAM_BYTES })`.
//! - `BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS`: Condition: `max_candidates_per_query` is present as a `u64` outside `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` (`1..=256`). Decision: explicit range guard checks the declared per-source candidate ceiling fail-closed before constructing `DiscoveryPerSourceCandidateLimit` (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds { actual, min: MIN_CANDIDATES_PER_SOURCE_LIMIT, max: MAX_CANDIDATES_PER_SOURCE_LIMIT })`.
//! - `BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS`: Condition: `call_deadline_millis` lies outside `100..=60_000`, `retry_initial_backoff_millis` lies outside `50..=10_000`, `retry_backoff_ceiling_millis` lies outside `100..=60_000`, or `max_retry_attempts` lies outside `0..=8`. Decision: explicit range checks enforce declared per-adapter deadline and `XA-10@v3` retry-backoff ceilings fail-closed.
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::CallDeadlineOutOfBounds { actual_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`, `Err(TrackerDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds { actual_millis, min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS, max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS })`, `Err(TrackerDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds { actual_millis, min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS, max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS })`, or `Err(TrackerDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds { actual, min: MIN_MAX_RETRY_ATTEMPTS, max: MAX_MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL`: Condition: all individual fields are within their declared ranges, and `retry_backoff_ceiling_millis < retry_initial_backoff_millis`. Decision: cross-field monotonic backoff-window guard refuses inverted backoff ranges so exponential backoff always has a non-empty bounded ceiling (`XA-10@v3`).
//!   Dependency: none. Outcome: returns `Err(TrackerDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay { initial_millis, ceiling_millis })`.
//! - `BRANCH-ADMIT-SETTINGS-ADMITTED`: Condition: `payload` is a bounded JSON object with zero unknown keys, valid field types, admitted `schema_version`, `1..=16` valid `http://` or `udp://` `tracker_urls`, in-bounds `announce_fan_out`, `max_http_response_bytes`, `max_udp_datagram_bytes`, `max_candidates_per_query`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts`, and `retry_backoff_ceiling_millis >= retry_initial_backoff_millis` (applying declared defaults for any omitted optional fields). Decision: constructs `TrackerDiscoverySettings` bound to `DiscoveryIdentifier::Tracker` with all private fields validated (`XA-01`, `SW-02@v3`, `XA-10@v3`).
//!   Dependency: `TrackerDiscoverySettingsSchemaVersion::try_from_name`, `TrackerEndpointUrl::try_from_url`, `DiscoveryPerSourceCandidateLimit::from_non_zero_u8` / `DiscoveryPerSourceCandidateLimit::MAX` from [`discovery_port::declaration`]. Outcome: returns `Ok(TrackerDiscoverySettings)`.

mod impls;
mod impls_url;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_proptest;

use std::collections::BTreeSet;
use std::io;
use std::num::NonZeroU8;

use discovery_port::declaration::{
    DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, NonZeroU8PerSourceCandidateLimitParams,
};

pub use self::interface::{
    AdmitTrackerDiscoverySettingsDeps, AdmitTrackerDiscoverySettingsFn,
    AdmitTrackerDiscoverySettingsParams, AdmitTrackerDiscoverySettingsReturn,
    DEFAULT_ANNOUNCE_FAN_OUT, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY,
    DEFAULT_MAX_HTTP_RESPONSE_BYTES, DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_MAX_UDP_DATAGRAM_BYTES,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_TRACKER_URLS, MAX_ANNOUNCE_FAN_OUT, MAX_CALL_DEADLINE_MILLIS,
    MAX_MAX_HTTP_RESPONSE_BYTES, MAX_MAX_RETRY_ATTEMPTS, MAX_MAX_UDP_DATAGRAM_BYTES,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    MAX_TRACKER_ENDPOINTS, MIN_ANNOUNCE_FAN_OUT, MIN_CALL_DEADLINE_MILLIS,
    MIN_MAX_HTTP_RESPONSE_BYTES, MIN_MAX_RETRY_ATTEMPTS, MIN_MAX_UDP_DATAGRAM_BYTES,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_TRACKER_ENDPOINTS,
    TrackerDiscoverySettingField, TrackerDiscoverySettings, TrackerDiscoverySettingsRefusal,
    TrackerDiscoverySettingsSchemaVersion, TrackerEndpointScheme, TrackerEndpointUrl,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitTrackerDiscoverySettingsDepsOverrides, AdmitTrackerDiscoverySettingsParamsOverrides,
    TrackerDiscoverySettingsOverrides, TrackerDiscoverySettingsRegressionCase,
    TrackerEndpointUrlOverrides, build_admit_tracker_discovery_settings_deps,
    build_admit_tracker_discovery_settings_params, build_tracker_discovery_settings,
    build_tracker_endpoint_url, build_valid_tracker_discovery_settings_json,
    persisted_tracker_discovery_settings_regression_cases,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    TrackerDiscoverySettingsFuzzSeedCorpus, TrackerDiscoverySettingsFuzzSeedEntry,
    arb_malformed_tracker_discovery_settings_json, arb_valid_tracker_discovery_settings_json,
    build_tracker_discovery_settings_fuzz_seed_corpus, settings_proptest_config,
};

struct SerializedByteCounter {
    bytes: usize,
}

impl io::Write for SerializedByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn measure_serialized_json_bytes(payload: &serde_json::Value) -> usize {
    let mut counter = SerializedByteCounter { bytes: 0 };
    let _ = serde_json::to_writer(&mut counter, payload);
    counter.bytes
}

fn require_bounded_str(
    value: &serde_json::Value,
    field: TrackerDiscoverySettingField,
) -> Result<&str, TrackerDiscoverySettingsRefusal> {
    let Some(text) = value.as_str() else {
        return Err(TrackerDiscoverySettingsRefusal::InvalidFieldType { field });
    };
    if text.len() > MAX_SETTINGS_STRING_BYTES {
        return Err(TrackerDiscoverySettingsRefusal::InvalidFieldType { field });
    }
    Ok(text)
}

fn require_u64(
    value: &serde_json::Value,
    field: TrackerDiscoverySettingField,
) -> Result<u64, TrackerDiscoverySettingsRefusal> {
    value
        .as_u64()
        .ok_or(TrackerDiscoverySettingsRefusal::InvalidFieldType { field })
}

fn admit_tracker_urls(
    value: &serde_json::Value,
) -> Result<Vec<TrackerEndpointUrl>, TrackerDiscoverySettingsRefusal> {
    let Some(entries) = value.as_array() else {
        return Err(TrackerDiscoverySettingsRefusal::InvalidFieldType {
            field: TrackerDiscoverySettingField::TrackerUrls,
        });
    };
    let mut raw_urls = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(text) = entry.as_str() else {
            return Err(TrackerDiscoverySettingsRefusal::InvalidFieldType {
                field: TrackerDiscoverySettingField::TrackerUrls,
            });
        };
        raw_urls.push(text);
    }
    if raw_urls.is_empty() {
        return Err(TrackerDiscoverySettingsRefusal::EmptyTrackerUrls);
    }
    if raw_urls.len() > MAX_TRACKER_ENDPOINTS {
        return Err(TrackerDiscoverySettingsRefusal::TooManyTrackerUrls {
            actual_count: raw_urls.len(),
            max_count: MAX_TRACKER_ENDPOINTS,
        });
    }
    let mut urls = Vec::with_capacity(raw_urls.len());
    for (index, raw_url) in raw_urls.into_iter().enumerate() {
        urls.push(TrackerEndpointUrl::try_from_url(raw_url, index)?);
    }
    Ok(urls)
}

fn admit_max_candidates_per_query(
    value: &serde_json::Value,
) -> Result<DiscoveryPerSourceCandidateLimit, TrackerDiscoverySettingsRefusal> {
    let actual = require_u64(value, TrackerDiscoverySettingField::MaxCandidatesPerQuery)?;
    let out_of_bounds = || TrackerDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
        actual,
        min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
        max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
    };
    let actual_usize = usize::try_from(actual).map_err(|_| out_of_bounds())?;
    if !(MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT).contains(&actual_usize)
    {
        return Err(out_of_bounds());
    }
    if actual_usize == MAX_CANDIDATES_PER_SOURCE_LIMIT {
        return Ok(DiscoveryPerSourceCandidateLimit::MAX);
    }
    let narrowed_u8 = u8::try_from(actual_usize).map_err(|_| out_of_bounds())?;
    let Some(non_zero) = NonZeroU8::new(narrowed_u8) else {
        return Err(out_of_bounds());
    };
    Ok(DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
        NonZeroU8PerSourceCandidateLimitParams { limit: non_zero },
    ))
}

fn admit_optional_u8_bound(
    map: &serde_json::Map<String, serde_json::Value>,
    field: TrackerDiscoverySettingField,
    default_value: u8,
    min: u8,
    max: u8,
    on_out_of_bounds: fn(u64, u8, u8) -> TrackerDiscoverySettingsRefusal,
) -> Result<u8, TrackerDiscoverySettingsRefusal> {
    let Some(value) = map.get(field.name()) else {
        return Ok(default_value);
    };
    let actual = require_u64(value, field)?;
    if !(u64::from(min)..=u64::from(max)).contains(&actual) {
        return Err(on_out_of_bounds(actual, min, max));
    }
    u8::try_from(actual).map_err(|_| on_out_of_bounds(actual, min, max))
}

fn admit_optional_u64_bound(
    map: &serde_json::Map<String, serde_json::Value>,
    field: TrackerDiscoverySettingField,
    default_value: u64,
    min_millis: u64,
    max_millis: u64,
    on_out_of_bounds: fn(u64, u64, u64) -> TrackerDiscoverySettingsRefusal,
) -> Result<u64, TrackerDiscoverySettingsRefusal> {
    let Some(value) = map.get(field.name()) else {
        return Ok(default_value);
    };
    let actual_millis = require_u64(value, field)?;
    if !(min_millis..=max_millis).contains(&actual_millis) {
        return Err(on_out_of_bounds(actual_millis, min_millis, max_millis));
    }
    Ok(actual_millis)
}

/// Narrows an untrusted [`serde_json::Value`] configuration document into validated
/// [`TrackerDiscoverySettings`] bound to `DiscoveryIdentifier::Tracker` with zero network, socket, or clock I/O.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED, BRANCH-ADMIT-SETTINGS-TRACKER-URL-UNSUPPORTED-SCHEME, BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY
/// // Contract: admit_tracker_discovery_settings admits valid documents with defaults for omitted fields, preserves explicit overrides, refuses https:// tracker URLs, and refuses unknown keys or inverted backoff windows.
/// // Arrange: fieldless deps/params, an empty JSON object, an explicit JSON object, an https:// URL object, an object with an unknown key, and an object with inverted backoff bounds.
/// // Act: invoke admit_tracker_discovery_settings on all five documents.
/// // Assert: empty object equals TrackerDiscoverySettings::defaults(), explicit overrides are preserved, https:// fails with UnsupportedTrackerScheme, unknown key fails with UnknownSettingKey, and inverted backoff fails with BackoffCeilingBelowInitialDelay.
/// use adapter_discovery_tracker::settings::{
///     AdmitTrackerDiscoverySettingsDeps, AdmitTrackerDiscoverySettingsParams,
///     TrackerDiscoverySettings, TrackerDiscoverySettingsRefusal, admit_tracker_discovery_settings,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
///
/// // Arrange
/// let deps = AdmitTrackerDiscoverySettingsDeps {};
/// let params = AdmitTrackerDiscoverySettingsParams {};
/// let empty_doc = serde_json::json!({});
/// let explicit_doc = serde_json::json!({
///     "schema_version": "v1",
///     "tracker_urls": ["http://127.0.0.1:6969/announce"],
///     "announce_fan_out": 4
/// });
/// let https_doc = serde_json::json!({
///     "tracker_urls": ["https://tracker.chaintorrent.org/announce"]
/// });
/// let unknown_doc = serde_json::json!({ "extra_key": true });
/// let inverted_doc = serde_json::json!({
///     "retry_initial_backoff_millis": 1000,
///     "retry_backoff_ceiling_millis": 500
/// });
///
/// // Act
/// let defaulted = admit_tracker_discovery_settings(&deps, params, empty_doc)?;
/// let explicit = admit_tracker_discovery_settings(&deps, params, explicit_doc)?;
/// let https_err = admit_tracker_discovery_settings(&deps, params, https_doc);
/// let unknown_err = admit_tracker_discovery_settings(&deps, params, unknown_doc);
/// let inverted_err = admit_tracker_discovery_settings(&deps, params, inverted_doc);
///
/// // Assert
/// assert_eq!(defaulted, TrackerDiscoverySettings::defaults());
/// assert_eq!(explicit.member_identifier(), DiscoveryIdentifier::Tracker);
/// assert_eq!(explicit.announce_fan_out(), 4);
/// assert_eq!(
///     https_err,
///     Err(TrackerDiscoverySettingsRefusal::UnsupportedTrackerScheme {
///         index: 0,
///         url: "https://tracker.chaintorrent.org/announce".to_owned(),
///         scheme: "https".to_owned(),
///     })
/// );
/// assert_eq!(
///     unknown_err,
///     Err(TrackerDiscoverySettingsRefusal::UnknownSettingKey {
///         key: "extra_key".to_owned(),
///     })
/// );
/// assert_eq!(
///     inverted_err,
///     Err(
///         TrackerDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
///             initial_millis: 1000,
///             ceiling_millis: 500,
///         }
///     )
/// );
/// # Ok::<(), TrackerDiscoverySettingsRefusal>(())
/// ```
pub fn admit_tracker_discovery_settings(
    deps: &AdmitTrackerDiscoverySettingsDeps,
    params: AdmitTrackerDiscoverySettingsParams,
    payload: serde_json::Value,
) -> AdmitTrackerDiscoverySettingsReturn {
    let AdmitTrackerDiscoverySettingsDeps {} = *deps;
    let AdmitTrackerDiscoverySettingsParams {} = params;

    let actual_bytes = measure_serialized_json_bytes(&payload);
    if actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(TrackerDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }

    let serde_json::Value::Object(map) = payload else {
        return Err(TrackerDiscoverySettingsRefusal::DocumentNotObject);
    };

    if map.len() > MAX_SETTINGS_DOCUMENT_KEYS {
        return Err(TrackerDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: map.len(),
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        });
    }

    let sorted_keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
    for key in sorted_keys {
        let _recognized = TrackerDiscoverySettingField::try_from_name(key)?;
    }

    let defaults = TrackerDiscoverySettings::defaults();

    let schema_version = match map.get(TrackerDiscoverySettingField::SchemaVersion.name()) {
        Some(value) => {
            let text = require_bounded_str(value, TrackerDiscoverySettingField::SchemaVersion)?;
            TrackerDiscoverySettingsSchemaVersion::try_from_name(text)?
        }
        None => defaults.schema_version,
    };

    let tracker_urls = match map.get(TrackerDiscoverySettingField::TrackerUrls.name()) {
        Some(value) => admit_tracker_urls(value)?,
        None => defaults.tracker_urls,
    };

    let announce_fan_out = admit_optional_u8_bound(
        &map,
        TrackerDiscoverySettingField::AnnounceFanOut,
        defaults.announce_fan_out,
        MIN_ANNOUNCE_FAN_OUT,
        MAX_ANNOUNCE_FAN_OUT,
        |actual, min, max| TrackerDiscoverySettingsRefusal::AnnounceFanOutOutOfBounds {
            actual,
            min,
            max,
        },
    )?;

    let max_http_response_bytes = match map
        .get(TrackerDiscoverySettingField::MaxHttpResponseBytes.name())
    {
        Some(value) => {
            let actual = require_u64(value, TrackerDiscoverySettingField::MaxHttpResponseBytes)?;
            if !(u64::from(MIN_MAX_HTTP_RESPONSE_BYTES)..=u64::from(MAX_MAX_HTTP_RESPONSE_BYTES))
                .contains(&actual)
            {
                return Err(
                    TrackerDiscoverySettingsRefusal::MaxHttpResponseBytesOutOfBounds {
                        actual,
                        min: MIN_MAX_HTTP_RESPONSE_BYTES,
                        max: MAX_MAX_HTTP_RESPONSE_BYTES,
                    },
                );
            }
            u32::try_from(actual).map_err(|_| {
                TrackerDiscoverySettingsRefusal::MaxHttpResponseBytesOutOfBounds {
                    actual,
                    min: MIN_MAX_HTTP_RESPONSE_BYTES,
                    max: MAX_MAX_HTTP_RESPONSE_BYTES,
                }
            })?
        }
        None => defaults.max_http_response_bytes,
    };

    let max_udp_datagram_bytes =
        match map.get(TrackerDiscoverySettingField::MaxUdpDatagramBytes.name()) {
            Some(value) => {
                let actual = require_u64(value, TrackerDiscoverySettingField::MaxUdpDatagramBytes)?;
                if !(u64::from(MIN_MAX_UDP_DATAGRAM_BYTES)..=u64::from(MAX_MAX_UDP_DATAGRAM_BYTES))
                    .contains(&actual)
                {
                    return Err(
                        TrackerDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
                            actual,
                            min: MIN_MAX_UDP_DATAGRAM_BYTES,
                            max: MAX_MAX_UDP_DATAGRAM_BYTES,
                        },
                    );
                }
                u16::try_from(actual).map_err(|_| {
                    TrackerDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
                        actual,
                        min: MIN_MAX_UDP_DATAGRAM_BYTES,
                        max: MAX_MAX_UDP_DATAGRAM_BYTES,
                    }
                })?
            }
            None => defaults.max_udp_datagram_bytes,
        };

    let max_candidates_per_query =
        match map.get(TrackerDiscoverySettingField::MaxCandidatesPerQuery.name()) {
            Some(value) => admit_max_candidates_per_query(value)?,
            None => defaults.max_candidates_per_query,
        };

    let call_deadline_millis = admit_optional_u64_bound(
        &map,
        TrackerDiscoverySettingField::CallDeadlineMillis,
        defaults.call_deadline_millis,
        MIN_CALL_DEADLINE_MILLIS,
        MAX_CALL_DEADLINE_MILLIS,
        |actual_millis, min_millis, max_millis| {
            TrackerDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            }
        },
    )?;

    let retry_initial_backoff_millis = admit_optional_u64_bound(
        &map,
        TrackerDiscoverySettingField::RetryInitialBackoffMillis,
        defaults.retry_initial_backoff_millis,
        MIN_RETRY_INITIAL_BACKOFF_MILLIS,
        MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        |actual_millis, min_millis, max_millis| {
            TrackerDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            }
        },
    )?;

    let retry_backoff_ceiling_millis = admit_optional_u64_bound(
        &map,
        TrackerDiscoverySettingField::RetryBackoffCeilingMillis,
        defaults.retry_backoff_ceiling_millis,
        MIN_RETRY_BACKOFF_CEILING_MILLIS,
        MAX_RETRY_BACKOFF_CEILING_MILLIS,
        |actual_millis, min_millis, max_millis| {
            TrackerDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            }
        },
    )?;

    let max_retry_attempts = admit_optional_u8_bound(
        &map,
        TrackerDiscoverySettingField::MaxRetryAttempts,
        defaults.max_retry_attempts,
        MIN_MAX_RETRY_ATTEMPTS,
        MAX_MAX_RETRY_ATTEMPTS,
        |actual, min, max| TrackerDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
            actual,
            min,
            max,
        },
    )?;

    if retry_backoff_ceiling_millis < retry_initial_backoff_millis {
        return Err(
            TrackerDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: retry_initial_backoff_millis,
                ceiling_millis: retry_backoff_ceiling_millis,
            },
        );
    }

    Ok(TrackerDiscoverySettings {
        schema_version,
        tracker_urls,
        announce_fan_out,
        max_http_response_bytes,
        max_udp_datagram_bytes,
        max_candidates_per_query,
        call_deadline_millis,
        retry_initial_backoff_millis,
        retry_backoff_ceiling_millis,
        max_retry_attempts,
    })
}
