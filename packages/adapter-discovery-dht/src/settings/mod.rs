//! Mainline DHT peer-discovery configuration admission (`DiscoveryIdentifier::Dht`) over [`discovery_port::declaration`].
//!
//! This leaf folder owns the pre-fold configuration intake boundary for `adapter-discovery-dht`: narrowing untrusted `serde_json::Value` documents at entry (`XA-01`), enforcing explicit document size, key-count, and field-length ceilings before parsing, admitting a bounded mainline DHT bootstrap node list, query fan-out and lookup-concurrency bounds, per-query candidate limits (`1..=256` via `DiscoveryPerSourceCandidateLimit` from [`discovery_port::declaration`], whose own declaration satisfies `SW-02@v2`), UDP socket bind/receive operational bounds, per-query call deadlines, and `XA-10@v3` exponential retry-backoff bounds with declared defaults, and returning a distinct pre-fold configuration refusal separate from `DiscoveryError` and `DhtDiscoveryError`.
//! Keeping every operational bound, default, and closed identifier inside this leaf folder ensures the composition root validates untrusted DHT settings before the DAG fold with zero network, socket, or clock side effects and zero leaked vendor or runtime handles, while `adapter-discovery-dht/declaration` and `adapter-discovery-dht/adapter` consume only already-admitted `DhtDiscoverySettings`.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-02@v3`
//! - `XA-10@v3`
//!
//! Architectural surface and owned types:
//! - Pre-admission document and string intake ceilings (`XA-01`):
//!   - `MAX_SETTINGS_DOCUMENT_BYTES` (`8_192` bytes serialized JSON ceiling), `MAX_SETTINGS_DOCUMENT_KEYS` (`16` top-level object keys), and `MAX_SETTINGS_STRING_BYTES` (`255` bytes per string field value, accommodating DNS hostnames with `:port` suffixes while rejecting oversized untrusted strings before decoding).
//! - Operational bounds and declared defaults (`SW-02@v3`, `XA-10@v3`):
//!   - `MIN_BOOTSTRAP_NODES` (`1`), `MAX_BOOTSTRAP_NODES` (`16`), and `DEFAULT_BOOTSTRAP_ENDPOINTS` (`["router.bittorrent.com:6881", "dht.transmissionbt.com:6881"]`, providing a non-empty mainline DHT bootstrap seed set while bounding bootstrap fan-out amplification).
//!   - `MIN_QUERY_FAN_OUT` (`1`), `MAX_QUERY_FAN_OUT` (`16`), and `DEFAULT_QUERY_FAN_OUT` (`3`, matching standard Kademlia `alpha` parallelism while bounding per-step UDP fan-out).
//!   - `MIN_MAX_CONCURRENT_LOOKUPS` (`1`), `MAX_MAX_CONCURRENT_LOOKUPS` (`32`), and `DEFAULT_MAX_CONCURRENT_LOOKUPS` (`4`, bounding simultaneous active DHT lookups over one local UDP socket).
//!   - `DEFAULT_MAX_CANDIDATES_PER_QUERY` (`64`, within `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` = `1..=256` from [`discovery_port::declaration`], capping DHT response amplification well below the family ceiling while covering typical swarm peer sets).
//!   - `DEFAULT_UDP_BIND_PORT` (`0`, OS-assigned ephemeral UDP port), `MIN_EXPLICIT_UDP_BIND_PORT` (`1_024`), and `MAX_UDP_BIND_PORT` (`65_535`, refusing privileged ports `1..=1_023` so unprivileged daemon processes never attempt privileged UDP binds).
//!   - `MIN_UDP_DATAGRAM_BYTES` (`512`), `MAX_UDP_DATAGRAM_BYTES` (`4_096`), and `DEFAULT_MAX_UDP_DATAGRAM_BYTES` (`1_500` bytes, matching standard Ethernet MTU and bounding per-packet KRPC receive buffers against oversized datagram amplification).
//!   - `MIN_CALL_DEADLINE_MILLIS` (`100`), `MAX_CALL_DEADLINE_MILLIS` (`60_000`), and `DEFAULT_CALL_DEADLINE_MILLIS` (`5_000` ms, accommodating multi-hop WAN DHT lookups while preventing zero-timeout thrashing and unbounded waits).
//!   - `MIN_RETRY_INITIAL_BACKOFF_MILLIS` (`50`), `MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`10_000`), and `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS` (`250` ms).
//!   - `MIN_RETRY_BACKOFF_CEILING_MILLIS` (`100`), `MAX_RETRY_BACKOFF_CEILING_MILLIS` (`60_000`), and `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS` (`5_000` ms), paired with the cross-field invariant `retry_backoff_ceiling_millis >= retry_initial_backoff_millis`.
//!   - `MIN_MAX_RETRY_ATTEMPTS` (`0`), `MAX_MAX_RETRY_ATTEMPTS` (`8`), and `DEFAULT_MAX_RETRY_ATTEMPTS` (`3`, allowing single-shot `0`-retry discovery while bounding exponential retry loops).
//! - Closed setting identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`):
//!   - `DhtDiscoverySettingsSchemaVersion` (`V1`, spelling `"v1"`, returning `Result<Self, DhtDiscoverySettingsRefusal>` with `UnsupportedSchemaVersion` on unknown versions).
//!   - `DhtUdpBindScope` (`LoopbackOnly`, `Ipv4Unspecified`, `DualStackUnspecified`; spellings `"loopback_only"`, `"ipv4_unspecified"`, `"dual_stack_unspecified"`, default `Ipv4Unspecified` to bind an unprivileged IPv4 UDP socket unless explicitly narrowed to loopback or widened to dual-stack; returning `Result<Self, DhtDiscoverySettingsRefusal>` with `UnknownUdpBindScope` on unknown spellings).
//!   - `DhtDiscoverySettingField` (`SchemaVersion`, `BootstrapNodes`, `QueryFanOut`, `MaxConcurrentLookups`, `MaxCandidatesPerQuery`, `UdpBindScope`, `UdpBindPort`, `MaxUdpDatagramBytes`, `CallDeadlineMillis`, `RetryInitialBackoffMillis`, `RetryBackoffCeilingMillis`, `MaxRetryAttempts`; spellings `"schema_version"`, `"bootstrap_nodes"`, `"query_fan_out"`, `"max_concurrent_lookups"`, `"max_candidates_per_query"`, `"udp_bind_scope"`, `"udp_bind_port"`, `"max_udp_datagram_bytes"`, `"call_deadline_millis"`, `"retry_initial_backoff_millis"`, `"retry_backoff_ceiling_millis"`, `"max_retry_attempts"`, typing `InvalidFieldType` refusals without holding closed-set field names as text).
//! - Validated bootstrap endpoint value object (`DhtBootstrapNode`: `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private validated `host: String` (non-empty ASCII hostname, IPv4 literal, or bracket-stripped IPv6 literal with zero whitespace, control bytes, credentials, or path/query delimiters) and `port: u16` (`1..=65_535`, nonzero).
//!   - Exposes boundary parser `try_from_endpoint(endpoint: &str, index: usize) -> Result<Self, DhtDiscoverySettingsRefusal>` (refusing empty strings, oversized strings `> MAX_SETTINGS_STRING_BYTES`, missing/unparseable/zero ports, malformed bracketed IPv6 syntax, or invalid host characters with `InvalidBootstrapEndpoint { index, endpoint }`), `pub fn host(&self) -> &str`, `pub const fn port(&self) -> u16`, and `pub fn endpoint(&self) -> String`.
//! - Admitted settings value object (`DhtDiscoverySettings`: `Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!   - Holds private validated `schema_version: DhtDiscoverySettingsSchemaVersion`, `bootstrap_nodes: Vec<DhtBootstrapNode>` (`MIN_BOOTSTRAP_NODES..=MAX_BOOTSTRAP_NODES`), `query_fan_out: u8`, `max_concurrent_lookups: u8`, `max_candidates_per_query: DiscoveryPerSourceCandidateLimit`, `udp_bind_scope: DhtUdpBindScope`, `udp_bind_port: u16`, `max_udp_datagram_bytes: u16`, `call_deadline_millis: u64`, `retry_initial_backoff_millis: u64`, `retry_backoff_ceiling_millis: u64`, and `max_retry_attempts: u8`.
//!   - Exposes infallible `pub fn defaults() -> Self`, `pub const fn member_identifier(&self) -> DiscoveryIdentifier` (`DiscoveryIdentifier::Dht` from [`discovery_port::declaration`]), and read-only field accessors for every setting (returning `&[DhtBootstrapNode]` for `bootstrap_nodes`).
//! - Standalone four-slot validating function surface:
//!   - `AdmitDhtDiscoverySettingsDeps` (fieldless struct; pure pre-fold admission calls zero injected ports), `AdmitDhtDiscoverySettingsParams` (fieldless struct), `AdmitDhtDiscoverySettingsReturn = Result<DhtDiscoverySettings, DhtDiscoverySettingsRefusal>`, `AdmitDhtDiscoverySettingsFn = fn(&AdmitDhtDiscoverySettingsDeps, AdmitDhtDiscoverySettingsParams, serde_json::Value) -> AdmitDhtDiscoverySettingsReturn`, and `pub fn admit_dht_discovery_settings(deps: &AdmitDhtDiscoverySettingsDeps, params: AdmitDhtDiscoverySettingsParams, payload: serde_json::Value) -> AdmitDhtDiscoverySettingsReturn`.
//! - Distinct pre-fold configuration refusal error (`DhtDiscoverySettingsRefusal`: `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, returning `None` from `std::error::Error::source`, holding zero secrets and distinct from `DiscoveryError` and `DhtDiscoveryError`):
//!   - Document intake refusals: `DocumentExceedsSizeLimit { actual_bytes: usize, max_bytes: usize }`, `DocumentNotObject`, `TooManyDocumentKeys { actual_keys: usize, max_keys: usize }`, `UnknownSettingKey { key: String }`, and `InvalidFieldType { field: DhtDiscoverySettingField }`.
//!   - Schema and closed-scope refusals: `UnsupportedSchemaVersion { version: String }` and `UnknownUdpBindScope { scope: String }`.
//!   - Bootstrap endpoint refusals: `EmptyBootstrapNodes`, `TooManyBootstrapNodes { actual_count: usize, max_count: usize }`, and `InvalidBootstrapEndpoint { index: usize, endpoint: String }`.
//!   - Operational bound refusals: `QueryFanOutOutOfBounds { actual: u64, min: u8, max: u8 }`, `MaxConcurrentLookupsOutOfBounds { actual: u64, min: u8, max: u8 }`, `MaxCandidatesPerQueryOutOfBounds { actual: u64, min: usize, max: usize }`, `UdpBindPortOutOfBounds { actual: u64, min_explicit: u16, max: u16 }`, `MaxUdpDatagramBytesOutOfBounds { actual: u64, min: u16, max: u16 }`, `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryInitialBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBackoffCeilingOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `BackoffCeilingBelowInitialDelay { initial_millis: u64, ceiling_millis: u64 }`, and `MaxRetryAttemptsOutOfBounds { actual: u64, min: u8, max: u8 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, paired with coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `DhtBootstrapNode`, `AdmitDhtDiscoverySettingsDeps`, `AdmitDhtDiscoverySettingsParams`, and `DhtDiscoverySettings`, plus `build_valid_dht_discovery_settings_json` constructing valid untrusted JSON documents.
//!   - Shrinking malformed-settings generator `arb_malformed_dht_discovery_settings_json` (covering non-object roots, oversized documents, excess keys, unknown keys, wrong field types, oversized strings, unsupported schema versions, empty/oversized/malformed bootstrap lists, unknown UDP bind scopes, privileged/out-of-range UDP ports, out-of-bounds fan-out/concurrency/candidate-limit/datagram/deadline/backoff/retry values, and inverted backoff windows) seeding `fuzz/fuzz_targets/settings.rs` with persisted regression fixtures replayed in unit tests.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` on `DhtDiscoverySettingsSchemaVersion`, `DhtUdpBindScope`, `DhtDiscoverySettingField`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`: Condition: any closed variant of `DhtDiscoverySettingsSchemaVersion`, `DhtUdpBindScope`, or `DhtDiscoverySettingField` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name` matches the declared spelling of one variant in the target identifier's `ALL` slice. Decision: total scan over `ALL` selects the unique matching variant.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name` matches no variant in the target identifier's `ALL` slice. Decision: scan over `ALL` exhausts without a match and fails closed.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Err(DhtDiscoverySettingsRefusal::UnsupportedSchemaVersion { version })`, `Err(DhtDiscoverySettingsRefusal::UnknownUdpBindScope { scope })`, or `Err(DhtDiscoverySettingsRefusal::UnknownSettingKey { key })`.
//!
//! Branches (`DhtBootstrapNode::try_from_endpoint`):
//! - `BRANCH-BOOTSTRAP-NODE-ADMIT-VALID`: Condition: `endpoint` is within `1..=MAX_SETTINGS_STRING_BYTES` bytes and parses as a valid `host:port` or `[ipv6]:port` pair with a non-empty ASCII host (no whitespace, control characters, credentials, or path/query delimiters) and nonzero `u16` port (`1..=65_535`). Decision: extracts validated `host` and `port` into private fields.
//!   Dependency: none. Outcome: returns `Ok(DhtBootstrapNode)`.
//! - `BRANCH-BOOTSTRAP-NODE-REFUSE-INVALID`: Condition: `endpoint` is empty, exceeds `MAX_SETTINGS_STRING_BYTES`, lacks a valid `:port` suffix, specifies port `0` or an unparseable/out-of-range port, has malformed IPv6 brackets, or contains disallowed host characters. Decision: fails closed on the offending bootstrap endpoint.
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::InvalidBootstrapEndpoint { index, endpoint })`.
//!
//! Branches (`DhtDiscoverySettings::defaults`):
//! - `BRANCH-SETTINGS-DEFAULTS`: Condition: `DhtDiscoverySettings::defaults()` is called. Decision: constructs the canonical admitted default configuration (`V1`, `DEFAULT_BOOTSTRAP_ENDPOINTS`, `DEFAULT_QUERY_FAN_OUT`, `DEFAULT_MAX_CONCURRENT_LOOKUPS`, `DEFAULT_MAX_CANDIDATES_PER_QUERY`, `Ipv4Unspecified`, `DEFAULT_UDP_BIND_PORT`, `DEFAULT_MAX_UDP_DATAGRAM_BYTES`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS`, `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS`, `DEFAULT_MAX_RETRY_ATTEMPTS`) with zero runtime validation.
//!   Dependency: none. Outcome: returns `DhtDiscoverySettings` bound to `DiscoveryIdentifier::Dht`.
//!
//! Branches (`admit_dht_discovery_settings`):
//! - `BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE`: Condition: serialized byte length of untrusted `payload` exceeds `MAX_SETTINGS_DOCUMENT_BYTES` (`8_192`). Decision: pre-admission byte-length guard refuses oversized documents ahead of object traversal (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::DocumentExceedsSizeLimit { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-SETTINGS-NOT-OBJECT`: Condition: `payload` satisfies the byte-length ceiling and is not `serde_json::Value::Object`. Decision: top-level JSON shape guard fails closed (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::DocumentNotObject)`.
//! - `BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS`: Condition: `payload` is a JSON object with `map.len() > MAX_SETTINGS_DOCUMENT_KEYS` (`16`). Decision: key-count ceiling guard refuses oversized key maps ahead of field admission (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::TooManyDocumentKeys { actual_keys, max_keys: MAX_SETTINGS_DOCUMENT_KEYS })`.
//! - `BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY`: Condition: `payload` is a bounded JSON object containing any key refused by `DhtDiscoverySettingField::try_from_name`. Decision: fails closed on the first unrecognized key in deterministic `BTreeMap` iteration order so undeclared settings are never silently ignored (`XA-01`).
//!   Dependency: `DhtDiscoverySettingField::try_from_name`. Outcome: returns `Err(DhtDiscoverySettingsRefusal::UnknownSettingKey { key })`.
//! - `BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE`: Condition: all keys are recognized, and a present field value has the wrong JSON type (non-string or string length exceeding `MAX_SETTINGS_STRING_BYTES` for `schema_version` or `udp_bind_scope`; non-array or array containing any non-string element for `bootstrap_nodes`; non-`u64` JSON value for `query_fan_out`, `max_concurrent_lookups`, `max_candidates_per_query`, `udp_bind_port`, `max_udp_datagram_bytes`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, or `max_retry_attempts`). Decision: per-field type and string-length narrowing guard fails closed identifying the offending `DhtDiscoverySettingField` (`XA-01`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` is present as a bounded string refused by `DhtDiscoverySettingsSchemaVersion::try_from_name`. Decision: version admission fails closed on undeclared schema versions.
//!   Dependency: `DhtDiscoverySettingsSchemaVersion::try_from_name`. Outcome: returns `Err(DhtDiscoverySettingsRefusal::UnsupportedSchemaVersion { version })`.
//! - `BRANCH-ADMIT-SETTINGS-BOOTSTRAP-COUNT-OUT-OF-BOUNDS`: Condition: `bootstrap_nodes` is present as a JSON string array whose length is `0` or exceeds `MAX_BOOTSTRAP_NODES` (`16`). Decision: bootstrap-list cardinality guard fails closed before endpoint parsing (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::EmptyBootstrapNodes)` or `Err(DhtDiscoverySettingsRefusal::TooManyBootstrapNodes { actual_count, max_count: MAX_BOOTSTRAP_NODES })`.
//! - `BRANCH-ADMIT-SETTINGS-BOOTSTRAP-ENDPOINT-INVALID`: Condition: `bootstrap_nodes` has `1..=16` string entries and an element at `index` is refused by `DhtBootstrapNode::try_from_endpoint`. Decision: endpoint validation fails closed on the first invalid bootstrap entry (`XA-01`, `SW-02@v3`).
//!   Dependency: `DhtBootstrapNode::try_from_endpoint`. Outcome: returns `Err(DhtDiscoverySettingsRefusal::InvalidBootstrapEndpoint { index, endpoint })`.
//! - `BRANCH-ADMIT-SETTINGS-UNKNOWN-UDP-BIND-SCOPE`: Condition: `udp_bind_scope` is present as a bounded string refused by `DhtUdpBindScope::try_from_name`. Decision: UDP bind-scope admission fails closed on undeclared scope spellings (`SW-02@v3`).
//!   Dependency: `DhtUdpBindScope::try_from_name`. Outcome: returns `Err(DhtDiscoverySettingsRefusal::UnknownUdpBindScope { scope })`.
//! - `BRANCH-ADMIT-SETTINGS-FANOUT-OR-CONCURRENCY-OUT-OF-BOUNDS`: Condition: `query_fan_out` lies outside `MIN_QUERY_FAN_OUT..=MAX_QUERY_FAN_OUT` (`1..=16`) or `max_concurrent_lookups` lies outside `MIN_MAX_CONCURRENT_LOOKUPS..=MAX_MAX_CONCURRENT_LOOKUPS` (`1..=32`). Decision: explicit range checks enforce declared DHT query fan-out and lookup-concurrency ceilings fail-closed (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::QueryFanOutOutOfBounds { actual, min: MIN_QUERY_FAN_OUT, max: MAX_QUERY_FAN_OUT })` or `Err(DhtDiscoverySettingsRefusal::MaxConcurrentLookupsOutOfBounds { actual, min: MIN_MAX_CONCURRENT_LOOKUPS, max: MAX_MAX_CONCURRENT_LOOKUPS })`.
//! - `BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS`: Condition: `max_candidates_per_query` is present as a `u64` outside `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` (`1..=256`). Decision: explicit range guard checks the declared per-source candidate ceiling fail-closed before constructing `DiscoveryPerSourceCandidateLimit` (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds { actual, min: MIN_CANDIDATES_PER_SOURCE_LIMIT, max: MAX_CANDIDATES_PER_SOURCE_LIMIT })`.
//! - `BRANCH-ADMIT-SETTINGS-UDP-BOUNDS-OUT-OF-BOUNDS`: Condition: `udp_bind_port` is nonzero and outside `MIN_EXPLICIT_UDP_BIND_PORT..=MAX_UDP_BIND_PORT` (`1_024..=65_535`), or `max_udp_datagram_bytes` lies outside `MIN_UDP_DATAGRAM_BYTES..=MAX_UDP_DATAGRAM_BYTES` (`512..=4_096`). Decision: explicit range checks enforce non-privileged UDP bind ports (or ephemeral `0`) and bounded KRPC datagram receive buffers fail-closed (`SW-02@v3`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::UdpBindPortOutOfBounds { actual, min_explicit: MIN_EXPLICIT_UDP_BIND_PORT, max: MAX_UDP_BIND_PORT })` or `Err(DhtDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds { actual, min: MIN_UDP_DATAGRAM_BYTES, max: MAX_UDP_DATAGRAM_BYTES })`.
//! - `BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS`: Condition: `call_deadline_millis` lies outside `100..=60_000`, `retry_initial_backoff_millis` lies outside `50..=10_000`, `retry_backoff_ceiling_millis` lies outside `100..=60_000`, or `max_retry_attempts` lies outside `0..=8`. Decision: explicit range checks enforce declared per-adapter deadline and `XA-10@v3` retry-backoff ceilings fail-closed.
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::CallDeadlineOutOfBounds { actual_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`, `Err(DhtDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds { actual_millis, min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS, max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS })`, `Err(DhtDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds { actual_millis, min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS, max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS })`, or `Err(DhtDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds { actual, min: MIN_MAX_RETRY_ATTEMPTS, max: MAX_MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL`: Condition: all individual fields are within their declared ranges, and `retry_backoff_ceiling_millis < retry_initial_backoff_millis`. Decision: cross-field monotonic backoff-window guard refuses inverted backoff ranges so exponential backoff always has a non-empty bounded ceiling (`XA-10@v3`).
//!   Dependency: none. Outcome: returns `Err(DhtDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay { initial_millis, ceiling_millis })`.
//! - `BRANCH-ADMIT-SETTINGS-ADMITTED`: Condition: `payload` is a bounded JSON object with zero unknown keys, valid field types, admitted `schema_version`, `bootstrap_nodes`, and `udp_bind_scope`, in-bounds `query_fan_out`, `max_concurrent_lookups`, `max_candidates_per_query`, `udp_bind_port`, `max_udp_datagram_bytes`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts`, and `retry_backoff_ceiling_millis >= retry_initial_backoff_millis` (applying declared defaults for any omitted optional fields). Decision: constructs `DhtDiscoverySettings` bound to `DiscoveryIdentifier::Dht` with all private fields validated (`XA-01`, `SW-02@v3`, `XA-10@v3`).
//!   Dependency: `DhtDiscoverySettingsSchemaVersion::try_from_name`, `DhtBootstrapNode::try_from_endpoint`, `DhtUdpBindScope::try_from_name`, `DiscoveryPerSourceCandidateLimit::from_non_zero_u8` / `DiscoveryPerSourceCandidateLimit::MAX` from [`discovery_port::declaration`]. Outcome: returns `Ok(DhtDiscoverySettings)`.

mod impls;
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
    AdmitDhtDiscoverySettingsDeps, AdmitDhtDiscoverySettingsFn, AdmitDhtDiscoverySettingsParams,
    AdmitDhtDiscoverySettingsReturn, DEFAULT_BOOTSTRAP_ENDPOINTS, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_CONCURRENT_LOOKUPS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_UDP_DATAGRAM_BYTES, DEFAULT_QUERY_FAN_OUT, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_UDP_BIND_PORT, DhtBootstrapNode,
    DhtDiscoverySettingField, DhtDiscoverySettings, DhtDiscoverySettingsRefusal,
    DhtDiscoverySettingsSchemaVersion, DhtUdpBindScope, MAX_BOOTSTRAP_NODES,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS, MAX_MAX_RETRY_ATTEMPTS,
    MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    MAX_UDP_BIND_PORT, MAX_UDP_DATAGRAM_BYTES, MIN_BOOTSTRAP_NODES, MIN_CALL_DEADLINE_MILLIS,
    MIN_EXPLICIT_UDP_BIND_PORT, MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_QUERY_FAN_OUT, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_UDP_DATAGRAM_BYTES,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitDhtDiscoverySettingsDepsOverrides, AdmitDhtDiscoverySettingsParamsOverrides,
    DhtBootstrapNodeOverrides, DhtDiscoverySettingsOverrides, DhtDiscoverySettingsRegressionCase,
    build_admit_dht_discovery_settings_deps, build_admit_dht_discovery_settings_params,
    build_dht_bootstrap_node, build_dht_discovery_settings,
    build_valid_dht_discovery_settings_json, persisted_dht_discovery_settings_regression_cases,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    DhtDiscoverySettingsFuzzSeedCorpus, DhtDiscoverySettingsFuzzSeedEntry,
    arb_malformed_dht_discovery_settings_json, arb_valid_dht_discovery_settings_json,
    build_dht_discovery_settings_fuzz_seed_corpus, settings_proptest_config,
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
    field: DhtDiscoverySettingField,
) -> Result<&str, DhtDiscoverySettingsRefusal> {
    let Some(text) = value.as_str() else {
        return Err(DhtDiscoverySettingsRefusal::InvalidFieldType { field });
    };
    if text.len() > MAX_SETTINGS_STRING_BYTES {
        return Err(DhtDiscoverySettingsRefusal::InvalidFieldType { field });
    }
    Ok(text)
}

fn require_u64(
    value: &serde_json::Value,
    field: DhtDiscoverySettingField,
) -> Result<u64, DhtDiscoverySettingsRefusal> {
    value
        .as_u64()
        .ok_or(DhtDiscoverySettingsRefusal::InvalidFieldType { field })
}

fn admit_bootstrap_nodes(
    value: &serde_json::Value,
) -> Result<Vec<DhtBootstrapNode>, DhtDiscoverySettingsRefusal> {
    let Some(entries) = value.as_array() else {
        return Err(DhtDiscoverySettingsRefusal::InvalidFieldType {
            field: DhtDiscoverySettingField::BootstrapNodes,
        });
    };
    let mut raw_endpoints = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(text) = entry.as_str() else {
            return Err(DhtDiscoverySettingsRefusal::InvalidFieldType {
                field: DhtDiscoverySettingField::BootstrapNodes,
            });
        };
        raw_endpoints.push(text);
    }
    if raw_endpoints.is_empty() {
        return Err(DhtDiscoverySettingsRefusal::EmptyBootstrapNodes);
    }
    if raw_endpoints.len() > MAX_BOOTSTRAP_NODES {
        return Err(DhtDiscoverySettingsRefusal::TooManyBootstrapNodes {
            actual_count: raw_endpoints.len(),
            max_count: MAX_BOOTSTRAP_NODES,
        });
    }
    let mut nodes = Vec::with_capacity(raw_endpoints.len());
    for (index, endpoint) in raw_endpoints.into_iter().enumerate() {
        nodes.push(DhtBootstrapNode::try_from_endpoint(endpoint, index)?);
    }
    Ok(nodes)
}

fn admit_max_candidates_per_query(
    value: &serde_json::Value,
) -> Result<DiscoveryPerSourceCandidateLimit, DhtDiscoverySettingsRefusal> {
    let actual = require_u64(value, DhtDiscoverySettingField::MaxCandidatesPerQuery)?;
    let out_of_bounds = || DhtDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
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
    field: DhtDiscoverySettingField,
    default_value: u8,
    min: u8,
    max: u8,
    on_out_of_bounds: fn(u64, u8, u8) -> DhtDiscoverySettingsRefusal,
) -> Result<u8, DhtDiscoverySettingsRefusal> {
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
    field: DhtDiscoverySettingField,
    default_value: u64,
    min_millis: u64,
    max_millis: u64,
    on_out_of_bounds: fn(u64, u64, u64) -> DhtDiscoverySettingsRefusal,
) -> Result<u64, DhtDiscoverySettingsRefusal> {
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
/// [`DhtDiscoverySettings`] bound to `DiscoveryIdentifier::Dht` with zero network, socket, or clock I/O.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED, BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY
/// // Contract: admit_dht_discovery_settings admits valid documents with defaults for omitted fields, preserves explicit overrides, and refuses unknown keys or inverted backoff windows.
/// // Arrange: fieldless deps/params, an empty JSON object, an explicit JSON object, an object with an unknown key, and an object with inverted backoff bounds.
/// // Act: invoke admit_dht_discovery_settings on all four documents.
/// // Assert: empty object equals DhtDiscoverySettings::defaults(), explicit overrides are preserved, unknown key fails with UnknownSettingKey, and inverted backoff fails with BackoffCeilingBelowInitialDelay.
/// use adapter_discovery_dht::settings::{
///     AdmitDhtDiscoverySettingsDeps, AdmitDhtDiscoverySettingsParams, DhtDiscoverySettings,
///     DhtDiscoverySettingsRefusal, DhtUdpBindScope, admit_dht_discovery_settings,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
///
/// // Arrange
/// let deps = AdmitDhtDiscoverySettingsDeps {};
/// let params = AdmitDhtDiscoverySettingsParams {};
/// let empty_doc = serde_json::json!({});
/// let explicit_doc = serde_json::json!({
///     "schema_version": "v1",
///     "bootstrap_nodes": ["127.0.0.1:6881"],
///     "query_fan_out": 4,
///     "udp_bind_scope": "loopback_only",
///     "udp_bind_port": 6881
/// });
/// let unknown_doc = serde_json::json!({ "extra_key": true });
/// let inverted_doc = serde_json::json!({
///     "retry_initial_backoff_millis": 1000,
///     "retry_backoff_ceiling_millis": 500
/// });
///
/// // Act
/// let defaulted = admit_dht_discovery_settings(&deps, params, empty_doc)?;
/// let explicit = admit_dht_discovery_settings(&deps, params, explicit_doc)?;
/// let unknown_err = admit_dht_discovery_settings(&deps, params, unknown_doc);
/// let inverted_err = admit_dht_discovery_settings(&deps, params, inverted_doc);
///
/// // Assert
/// assert_eq!(defaulted, DhtDiscoverySettings::defaults());
/// assert_eq!(explicit.member_identifier(), DiscoveryIdentifier::Dht);
/// assert_eq!(explicit.query_fan_out(), 4);
/// assert_eq!(explicit.udp_bind_scope(), DhtUdpBindScope::LoopbackOnly);
/// assert_eq!(explicit.udp_bind_port(), 6881);
/// assert_eq!(
///     unknown_err,
///     Err(DhtDiscoverySettingsRefusal::UnknownSettingKey {
///         key: "extra_key".to_owned(),
///     })
/// );
/// assert_eq!(
///     inverted_err,
///     Err(DhtDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
///         initial_millis: 1000,
///         ceiling_millis: 500,
///     })
/// );
/// # Ok::<(), DhtDiscoverySettingsRefusal>(())
/// ```
pub fn admit_dht_discovery_settings(
    deps: &AdmitDhtDiscoverySettingsDeps,
    params: AdmitDhtDiscoverySettingsParams,
    payload: serde_json::Value,
) -> AdmitDhtDiscoverySettingsReturn {
    let AdmitDhtDiscoverySettingsDeps {} = *deps;
    let AdmitDhtDiscoverySettingsParams {} = params;

    let actual_bytes = measure_serialized_json_bytes(&payload);
    if actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(DhtDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }

    let serde_json::Value::Object(map) = payload else {
        return Err(DhtDiscoverySettingsRefusal::DocumentNotObject);
    };

    if map.len() > MAX_SETTINGS_DOCUMENT_KEYS {
        return Err(DhtDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: map.len(),
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        });
    }

    let sorted_keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
    for key in sorted_keys {
        let _recognized = DhtDiscoverySettingField::try_from_name(key)?;
    }

    let defaults = DhtDiscoverySettings::defaults();

    let schema_version = match map.get(DhtDiscoverySettingField::SchemaVersion.name()) {
        Some(value) => {
            let text = require_bounded_str(value, DhtDiscoverySettingField::SchemaVersion)?;
            DhtDiscoverySettingsSchemaVersion::try_from_name(text)?
        }
        None => defaults.schema_version,
    };

    let bootstrap_nodes = match map.get(DhtDiscoverySettingField::BootstrapNodes.name()) {
        Some(value) => admit_bootstrap_nodes(value)?,
        None => defaults.bootstrap_nodes,
    };

    let query_fan_out = admit_optional_u8_bound(
        &map,
        DhtDiscoverySettingField::QueryFanOut,
        defaults.query_fan_out,
        MIN_QUERY_FAN_OUT,
        MAX_QUERY_FAN_OUT,
        |actual, min, max| DhtDiscoverySettingsRefusal::QueryFanOutOutOfBounds { actual, min, max },
    )?;

    let max_concurrent_lookups = admit_optional_u8_bound(
        &map,
        DhtDiscoverySettingField::MaxConcurrentLookups,
        defaults.max_concurrent_lookups,
        MIN_MAX_CONCURRENT_LOOKUPS,
        MAX_MAX_CONCURRENT_LOOKUPS,
        |actual, min, max| DhtDiscoverySettingsRefusal::MaxConcurrentLookupsOutOfBounds {
            actual,
            min,
            max,
        },
    )?;

    let max_candidates_per_query =
        match map.get(DhtDiscoverySettingField::MaxCandidatesPerQuery.name()) {
            Some(value) => admit_max_candidates_per_query(value)?,
            None => defaults.max_candidates_per_query,
        };

    let udp_bind_scope = match map.get(DhtDiscoverySettingField::UdpBindScope.name()) {
        Some(value) => {
            let text = require_bounded_str(value, DhtDiscoverySettingField::UdpBindScope)?;
            DhtUdpBindScope::try_from_name(text)?
        }
        None => defaults.udp_bind_scope,
    };

    let udp_bind_port = match map.get(DhtDiscoverySettingField::UdpBindPort.name()) {
        Some(value) => {
            let actual = require_u64(value, DhtDiscoverySettingField::UdpBindPort)?;
            if actual != 0
                && !(u64::from(MIN_EXPLICIT_UDP_BIND_PORT)..=u64::from(MAX_UDP_BIND_PORT))
                    .contains(&actual)
            {
                return Err(DhtDiscoverySettingsRefusal::UdpBindPortOutOfBounds {
                    actual,
                    min_explicit: MIN_EXPLICIT_UDP_BIND_PORT,
                    max: MAX_UDP_BIND_PORT,
                });
            }
            u16::try_from(actual).map_err(|_| {
                DhtDiscoverySettingsRefusal::UdpBindPortOutOfBounds {
                    actual,
                    min_explicit: MIN_EXPLICIT_UDP_BIND_PORT,
                    max: MAX_UDP_BIND_PORT,
                }
            })?
        }
        None => defaults.udp_bind_port,
    };

    let max_udp_datagram_bytes = match map.get(DhtDiscoverySettingField::MaxUdpDatagramBytes.name())
    {
        Some(value) => {
            let actual = require_u64(value, DhtDiscoverySettingField::MaxUdpDatagramBytes)?;
            if !(u64::from(MIN_UDP_DATAGRAM_BYTES)..=u64::from(MAX_UDP_DATAGRAM_BYTES))
                .contains(&actual)
            {
                return Err(
                    DhtDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
                        actual,
                        min: MIN_UDP_DATAGRAM_BYTES,
                        max: MAX_UDP_DATAGRAM_BYTES,
                    },
                );
            }
            u16::try_from(actual).map_err(|_| {
                DhtDiscoverySettingsRefusal::MaxUdpDatagramBytesOutOfBounds {
                    actual,
                    min: MIN_UDP_DATAGRAM_BYTES,
                    max: MAX_UDP_DATAGRAM_BYTES,
                }
            })?
        }
        None => defaults.max_udp_datagram_bytes,
    };

    let call_deadline_millis = admit_optional_u64_bound(
        &map,
        DhtDiscoverySettingField::CallDeadlineMillis,
        defaults.call_deadline_millis,
        MIN_CALL_DEADLINE_MILLIS,
        MAX_CALL_DEADLINE_MILLIS,
        |actual_millis, min_millis, max_millis| {
            DhtDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            }
        },
    )?;

    let retry_initial_backoff_millis = admit_optional_u64_bound(
        &map,
        DhtDiscoverySettingField::RetryInitialBackoffMillis,
        defaults.retry_initial_backoff_millis,
        MIN_RETRY_INITIAL_BACKOFF_MILLIS,
        MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        |actual_millis, min_millis, max_millis| {
            DhtDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            }
        },
    )?;

    let retry_backoff_ceiling_millis = admit_optional_u64_bound(
        &map,
        DhtDiscoverySettingField::RetryBackoffCeilingMillis,
        defaults.retry_backoff_ceiling_millis,
        MIN_RETRY_BACKOFF_CEILING_MILLIS,
        MAX_RETRY_BACKOFF_CEILING_MILLIS,
        |actual_millis, min_millis, max_millis| {
            DhtDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            }
        },
    )?;

    let max_retry_attempts = admit_optional_u8_bound(
        &map,
        DhtDiscoverySettingField::MaxRetryAttempts,
        defaults.max_retry_attempts,
        MIN_MAX_RETRY_ATTEMPTS,
        MAX_MAX_RETRY_ATTEMPTS,
        |actual, min, max| DhtDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
            actual,
            min,
            max,
        },
    )?;

    if retry_backoff_ceiling_millis < retry_initial_backoff_millis {
        return Err(
            DhtDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: retry_initial_backoff_millis,
                ceiling_millis: retry_backoff_ceiling_millis,
            },
        );
    }

    Ok(DhtDiscoverySettings {
        schema_version,
        bootstrap_nodes,
        query_fan_out,
        max_concurrent_lookups,
        max_candidates_per_query,
        udp_bind_scope,
        udp_bind_port,
        max_udp_datagram_bytes,
        call_deadline_millis,
        retry_initial_backoff_millis,
        retry_backoff_ceiling_millis,
        max_retry_attempts,
    })
}
