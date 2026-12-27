//! HTTP/UDP tracker `IDiscoveryPort` process-boundary adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], and [`discovery_port::call`].
//!
//! This adapter folder implements `IDiscoveryPort` from [`discovery_port::port`] for `DiscoveryIdentifier::Tracker` over non-blocking `tokio::net::TcpStream` (BEP-3 HTTP tracker announces) and `tokio::net::UdpSocket` (BEP-15 binary UDP tracker announces) and split `clock-port/call` operations, exchanging strictly `SwarmLocatorProduct` and `CandidatePeerProduct` data products from [`protocol_products::swarm_locators`] with zero `adapter-transport-rqbit` dependency, zero shared torrent engine handle, zero sibling adapter imports, and zero `std::io::Error`, `tokio`, HTTP, bencode, or OS socket handles leaked onto the public surface (`SW-02@v3`, `XA-04@v4`).
//! Pre-decode receipt acceptance runs through `accept_discovery` from [`discovery_port::acceptance`] ahead of `SwarmLocatorProduct::decode_receipt` and any socket or clock I/O, refusing all `SwarmLocatorKind::MerkleStreamNative` queries at the declaration boundary because BEP-3 HTTP and BEP-15 UDP tracker announces address swarms exclusively by `20`-byte SHA-1 BitTorrent v1 infohash, while emitted `DiscoveryMemberCandidateBatch` products carry `CandidatePeerPolicy::ObservedUnfiltered` so `discovery-port` (`discovery_port::admit_peers` and `discovery_port::call`) enforces stage-level bogon and reachability admission centrally without weakening peer filtering.
//! Operational call-deadline enforcement reads monotonic ticks synchronously with no deadline via `read_clock` (`ClockRequestForm::MonotonicSample`) and executes bounded `XA-10@v3` exponential retry-backoff waits through the separate cancel-safe future `wait_clock_retry` (`ClockRequestForm::RetryBackoffWait`) from [`clock_port::call`], holding zero lock guards or borrowed cells across `.await` points and zero `tokio::time` or `std::time::Instant` timers.
//! Every `IDiscoveryPort::invoke` operation runs inside a secret-free direct `tracing` span emitting structured outcome, retry-backoff, elapsed-deadline, and bound-reached events with zero measured durations (`RO-04`, `RO-05@v2`), verified in `#[cfg(test)]` against `discovery_port::call` producer/consumer runners, `discovery_port::port_substitute` port-contract runners, `clock_port::port_substitute`, and `telemetry_capture::capture`.
//!
//! Requirements:
//! - `SW-02@v3`
//! - `XA-04@v4`
//! - `XA-10@v3`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (zero `Arc`/`Rc` inside the adapter, zero `unsafe`, zero production `Default` implementations, zero `std::time::Instant`/`.elapsed()`/duration fields, and zero leaked socket, HTTP, bencode, or `tokio` types):
//! - Tracing and bounded BEP-3 HTTP / BEP-15 UDP tracker wire-framing constants:
//!   - `TRACKER_DISCOVERY_TRACING_TARGET` (`"adapter_discovery_tracker::adapter"`), the fixed `tracing` target used by all adapter spans and structured events so composition-root collectors and `#[cfg(test)]` `telemetry_capture::capture` filters address this adapter without raw string drift.
//!   - `TRACKER_BTIH_V1_BYTE_LENGTH` (`20_usize`, matching `BTIH_V1_BYTE_LENGTH` from [`protocol_products::swarm_locators`] for BEP-3 HTTP `info_hash` and BEP-15 UDP announce payloads), `TRACKER_BEP15_PROTOCOL_ID` (`0x0000_0417_2710_1980_u64`), `TRACKER_BEP15_ACTION_CONNECT` (`0_u32`), `TRACKER_BEP15_ACTION_ANNOUNCE` (`1_u32`), and `TRACKER_BEP15_ACTION_ERROR` (`3_u32`), framing BEP-15 UDP tracker connect and announce datagrams with per-exchange transaction-ID and action verification.
//!   - `TRACKER_COMPACT_IPV4_PEER_BYTES` (`6_usize`, `4`-byte IPv4 plus big-endian `2`-byte port per BEP-23 / BEP-15) and `TRACKER_COMPACT_IPV6_PEER_BYTES` (`18_usize`, `16`-byte IPv6 plus big-endian `2`-byte port per BEP-7), enforcing exact compact-peer stride alignment on untrusted HTTP and UDP tracker responses.
//! - Validated post-fold `IDiscoveryPort` adapter `TrackerDiscoveryAdapter` (`Debug`, `Send + Sync + 'static`, omitting `Clone` and `Default` because `CallClockDeps` uniquely owns `ClockPortHandle`):
//!   - Rationale: [`crate::declaration`] produces a static `DiscoveryDeclaration` directly from admitted `TrackerDiscoverySettings` ([`crate::settings`]); deriving `member_declaration` inside `TrackerDiscoveryAdapter::try_new` via `build_tracker_discovery_declaration` guarantees `member_declaration.max_candidates_per_query()` and `settings.max_candidates_per_query()` never diverge while keeping all admitted `http://`/`udp://` tracker endpoint URLs, fan-out, response-size, deadline, and retry bounds accessible without duplicating settings inside the declaration.
//!   - Holds private `settings: TrackerDiscoverySettings` (from [`crate::settings`]), `member_declaration: DiscoveryDeclaration` (derived via `build_tracker_discovery_declaration` from [`crate::declaration`]), `clock_deps: CallClockDeps` (from [`clock_port::call`]), `clock_identifier: ClockIdentifier` (from [`clock_port::declaration`]), and `retry_bounds: Option<RetryBackoffBounds>` (`Some(bounds)` constructed via `RetryBackoffBounds::try_new` when `settings.max_retry_attempts() > 0`, `None` for single-shot `0`-retry settings so `0`-retry adapters require only least-authority `ClockAuthorityScope::MonotonicReadOnly`).
//!   - `TrackerDiscoveryAdapterConstructorParams { pub settings: TrackerDiscoverySettings, pub clock_deps: CallClockDeps, pub clock_identifier: ClockIdentifier }` (`Debug`, omitting `Clone` and `Default`), `TrackerDiscoveryAdapterReturn` (`Result<TrackerDiscoveryAdapter, TrackerDiscoveryError>`), and `TrackerDiscoveryAdapter::try_new(params: TrackerDiscoveryAdapterConstructorParams) -> TrackerDiscoveryAdapterReturn`.
//!   - Read-only accessors `const fn settings(&self) -> &TrackerDiscoverySettings`, `const fn member_declaration(&self) -> &DiscoveryDeclaration`, `const fn clock_identifier(&self) -> ClockIdentifier`, and `const fn retry_bounds(&self) -> Option<RetryBackoffBounds>`.
//!   - Implements `IDiscoveryPort` from [`discovery_port::port`] (`fn invoke<'a>(&'a self, params: DiscoveryPortParams, payload: DiscoveryInvocationPayload) -> DiscoveryPortCallFuture<'a>`), returning a cancel-safe `Send` future with zero lock guards or `tracing::span::Entered` guards held across `.await` and zero network or socket side effects at construction.
//! - Required secret-free direct `tracing` instrumentation (`RO-04`, `RO-05@v2`, zero measured durations):
//!   - Each `IDiscoveryPort::invoke` runs inside a `tracing::info_span!` on `TRACKER_DISCOVERY_TRACING_TARGET` carrying `member`, `idempotency_scope`, `output_codec`, and `admitted_peer_policy` as canonical identifier `name()` spellings.
//!   - Every outcome emits a structured event inside that span (`outcome = "ok"` with `member`, `candidate_count`, `effective_limit`, and `attempts_completed`; or `outcome = "err"` with `member`, `disposition`, `cause_kind`, and `refusal_kind` or `error_kind`/`scheme`/`endpoint_index`, zero raw tracker response bytes, zero raw endpoint URLs/credentials, and zero secrets).
//!   - Every scheduled retry backoff wait emits a structured `retry_backoff` event naming `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` (`TrackerDiscoverySettingField::name()` from [`crate::settings`]); every expired operational call deadline emits a structured `deadline_elapsed` event naming `call_deadline_millis`; and every truncation at `effective_limit` or `announce_fan_out` emits a structured `bound_reached` event naming `max_candidates_per_query` or `announce_fan_out`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `TrackerDiscoveryAdapterConstructorParams` (taking handed `clock_deps: CallClockDeps` ahead of `overrides`) and `TrackerDiscoveryAdapter` (taking handed `clock_deps: CallClockDeps` ahead of `overrides`).
//!   - In `#[cfg(test)]`, deterministic loopback TCP (BEP-3 HTTP) and UDP (BEP-15) tracker contract verification runs `run_discovery_producer_contract`, `run_discovery_consumer_contract` ([`discovery_port::call`]), and `run_discovery_port_contract` (`discovery_port::port_substitute`) alongside `clock_port::port_substitute` and asserts all required spans, outcome events, setting-named operational events, and zero-duration invariants exclusively through `telemetry_capture::capture`.
//!
//! Branches (`TrackerDiscoveryAdapter::try_new`):
//! - `BRANCH-ADAPTER-TRY-NEW-CLOCK-UNWIRED-OR-INSUFFICIENT`: Condition: `params.clock_deps.members.get(&params.clock_identifier)` is `None`, or when `params.settings.max_retry_attempts() == 0` the wired `ClockDeclaration` does not grant `ClockAuthorityScope::MonotonicReadOnly` or does not accept `ClockRequestForm::MonotonicSample`, or when `params.settings.max_retry_attempts() > 0` the wired `ClockDeclaration` does not grant `ClockAuthorityScope::MonotonicReadAndWait` or does not accept `ClockRequestForm::MonotonicSample` and `ClockRequestForm::RetryBackoffWait(retry_bounds)` (`RetryBackoffBounds::try_new` with `base_delay_millis = params.settings.retry_initial_backoff_millis()`, `max_ceiling_millis = params.settings.retry_backoff_ceiling_millis()`, `max_attempts = u32::from(params.settings.max_retry_attempts())`).
//!   Decision: enforces pre-wired least-authority split `clock-port` read and (when retries are configured) retry-wait authority at construction fail-closed before admitting any discovery invocation (`XA-04@v4`, `XA-10@v3`).
//!   Dependency: `ClockDeclaration::{granted_authority_scope, accepts_request_form}`, `ClockAuthorityScope::permits_scope`, `RetryBackoffBounds::try_new` from [`clock_port::declaration`], `ClockError::new` from [`clock_port::error`], `TrackerDiscoveryError::inner_clock_failure` from [`crate::error`].
//!   Outcome: returns `Err(TrackerDiscoveryError)` (`TrackerDiscoveryErrorKind::InnerClockFailure`, preserving `ClockError` unchanged).
//! - `BRANCH-ADAPTER-TRY-NEW-VALID`: Condition: `params.clock_deps` wires `params.clock_identifier` with `MonotonicReadOnly` accepting `MonotonicSample` when `params.settings.max_retry_attempts() == 0` (setting `retry_bounds: None`) or `MonotonicReadAndWait` accepting both `MonotonicSample` and `RetryBackoffWait(retry_bounds)` when `params.settings.max_retry_attempts() > 0` (setting `retry_bounds: Some(retry_bounds)`).
//!   Decision: derives `member_declaration` via `build_tracker_discovery_declaration` from [`crate::declaration`] over `params.settings` and moves the admitted `TrackerDiscoverySettings`, `DiscoveryDeclaration`, `CallClockDeps`, `ClockIdentifier`, and `Option<RetryBackoffBounds>` into immutable private fields with zero network or socket side effects at construction.
//!   Dependency: `build_tracker_discovery_declaration` from [`crate::declaration`], `RetryBackoffBounds::try_new` from [`clock_port::declaration`].
//!   Outcome: returns `Ok(TrackerDiscoveryAdapter)`.
//!
//! Branches (`IDiscoveryPort::invoke` on `TrackerDiscoveryAdapter`):
//! - `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` matches `DiscoveryInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption ahead of `accept_discovery`, locator decoding, socket I/O, or clock calls because `DiscoveryIdentifier::Tracker` declares `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero durable custody, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Tracker)`, `DiscoveryRefusalDetail::UnsupportedResumeEnvelope`).
//! - `BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED`: Condition: `payload.envelope` matches `DiscoveryInvocationEnvelope::Fresh(query)` and pre-decode `accept_discovery` (`DiscoveryAcceptanceDeclarations::SingleMember(self.member_declaration.clone())`, `DiscoveryAcceptanceMode::QueryReceipt`) returns `Err(composition_refusal)` (including any `SwarmLocatorKind::MerkleStreamNative` query form refused by `TRACKER_ACCEPTED_QUERY_FORMS`, unselected `DiscoveryIdentifier::Tracker`, unsupported output codec, invalid `IdempotencyScopeKind`, or out-of-bounds/mismatched locator forms).
//!   Decision: maps `UnconfiguredMemberDeclaration` to `DiscoveryRefusalDetail::UnselectedIdentifier { identifier: DiscoveryIdentifier::Tracker }` and query/codec/idempotency-scope/locator-count mismatches to `DiscoveryRefusalDetail::ReceiptFormRefusal` (`InputLocatorQuery`) or `DiscoveryRefusalDetail::Declaration`, emitting the structured error outcome event inside the invocation span with zero locator decoding, socket, or clock I/O (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_discovery` from [`discovery_port::acceptance`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Tracker)`).
//! - `BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH`: Condition: pre-decode `accept_discovery` succeeds, and any `SwarmLocatorProduct` in `query.locators()` fails `SwarmLocatorProduct::decode_receipt` or a secondary multi-homed locator decodes to a `MerkleRoot` unequal to `primary_view.target.object_root()`.
//!   Decision: validates all multi-homed query locators and target `MerkleRoot` identity ahead of any TCP/UDP socket or clock call, emitting the structured error outcome event inside the invocation span (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `MerkleRoot` equality from [`protocol_products::merkle_commitment`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Tracker)`, carrying `DiscoveryRefusalDetail::SwarmLocators` or `DiscoveryRefusalDetail::QueryObjectRootMismatch`).
//! - `BRANCH-INVOKE-CLOCK-READ-OR-WAIT-FAILURE`: Condition: query locators validate (extracting the `20`-byte BitTorrent v1 infohash `BTIH_V1_BYTE_LENGTH` from the decoded `BitTorrentV1` locator), and either a direct no-deadline `read_clock` (`ClockRequestForm::MonotonicSample`) or a deadlined future `wait_clock_retry` (`ClockRequestForm::RetryBackoffWait`) returns `Err(clock_error)`.
//!   Decision: moves `clock_error` unchanged into `TrackerDiscoveryError::inner_clock_failure` (preserving `ClockOperationKind`, `ClockDisposition`, and opaque source downcasting) and emits the structured error outcome event inside the invocation span (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `read_clock`, `wait_clock_retry` from [`clock_port::call`], `TrackerDiscoveryError::inner_clock_failure`, `TrackerDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`OpaqueMemberSource` downcasting to `TrackerDiscoveryError` and inner `ClockError`).
//! - `BRANCH-INVOKE-CALL-DEADLINE-EXPIRED`: Condition: a direct no-deadline `read_clock` (`ClockRequestForm::MonotonicSample`) observes `now_monotonic_millis >= deadline_monotonic_millis` (where `deadline_monotonic_millis = start_monotonic_millis.saturating_add(settings.call_deadline_millis())`) before HTTP/UDP tracker announce discovery finishes.
//!   Decision: halts bounded tracker discovery without measuring or reporting elapsed duration, emits a structured `deadline_elapsed` event naming `TrackerDiscoverySettingField::CallDeadlineMillis.name()` alongside the error outcome event inside the invocation span, and wraps `(scheme, endpoint_index, deadline_millis)` in `TrackerDiscoveryError::call_deadline_exceeded` (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `read_clock` from [`clock_port::call`], `TrackerDiscoverySettingField::name` from [`crate::settings`], `TrackerDiscoveryError::call_deadline_exceeded`, `TrackerDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `TrackerDiscoveryError`).
//! - `BRANCH-INVOKE-SOCKET-TRANSPORT-OR-RETRY-EXHAUSTED`: Condition: HTTP (TCP) or UDP tracker announce attempts across up to `settings.announce_fan_out()` endpoints (emitting a structured `bound_reached` event naming `TrackerDiscoverySettingField::AnnounceFanOut.name()` when `settings.tracker_urls().len() > usize::from(settings.announce_fan_out())`) fail at `Bind`, `Connect`, `Send`, or `Receive` across the configured `0..=settings.max_retry_attempts()` attempt budget (emitting zero `wait_clock_retry` calls when `retry_bounds` is `None`, or emitting a structured `retry_backoff` event naming `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` and awaiting `wait_clock_retry` under `ClockRequestForm::RetryBackoffWait(bounds)` before each retry when `retry_bounds` is `Some(bounds)`), with zero endpoints returning a valid peer batch.
//!   Decision: confines `std::io::Error` locally inside `TrackerDiscoveryError::socket_transport` (`TrackerSocketTransportErrorParams { scheme, stage, endpoint_index }`) with zero leaked OS or `tokio` socket types, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `wait_clock_retry` from [`clock_port::call`], `RetryBackoffBounds::compute_backoff_delay` from [`clock_port::declaration`], `TrackerDiscoverySettingField::name` from [`crate::settings`], `TrackerDiscoveryError::socket_transport`, `TrackerDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `TrackerDiscoveryError`).
//! - `BRANCH-INVOKE-PROTOCOL-RESPONSE-REFUSED`: Condition: an HTTP (BEP-3) or UDP (BEP-15) tracker response violates protocol framing or bounds — non-`200` HTTP status (`HttpStatusRejected`), response body exceeding `settings.max_http_response_bytes()` or UDP datagram exceeding `settings.max_udp_datagram_bytes()` (`OversizedResponse`), truncated HTTP/UDP frame (`TruncatedFrame`), invalid bencode dictionary (`MalformedBencode`), tracker-returned `failure reason` (`TrackerFailureReason`), mismatched BEP-15 transaction ID (`TransactionIdMismatch`), unexpected BEP-15 action code (`UnexpectedAction`), or malformed compact (`6`-byte IPv4 / `18`-byte IPv6) or dictionary peer list (`MalformedPeerList`) — and zero sibling fanned-out endpoints return a valid peer batch.
//!   Decision: rejects the untrusted tracker response without retaining raw payload bytes or raw tracker failure strings, constructs `TrackerDiscoveryError::protocol_response` (`TrackerProtocolResponseErrorParams { scheme, reason, endpoint_index, status_code }`), and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `TrackerDiscoveryError::protocol_response`, `TrackerDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `OpaqueMemberSource` downcasting to `TrackerDiscoveryError`).
//! - `BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH`: Condition: HTTP (BEP-3) and/or UDP (BEP-15) tracker announce completes within `call_deadline_millis` with `0..=effective_limit` valid peer endpoints (from compact `peers`/`peers6` or dictionary `peers` on HTTP, or BEP-15 connect+announce compact peers on UDP) capped at `effective_limit = min(self.member_declaration.max_candidates_per_query(), params.plan_params.max_candidates_per_source())` (emitting a structured `bound_reached` event naming `TrackerDiscoverySettingField::AnnounceFanOut.name()` when `settings.tracker_urls().len() > usize::from(settings.announce_fan_out())` and/or `TrackerDiscoverySettingField::MaxCandidatesPerQuery.name()` whenever additional tracker peers are truncated at `effective_limit`).
//!   Decision: encodes each discovered peer into `CandidatePeerProduct` under `expected_output_form.candidate_peer_form()` (`CandidatePeerPolicy::ObservedUnfiltered`, `DiscoverySourceId::Tracker`, `expected_object_root`), builds `DiscoveryMemberCandidateBatch`, and emits the structured `outcome = "ok"` event inside the invocation span with zero measured durations (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `DiscoveryMemberCandidateBatch::try_new` from [`discovery_port::declaration`], `TrackerDiscoverySettingField::name` from [`crate::settings`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Ok(DiscoveryMemberCandidateBatch)` attributed to `DiscoveryIdentifier::Tracker`.
#![cfg_attr(
    test,
    doc = "",
    doc = "Also cross-references [`telemetry_capture::capture`], [`clock_port::port_substitute`], and [`discovery_port::port_substitute`] for `#[cfg(test)]` telemetry and port-contract verification."
)]

mod acceptance_map;
mod bencode;
mod ctor;
mod interface;
mod invoke;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_invoke_faults;
#[cfg(test)]
mod test_invoke_http;
#[cfg(test)]
mod test_invoke_udp;
#[cfg(test)]
mod test_servers;
mod transport;
mod udp_bep15;

pub use self::interface::{
    TRACKER_BEP15_ACTION_ANNOUNCE, TRACKER_BEP15_ACTION_CONNECT, TRACKER_BEP15_ACTION_ERROR,
    TRACKER_BEP15_PROTOCOL_ID, TRACKER_BTIH_V1_BYTE_LENGTH, TRACKER_COMPACT_IPV4_PEER_BYTES,
    TRACKER_COMPACT_IPV6_PEER_BYTES, TRACKER_DISCOVERY_TRACING_TARGET, TrackerDiscoveryAdapter,
    TrackerDiscoveryAdapterConstructorParams, TrackerDiscoveryAdapterReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    TrackerDiscoveryAdapterConstructorParamsOverrides, TrackerDiscoveryAdapterOverrides,
    build_tracker_discovery_adapter, build_tracker_discovery_adapter_constructor_params,
};
