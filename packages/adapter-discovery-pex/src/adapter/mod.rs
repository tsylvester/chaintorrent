//! Peer-exchange (PEX) `IDiscoveryPort` process-boundary adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], and [`discovery_port::call`].
//!
//! This folder owns the runtime process-boundary `IDiscoveryPort` implementation for `DiscoveryIdentifier::Pex` (`PexDiscoveryAdapter`), its pure BEP-11 `ut_pex` extended-message frame decoder (`decode_ut_pex_message`), its cohesive `dyn`-compatible exchange-transport abstraction (`IPexExchangeTransport`) and private `tokio::net` implementation (`TokioPexExchangeTransport`), and `#[cfg(any(test, feature = "test-support"))]` deterministic builders and controllable exchange-transport substitute, verified in `#[cfg(test)]` against `discovery-port` producer, consumer, and port-contract runners and `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero production dependency).
//! Keeping all `tokio::net` socket handles, raw `std::io::Error` values, and BEP-11 wire framing strictly private inside this folder preserves zero `adapter-transport-rqbit` dependency, zero shared torrent engine handle, and zero leaked vendor types on the public surface (`SW-02@v3`, `XA-04@v4`).
//! Pairing `retry_backoff_bounds: Option<RetryBackoffBounds>` with least-authority `ClockAuthorityScope::MonotonicReadOnly` on `max_retry_attempts == 0` versus `ClockAuthorityScope::MonotonicReadAndWait` on `max_retry_attempts >= 1` enforces split [`clock_port::call`] direct no-deadline `read_clock` time reads and separate future-returning deadlined `wait_clock_retry` waits (`XA-10@v3`) while reporting secret-free direct `tracing` spans and structured events with zero measured durations (`RO-04`, `RO-05@v2`).
//!
//! Requirements:
//! - `SW-02@v3`
//! - `XA-04@v4`
//! - `XA-10@v3`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Protocol and telemetry constants:
//!   - `PEX_TELEMETRY_TARGET: &str = "adapter_discovery_pex::adapter"` and `PEX_INVOKE_SPAN_NAME: &str = "discovery_pex_invoke"` naming the direct `tracing` span and structured-event target asserted in `#[cfg(test)]` through `telemetry-capture/capture` (`RO-04`, `RO-05@v2`).
//!   - `BEP10_EXTENDED_MESSAGE_ID: u8 = 20_u8`, `BEP10_HANDSHAKE_EXTENSION_ID: u8 = 0_u8`, `BEP10_EXTENSION_HEADER_BYTES: usize = 2`, `COMPACT_IPV4_PEER_BYTES: usize = 6` (`IPV4_OCTET_LENGTH + 2` from [`protocol_products::swarm_locators`]), `COMPACT_IPV6_PEER_BYTES: usize = 18` (`IPV6_OCTET_LENGTH + 2`), and `MAX_BENCODE_NESTING_DEPTH: usize = 16` (bounding untrusted BEP-11 `ut_pex` bencode traversal depth against stack amplification without recursion).
//! - Pure BEP-11 `ut_pex` frame-decoding four-slot signature and types (all omitting production `Default` derives):
//!   - `DecodeUtPexMessageDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless struct (`pub struct DecodeUtPexMessageDeps {}`); pure frame decoding calls zero injected ports.
//!   - `DecodeUtPexMessageParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub max_pex_message_bytes: u16 }` carrying the admitted `max_pex_message_bytes` (`512..=16_384`) ceiling from [`crate::settings`].
//!   - `DecodeUtPexMessagePayload<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub raw_frame: &'a [u8] }` borrowing one untrusted BEP-10/BEP-11 `ut_pex` payload buffer without copying.
//!   - `DecodeUtPexMessageReturn = Result<Vec<CandidatePeerEndpoint>, PexDiscoveryError>` over `CandidatePeerEndpoint` from [`protocol_products::swarm_locators`] and `PexDiscoveryError` from [`crate::error`].
//!   - `DecodeUtPexMessageFn = for<'a> fn(&DecodeUtPexMessageDeps, DecodeUtPexMessageParams, DecodeUtPexMessagePayload<'a>) -> DecodeUtPexMessageReturn`.
//!   - `pub fn decode_ut_pex_message(deps: &DecodeUtPexMessageDeps, params: DecodeUtPexMessageParams, payload: DecodeUtPexMessagePayload<'_>) -> DecodeUtPexMessageReturn`.
//! - Cohesive `dyn`-compatible PEX exchange-transport port and private `tokio::net` implementation (zero `Sized` bound, zero associated items, zero generic methods, zero `async fn`, zero leaked `tokio` or `std::io::Error` types, zero production `Default` derives):
//!   - `PexExchangeRoundParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub max_peer_fan_out: u8, pub max_pex_message_bytes: u16, pub round_index: u8, pub remaining_deadline_millis: u64 }`.
//!   - `PexExchangeRoundPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub btih: [u8; BTIH_V1_BYTE_LENGTH] }` carrying the decoded `20`-byte SHA-1 BitTorrent v1 infohash from [`protocol_products::swarm_locators`] with zero `adapter-transport-rqbit` engine handle.
//!   - `PexExchangeRoundOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub raw_frames: Vec<Vec<u8>>, pub contacted_partner_count: u8 }`, preserving wire-observation order across BEP-11 exchange partners bounded by `max_peer_fan_out`.
//!   - `PexExchangeRoundReturn = Result<PexExchangeRoundOutput, PexDiscoveryError>` and `PexExchangeRoundFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = PexExchangeRoundReturn> + Send + 'a>>`.
//!   - `pub trait IPexExchangeTransport: Send + Sync` declaring `fn exchange_round<'a>(&'a self, params: PexExchangeRoundParams, payload: PexExchangeRoundPayload) -> PexExchangeRoundFuture<'a>;`, uniquely owned through `PexExchangeTransportHandle = Box<dyn IPexExchangeTransport>` (zero `Arc`, zero `Rc`).
//!   - `TokioPexExchangeTransportParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero `Default`): `{ pub seed_peers: Vec<std::net::SocketAddr> }` carrying pure configured PEX partner socket addresses with zero live OS socket handle.
//!   - `TokioPexExchangeTransport` (`Debug`, `Send + Sync + 'static`, `!Clone`, zero `Default`, constructed via `TokioPexExchangeTransport::new(params: TokioPexExchangeTransportParams) -> Self` with zero network side effects at construction): executes bounded, cancel-safe, lock-free-across-`.await` `tokio::net` PEX exchange rounds confining all `std::io::Error` failures behind `PexDiscoveryError::socket_transport` (`PexSocketOperationKind` and `PexSocketFailureClass` from [`crate::error`]).
//! - Primary `IDiscoveryPort` adapter (`PexDiscoveryAdapter`: `Debug`, `Send + Sync + 'static`, `!Clone`, zero `Default`, zero `Arc`, zero `Rc`, zero `unsafe`, zero lock guards or borrowed cells held across `.await`, zero network I/O or clock reads at construction):
//!   - `PexDiscoveryAdapterConstructorParams` (`Debug`, `!Clone`, zero `Default`): `{ pub settings: PexDiscoverySettings, pub clock_identifier: ClockIdentifier, pub clock_deps: CallClockDeps, pub exchange_transport: PexExchangeTransportHandle }` over [`crate::settings`], [`clock_port::declaration`], and [`clock_port::call`].
//!   - `PexDiscoveryAdapterConstructReturn = Result<PexDiscoveryAdapter, PexDiscoveryError>`.
//!   - Holds private admitted `settings: PexDiscoverySettings`, derived static `declaration: DiscoveryDeclaration` (via `build_pex_discovery_declaration` from [`crate::declaration`]), `clock_identifier: ClockIdentifier`, uniquely owned `clock_deps: CallClockDeps`, `retry_backoff_bounds: Option<RetryBackoffBounds>` (`None` when `settings.max_retry_attempts() == 0`; `Some(bounds)` when `settings.max_retry_attempts() >= 1`), `required_clock_scope: ClockAuthorityScope` (`ClockAuthorityScope::MonotonicReadOnly` when `retry_backoff_bounds` is `None`; `ClockAuthorityScope::MonotonicReadAndWait` when `retry_backoff_bounds` is `Some(_)`), and uniquely owned `exchange_transport: PexExchangeTransportHandle`.
//!   - Constructors and read-only accessors: `PexDiscoveryAdapter::try_new(params: PexDiscoveryAdapterConstructorParams) -> PexDiscoveryAdapterConstructReturn`, `const fn settings(&self) -> PexDiscoverySettings`, `const fn declaration(&self) -> &DiscoveryDeclaration`, `const fn retry_backoff_bounds(&self) -> Option<RetryBackoffBounds>`, and `const fn required_clock_scope(&self) -> ClockAuthorityScope`.
//!   - Implements `IDiscoveryPort::invoke<'a>(&'a self, params: DiscoveryPortParams, payload: DiscoveryInvocationPayload) -> DiscoveryPortCallFuture<'a>` from [`discovery_port::port`] over [`discovery_port::acceptance`], [`discovery_port::declaration`], [`discovery_port::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and split [`clock_port::call`] (`read_clock` for direct no-deadline monotonic deadline checks and `wait_clock_retry` for separate deadlined `XA-10@v3` retry-backoff waits).
//!   - Direct `tracing` span and outcome events (`RO-04`, `RO-05@v2`): enters `PEX_INVOKE_SPAN_NAME` (`"discovery_pex_invoke"`) synchronously via `tracing::Span::in_scope` (never holding a span enter guard across `.await`) carrying secret-free `run_key` (hex of `idempotency_key.correlation_id()`), `stage_id` (hex of `idempotency_key.stage_identity_digest()`), `idempotency_scope`, and `member_id = "pex"`, and emits a structured outcome event (`outcome = "ok"` with `candidate_count` and `rounds_completed`, or `outcome = "error"` with `disposition`, `cause_kind`, and closed `refusal_detail` / `error_kind` / `recovery_action` spellings).
//!   - Setting-named operational events and zero measured durations (`RO-04`, `RO-05@v2`): emits structured events naming the governing `PexDiscoverySettingField::name` from [`crate::settings`] (`call_deadline_millis`, `retry_backoff_ceiling_millis`, `max_candidates_per_query`, `max_observation_rounds`, `max_peer_fan_out`, `max_pex_message_bytes`) on every elapsed deadline, retry wait, and reached bound, and records zero measured durations (`Instant::now()`, `.elapsed()`, `duration_*`, or telemetry-only `MonotonicSample` are forbidden).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `DecodeUtPexMessageDeps`, `DecodeUtPexMessageParams`, `PexExchangeRoundParams`, `PexExchangeRoundPayload`, `PexExchangeRoundOutput`, `TokioPexExchangeTransportParams`, `PexDiscoveryAdapterConstructorParams` (taking handed `clock_deps: CallClockDeps` and `exchange_transport: PexExchangeTransportHandle` ahead of `overrides`), and `PexDiscoveryAdapter` (taking handed `clock_deps: CallClockDeps` and `exchange_transport: PexExchangeTransportHandle` ahead of `overrides`), plus production-signature `mock_decode_ut_pex_message` (`DecodeUtPexMessageFn`), controllable in-memory `IPexExchangeTransport` substitute (`StubPexExchangeTransport`), and `IDiscoveryContractFixture` implementation (`PexDiscoveryContractFixture`) for deterministic unit, retry, deadline, telemetry, and contract tests.
//! - Behind `#[cfg(test)]`:
//!   - Unit tests covering every branch of `decode_ut_pex_message`, `PexDiscoveryAdapter::try_new`, `PexDiscoveryAdapter` accessors and `Debug`, `TokioPexExchangeTransport`, and `IDiscoveryPort::invoke` (including `0`-retry `ClockAuthorityScope::MonotonicReadOnly` and multi-retry `ClockAuthorityScope::MonotonicReadAndWait` with `clock_port::port_substitute`, cancel safety on dropped future, and zero lock guards across `.await`).
//!   - Full producer-contract, consumer-contract, and port-contract verification via `run_discovery_producer_contract` and `run_discovery_consumer_contract` from [`discovery_port::call`] and `run_discovery_port_contract` from `discovery_port::port_substitute` alongside `admit_peers` from [`discovery_port::admit_peers`] and `telemetry_capture::capture` assertions proving secret-free spans, outcome events, setting-named deadline/retry/bound events, and zero measured durations (`RO-04`, `RO-05@v2`).
//!
//! Branches (`decode_ut_pex_message`):
//! - `BRANCH-PEX-FRAME-EXCEEDS-MAX-BYTES`: Condition: `payload.raw_frame.len() > usize::from(params.max_pex_message_bytes)`.
//!   Decision: pre-parse byte-length guard refuses oversized BEP-11 `ut_pex` frames ahead of header or bencode inspection.
//!   Dependency: `PexDiscoveryError::protocol_framing` from [`crate::error`].
//!   Outcome: returns `Err(PexDiscoveryError)` with `kind() == PexDiscoveryErrorKind::ProtocolFraming`, `protocol_refusal_reason() == Some(PexProtocolRefusalReason::FrameExceedsMaxByteLength)`, and `observed_byte_length() == Some(payload.raw_frame.len())`.
//! - `BRANCH-PEX-FRAME-INVALID-EXTENSION-HEADER`: Condition: `payload.raw_frame.len() <= usize::from(params.max_pex_message_bytes)` and (`payload.raw_frame.len() < BEP10_EXTENSION_HEADER_BYTES` (`2`), `payload.raw_frame[0] != BEP10_EXTENDED_MESSAGE_ID` (`20_u8`), or `payload.raw_frame[1] == BEP10_HANDSHAKE_EXTENSION_ID` (`0_u8`)).
//!   Decision: validates the `2`-byte BEP-10 extension message header ahead of bencode parsing.
//!   Dependency: `PexDiscoveryError::protocol_framing` from [`crate::error`].
//!   Outcome: returns `Err(PexDiscoveryError)` with `kind() == PexDiscoveryErrorKind::ProtocolFraming`, `protocol_refusal_reason() == Some(PexProtocolRefusalReason::InvalidExtensionHeader)`, and `observed_byte_length() == Some(payload.raw_frame.len())`.
//! - `BRANCH-PEX-FRAME-MALFORMED-BENCODE`: Condition: `payload.raw_frame` passes length and extension-header checks, and `&payload.raw_frame[BEP10_EXTENSION_HEADER_BYTES..]` is not a well-formed bencoded dictionary within `MAX_BENCODE_NESTING_DEPTH`, carries non-byte-string `"added"` or `"added6"` values, or carries trailing bytes after the root dictionary terminator `b'e'`.
//!   Decision: iterative bounded-depth bencode parser fails closed on syntax corruption, nesting overflow, or trailing garbage.
//!   Dependency: `PexDiscoveryError::protocol_framing` from [`crate::error`].
//!   Outcome: returns `Err(PexDiscoveryError)` with `kind() == PexDiscoveryErrorKind::ProtocolFraming`, `protocol_refusal_reason() == Some(PexProtocolRefusalReason::MalformedBencode)`, and `observed_byte_length() == Some(payload.raw_frame.len())`.
//! - `BRANCH-PEX-FRAME-MALFORMED-COMPACT-PEER-LIST`: Condition: bencoded dictionary parses cleanly, and `"added"` byte length is not a multiple of `COMPACT_IPV4_PEER_BYTES` (`6`) or `"added6"` byte length is not a multiple of `COMPACT_IPV6_PEER_BYTES` (`18`).
//!   Decision: checked modulo guard refuses truncated or unaligned compact IPv4/IPv6 peer-address lists.
//!   Dependency: `PexDiscoveryError::protocol_framing` from [`crate::error`].
//!   Outcome: returns `Err(PexDiscoveryError)` with `kind() == PexDiscoveryErrorKind::ProtocolFraming`, `protocol_refusal_reason() == Some(PexProtocolRefusalReason::MalformedCompactPeerList)`, and `observed_byte_length() == Some(offending_list.len())`.
//! - `BRANCH-PEX-FRAME-DECODED`: Condition: `payload.raw_frame` passes byte-length, extension-header, bencode-dictionary, and compact-peer-list alignment checks (including empty `"added"`/`"added6"` or dictionaries omitting both keys).
//!   Decision: decodes each `6`-byte `"added"` entry into `CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint { octets, port })` and each `18`-byte `"added6"` entry into `CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint { octets, port })` using big-endian `u16::from_be_bytes` in wire observation order.
//!   Dependency: `CandidatePeerEndpoint`, `Ipv4PeerEndpoint`, and `Ipv6PeerEndpoint` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Ok(Vec<CandidatePeerEndpoint>)`.
//!
//! Branches (`PexDiscoveryAdapter::try_new`):
//! - `BRANCH-PEX-ADAPTER-NEW-UNSELECTED-CLOCK`: Condition: `params.clock_deps.members.get(&params.clock_identifier)` returns `None`.
//!   Decision: fails closed before construction when the requested `ClockIdentifier` is absent from `params.clock_deps.members`, performing zero network I/O and zero clock reads.
//!   Dependency: `ClockError::new` from [`clock_port::error`], `PexDiscoveryError::inner_clock` from [`crate::error`].
//!   Outcome: returns `Err(PexDiscoveryError)` with `kind() == PexDiscoveryErrorKind::InnerClock`, `inner_clock_operation() == Some(ClockOperationKind::MonotonicSample)`, and preserved inner `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::UnselectedIdentifier`).
//! - `BRANCH-PEX-ADAPTER-NEW-CLOCK-ACCEPTANCE-REFUSED`: Condition: `params.clock_deps.members.get(&params.clock_identifier)` returns `Some(wired_member)`, and `accept_clock_forms` from [`clock_port::acceptance`] rejects `ClockRequestForm::MonotonicSample` under `required_clock_scope` (`MonotonicReadOnly` when `max_retry_attempts == 0`, `MonotonicReadAndWait` when `max_retry_attempts >= 1`) or rejects `ClockRequestForm::RetryBackoffWait(bounds)` under `ClockAuthorityScope::MonotonicReadAndWait` when `max_retry_attempts >= 1`.
//!   Decision: verifies clock handle least-authority and form compatibility via `accept_clock_forms` at construction so an under-authorized clock handle fails closed ahead of any discovery call.
//!   Dependency: `RetryBackoffBounds::try_new` from [`clock_port::declaration`], `accept_clock_forms` from [`clock_port::acceptance`], `ClockError::new` from [`clock_port::error`], `PexDiscoveryError::inner_clock` from [`crate::error`].
//!   Outcome: returns `Err(PexDiscoveryError)` with `kind() == PexDiscoveryErrorKind::InnerClock` carrying `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`).
//! - `BRANCH-PEX-ADAPTER-NEW-ZERO-RETRY-MONOTONIC-READ-ONLY`: Condition: `params.settings.max_retry_attempts() == 0`, `params.clock_identifier` is wired in `params.clock_deps.members`, and `accept_clock_forms` admits `ClockRequestForm::MonotonicSample` under `ClockAuthorityScope::MonotonicReadOnly`.
//!   Decision: sets `retry_backoff_bounds = None` and `required_clock_scope = ClockAuthorityScope::MonotonicReadOnly`, derives static `DiscoveryDeclaration` via `build_pex_discovery_declaration`, and constructs `PexDiscoveryAdapter` with zero network I/O and zero clock reads (`XA-10@v3`).
//!   Dependency: `accept_clock_forms` from [`clock_port::acceptance`], `build_pex_discovery_declaration` from [`crate::declaration`].
//!   Outcome: returns `Ok(PexDiscoveryAdapter)` with `retry_backoff_bounds() == None` and `required_clock_scope() == ClockAuthorityScope::MonotonicReadOnly`.
//! - `BRANCH-PEX-ADAPTER-NEW-RETRY-ENABLED-MONOTONIC-READ-AND-WAIT`: Condition: `params.settings.max_retry_attempts() >= 1`, `params.clock_identifier` is wired in `params.clock_deps.members`, `RetryBackoffBounds::try_new` admits `(retry_initial_backoff_millis, retry_backoff_ceiling_millis, u32::from(max_retry_attempts))`, and `accept_clock_forms` admits both `ClockRequestForm::MonotonicSample` and `ClockRequestForm::RetryBackoffWait(bounds)` under `ClockAuthorityScope::MonotonicReadAndWait`.
//!   Decision: stores `retry_backoff_bounds = Some(bounds)` and `required_clock_scope = ClockAuthorityScope::MonotonicReadAndWait`, derives static `DiscoveryDeclaration` via `build_pex_discovery_declaration`, and constructs `PexDiscoveryAdapter` with zero network I/O and zero clock reads (`XA-10@v3`).
//!   Dependency: `RetryBackoffBounds::try_new` from [`clock_port::declaration`], `accept_clock_forms` from [`clock_port::acceptance`], `build_pex_discovery_declaration` from [`crate::declaration`].
//!   Outcome: returns `Ok(PexDiscoveryAdapter)` with `retry_backoff_bounds() == Some(bounds)` and `required_clock_scope() == ClockAuthorityScope::MonotonicReadAndWait`.
//!
//! Branches (`PexDiscoveryAdapter::settings`, `PexDiscoveryAdapter::declaration`, `PexDiscoveryAdapter::retry_backoff_bounds`, `PexDiscoveryAdapter::required_clock_scope`, and `std::fmt::Debug::fmt` on `PexDiscoveryAdapter`):
//! - `BRANCH-PEX-ADAPTER-INSPECT-AND-DEBUG`: Condition: a constructed `PexDiscoveryAdapter` is inspected via its read-only accessors or formatted via `std::fmt::Debug::fmt`.
//!   Decision: returns private `settings`, `&declaration`, `retry_backoff_bounds`, and `required_clock_scope` verbatim, and formats secret-free struct metadata via `DebugStruct::finish_non_exhaustive` without inspecting opaque clock or socket handles.
//!   Dependency: `std::fmt::Formatter::debug_struct`, `std::fmt::DebugStruct::field`, and `std::fmt::DebugStruct::finish_non_exhaustive`.
//!   Outcome: returns exact stored metadata and writes secret-free diagnostic representation.
//!
//! Branches (`TokioPexExchangeTransport::new` and `IPexExchangeTransport::exchange_round` on `TokioPexExchangeTransport`):
//! - `BRANCH-PEX-TOKIO-TRANSPORT-NO-SEED-PEERS`: Condition: `TokioPexExchangeTransport` is constructed with zero configured PEX seed-peer socket endpoints and `exchange_round` is polled.
//!   Decision: completes cleanly with zero socket binds and zero network I/O, returning an empty raw-frame list so offline and contract runs without configured WAN peers remain non-blocking and deterministic.
//!   Dependency: none.
//!   Outcome: resolves to `Ok(PexExchangeRoundOutput { raw_frames: Vec::new(), contacted_partner_count: 0 })`.
//! - `BRANCH-PEX-TOKIO-TRANSPORT-SOCKET-IO-ERROR`: Condition: `TokioPexExchangeTransport` attempts a bounded `tokio::net` bind, connect, send, receive, or socket-option operation and the OS or async runtime returns `std::io::Error` or unavailable runtime.
//!   Decision: maps `std::io::ErrorKind` exhaustively onto `PexSocketFailureClass` (`PermissionDenied`, `AddressInUse`, `AddressUnavailable`, `NetworkUnreachable`, `ConnectionRefusedOrReset`, `TimedOut`, `RuntimeUnavailable`, `OtherIo`) and confines the error behind `PexDiscoveryError::socket_transport` without leaking `std::io::Error` or socket addresses (`XA-04@v4`).
//!   Dependency: `tokio::net`, `PexDiscoveryError::socket_transport` from [`crate::error`].
//!   Outcome: resolves to `Err(PexDiscoveryError)` with `kind() == PexDiscoveryErrorKind::SocketTransport` and exact `(operation, failure_class)`.
//! - `BRANCH-PEX-TOKIO-TRANSPORT-OBSERVED-FRAMES`: Condition: `TokioPexExchangeTransport` exchanges bounded BEP-11 `ut_pex` frames with up to `params.max_peer_fan_out` partner sockets without holding any lock guard across `.await`.
//!   Decision: collects raw wire payloads capped by `params.max_peer_fan_out` and `params.max_pex_message_bytes` and reports the contacted partner count.
//!   Dependency: `tokio::net`.
//!   Outcome: resolves to `Ok(PexExchangeRoundOutput { raw_frames, contacted_partner_count })`.
//!
//! Branches (`IDiscoveryPort::invoke` on `PexDiscoveryAdapter`):
//! - `BRANCH-PEX-INVOKE-UNSUPPORTED-RESUME`: Condition: `payload.envelope` is `DiscoveryInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption ahead of selection, acceptance, decode, clock reads, or network I/O because `PEX_EFFECT_POSTURE` is `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero durable single-use custody, emitting the structured error outcome event inside `PEX_INVOKE_SPAN_NAME` (`RO-04`, `RO-05@v2`).
//!   Dependency: `DiscoveryError::from_refusal_detail` from [`discovery_port::error`], `tracing`.
//!   Outcome: resolves to `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Pex)`, and `DiscoveryRefusalDetail::UnsupportedResumeEnvelope { idempotency_key: payload.idempotency_key, effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible }`.
//! - `BRANCH-PEX-INVOKE-UNSELECTED-MEMBER`: Condition: `payload.envelope` is `DiscoveryInvocationEnvelope::Fresh(_)` and `!params.plan_params.includes_source(PEX_DISCOVERY_IDENTIFIER)`.
//!   Decision: membership check against `params.plan_params.configured_sources()` refuses invoking `Pex` outside the admitted stage plan ahead of acceptance, decode, or I/O, emitting the structured error outcome event inside `PEX_INVOKE_SPAN_NAME`.
//!   Dependency: `DiscoveryStagePlanParams::includes_source` from [`discovery_port::declaration`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`], `tracing`.
//!   Outcome: resolves to `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Pex)`, and `DiscoveryRefusalDetail::UnselectedIdentifier { identifier: DiscoveryIdentifier::Pex }`.
//! - `BRANCH-PEX-INVOKE-RECEIPT-ACCEPTANCE-REFUSED`: Condition: `payload.envelope` is `Fresh(query)` with `Pex` selected in `params.plan_params`, and pre-decode `accept_discovery` over `DiscoveryAcceptanceDeclarations::SingleMember(self.declaration.clone())` and `DiscoveryAcceptanceMode::QueryReceipt(...)` returns `Err(composition_refusal)` (covering unaccepted `MerkleStreamNative` query forms, unsupported codecs, disallowed `IdempotencyScopeKind`, out-of-bounds locator counts, or primary/secondary locator form mismatches).
//!   Decision: maps `DiscoveryCompositionRefusal` exhaustively into a `DiscoveryDisposition::ValueRefusal` `DiscoveryError` attributed to `Some(DiscoveryIdentifier::Pex)` ahead of `SwarmLocatorProduct::decode_receipt` or I/O, emitting the structured error outcome event inside `PEX_INVOKE_SPAN_NAME`.
//!   Dependency: `accept_discovery` from [`discovery_port::acceptance`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`], `tracing`.
//!   Outcome: resolves to `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Pex)`, and mapped `DiscoveryRefusalDetail` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `UnsupportedResumeEnvelope`, or `Declaration`).
//! - `BRANCH-PEX-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH`: Condition: pre-decode `accept_discovery` succeeds, and either any `SwarmLocatorProduct` in `query.locators()` fails `SwarmLocatorProduct::decode_receipt`, a multi-homed secondary locator decodes to `actual_root != expected_root`, or decoded locators yield no `SwarmLocatorPayloadView::BitTorrentV1` `20`-byte `btih`.
//!   Decision: decodes all locators in `query.locators()`, verifies identical `64`-byte `MerkleRoot` across multi-homed locators, and extracts the primary `BitTorrentV1` `btih` ahead of clock or network calls, emitting the structured error outcome event inside `PEX_INVOKE_SPAN_NAME`.
//!   Dependency: `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `PartialEq::eq` on `MerkleRoot` from [`protocol_products::merkle_commitment`], `PexDiscoveryError::unsupported_target` from [`crate::error`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`], `tracing`.
//!   Outcome: resolves to `Err(DiscoveryError)` (`ValueRefusal`, `member: Some(DiscoveryIdentifier::Pex)`) carrying `DiscoveryRefusalDetail::SwarmLocators(err)`, `DiscoveryRefusalDetail::QueryObjectRootMismatch { expected_root, actual_root }`, or opaque `PexDiscoveryError` (`UnsupportedTarget`).
//! - `BRANCH-PEX-INVOKE-CLOCK-READ-ERROR`: Condition: locator decoding succeeds, and direct synchronous no-deadline `read_clock` (`ClockRequestForm::MonotonicSample` under `self.required_clock_scope`) returns `Err(clock_error)` (at deadline anchor or round/retry boundary) or emitted `ClockTimestampProduct::decode_receipt` fails.
//!   Decision: preserves `clock_error` unchanged inside `PexDiscoveryError::inner_clock` (`ClockOperationKind::MonotonicSample`), emits the structured error outcome event inside `PEX_INVOKE_SPAN_NAME`, and halts fail-closed (`XA-04@v4`, `XA-10@v3`).
//!   Dependency: `read_clock` from [`clock_port::call`], `ClockRequestProduct::encode` and `ClockTimestampProduct::decode_receipt` from [`clock_port::declaration`], `PexDiscoveryError::inner_clock` and `PexDiscoveryError::into_discovery_error` from [`crate::error`], `tracing`.
//!   Outcome: resolves to `Err(DiscoveryError)` carrying opaque `PexDiscoveryError` (`InnerClock`) whose `Error::source()` recovers `&ClockError`.
//! - `BRANCH-PEX-INVOKE-CALL-DEADLINE-EXCEEDED`: Condition: monotonic deadline check shows `now_monotonic_millis >= deadline_monotonic_millis` (computed via checked addition `start_monotonic_millis.checked_add(self.settings.call_deadline_millis())` bounded by `MAX_REPRESENTABLE_CLOCK_MILLIS`) or a scheduled retry backoff wait would exceed `deadline_monotonic_millis`.
//!   Decision: emits the setting-named deadline structured event (`setting = PexDiscoverySettingField::CallDeadlineMillis.name()`, `deadline_millis`) and structured error outcome event inside `PEX_INVOKE_SPAN_NAME` with zero measured duration and halts fail-closed (`RO-04`, `RO-05@v2`, `XA-10@v3`).
//!   Dependency: `read_clock` from [`clock_port::call`], `PexDiscoveryError::call_deadline_exceeded` and `PexDiscoveryError::into_discovery_error` from [`crate::error`], `PexDiscoverySettingField::name` from [`crate::settings`], `tracing`.
//!   Outcome: resolves to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `member: Some(DiscoveryIdentifier::Pex)`) carrying opaque `PexDiscoveryError` (`CallDeadlineExceeded { deadline_millis }`).
//! - `BRANCH-PEX-INVOKE-RETRY-BACKOFF-WAIT-AND-ERROR`: Condition: an exchange round fails with retryable `PexDiscoveryError` (`SocketTransport` with `PexRecoveryAction::RetryWithinBackoffCeiling`), `self.retry_backoff_bounds` is `Some(bounds)` (`settings.max_retry_attempts() >= 1`), `attempt_index < u32::from(self.settings.max_retry_attempts())`, and remaining deadline budget admits `computed_wait_millis` (from `bounds.compute_backoff_delay` using deterministic jitter derived from `idempotency_key.correlation_id()` and `attempt_index`).
//!   Decision: emits the setting-named retry structured event (`setting = PexDiscoverySettingField::RetryBackoffCeilingMillis.name()`, `attempt_index`, `max_retry_attempts`, `backoff_ceiling_millis`) inside `PEX_INVOKE_SPAN_NAME`, awaits `wait_clock_retry` (`ClockRequestForm::RetryBackoffWait(bounds)` under `ClockAuthorityScope::MonotonicReadAndWait`) lock-free across `.await`, and retries the exchange round; if `wait_clock_retry` returns `Err(clock_error)` or timestamp decode fails, emits the structured error outcome event and wraps `clock_error` unchanged via `PexDiscoveryError::inner_clock` (`ClockOperationKind::RetryBackoffWait`) (`XA-04@v4`, `XA-10@v3`).
//!   Dependency: `RetryBackoffBounds::compute_backoff_delay`, `ClockRequestProduct::encode`, `ClockTimestampProduct::decode_receipt` from [`clock_port::declaration`], `wait_clock_retry` from [`clock_port::call`], `PexDiscoveryError::inner_clock` and `PexDiscoveryError::into_discovery_error` from [`crate::error`], `PexDiscoverySettingField::name` from [`crate::settings`], `tracing`.
//!   Outcome: retries the exchange round after the bounded wait completes, or resolves to `Err(DiscoveryError)` carrying opaque `PexDiscoveryError` (`InnerClock`) whose `Error::source()` recovers `&ClockError`.
//! - `BRANCH-PEX-INVOKE-TRANSPORT-OR-FRAMING-FAILURE`: Condition: `IPexExchangeTransport::exchange_round` returns a non-retryable `PexDiscoveryError` (`ProtocolFraming`, `UnsupportedTarget`, `CallDeadlineExceeded`, `InnerClock`), exhausts retry attempts (`retry_backoff_bounds` is `None` under `MonotonicReadOnly`, or `attempt_index >= u32::from(self.settings.max_retry_attempts())`), or `decode_ut_pex_message` returns `Err(framing_err)` on an observed frame (emitting the setting-named bound event `setting = PexDiscoverySettingField::MaxPexMessageBytes.name()` when `framing_err.protocol_refusal_reason() == Some(PexProtocolRefusalReason::FrameExceedsMaxByteLength)`).
//!   Decision: emits the structured error outcome event inside `PEX_INVOKE_SPAN_NAME` and converts the `PexDiscoveryError` unchanged into `DiscoveryError` via `into_discovery_error` (`SW-02@v3`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `IPexExchangeTransport::exchange_round`, `decode_ut_pex_message`, `PexDiscoveryError::into_discovery_error` from [`crate::error`], `PexDiscoverySettingField::name` from [`crate::settings`], `tracing`.
//!   Outcome: resolves to `Err(DiscoveryError)` attributed to `Some(DiscoveryIdentifier::Pex)` preserving opaque `PexDiscoveryError` (and any inner `ClockError`) intact.
//! - `BRANCH-PEX-INVOKE-CANDIDATE-ENCODE-FAILURE`: Condition: encoding a decoded `CandidatePeerEndpoint` into `CandidatePeerProduct` via `CandidatePeerProduct::try_new` under `expected_member_output_form.candidate_peer_form()` or constructing `DiscoveryMemberCandidateBatch::try_new` returns an error.
//!   Decision: emits the structured error outcome event inside `PEX_INVOKE_SPAN_NAME` and surfaces the typed product or declaration refusal fail-closed.
//!   Dependency: `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `DiscoveryMemberCandidateBatch::try_new` from [`discovery_port::declaration`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`], `tracing`.
//!   Outcome: resolves to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Pex)`) carrying `DiscoveryRefusalDetail::SwarmLocators(err)` or `DiscoveryRefusalDetail::Declaration(err)`.
//! - `BRANCH-PEX-INVOKE-SUCCESS`: Condition: `1..=self.settings.max_observation_rounds()` bounded exchange rounds complete within `self.settings.call_deadline_millis()` (stopping early when `candidates.len() == effective_limit` where `effective_limit = self.declaration.max_candidates_per_query().min(params.plan_params.max_candidates_per_source())` or when an observation round returns zero new frames) and all observed BEP-11 `ut_pex` frames decode and encode cleanly into `CandidatePeerProduct`s tagged with `DiscoverySourceId::Pex` and `expected_root` under `DiscoveryMemberOutputForm::ObservedUnfiltered { source: DiscoveryIdentifier::Pex, scheme_id, codec_kind }`.
//!   Decision: emits setting-named reached-bound structured events whenever `contacted_partner_count >= self.settings.max_peer_fan_out()` (`setting = "max_peer_fan_out"`), `rounds_completed == self.settings.max_observation_rounds()` (`setting = "max_observation_rounds"`), or `candidates.len() == effective_limit` (`setting = "max_candidates_per_query"`), constructs `DiscoveryMemberCandidateBatch` via `DiscoveryMemberCandidateBatch::try_new`, and emits the structured success outcome event (`outcome = "ok"`, `candidate_count`, `rounds_completed`) inside `PEX_INVOKE_SPAN_NAME` with zero measured durations (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `IPexExchangeTransport::exchange_round`, `decode_ut_pex_message`, `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `DiscoveryMemberCandidateBatch::try_new` from [`discovery_port::declaration`], `PexDiscoverySettingField::name` from [`crate::settings`], `tracing`.
//!   Outcome: resolves to `Ok(DiscoveryMemberCandidateBatch)` with `output_form() == expected_member_output_form`, `source() == DiscoveryIdentifier::Pex`, and `candidates().len() <= effective_limit`.
#![cfg_attr(
    test,
    doc = "",
    doc = "Also cross-references [`telemetry_capture::capture`], [`clock_port::port_substitute`], and [`discovery_port::port_substitute`] for `#[cfg(test)]` telemetry and port-contract verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod bencode;
mod interface;
mod invoke;
mod invoke_support;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_invoke_retry;
#[cfg(test)]
mod test_transport;
mod transport;

use std::fmt::{Debug, Formatter};

use clock_port::declaration::{ClockAuthorityScope, RetryBackoffBounds};
use discovery_port::declaration::DiscoveryDeclaration;

use crate::settings::PexDiscoverySettings;

pub use self::interface::{
    BEP10_EXTENDED_MESSAGE_ID, BEP10_EXTENSION_HEADER_BYTES, BEP10_HANDSHAKE_EXTENSION_ID,
    COMPACT_IPV4_PEER_BYTES, COMPACT_IPV6_PEER_BYTES, DecodeUtPexMessageDeps, DecodeUtPexMessageFn,
    DecodeUtPexMessageParams, DecodeUtPexMessagePayload, DecodeUtPexMessageReturn,
    IPexExchangeTransport, MAX_BENCODE_NESTING_DEPTH, PEX_INVOKE_SPAN_NAME, PEX_TELEMETRY_TARGET,
    PexDiscoveryAdapter, PexDiscoveryAdapterConstructReturn, PexDiscoveryAdapterConstructorParams,
    PexExchangeRoundFuture, PexExchangeRoundOutput, PexExchangeRoundParams,
    PexExchangeRoundPayload, PexExchangeRoundReturn, PexExchangeTransportHandle,
    TokioPexExchangeTransport, TokioPexExchangeTransportParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DecodeUtPexMessageDepsOverrides, DecodeUtPexMessageParamsOverrides,
    PexDiscoveryAdapterConstructorParamsOverrides, PexDiscoveryAdapterOverrides,
    PexDiscoveryContractFixture, PexExchangeRoundOutputOverrides, PexExchangeRoundParamsOverrides,
    PexExchangeRoundPayloadOverrides, StubPexExchangeCallRecord, StubPexExchangeController,
    StubPexExchangeTransport, TokioPexExchangeTransportParamsOverrides,
    build_decode_ut_pex_message_deps, build_decode_ut_pex_message_params,
    build_pex_discovery_adapter, build_pex_discovery_adapter_constructor_params,
    build_pex_exchange_round_output, build_pex_exchange_round_params,
    build_pex_exchange_round_payload, build_tokio_pex_exchange_transport_params,
    encode_ut_pex_frame, mock_decode_ut_pex_message,
};

/// Decodes one untrusted BEP-10/BEP-11 `ut_pex` extended-message frame into wire-ordered
/// [`protocol_products::swarm_locators::CandidatePeerEndpoint`] observations under
/// `params.max_pex_message_bytes` and [`MAX_BENCODE_NESTING_DEPTH`] (`SW-02@v3`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, XA-04@v4, BRANCH-PEX-FRAME-DECODED, BRANCH-PEX-FRAME-EXCEEDS-MAX-BYTES
/// // Contract: decode_ut_pex_message decodes valid compact IPv4/IPv6 peer entries in wire order and refuses oversized frames ahead of parsing.
/// // Arrange: one valid 6-byte compact IPv4 ut_pex frame and one 513-byte oversized buffer under a 512-byte ceiling.
/// // Act: call decode_ut_pex_message on both buffers.
/// // Assert: valid frame decodes to 198.51.100.7:6881 and oversized buffer returns FrameExceedsMaxByteLength.
/// use adapter_discovery_pex::adapter::{
///     BEP10_EXTENDED_MESSAGE_ID, DecodeUtPexMessageDeps, DecodeUtPexMessageParams,
///     DecodeUtPexMessagePayload, decode_ut_pex_message,
/// };
/// use adapter_discovery_pex::error::{
///     PexDiscoveryError, PexProtocolFramingErrorParams, PexProtocolRefusalReason,
/// };
/// use protocol_products::swarm_locators::{CandidatePeerEndpoint, Ipv4PeerEndpoint};
///
/// // Arrange
/// let deps = DecodeUtPexMessageDeps {};
/// let params = DecodeUtPexMessageParams {
///     max_pex_message_bytes: 512,
/// };
/// let valid_frame: [u8; 19] = [
///     BEP10_EXTENDED_MESSAGE_ID,
///     1,
///     b'd',
///     b'5', b':', b'a', b'd', b'd', b'e', b'd',
///     b'6', b':',
///     198, 51, 100, 7, 0x1A, 0xE1,
///     b'e',
/// ];
/// let oversized = vec![BEP10_EXTENDED_MESSAGE_ID; 513];
///
/// // Act
/// let decoded = decode_ut_pex_message(
///     &deps,
///     params,
///     DecodeUtPexMessagePayload { raw_frame: &valid_frame },
/// );
/// let refused = decode_ut_pex_message(
///     &deps,
///     params,
///     DecodeUtPexMessagePayload { raw_frame: &oversized },
/// );
///
/// // Assert
/// assert_eq!(
///     decoded,
///     Ok(vec![CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///         octets: [198, 51, 100, 7],
///         port: 6_881,
///     })])
/// );
/// assert_eq!(
///     refused,
///     Err(PexDiscoveryError::protocol_framing(
///         PexProtocolFramingErrorParams {
///             reason: PexProtocolRefusalReason::FrameExceedsMaxByteLength,
///             observed_byte_length: Some(513),
///         }
///     ))
/// );
/// ```
pub fn decode_ut_pex_message(
    _deps: &DecodeUtPexMessageDeps,
    params: DecodeUtPexMessageParams,
    payload: DecodeUtPexMessagePayload<'_>,
) -> DecodeUtPexMessageReturn {
    bencode::decode_ut_pex_message_impl(params, payload)
}

impl PexDiscoveryAdapter {
    /// Constructs a validated [`PexDiscoveryAdapter`] after verifying least-authority `clock-port`
    /// wiring (`MonotonicReadOnly` for `0` retries; `MonotonicReadAndWait` for `>= 1` retries)
    /// with zero network I/O and zero clock reads at construction (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-PEX-ADAPTER-NEW-UNSELECTED-CLOCK
    /// // Contract: PexDiscoveryAdapter::try_new fails closed with InnerClock(UnselectedIdentifier) when clock_identifier is absent from clock_deps.members.
    /// // Arrange: empty CallClockDeps, default PexDiscoverySettings, and a zero-seed TokioPexExchangeTransport.
    /// // Act: invoke PexDiscoveryAdapter::try_new.
    /// // Assert: returns Err(PexDiscoveryError) with kind InnerClock and MonotonicSample operation.
    /// use std::collections::BTreeMap;
    /// use adapter_discovery_pex::adapter::{
    ///     PexDiscoveryAdapter, PexDiscoveryAdapterConstructorParams, TokioPexExchangeTransport,
    ///     TokioPexExchangeTransportParams,
    /// };
    /// use adapter_discovery_pex::error::PexDiscoveryErrorKind;
    /// use adapter_discovery_pex::settings::PexDiscoverySettings;
    /// use clock_port::call::CallClockDeps;
    /// use clock_port::declaration::{ClockIdentifier, ClockOperationKind};
    ///
    /// // Arrange
    /// let transport = TokioPexExchangeTransport::new(TokioPexExchangeTransportParams {
    ///     seed_peers: Vec::new(),
    /// });
    ///
    /// // Act
    /// let err = PexDiscoveryAdapter::try_new(PexDiscoveryAdapterConstructorParams {
    ///     settings: PexDiscoverySettings::defaults(),
    ///     clock_identifier: ClockIdentifier::OsClock,
    ///     clock_deps: CallClockDeps {
    ///         members: BTreeMap::new(),
    ///     },
    ///     exchange_transport: Box::new(transport),
    /// })
    /// .unwrap_err();
    ///
    /// // Assert
    /// assert_eq!(err.kind(), PexDiscoveryErrorKind::InnerClock);
    /// assert_eq!(err.inner_clock_operation(), Some(ClockOperationKind::MonotonicSample));
    /// ```
    pub fn try_new(
        params: PexDiscoveryAdapterConstructorParams,
    ) -> PexDiscoveryAdapterConstructReturn {
        invoke_support::try_new_adapter(params)
    }

    /// Returns the admitted [`PexDiscoverySettings`] held by this adapter.
    #[must_use]
    pub const fn settings(&self) -> PexDiscoverySettings {
        self.settings
    }

    /// Returns the derived static [`DiscoveryDeclaration`] for `DiscoveryIdentifier::Pex`.
    #[must_use]
    pub const fn declaration(&self) -> &DiscoveryDeclaration {
        &self.declaration
    }

    /// Returns `Some(RetryBackoffBounds)` when `max_retry_attempts >= 1`, or `None` for `0` retries.
    #[must_use]
    pub const fn retry_backoff_bounds(&self) -> Option<RetryBackoffBounds> {
        self.retry_backoff_bounds
    }

    /// Returns the least-authority [`ClockAuthorityScope`] required by this adapter
    /// (`MonotonicReadOnly` on `0` retries; `MonotonicReadAndWait` on `>= 1` retries).
    #[must_use]
    pub const fn required_clock_scope(&self) -> ClockAuthorityScope {
        self.required_clock_scope
    }
}

impl Debug for PexDiscoveryAdapter {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PexDiscoveryAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("clock_identifier", &self.clock_identifier)
            .field("retry_backoff_bounds", &self.retry_backoff_bounds)
            .field("required_clock_scope", &self.required_clock_scope)
            .finish_non_exhaustive()
    }
}
