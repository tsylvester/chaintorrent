//! Mainline DHT `IDiscoveryPort` process-boundary adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], and [`discovery_port::call`].
//!
//! This adapter folder implements `IDiscoveryPort` from [`discovery_port::port`] for `DiscoveryIdentifier::Dht` over non-blocking `tokio::net::UdpSocket` mainline DHT KRPC `get_peers` datagrams and split `clock-port/call` operations, exchanging strictly `SwarmLocatorProduct` and `CandidatePeerProduct` data products from [`protocol_products::swarm_locators`] with zero `adapter-transport-rqbit` dependency, zero shared torrent engine handle, zero sibling adapter imports, and zero `std::io::Error`, `tokio`, or OS socket handles leaked onto the public surface (`SW-02@v3`, `XA-04@v4`).
//! Pre-decode receipt acceptance runs through `accept_discovery` from [`discovery_port::acceptance`] ahead of `SwarmLocatorProduct::decode_receipt` and any socket or clock I/O, while emitted `DiscoveryMemberCandidateBatch` products carry `CandidatePeerPolicy::ObservedUnfiltered` so `discovery-port` (`discovery_port::admit_peers` and `discovery_port::call`) enforces stage-level bogon and reachability admission centrally without weakening peer filtering.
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
//! Architectural surface and owned types (zero `Arc`/`Rc` inside the adapter, zero `unsafe`, zero production `Default` implementations, zero `std::time::Instant`/`.elapsed()`/duration fields, and zero leaked socket or `tokio` types):
//! - Tracing and bounded mainline DHT KRPC wire-framing constants:
//!   - `DHT_DISCOVERY_TRACING_TARGET` (`"adapter_discovery_dht::adapter"`), the fixed `tracing` target used by all adapter spans and structured events so composition-root collectors and `#[cfg(test)]` `telemetry_capture::capture` filters address this adapter without raw string drift.
//!   - `DHT_KRPC_INFO_HASH_BYTES` (`20_usize`, matching `BTIH_V1_BYTE_LENGTH` from [`protocol_products::swarm_locators`] for BEP 5 `get_peers` `info_hash` queries; for `MerkleStreamNative` locators without a `20`-byte BTIH, the deterministic leading `20` bytes of `expected_object_root` derive the KRPC lookup target while emitted `CandidatePeerProduct` entries still commit to the full `64`-byte `expected_object_root`).
//!   - `DHT_KRPC_TRANSACTION_ID_BYTES` (`2_usize`), `DHT_KRPC_COMPACT_IPV4_PEER_BYTES` (`6_usize`, `4`-byte IPv4 plus big-endian `2`-byte port per BEP 5), and `DHT_KRPC_COMPACT_IPV6_PEER_BYTES` (`18_usize`, `16`-byte IPv6 plus big-endian `2`-byte port per BEP 32), enforcing exact compact-peer stride alignment and per-query KRPC transaction-ID verification on untrusted UDP replies.
//! - Validated UDP socket and bootstrap wiring value object `DhtDiscoverySocketBinding` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Rationale: `DhtDiscoveryDeclaration` in [`crate::declaration`] omits runtime `udp_bind_port` and `bootstrap_nodes` from pre-fold declarations; `DhtDiscoverySocketBinding` pairs the validated local UDP bind `std::net::SocketAddr` with the bounded (`MIN_BOOTSTRAP_NODES..=MAX_BOOTSTRAP_NODES`) resolved `std::net::SocketAddr` bootstrap list as pure address values with zero live OS socket handle.
//!   - Holds private `bind_addr: std::net::SocketAddr` and `bootstrap_addrs: Vec<std::net::SocketAddr>`.
//!   - `DhtDiscoverySocketBindingParams { pub udp_bind_scope: DhtUdpBindScope, pub bind_addr: std::net::SocketAddr, pub bootstrap_addrs: Vec<std::net::SocketAddr> }` (`Clone`, `Debug`, `PartialEq`, `Eq`) and `DhtDiscoveryScopeBindingParams { pub udp_bind_scope: DhtUdpBindScope, pub udp_bind_port: u16, pub bootstrap_addrs: Vec<std::net::SocketAddr> }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `DhtDiscoverySocketBindingReturn` (`Result<DhtDiscoverySocketBinding, DhtDiscoveryError>`), `DhtDiscoverySocketBinding::try_new(params: DhtDiscoverySocketBindingParams) -> DhtDiscoverySocketBindingReturn`, and `DhtDiscoverySocketBinding::for_bind_scope(params: DhtDiscoveryScopeBindingParams) -> DhtDiscoverySocketBindingReturn` (deriving `127.0.0.1:udp_bind_port` for `LoopbackOnly`, `0.0.0.0:udp_bind_port` for `Ipv4Unspecified`, and `[::]:udp_bind_port` for `DualStackUnspecified`, then delegating to `try_new`).
//!   - Read-only accessors `const fn bind_addr(&self) -> std::net::SocketAddr` and `fn bootstrap_addrs(&self) -> &[std::net::SocketAddr]`.
//! - Validated post-fold `IDiscoveryPort` adapter `DhtDiscoveryAdapter` (`Debug`, `Send + Sync + 'static`, omitting `Clone` and `Default` because `CallClockDeps` uniquely owns `ClockPortHandle`):
//!   - Holds private `declaration: DhtDiscoveryDeclaration` (from [`crate::declaration`], required to carry `DhtDiscoveryDeclarationScopeKind::SettingsScoped`), `clock_deps: CallClockDeps` (from [`clock_port::call`]), `clock_identifier: ClockIdentifier` (from [`clock_port::declaration`]), `retry_bounds: Option<RetryBackoffBounds>` (`Some(bounds)` constructed via `RetryBackoffBounds::try_new` when `declaration.max_retry_attempts() > 0`, `None` for single-shot `0`-retry declarations so `0`-retry adapters require only least-authority `ClockAuthorityScope::MonotonicReadOnly`), and `socket_binding: DhtDiscoverySocketBinding`.
//!   - `DhtDiscoveryAdapterConstructorParams { pub declaration: DhtDiscoveryDeclaration, pub clock_deps: CallClockDeps, pub clock_identifier: ClockIdentifier, pub socket_binding: DhtDiscoverySocketBinding }` (`Debug`), `DhtDiscoveryAdapterReturn` (`Result<DhtDiscoveryAdapter, DhtDiscoveryError>`), and `DhtDiscoveryAdapter::try_new(params: DhtDiscoveryAdapterConstructorParams) -> DhtDiscoveryAdapterReturn`.
//!   - Read-only accessors `const fn declaration(&self) -> &DhtDiscoveryDeclaration`, `const fn member_declaration(&self) -> &DiscoveryDeclaration`, `const fn clock_identifier(&self) -> ClockIdentifier`, `const fn retry_bounds(&self) -> Option<RetryBackoffBounds>`, and `const fn socket_binding(&self) -> &DhtDiscoverySocketBinding`.
//!   - Implements `IDiscoveryPort` from [`discovery_port::port`] (`fn invoke<'a>(&'a self, params: DiscoveryPortParams, payload: DiscoveryInvocationPayload) -> DiscoveryPortCallFuture<'a>`), returning a cancel-safe `Send` future with zero lock guards or `tracing::span::Entered` guards held across `.await`.
//! - Required secret-free direct `tracing` instrumentation (`RO-04`, `RO-05@v2`, zero measured durations):
//!   - Each `IDiscoveryPort::invoke` runs inside a `tracing::info_span!` on `DHT_DISCOVERY_TRACING_TARGET` carrying `member`, `idempotency_scope`, `udp_bind_scope`, `output_codec`, and `admitted_peer_policy` as canonical identifier `name()` spellings.
//!   - Every outcome emits a structured event inside that span (`outcome = "ok"` with `member`, `candidate_count`, `effective_limit`, and `attempts_completed`; or `outcome = "err"` with `member`, `disposition`, `cause_kind`, and `refusal_kind` or `failure_kind`/`recovery_action`, zero raw KRPC datagram bytes, and zero secrets).
//!   - Every scheduled retry backoff wait emits a structured `retry_backoff` event naming `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` (`DhtDiscoverySettingField::name()` from [`crate::settings`]); every expired operational call deadline emits a structured `deadline_elapsed` event naming `call_deadline_millis`; and every truncation at `effective_limit` or `query_fan_out` emits a structured `bound_reached` event naming `max_candidates_per_query` or `query_fan_out`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `DhtDiscoverySocketBindingParams`, `DhtDiscoveryScopeBindingParams`, `DhtDiscoverySocketBinding`, `DhtDiscoveryAdapterConstructorParams` (taking handed `clock_deps: CallClockDeps` ahead of `overrides`), and `DhtDiscoveryAdapter` (taking handed `clock_deps: CallClockDeps` ahead of `overrides`).
//!   - In `#[cfg(test)]`, deterministic loopback-UDP KRPC contract verification runs `run_discovery_producer_contract`, `run_discovery_consumer_contract` ([`discovery_port::call`]), and `run_discovery_port_contract` (`discovery_port::port_substitute`) alongside `clock_port::port_substitute` and asserts all required spans, outcome events, setting-named operational events, and zero-duration invariants exclusively through `telemetry_capture::capture`.
//!
//! Branches (`DhtDiscoverySocketBinding::try_new` and `DhtDiscoverySocketBinding::for_bind_scope`):
//! - `BRANCH-SOCKET-BINDING-EMPTY-OR-EXCESS-BOOTSTRAP`: Condition: `params.bootstrap_addrs.is_empty()` or `params.bootstrap_addrs.len() > MAX_BOOTSTRAP_NODES` (`16`).
//!   Decision: enforces bounded bootstrap endpoint cardinality (`MIN_BOOTSTRAP_NODES..=MAX_BOOTSTRAP_NODES` from [`crate::settings`]) fail-closed ahead of socket binding (`SW-02@v3`, `XA-04@v4`).
//!   Dependency: `DhtDiscoveryError::from_udp_socket_io` from [`crate::error`].
//!   Outcome: returns `Err(DhtDiscoveryError)` (`DhtDiscoveryFailureKind::UdpSocketIo`, `DhtSocketPhase::Bind`, `DhtSocketErrorKind::AddressNotAvailable`, `raw_os_code: None`).
//! - `BRANCH-SOCKET-BINDING-INVALID-PORT-OR-FAMILY`: Condition: `bootstrap_addrs` cardinality is valid, and either `bind_addr.port()` lies in `1..MIN_EXPLICIT_UDP_BIND_PORT` (privileged port), any `bootstrap_addr.port() == 0`, or any `bootstrap_addr.is_ipv4() != bind_addr.is_ipv4()`.
//!   Decision: refuses privileged explicit bind ports, wildcard port-`0` bootstrap targets, and mismatched IP address families fail-closed ahead of UDP socket binding (`SW-02@v3`, `XA-04@v4`).
//!   Dependency: `DhtDiscoveryError::from_udp_socket_io` from [`crate::error`].
//!   Outcome: returns `Err(DhtDiscoveryError)` (`DhtDiscoveryFailureKind::UdpSocketIo`, `DhtSocketPhase::Bind`, `DhtSocketErrorKind::AddressNotAvailable`, `raw_os_code: None`).
//! - `BRANCH-SOCKET-BINDING-SCOPE-VIOLATION`: Condition: cardinality, ports, and IP families are valid, and either `params.udp_bind_scope == DhtUdpBindScope::LoopbackOnly` with `!bind_addr.ip().is_loopback()` or any `!bootstrap_addr.ip().is_loopback()`, or `params.udp_bind_scope == DhtUdpBindScope::Ipv4Unspecified` with `!bind_addr.is_ipv4()` or any `!bootstrap_addr.is_ipv4()`.
//!   Decision: enforces `DhtUdpBindScope` least-authority confinement so non-loopback addresses are refused under `LoopbackOnly` and IPv6 addresses are refused under `Ipv4Unspecified` (`SW-02@v3`).
//!   Dependency: `DhtDiscoveryError::from_udp_socket_io` from [`crate::error`].
//!   Outcome: returns `Err(DhtDiscoveryError)` (`DhtDiscoveryFailureKind::UdpSocketIo`, `DhtSocketPhase::Bind`, `DhtSocketErrorKind::AddressNotAvailable`, `raw_os_code: None`).
//! - `BRANCH-SOCKET-BINDING-VALID`: Condition: `try_new` (or `for_bind_scope` after deriving the scope bind address) receives `1..=MAX_BOOTSTRAP_NODES` bootstrap addresses with nonzero ports, valid ephemeral or unprivileged `bind_addr.port()`, matching IP families, and scope-compliant addresses.
//!   Decision: stores validated `(bind_addr, bootstrap_addrs)` privately and exposes read-only `bind_addr()` and `bootstrap_addrs()` accessors.
//!   Dependency: none.
//!   Outcome: returns `Ok(DhtDiscoverySocketBinding)`.
//!
//! Branches (`DhtDiscoveryAdapter::try_new`):
//! - `BRANCH-ADAPTER-TRY-NEW-UNSCOPED-DECLARATION`: Condition: `params.declaration.scope_kind() != DhtDiscoveryDeclarationScopeKind::SettingsScoped`.
//!   Decision: refuses unnarrowed `StaticFullCapability` declarations at post-fold adapter construction so runtime operation always runs under admitted settings bounds (`SW-02@v3`).
//!   Dependency: `DhtDiscoveryDeclaration::scope_kind` from [`crate::declaration`], `DhtDiscoveryError::from_declaration_error` from [`crate::error`].
//!   Outcome: returns `Err(DhtDiscoveryError)` (`DhtDiscoveryFailureKind::DeclarationInvariant`, preserving `DhtDiscoveryDeclarationError::ScopeBoundsMismatch`).
//! - `BRANCH-ADAPTER-TRY-NEW-CLOCK-UNWIRED-OR-INSUFFICIENT`: Condition: `params.declaration` is `SettingsScoped`, and `params.clock_deps.members.get(&params.clock_identifier)` is `None`, or when `params.declaration.max_retry_attempts() == 0` the wired `ClockDeclaration` does not grant `ClockAuthorityScope::MonotonicReadOnly` or does not accept `ClockRequestForm::MonotonicSample`, or when `params.declaration.max_retry_attempts() > 0` the wired `ClockDeclaration` does not grant `ClockAuthorityScope::MonotonicReadAndWait` or does not accept `ClockRequestForm::MonotonicSample` and `ClockRequestForm::RetryBackoffWait(retry_bounds)` (`RetryBackoffBounds::try_new` with `base_delay_millis = declaration.retry_initial_backoff_millis()`, `max_ceiling_millis = declaration.retry_backoff_ceiling_millis()`, `max_attempts = u32::from(declaration.max_retry_attempts())`).
//!   Decision: enforces pre-wired least-authority split `clock-port` read and (when retries are configured) retry-wait authority at construction fail-closed before admitting any discovery invocation (`XA-04@v4`, `XA-10@v3`).
//!   Dependency: `ClockDeclaration::{granted_authority_scope, accepts_request_form}`, `ClockAuthorityScope::permits_scope`, `RetryBackoffBounds::try_new` from [`clock_port::declaration`], `ClockError::new` from [`clock_port::error`], `DhtDiscoveryError::from_clock_error` from [`crate::error`].
//!   Outcome: returns `Err(DhtDiscoveryError)` (`DhtDiscoveryFailureKind::ClockDependency`, preserving `ClockError` unchanged).
//! - `BRANCH-ADAPTER-TRY-NEW-BINDING-SCOPE-MISMATCH`: Condition: declaration and clock-authority checks succeed, and `params.socket_binding` violates `params.declaration.udp_bind_scope()` (`LoopbackOnly` with a non-loopback bind or bootstrap address, or `Ipv4Unspecified` with an IPv6 bind or bootstrap address).
//!   Decision: re-verifies `socket_binding` containment against `params.declaration.udp_bind_scope()` so a wider binding cannot bypass a narrower declaration (`SW-02@v3`).
//!   Dependency: `DhtDiscoveryDeclaration::udp_bind_scope` from [`crate::declaration`], `DhtDiscoveryError::from_udp_socket_io` from [`crate::error`].
//!   Outcome: returns `Err(DhtDiscoveryError)` (`DhtDiscoveryFailureKind::UdpSocketIo`, `DhtSocketPhase::Bind`, `DhtSocketErrorKind::AddressNotAvailable`, `raw_os_code: None`).
//! - `BRANCH-ADAPTER-TRY-NEW-VALID`: Condition: `params.declaration` is `SettingsScoped`, `params.clock_deps` wires `params.clock_identifier` with `MonotonicReadOnly` accepting `MonotonicSample` when `max_retry_attempts() == 0` (setting `retry_bounds: None`) or `MonotonicReadAndWait` accepting both `MonotonicSample` and `RetryBackoffWait(retry_bounds)` when `max_retry_attempts() > 0` (setting `retry_bounds: Some(retry_bounds)`), and `params.socket_binding` satisfies `params.declaration.udp_bind_scope()`.
//!   Decision: moves the validated declaration, `CallClockDeps`, `ClockIdentifier`, `Option<RetryBackoffBounds>`, and `DhtDiscoverySocketBinding` into immutable private fields.
//!   Dependency: `RetryBackoffBounds::try_new` from [`clock_port::declaration`].
//!   Outcome: returns `Ok(DhtDiscoveryAdapter)`.
//!
//! Branches (`IDiscoveryPort::invoke` on `DhtDiscoveryAdapter`):
//! - `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` matches `DiscoveryInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption ahead of `accept_discovery`, locator decoding, socket binding, or clock I/O because `DiscoveryIdentifier::Dht` declares `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero durable custody, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Dht)`, `DiscoveryRefusalDetail::UnsupportedResumeEnvelope`).
//! - `BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED`: Condition: `payload.envelope` matches `DiscoveryInvocationEnvelope::Fresh(query)` and pre-decode `accept_discovery` (`DiscoveryAcceptanceDeclarations::SingleMember(self.declaration.member_declaration().clone())`, `DiscoveryAcceptanceMode::QueryReceipt`) returns `Err(composition_refusal)`.
//!   Decision: maps `UnconfiguredMemberDeclaration` to `DiscoveryRefusalDetail::UnselectedIdentifier { identifier: DiscoveryIdentifier::Dht }` and query/codec/idempotency-scope/locator-count mismatches to `DiscoveryRefusalDetail::ReceiptFormRefusal` (`InputLocatorQuery`) or `DiscoveryRefusalDetail::Declaration`, emitting the structured error outcome event inside the invocation span with zero locator decoding, socket, or clock I/O (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_discovery` from [`discovery_port::acceptance`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Dht)`).
//! - `BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH`: Condition: pre-decode `accept_discovery` succeeds, and any `SwarmLocatorProduct` in `query.locators()` fails `SwarmLocatorProduct::decode_receipt` or a secondary multi-homed locator decodes to a `MerkleRoot` unequal to `primary_view.target.object_root()`.
//!   Decision: validates all multi-homed query locators and target `MerkleRoot` identity ahead of any UDP socket or clock call, emitting the structured error outcome event inside the invocation span (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `MerkleRoot` equality from [`protocol_products::merkle_commitment`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Dht)`, carrying `DiscoveryRefusalDetail::SwarmLocators` or `DiscoveryRefusalDetail::QueryObjectRootMismatch`).
//! - `BRANCH-INVOKE-CLOCK-READ-OR-WAIT-FAILURE`: Condition: query locators validate, and either a direct no-deadline `read_clock` (`ClockRequestForm::MonotonicSample`) or a deadlined future `wait_clock_retry` (`ClockRequestForm::RetryBackoffWait`) returns `Err(clock_error)`.
//!   Decision: moves `clock_error` unchanged into `DhtDiscoveryError::from_clock_error` (preserving `ClockOperationKind`, `ClockDisposition`, and opaque source downcasting) and emits the structured error outcome event inside the invocation span (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `read_clock`, `wait_clock_retry` from [`clock_port::call`], `DhtDiscoveryError::from_clock_error`, `DhtDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`OpaqueMemberSource` downcasting to `DhtDiscoveryError` and inner `ClockError`).
//! - `BRANCH-INVOKE-SOCKET-SETUP-OR-IO-FAILURE`: Condition: local UDP socket bind or non-retryable KRPC datagram send/receive returns `Err(io_error)`.
//!   Decision: classifies `io_error.kind()` via `DhtSocketErrorKind::from_io_error_kind` and optional `io_error.raw_os_error()`, confines `std::io::Error` locally inside `DhtDiscoveryError::from_udp_socket_io`, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `DhtSocketErrorKind::from_io_error_kind`, `DhtDiscoveryError::from_udp_socket_io`, `DhtDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `DhtDiscoveryError`).
//! - `BRANCH-INVOKE-BOOTSTRAP-UNREACHABLE`: Condition: UDP socket binds, KRPC `get_peers` queries are fanned out across up to `declaration.query_fan_out()` bootstrap endpoints (emitting a structured `bound_reached` event naming `DhtDiscoverySettingField::QueryFanOut.name()` when `socket_binding.bootstrap_addrs().len() > usize::from(declaration.query_fan_out())`), and every attempted bootstrap endpoint fails to return a valid KRPC response across the attempt budget without hitting a local bind fault or KRPC protocol refusal.
//!   Decision: halts bounded DHT lookup without measuring or reporting elapsed duration, wraps `attempted_bootstrap_nodes` and `declaration.call_deadline_millis()` inside `DhtDiscoveryError::from_bootstrap_unreachable`, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `DhtDiscoverySettingField::name` from [`crate::settings`], `DhtDiscoveryError::from_bootstrap_unreachable`, `DhtDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `DhtDiscoveryError`).
//! - `BRANCH-INVOKE-CALL-DEADLINE-EXPIRED`: Condition: a direct no-deadline `read_clock` (`ClockRequestForm::MonotonicSample`) observes `now_monotonic_millis >= deadline_monotonic_millis` (where `deadline_monotonic_millis = start_monotonic_millis.saturating_add(declaration.call_deadline_millis())`) before DHT lookup finishes.
//!   Decision: halts bounded DHT discovery without measuring or reporting elapsed duration, emits a structured `deadline_elapsed` event naming `DhtDiscoverySettingField::CallDeadlineMillis.name()` alongside the error outcome event inside the invocation span, and wraps the configured deadline and completed attempt count in `DhtDiscoveryError::from_call_deadline_expired` (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `read_clock` from [`clock_port::call`], `DhtDiscoverySettingField::name` from [`crate::settings`], `DhtDiscoveryError::from_call_deadline_expired`, `DhtDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `DhtDiscoveryError`).
//! - `BRANCH-INVOKE-RETRY-BUDGET-EXHAUSTED`: Condition: retryable `QuerySend` or `ResponseReceive` UDP socket I/O errors persist across all `declaration.max_retry_attempts()` retries (emitting zero `wait_clock_retry` calls when `retry_bounds` is `None`, or awaiting each exponential backoff retry via `wait_clock_retry` under `ClockRequestForm::RetryBackoffWait(bounds)` when `retry_bounds` is `Some(bounds)`).
//!   Decision: emits a structured `retry_backoff` event naming `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` before each `wait_clock_retry`, then fails closed with `DhtDiscoveryError::from_retry_budget_exhausted` and emits the error outcome event inside the invocation span (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `wait_clock_retry` from [`clock_port::call`], `RetryBackoffBounds::compute_backoff_delay` from [`clock_port::declaration`], `DhtDiscoverySettingField::name` from [`crate::settings`], `DhtDiscoveryError::from_retry_budget_exhausted`, `DhtDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `DhtDiscoveryError`).
//! - `BRANCH-INVOKE-KRPC-PROTOCOL-REFUSAL`: Condition: a received UDP datagram exceeds `declaration.max_udp_datagram_bytes()` (`OversizedDatagram`), fails bencode decoding (`MalformedBencode`), carries a KRPC `t` transaction ID disagreeing with the active query (`UnexpectedTransactionId`), or contains a malformed compact-peer `values` / `values6` entry (`InvalidCompactPeerPayload`).
//!   Decision: rejects the untrusted KRPC packet without retaining raw packet bytes, constructs `DhtDiscoveryError::from_krpc_protocol_refusal`, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `DhtDiscoveryError::from_krpc_protocol_refusal`, `DhtDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `OpaqueMemberSource` downcasting to `DhtDiscoveryError`).
//! - `BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH`: Condition: mainline DHT `get_peers` lookup completes within `call_deadline_millis` with `0..=effective_limit` valid peer endpoints matching the active KRPC transaction ID (either an empty KRPC response returning zero candidates or valid BEP 5 / BEP 32 compact peer responses capped at `effective_limit = min(declaration.member_declaration().max_candidates_per_query(), params.plan_params.max_candidates_per_source())`).
//!   Decision: encodes each discovered peer into `CandidatePeerProduct` under `expected_output_form.candidate_peer_form()` (`CandidatePeerPolicy::ObservedUnfiltered`, `DiscoverySourceId::Dht`, `expected_object_root`), emits a structured `bound_reached` event naming `DhtDiscoverySettingField::MaxCandidatesPerQuery.name()` whenever additional KRPC peers are truncated at `effective_limit`, builds `DiscoveryMemberCandidateBatch`, and emits the structured `outcome = "ok"` event inside the invocation span with zero measured durations (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `DiscoveryMemberCandidateBatch::try_new` from [`discovery_port::declaration`], `DhtDiscoverySettingField::name` from [`crate::settings`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Ok(DiscoveryMemberCandidateBatch)` attributed to `DiscoveryIdentifier::Dht`.
#![cfg_attr(
    test,
    doc = "",
    doc = "Also cross-references [`telemetry_capture::capture`], [`clock_port::port_substitute`], and [`discovery_port::port_substitute`] for `#[cfg(test)]` telemetry and port-contract verification."
)]

mod acceptance_map;
mod binding;
mod interface;
mod invoke;
mod krpc;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_binding_and_ctor;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_invoke_and_krpc;
#[cfg(test)]
mod test_invoke_network;

pub use self::interface::{
    DHT_DISCOVERY_TRACING_TARGET, DHT_KRPC_COMPACT_IPV4_PEER_BYTES,
    DHT_KRPC_COMPACT_IPV6_PEER_BYTES, DHT_KRPC_INFO_HASH_BYTES, DHT_KRPC_TRANSACTION_ID_BYTES,
    DhtDiscoveryAdapter, DhtDiscoveryAdapterConstructorParams, DhtDiscoveryAdapterReturn,
    DhtDiscoveryScopeBindingParams, DhtDiscoverySocketBinding, DhtDiscoverySocketBindingParams,
    DhtDiscoverySocketBindingReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DhtDiscoveryAdapterConstructorParamsOverrides, DhtDiscoveryAdapterOverrides,
    DhtDiscoveryScopeBindingParamsOverrides, DhtDiscoverySocketBindingOverrides,
    DhtDiscoverySocketBindingParamsOverrides, build_dht_discovery_adapter,
    build_dht_discovery_adapter_constructor_params, build_dht_discovery_scope_binding_params,
    build_dht_discovery_socket_binding, build_dht_discovery_socket_binding_params,
};
