//! Local LAN broadcast/mDNS `IDiscoveryPort` process-boundary adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`discovery_port::declaration`], [`discovery_port::error`], [`discovery_port::port`], [`discovery_port::acceptance`], [`discovery_port::admit_peers`], and [`discovery_port::call`].
//!
//! This adapter folder implements `IDiscoveryPort` from [`discovery_port::port`] for `DiscoveryIdentifier::Local` over non-blocking `tokio::net::UdpSocket` LAN broadcast/mDNS datagrams and split `clock-port/call` operations, exchanging strictly `SwarmLocatorProduct` and `CandidatePeerProduct` data products from [`protocol_products::swarm_locators`] with zero `adapter-transport-rqbit` dependency, zero shared torrent engine handle, and zero `std::io::Error`, `tokio`, or OS socket handles leaked onto the public surface (`SW-02@v3`, `XA-04@v4`).
//! Pre-decode receipt acceptance runs through `accept_discovery` from [`discovery_port::acceptance`] ahead of `SwarmLocatorProduct::decode_receipt` and any socket or clock I/O, while emitted `DiscoveryMemberCandidateBatch` products carry `CandidatePeerPolicy::ObservedUnfiltered` so `discovery-port` (`discovery_port::admit_peers` and `discovery_port::call`) enforces stage-level bogon and reachability admission centrally without weakening peer filtering.
//! Operational call-deadline enforcement reads monotonic ticks synchronously with no deadline via `read_clock` (`ClockRequestForm::MonotonicSample`) and executes bounded `XA-10@v3` exponential retry-backoff waits through the separate cancel-safe future `wait_clock_retry` (`ClockRequestForm::RetryBackoffWait`) from [`clock_port::call`], holding zero lock guards or borrowed cells across `.await` points and zero `tokio::time` or `std::time::Instant` timers.
//! Every `IDiscoveryPort::invoke` operation runs inside a secret-free direct `tracing` span emitting structured outcome, retry-backoff, elapsed-deadline, and candidate-bound events with zero measured durations (`RO-04`, `RO-05@v2`), verified in `#[cfg(test)]` against `discovery_port::call` producer/consumer runners, `discovery_port::port_substitute` port-contract runners, `clock_port::port_substitute`, and `telemetry_capture::capture`.
//!
//! Requirements:
//! - `SW-02@v3`
//! - `XA-04@v4`
//! - `XA-10@v3`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (zero `Arc`/`Rc` inside the adapter, zero `unsafe`, zero production `Default` implementations, zero `std::time::Instant`/`.elapsed()`/duration fields, and zero leaked socket or `tokio` types):
//! - Tracing and bounded local-UDP wire-framing constants:
//!   - `LOCAL_DISCOVERY_TRACING_TARGET` (`"adapter_discovery_local::adapter"`), the fixed `tracing` target used by all adapter spans and structured events so composition-root collectors and `#[cfg(test)]` `telemetry_capture::capture` filters address this adapter without raw string drift.
//!   - `LOCAL_DISCOVERY_DEFAULT_MDNS_PORT` (`5353_u16`), `LOCAL_DISCOVERY_UDP_PROTOCOL_MAGIC` (`*b"CTLD"`), and `LOCAL_DISCOVERY_UDP_PROTOCOL_VERSION` (`1_u8`), framing private local LAN query and peer-announcement UDP datagrams with explicit version gating so unrecognized versions fail closed.
//!   - `MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES` (`1_472_usize`), bounding every outside-fed UDP datagram buffer to one standard Ethernet MTU payload to prevent fragmentation and unbounded allocation.
//! - Validated local-socket address binding value object `LocalDiscoverySocketBinding` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private `bind_addr: std::net::SocketAddr` and `target_addr: std::net::SocketAddr` (pure address values with zero live OS socket handle).
//!   - `LocalDiscoverySocketBindingParams { pub interface_scope: LocalInterfaceScope, pub bind_addr: std::net::SocketAddr, pub target_addr: std::net::SocketAddr }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `LocalDiscoverySocketBinding::try_new(params: LocalDiscoverySocketBindingParams) -> LocalDiscoverySocketBindingReturn` (`Result<LocalDiscoverySocketBinding, LocalDiscoveryError>`), enforcing matching IP address families, non-zero `target_addr.port()`, and loopback-only confinement when `interface_scope == LocalInterfaceScope::LoopbackOnly`.
//!   - `LocalDiscoverySocketBinding::for_interface_scope(scope: LocalInterfaceScope) -> Self`, infallible canonical LAN binding (`LoopbackOnly` binding `127.0.0.1:0` targeting `127.0.0.1:5353`; `PrivateLanInterfaces` and `AllLocalInterfaces` binding `0.0.0.0:0` targeting mDNS multicast `224.0.0.251:5353`).
//!   - Read-only accessors `const fn bind_addr(&self) -> std::net::SocketAddr` and `const fn target_addr(&self) -> std::net::SocketAddr`.
//! - Validated post-fold `IDiscoveryPort` adapter `LocalDiscoveryAdapter` (`Debug`, `Send + Sync + 'static`, omitting `Clone` and `Default` because `CallClockDeps` uniquely owns `ClockPortHandle`):
//!   - Holds private `declaration: LocalDiscoveryDeclaration` (from [`crate::declaration`], required to carry `LocalDiscoveryDeclarationScopeKind::SettingsScoped`), `clock_deps: CallClockDeps` (from [`clock_port::call`]), `clock_identifier: ClockIdentifier` (from [`clock_port::declaration`]), `retry_bounds: Option<RetryBackoffBounds>` (`Some(bounds)` when `declaration.max_retry_attempts() > 0`, `None` for single-shot `0`-retry declarations), and `socket_binding: LocalDiscoverySocketBinding`.
//!   - `LocalDiscoveryAdapterConstructorParams { pub declaration: LocalDiscoveryDeclaration, pub clock_deps: CallClockDeps, pub clock_identifier: ClockIdentifier, pub socket_binding: LocalDiscoverySocketBinding }` (`Debug`), `LocalDiscoveryAdapterReturn` (`Result<LocalDiscoveryAdapter, LocalDiscoveryError>`), and `LocalDiscoveryAdapter::try_new(params: LocalDiscoveryAdapterConstructorParams) -> LocalDiscoveryAdapterReturn`.
//!   - Read-only accessors `const fn declaration(&self) -> &LocalDiscoveryDeclaration`, `const fn member_declaration(&self) -> &DiscoveryDeclaration`, `const fn clock_identifier(&self) -> ClockIdentifier`, and `const fn socket_binding(&self) -> LocalDiscoverySocketBinding`.
//!   - Implements `IDiscoveryPort` from [`discovery_port::port`] (`fn invoke<'a>(&'a self, params: DiscoveryPortParams, payload: DiscoveryInvocationPayload) -> DiscoveryPortCallFuture<'a>`), returning a cancel-safe `Send` future with zero lock guards or `tracing::span::Entered` guards held across `.await`.
//! - Required secret-free direct `tracing` instrumentation (`RO-04`, `RO-05@v2`, zero measured durations):
//!   - Each `IDiscoveryPort::invoke` runs inside a `tracing::info_span!` on `LOCAL_DISCOVERY_TRACING_TARGET` carrying `member`, `idempotency_scope`, `interface_scope`, `output_codec`, and `admitted_peer_policy` as canonical identifier `name()` spellings.
//!   - Every outcome emits a structured event inside that span (`outcome = "ok"` with `member`, `candidate_count`, `effective_limit`, and `attempts_completed`; or `outcome = "err"` with `member`, `disposition`, `cause_kind`, and `refusal_kind` or `failure_kind`/`recovery_action`, zero raw packet bytes, and zero secrets).
//!   - Every scheduled retry backoff wait emits a structured event naming `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` (`LocalDiscoverySettingField::name()` from [`crate::settings`]); every expired operational call deadline emits a structured event naming `call_deadline_millis`; and every truncation at `effective_limit` emits a structured event naming `max_candidates_per_query`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`, `Debug`) and `build_<type>` builders for `LocalDiscoverySocketBindingParams`, `LocalDiscoverySocketBinding`, `LocalDiscoveryAdapterConstructorParams` (taking handed `clock_deps: CallClockDeps` ahead of `overrides`), and `LocalDiscoveryAdapter` (taking handed `clock_deps: CallClockDeps` ahead of `overrides`).
//!   - In `#[cfg(test)]`, deterministic loopback-UDP contract verification runs `run_discovery_producer_contract`, `run_discovery_consumer_contract` ([`discovery_port::call`]), and `run_discovery_port_contract` (`discovery_port::port_substitute`) alongside `clock_port::port_substitute` and asserts all required spans, outcome events, setting-named operational events, and zero-duration invariants exclusively through `telemetry_capture::capture`.
//!
//! Branches (`LocalDiscoverySocketBinding::try_new` and `LocalDiscoverySocketBinding::for_interface_scope`):
//! - `BRANCH-SOCKET-BINDING-INVALID-FAMILY-OR-PORT`: Condition: `params.bind_addr.is_ipv4() != params.target_addr.is_ipv4()` or `params.target_addr.port() == 0`.
//!   Decision: refuses mismatched IP address families and wildcard port-`0` remote targets fail-closed ahead of socket binding (`SW-02@v3`, `XA-04@v4`).
//!   Dependency: `LocalDiscoveryError::from_socket_io` from [`crate::error`].
//!   Outcome: returns `Err(LocalDiscoveryError)` (`LocalDiscoveryFailureKind::SocketIo`, `LocalDiscoverySocketPhase::Bind`, `LocalDiscoverySocketErrorKind::AddressNotAvailable`, `raw_os_code: None`).
//! - `BRANCH-SOCKET-BINDING-SCOPE-VIOLATION`: Condition: IP families match and `target_addr.port() != 0`, `params.interface_scope == LocalInterfaceScope::LoopbackOnly`, and `!params.bind_addr.ip().is_loopback() || !params.target_addr.ip().is_loopback()`.
//!   Decision: enforces `LocalInterfaceScope::LoopbackOnly` least-authority confinement so non-loopback LAN addresses are refused fail-closed (`SW-02@v3`).
//!   Dependency: `LocalDiscoveryError::from_socket_io` from [`crate::error`].
//!   Outcome: returns `Err(LocalDiscoveryError)` (`LocalDiscoveryFailureKind::SocketIo`, `LocalDiscoverySocketPhase::Bind`, `LocalDiscoverySocketErrorKind::AddressNotAvailable`, `raw_os_code: None`).
//! - `BRANCH-SOCKET-BINDING-VALID-AND-DEFAULT`: Condition: `LocalDiscoverySocketBinding::try_new` receives matching IP families, non-zero target port, and scope-compliant addresses, or `LocalDiscoverySocketBinding::for_interface_scope(scope)` maps any closed `LocalInterfaceScope` variant (`LoopbackOnly`, `PrivateLanInterfaces`, `AllLocalInterfaces`).
//!   Decision: stores validated `(bind_addr, target_addr)` privately and exposes read-only `bind_addr()` and `target_addr()` accessors.
//!   Dependency: none.
//!   Outcome: returns `Ok(LocalDiscoverySocketBinding)` from `try_new` or `LocalDiscoverySocketBinding` from `for_interface_scope`.
//!
//! Branches (`LocalDiscoveryAdapter::try_new`):
//! - `BRANCH-ADAPTER-TRY-NEW-UNSCOPED-DECLARATION`: Condition: `params.declaration.scope_kind() != LocalDiscoveryDeclarationScopeKind::SettingsScoped`.
//!   Decision: refuses unnarrowed `StaticFullCapability` declarations at post-fold adapter construction so runtime operation always runs under admitted settings bounds (`SW-02@v3`).
//!   Dependency: `LocalDiscoveryDeclaration::scope_kind` from [`crate::declaration`], `LocalDiscoveryError::from_declaration_error` from [`crate::error`].
//!   Outcome: returns `Err(LocalDiscoveryError)` (`LocalDiscoveryFailureKind::DeclarationInvariant`, preserving `LocalDiscoveryDeclarationError::ScopeBoundsMismatch`).
//! - `BRANCH-ADAPTER-TRY-NEW-CLOCK-UNWIRED-OR-INSUFFICIENT`: Condition: `params.declaration` is `SettingsScoped`, and `params.clock_deps.members.get(&params.clock_identifier)` is `None`, or when `params.declaration.max_retry_attempts() == 0` the wired `ClockDeclaration` does not grant `ClockAuthorityScope::MonotonicReadOnly` or does not accept `ClockRequestForm::MonotonicSample`, or when `params.declaration.max_retry_attempts() > 0` the wired `ClockDeclaration` does not grant `ClockAuthorityScope::MonotonicReadAndWait` or does not accept `ClockRequestForm::MonotonicSample` and `ClockRequestForm::RetryBackoffWait(retry_bounds)` (`RetryBackoffBounds::try_new` with `max_attempts = u32::from(declaration.max_retry_attempts())`).
//!   Decision: enforces pre-wired least-authority split `clock-port` read and (when retries are configured) retry-wait authority at construction fail-closed before admitting any discovery invocation (`XA-04@v4`, `XA-10@v3`).
//!   Dependency: `ClockDeclaration::{granted_authority_scope, accepts_request_form}`, `ClockAuthorityScope::permits_scope`, `RetryBackoffBounds::try_new` from [`clock_port::declaration`], `ClockError::new` from [`clock_port::error`], `LocalDiscoveryError::from_clock_error` from [`crate::error`].
//!   Outcome: returns `Err(LocalDiscoveryError)` (`LocalDiscoveryFailureKind::ClockDependency`, preserving `ClockError` unchanged).
//! - `BRANCH-ADAPTER-TRY-NEW-BINDING-SCOPE-MISMATCH`: Condition: declaration and clock-authority checks succeed, `params.declaration.interface_scope() == LocalInterfaceScope::LoopbackOnly`, and `!params.socket_binding.bind_addr().ip().is_loopback() || !params.socket_binding.target_addr().ip().is_loopback()`.
//!   Decision: re-verifies `socket_binding` containment against `params.declaration.interface_scope()` so a wider binding cannot bypass a `LoopbackOnly` declaration (`SW-02@v3`).
//!   Dependency: `LocalDiscoveryDeclaration::interface_scope` from [`crate::declaration`], `LocalDiscoveryError::from_socket_io` from [`crate::error`].
//!   Outcome: returns `Err(LocalDiscoveryError)` (`LocalDiscoveryFailureKind::SocketIo`, `LocalDiscoverySocketPhase::Bind`, `LocalDiscoverySocketErrorKind::AddressNotAvailable`, `raw_os_code: None`).
//! - `BRANCH-ADAPTER-TRY-NEW-VALID`: Condition: `params.declaration` is `SettingsScoped`, `params.clock_deps` wires `params.clock_identifier` with `MonotonicReadOnly` accepting `MonotonicSample` when `max_retry_attempts() == 0` (setting `retry_bounds: None`) or `MonotonicReadAndWait` accepting both `MonotonicSample` and `RetryBackoffWait(retry_bounds)` when `max_retry_attempts() > 0` (setting `retry_bounds: Some(retry_bounds)`), and `params.socket_binding` satisfies `params.declaration.interface_scope()`.
//!   Decision: moves the validated declaration, `CallClockDeps`, `ClockIdentifier`, `Option<RetryBackoffBounds>`, and `LocalDiscoverySocketBinding` into immutable private fields.
//!   Dependency: `RetryBackoffBounds::try_new` from [`clock_port::declaration`].
//!   Outcome: returns `Ok(LocalDiscoveryAdapter)`.
//!
//! Branches (`IDiscoveryPort::invoke` on `LocalDiscoveryAdapter`):
//! - `BRANCH-INVOKE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` matches `DiscoveryInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption ahead of `accept_discovery`, locator decoding, socket binding, or clock I/O because `DiscoveryIdentifier::Local` declares `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero durable custody, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Local)`, `DiscoveryRefusalDetail::UnsupportedResumeEnvelope`).
//! - `BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED`: Condition: `payload.envelope` matches `DiscoveryInvocationEnvelope::Fresh(query)` and pre-decode `accept_discovery` (`DiscoveryAcceptanceDeclarations::SingleMember(self.declaration.member_declaration().clone())`, `DiscoveryAcceptanceMode::QueryReceipt`) returns `Err(composition_refusal)`.
//!   Decision: maps `UnconfiguredMemberDeclaration` to `DiscoveryRefusalDetail::UnselectedIdentifier { identifier: DiscoveryIdentifier::Local }` and query/codec/idempotency-scope/locator-count mismatches to `DiscoveryRefusalDetail::ReceiptFormRefusal` (`InputLocatorQuery`) or `DiscoveryRefusalDetail::Declaration`, emitting the structured error outcome event inside the invocation span with zero locator decoding, socket, or clock I/O (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_discovery` from [`discovery_port::acceptance`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Local)`).
//! - `BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH`: Condition: pre-decode `accept_discovery` succeeds, and any `SwarmLocatorProduct` in `query.locators()` fails `SwarmLocatorProduct::decode_receipt` or a secondary multi-homed locator decodes to a `MerkleRoot` unequal to `primary_view.target.object_root()`.
//!   Decision: validates all multi-homed query locators and target `MerkleRoot` identity ahead of any UDP socket or clock call, emitting the structured error outcome event inside the invocation span (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `MerkleRoot` equality from [`protocol_products::merkle_commitment`], `DiscoveryError::from_refusal_detail` from [`discovery_port::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `member: Some(DiscoveryIdentifier::Local)`, carrying `DiscoveryRefusalDetail::SwarmLocators` or `DiscoveryRefusalDetail::QueryObjectRootMismatch`).
//! - `BRANCH-INVOKE-CLOCK-READ-OR-WAIT-FAILURE`: Condition: query locators validate, and either a direct no-deadline `read_clock` (`ClockRequestForm::MonotonicSample`) or a deadlined future `wait_clock_retry` (`ClockRequestForm::RetryBackoffWait`) returns `Err(clock_error)`.
//!   Decision: moves `clock_error` unchanged into `LocalDiscoveryError::from_clock_error` (preserving `ClockOperationKind`, `ClockDisposition`, and opaque source downcasting) and emits the structured error outcome event inside the invocation span (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `read_clock`, `wait_clock_retry` from [`clock_port::call`], `LocalDiscoveryError::from_clock_error`, `LocalDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`OpaqueMemberSource` downcasting to `LocalDiscoveryError` and inner `ClockError`).
//! - `BRANCH-INVOKE-SOCKET-SETUP-OR-IO-FAILURE`: Condition: local UDP socket bind, multicast/broadcast option setup, or non-retryable datagram send/receive returns `Err(io_error)`.
//!   Decision: classifies `io_error.kind()` via `LocalDiscoverySocketErrorKind::from_io_error_kind` and optional `io_error.raw_os_error()`, confines `std::io::Error` locally inside `LocalDiscoveryError::from_socket_io`, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LocalDiscoverySocketErrorKind::from_io_error_kind`, `LocalDiscoveryError::from_socket_io`, `LocalDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `LocalDiscoveryError`).
//! - `BRANCH-INVOKE-CALL-DEADLINE-EXPIRED`: Condition: a direct no-deadline `read_clock` (`ClockRequestForm::MonotonicSample`) observes `now_monotonic_millis >= deadline_monotonic_millis` (where `deadline_monotonic_millis = start_monotonic_millis.saturating_add(declaration.call_deadline_millis())`) before discovery finishes.
//!   Decision: halts bounded local discovery without measuring or reporting elapsed duration, emits a structured `deadline_elapsed` event naming `LocalDiscoverySettingField::CallDeadlineMillis.name()` alongside the error outcome event inside the invocation span, and wraps the configured deadline and completed attempt count in `LocalDiscoveryError::from_call_deadline_expired` (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `read_clock` from [`clock_port::call`], `LocalDiscoverySettingField::name` from [`crate::settings`], `LocalDiscoveryError::from_call_deadline_expired`, `LocalDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `LocalDiscoveryError`).
//! - `BRANCH-INVOKE-RETRY-BUDGET-EXHAUSTED`: Condition: retryable `BroadcastSend` or `DatagramReceive` socket I/O errors persist across all `declaration.max_retry_attempts()` retries (emitting zero `wait_clock_retry` calls when `retry_bounds` is `None`, or awaiting each exponential backoff retry via `wait_clock_retry` under `ClockRequestForm::RetryBackoffWait(bounds)` when `retry_bounds` is `Some(bounds)`).
//!   Decision: emits a structured `retry_backoff` event naming `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` before each `wait_clock_retry`, then fails closed with `LocalDiscoveryError::from_retry_budget_exhausted` and emits the error outcome event inside the invocation span (`XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `wait_clock_retry` from [`clock_port::call`], `RetryBackoffBounds::compute_backoff_delay` from [`clock_port::declaration`], `LocalDiscoverySettingField::name` from [`crate::settings`], `LocalDiscoveryError::from_retry_budget_exhausted`, `LocalDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::PreEffectFailure`, `OpaqueMemberSource` downcasting to `LocalDiscoveryError`).
//! - `BRANCH-INVOKE-MALFORMED-PEER-DATAGRAM`: Condition: a received local UDP datagram violates `CTLD` v1 magic/version/length framing, exceeds `MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES`, or encodes an invalid peer-endpoint record.
//!   Decision: rejects the untrusted LAN packet without retaining raw packet bytes, constructs `LocalDiscoveryError::from_malformed_peer_datagram`, and emits the structured error outcome event inside the invocation span (`SW-02@v3`, `XA-04@v4`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LocalDiscoveryError::from_malformed_peer_datagram`, `LocalDiscoveryError::into_discovery_error` from [`crate::error`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Err(DiscoveryError)` (`DiscoveryDisposition::ValueRefusal`, `OpaqueMemberSource` downcasting to `LocalDiscoveryError`).
//! - `BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH`: Condition: local UDP discovery completes within `call_deadline_millis` with `0..=effective_limit` valid peer endpoints matching `expected_object_root` (either an empty LAN returning zero candidates or valid `CTLD` v1 peer responses capped at `effective_limit = min(declaration.member_declaration().max_candidates_per_query(), params.plan_params.max_candidates_per_source())`).
//!   Decision: encodes each discovered peer into `CandidatePeerProduct` under `expected_output_form.candidate_peer_form()` (`CandidatePeerPolicy::ObservedUnfiltered`, `DiscoverySourceId::Local`, `expected_object_root`), emits a structured `bound_reached` event naming `LocalDiscoverySettingField::MaxCandidatesPerQuery.name()` whenever additional datagram peers are truncated at `effective_limit`, builds `DiscoveryMemberCandidateBatch`, and emits the structured `outcome = "ok"` event inside the invocation span with zero measured durations (`SW-02@v3`, `RO-04`, `RO-05@v2`).
//!   Dependency: `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `DiscoveryMemberCandidateBatch::try_new` from [`discovery_port::declaration`], `LocalDiscoverySettingField::name` from [`crate::settings`].
//!   Outcome: resolves `DiscoveryPortCallFuture` to `Ok(DiscoveryMemberCandidateBatch)` attributed to `DiscoveryIdentifier::Local`.
#![cfg_attr(
    test,
    doc = "",
    doc = "Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod interface;
mod invoke;
mod invoke_accept;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_invoke;
mod wire;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockOperationKind, ClockRequestForm, RetryBackoffBounds,
    RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use discovery_port::declaration::DiscoveryDeclaration;

use crate::declaration::{
    LocalDiscoveryDeclaration, LocalDiscoveryDeclarationError, LocalDiscoveryDeclarationScopeKind,
};
use crate::error::{
    ClockDependencyErrorParams, DeclarationInvariantErrorParams, LocalDiscoveryError,
    LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase, SocketIoErrorParams,
};
use crate::settings::LocalInterfaceScope;

#[cfg(test)]
use self::interface::TestSocketFaultMode;

pub use self::interface::{
    LOCAL_DISCOVERY_DEFAULT_MDNS_PORT, LOCAL_DISCOVERY_TRACING_TARGET,
    LOCAL_DISCOVERY_UDP_PROTOCOL_MAGIC, LOCAL_DISCOVERY_UDP_PROTOCOL_VERSION,
    LocalDiscoveryAdapter, LocalDiscoveryAdapterConstructorParams, LocalDiscoveryAdapterReturn,
    LocalDiscoverySocketBinding, LocalDiscoverySocketBindingParams,
    LocalDiscoverySocketBindingReturn, MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LocalDiscoveryAdapterConstructorParamsOverrides, LocalDiscoverySocketBindingParamsOverrides,
    build_local_discovery_adapter, build_local_discovery_adapter_constructor_params,
    build_local_discovery_socket_binding, build_local_discovery_socket_binding_params,
};

const MDNS_MULTICAST_IPV4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

impl LocalDiscoverySocketBinding {
    /// Validates and constructs a [`LocalDiscoverySocketBinding`] enforcing matching IP families,
    /// non-zero `target_addr.port()`, and loopback confinement under `LocalInterfaceScope::LoopbackOnly`
    /// (`SW-02@v3`, `XA-04@v4`).
    pub fn try_new(params: LocalDiscoverySocketBindingParams) -> LocalDiscoverySocketBindingReturn {
        if params.bind_addr.is_ipv4() != params.target_addr.is_ipv4()
            || params.target_addr.port() == 0
        {
            return Err(LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                phase: LocalDiscoverySocketPhase::Bind,
                io_kind: LocalDiscoverySocketErrorKind::AddressNotAvailable,
                raw_os_code: None,
            }));
        }
        if params.interface_scope == LocalInterfaceScope::LoopbackOnly
            && (!params.bind_addr.ip().is_loopback() || !params.target_addr.ip().is_loopback())
        {
            return Err(LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                phase: LocalDiscoverySocketPhase::Bind,
                io_kind: LocalDiscoverySocketErrorKind::AddressNotAvailable,
                raw_os_code: None,
            }));
        }
        Ok(Self {
            bind_addr: params.bind_addr,
            target_addr: params.target_addr,
        })
    }

    /// Returns the infallible canonical LAN socket binding for any closed [`LocalInterfaceScope`].
    #[must_use]
    pub const fn for_interface_scope(scope: LocalInterfaceScope) -> Self {
        match scope {
            LocalInterfaceScope::LoopbackOnly => Self {
                bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                target_addr: SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    LOCAL_DISCOVERY_DEFAULT_MDNS_PORT,
                )),
            },
            LocalInterfaceScope::PrivateLanInterfaces | LocalInterfaceScope::AllLocalInterfaces => {
                Self {
                    bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                    target_addr: SocketAddr::V4(SocketAddrV4::new(
                        MDNS_MULTICAST_IPV4,
                        LOCAL_DISCOVERY_DEFAULT_MDNS_PORT,
                    )),
                }
            }
        }
    }

    /// Returns the validated local UDP bind address.
    #[must_use]
    pub const fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// Returns the validated remote LAN/multicast/loopback UDP target address.
    #[must_use]
    pub const fn target_addr(&self) -> SocketAddr {
        self.target_addr
    }
}

impl LocalDiscoveryAdapter {
    /// Validates and constructs a post-fold [`LocalDiscoveryAdapter`] enforcing `SettingsScoped`
    /// declaration narrowing, least-authority `clock-port` wiring (`MonotonicReadOnly` for `0`
    /// retries, `MonotonicReadAndWait` for `> 0` retries), and `LoopbackOnly` socket confinement
    /// (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`).
    pub fn try_new(params: LocalDiscoveryAdapterConstructorParams) -> LocalDiscoveryAdapterReturn {
        if params.declaration.scope_kind() != LocalDiscoveryDeclarationScopeKind::SettingsScoped {
            return Err(LocalDiscoveryError::from_declaration_error(
                DeclarationInvariantErrorParams {
                    source: LocalDiscoveryDeclarationError::ScopeBoundsMismatch {
                        scope_kind: params.declaration.scope_kind(),
                    },
                },
            ));
        }

        let Some(wired_clock) = params.clock_deps.members.get(&params.clock_identifier) else {
            let clock_err = ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                    identifier: params.clock_identifier,
                }),
            });
            return Err(LocalDiscoveryError::from_clock_error(
                ClockDependencyErrorParams {
                    operation: ClockOperationKind::MonotonicSample,
                    source: clock_err,
                },
            ));
        };

        let retry_bounds = if params.declaration.max_retry_attempts() == 0 {
            let has_scope = wired_clock
                .declaration
                .granted_authority_scope()
                .permits_scope(ClockAuthorityScope::MonotonicReadOnly);
            let accepts_sample = wired_clock
                .declaration
                .accepts_request_form(ClockRequestForm::MonotonicSample);
            if !has_scope || !accepts_sample {
                let clock_err = ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::ValueRefusal,
                    cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ClockProductSlot::RequestInput,
                    }),
                });
                return Err(LocalDiscoveryError::from_clock_error(
                    ClockDependencyErrorParams {
                        operation: ClockOperationKind::MonotonicSample,
                        source: clock_err,
                    },
                ));
            }
            None
        } else {
            let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
                base_delay_millis: params.declaration.retry_initial_backoff_millis(),
                max_ceiling_millis: params.declaration.retry_backoff_ceiling_millis(),
                max_attempts: u32::from(params.declaration.max_retry_attempts()),
            })
            .map_err(|decl_err| {
                let clock_err = ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::ValueRefusal,
                    cause: ClockErrorCause::from_member_error(decl_err),
                });
                LocalDiscoveryError::from_clock_error(ClockDependencyErrorParams {
                    operation: ClockOperationKind::RetryBackoffWait,
                    source: clock_err,
                })
            })?;
            let has_scope = wired_clock
                .declaration
                .granted_authority_scope()
                .permits_scope(ClockAuthorityScope::MonotonicReadAndWait);
            let accepts_sample = wired_clock
                .declaration
                .accepts_request_form(ClockRequestForm::MonotonicSample);
            let accepts_retry = wired_clock
                .declaration
                .accepts_request_form(ClockRequestForm::RetryBackoffWait(bounds));
            if !has_scope || !accepts_sample || !accepts_retry {
                let clock_err = ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::ValueRefusal,
                    cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ClockProductSlot::RequestInput,
                    }),
                });
                return Err(LocalDiscoveryError::from_clock_error(
                    ClockDependencyErrorParams {
                        operation: ClockOperationKind::RetryBackoffWait,
                        source: clock_err,
                    },
                ));
            }
            Some(bounds)
        };

        if params.declaration.interface_scope() == LocalInterfaceScope::LoopbackOnly
            && (!params.socket_binding.bind_addr().ip().is_loopback()
                || !params.socket_binding.target_addr().ip().is_loopback())
        {
            return Err(LocalDiscoveryError::from_socket_io(SocketIoErrorParams {
                phase: LocalDiscoverySocketPhase::Bind,
                io_kind: LocalDiscoverySocketErrorKind::AddressNotAvailable,
                raw_os_code: None,
            }));
        }

        Ok(Self {
            declaration: params.declaration,
            clock_deps: params.clock_deps,
            clock_identifier: params.clock_identifier,
            retry_bounds,
            socket_binding: params.socket_binding,
            #[cfg(test)]
            test_socket_fault: std::sync::Mutex::new(None),
        })
    }

    /// Borrows the admitted [`LocalDiscoveryDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &LocalDiscoveryDeclaration {
        &self.declaration
    }

    /// Borrows the underlying `discovery-port` [`DiscoveryDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &DiscoveryDeclaration {
        self.declaration.member_declaration()
    }

    /// Returns the pre-wired [`ClockIdentifier`].
    #[must_use]
    pub const fn clock_identifier(&self) -> ClockIdentifier {
        self.clock_identifier
    }

    /// Returns the validated [`LocalDiscoverySocketBinding`].
    #[must_use]
    pub const fn socket_binding(&self) -> LocalDiscoverySocketBinding {
        self.socket_binding
    }

    #[cfg(test)]
    fn set_test_socket_fault(&self, fault: Option<TestSocketFaultMode>) {
        let mut guard = self
            .test_socket_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = fault;
    }
}
