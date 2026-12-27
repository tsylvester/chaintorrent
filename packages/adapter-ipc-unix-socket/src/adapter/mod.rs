//! Unix domain socket `IIpcPort` process-boundary adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], [`protocol_products::deployment_identity`], [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], [`entropy_port::call`], [`ipc_port::declaration`], [`ipc_port::error`], [`ipc_port::port`], [`ipc_port::acceptance`], and [`ipc_port::call`].
//!
//! This folder sits at the top of `adapter-ipc-unix-socket` (`settings -> declaration -> error -> adapter`) and owns the dynamically dispatchable `Send`-future `IIpcPort` implementation (`UnixSocketIpcAdapter`) over private owner-only Unix domain sockets (`0o700` runtime directory, `0o600` socket inode), canonical `FieldFrameCodec` wire framing from [`canonical_codec::field_frame`], holder-scoped `entropy-port` single-use presence nonce issuance through [`entropy_port::acceptance`] and [`entropy_port::call`], and daemon-owned interactive `XA-02@v2` local-presence confirmation.
//! All OS file descriptors, `tokio::net` Unix socket handles, `SO_PEERCRED` / `getpeereid` credential structs, and raw `std::io::Error` values stay strictly private inside this folder with zero vendor or OS handle types on the public surface, zero sibling concrete or adapter dependencies, zero production `Default` implementations, zero `unsafe` code, and zero `HashMap` or `HashSet` collections.
//! Every port operation (`IIpcPort::invoke`, `issue_presence_nonce`) and every inner `entropy-port` call runs inside a direct secret-free `tracing` span (`target: "adapter_ipc_unix_socket::adapter"`) carrying `run_key`, `stage_id`, `member_id`, and `endpoint_label`, emits structured outcome events (with `disposition`, `refusal_detail`, `failed_capability`, `recovery_action`, and optional `countered_threat` rendered solely as canonical identifiers and form descriptors), and emits setting-named events for every elapsed deadline, reached frame/queue/connection/pending-nonce bound, or expired presence TTL with zero measured durations or timers (no `Instant::now()`, `.elapsed()`, or duration fields; the collector timestamps span starts and events and readers calculate durations).
//! In `#[cfg(test)]`, instrumentation is captured and asserted exclusively through `telemetry_capture::capture` (`[dev-dependencies]` only, zero production dependency, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache`), while producer, consumer, and deterministic port-contract conformance is proven against `ipc_port::call`, `ipc_port::port_substitute`, and `entropy_port::port_substitute`, and untrusted wire framing is exercised by `fuzz/fuzz_targets/adapter.rs` seeded from shrinking malformed-wire-frame generators with persisted regression replay.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `XA-02@v2`
//! - `XA-04`
//! - `XA-09@v2`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero `Arc` or `Rc` inside owned value or error types, deterministic `BTreeMap` and `BTreeSet` collections, and form-descriptor-only `Debug` rendering):
//! - Instrumentation, wire-framing, and audit-ceiling constants:
//!   - `UNIX_SOCKET_ADAPTER_TRACING_TARGET: &str = "adapter_ipc_unix_socket::adapter"` — fixed `tracing` target for every adapter span and event (`RO-04`, `RO-05@v2`).
//!   - `UNIX_SOCKET_WIRE_ENCODING_VERSION_V1: u8 = 1_u8` — additive wire version byte carried in the leading positional slot of every canonical Unix socket wire frame (`XA-01@v2`).
//!   - `UNIX_SOCKET_WIRE_FRAME_FIELD_COUNT: usize = 6` — fixed positional `FieldFrameSchema` arity (`Uint8` wire version, `Uint8` `IpcFrameDirection::wire_code`, `Uint8` `IpcOperationIdentifier::wire_code`, `Bytes32` correlation ID, `Bytes(0..=105)` optional `StageIdempotencyKey` wire block, and `Bytes(0..=MAX_IPC_PAYLOAD_BODY_BYTES)` opaque payload body) encoded and decoded solely through `FieldFrameCodec` from [`canonical_codec::field_frame`].
//!   - `MAX_UNIX_SOCKET_CONSENT_TRACE_RECORDS: usize = 4_096` — hard retention ceiling on in-memory `UnixSocketConsentTraceRecord` snapshots preventing unbounded audit-buffer growth (`XA-01@v2`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, each declaring `ALL` in strictly ascending `Ord` order and total canonical lowercase snake-case `const fn name(self) -> &'static str`):
//!   - `UnixSocketPromptDecision` (`Approved` `"approved"`, `Declined` `"declined"`, `ALL: [Self; 2]`) — closed daemon-owned interactive `XA-02@v2` presence confirmation outcome.
//!   - `UnixSocketTransportMode` (`PrivateUnixDomainSocket` `"private_unix_domain_socket"`, `InjectedLocalExchange` `"injected_local_exchange"`, `ALL: [Self; 2]`) — closed transport mode identifier for secret-free diagnostics and telemetry.
//! - Pure pre-parse-bounded wire-frame encoder and decoder (four-slot standalone signatures, zero OS handles, shared by `UnixSocketIpcAdapter` and `fuzz/fuzz_targets/adapter.rs`):
//!   - `EncodeUnixSocketWireFrameDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `EncodeUnixSocketWireFrameParams { pub frame_bound: IpcFrameBoundFormDescriptor }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `EncodeUnixSocketWireFramePayload { pub view: IpcFrameEnvelopeView }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `EncodeUnixSocketWireFrameReturn = Result<Vec<u8>, UnixSocketIpcError>`, `EncodeUnixSocketWireFrameFn = fn(&EncodeUnixSocketWireFrameDeps, EncodeUnixSocketWireFrameParams, EncodeUnixSocketWireFramePayload) -> EncodeUnixSocketWireFrameReturn`, and `pub fn encode_unix_socket_wire_frame(deps: &EncodeUnixSocketWireFrameDeps, params: EncodeUnixSocketWireFrameParams, payload: EncodeUnixSocketWireFramePayload) -> EncodeUnixSocketWireFrameReturn`.
//!   - `DecodeUnixSocketWireFrameDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `DecodeUnixSocketWireFrameParams { pub direction: IpcFrameDirection, pub frame_bound: IpcFrameBoundFormDescriptor }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `DecodeUnixSocketWireFrameReturn = Result<IpcFrameEnvelopeView, UnixSocketIpcError>`, `DecodeUnixSocketWireFrameFn = fn(&DecodeUnixSocketWireFrameDeps, DecodeUnixSocketWireFrameParams, &[u8]) -> DecodeUnixSocketWireFrameReturn`, and `pub fn decode_unix_socket_wire_frame(deps: &DecodeUnixSocketWireFrameDeps, params: DecodeUnixSocketWireFrameParams, payload: &[u8]) -> DecodeUnixSocketWireFrameReturn`.
//!   - Rationale: prepending the `4`-byte big-endian `u32` wire frame length prefix (`IPC_FRAME_LENGTH_PREFIX_BYTES`) ahead of `FieldFrameCodec` bytes lets `decode_unix_socket_wire_frame` enforce `IpcFrameBoundFormDescriptor::check_pre_parse_frame_size` before allocating or parsing any untrusted wire field (`XA-01@v2`, `XA-09@v2`).
//! - Daemon-owned interactive presence prompt collaborator trait (`Send + Sync`, `dyn`-compatible, zero generic methods, zero `async fn`, zero raw nonce bytes):
//!   - `UnixSocketPresencePromptRequest { pub operation: IpcOperationIdentifier, pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH], pub principal: PrincipalId, pub confirmation_surface: IpcPresenceConfirmationSurface, pub nonce_digest: KeyedDigest, pub expires_at_unix_millis: u64 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`).
//!   - `UnixSocketPresencePromptReturn = Result<UnixSocketPromptDecision, UnixSocketIpcError>`, `UnixSocketPresencePromptFuture<'a> = Pin<Box<dyn Future<Output = UnixSocketPresencePromptReturn> + Send + 'a>>`, and `pub trait IUnixSocketPresencePrompt: Send + Sync { fn confirm_presence<'a>(&'a self, request: UnixSocketPresencePromptRequest) -> UnixSocketPresencePromptFuture<'a>; }`.
//! - Private-handle-confining local Unix socket transport collaborator trait (`Send + Sync`, `dyn`-compatible, zero OS file descriptors or `tokio` types on the public surface):
//!   - `UnixSocketPeerVerificationOutcome { pub authenticated_principal: Option<PrincipalId>, pub peer_credentials_verified: bool }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
//!   - `UnixSocketWireExchangeRequest { pub endpoint_label: IpcEndpointLabel, pub frame_bound: IpcFrameBoundFormDescriptor, pub control_auth_mechanism: IpcPrincipalAuthMechanism, pub outbound_wire_bytes: Vec<u8> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
//!   - `UnixSocketWireExchangeResponse { pub peer_verification: UnixSocketPeerVerificationOutcome, pub response_wire_bytes: Vec<u8> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
//!   - `UnixSocketWireExchangeReturn = Result<UnixSocketWireExchangeResponse, UnixSocketIpcError>`, `UnixSocketWireExchangeFuture<'a> = Pin<Box<dyn Future<Output = UnixSocketWireExchangeReturn> + Send + 'a>>`, `UnixSocketExchangeFinalizeRequest { pub endpoint_label: IpcEndpointLabel, pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH], pub presence_committed: bool }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), `UnixSocketExchangeFinalizeReturn = Result<(), UnixSocketIpcError>`, `UnixSocketExchangeFinalizeFuture<'a> = Pin<Box<dyn Future<Output = UnixSocketExchangeFinalizeReturn> + Send + 'a>>`, and `pub trait IUnixSocketTransport: Send + Sync { fn exchange_frame<'a>(&'a self, request: UnixSocketWireExchangeRequest) -> UnixSocketWireExchangeFuture<'a>; fn finalize_exchange<'a>(&'a self, request: UnixSocketExchangeFinalizeRequest) -> UnixSocketExchangeFinalizeFuture<'a>; }`.
//!   - Rationale: keeping OS Unix socket descriptors, `tokio::net::UnixStream` / `UnixListener`, `SO_PEERCRED` / `getpeereid` credential inspection, and POSIX `0o700` / `0o600` inode enforcement inside the private `#[cfg(unix)]` transport built by `UnixSocketIpcAdapter::try_new_live_unix_socket` while accepting `Arc<dyn IUnixSocketTransport>` in `UnixSocketIpcAdapter::try_new` keeps OS handles strictly confined and lets deterministic contract and telemetry tests exercise every outer-edge refusal and transport fault across Linux, macOS, and Windows.
//! - Presence-nonce issuance records, audit snapshot, and `UnixSocketIpcAdapter` (`Send + Sync + 'static`, `!Clone`, `!Copy`, manual form-descriptor-only `std::fmt::Debug`, single `std::sync::Mutex` state holder with zero lock guard held across `.await`):
//!   - `UnixSocketControlAuthTokenMap = BTreeMap<SecretFormDescriptor, SecretWrapper>`, `SharedUnixSocketPresencePrompt = Arc<dyn IUnixSocketPresencePrompt>`, and `SharedUnixSocketTransport = Arc<dyn IUnixSocketTransport>`.
//!   - `UnixSocketIpcAdapterConstructorParams { pub settings: UnixSocketIpcSettings, pub declaration_bundle: UnixSocketIpcDeclarationBundle, pub fingerprint_digest_key: SecretWrapper, pub control_auth_tokens: UnixSocketControlAuthTokenMap, pub entropy_deps: Option<EntropyCallDeps>, pub presence_prompt: Option<SharedUnixSocketPresencePrompt>, pub transport: SharedUnixSocketTransport }` (manual form-descriptor-only `Debug`).
//!   - `UnixSocketLiveAdapterConstructorParams { pub settings: UnixSocketIpcSettings, pub declaration_bundle: UnixSocketIpcDeclarationBundle, pub runtime_directory: std::path::PathBuf, pub fingerprint_digest_key: SecretWrapper, pub control_auth_tokens: UnixSocketControlAuthTokenMap, pub entropy_deps: Option<EntropyCallDeps>, pub presence_prompt: Option<SharedUnixSocketPresencePrompt> }` (manual form-descriptor-only `Debug`).
//!   - `IssuePresenceNonceParams { pub operation: IpcOperationIdentifier, pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH], pub principal: PrincipalId, pub allowed_surface: IpcPresenceConfirmationSurface, pub idempotency_key: StageIdempotencyKey, pub issued_at_unix_millis: u64 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), `IssuePresenceNonceReturn = Result<SingleUsePresenceNonce, UnixSocketIpcError>`, and `IssuePresenceNonceFuture<'a> = Pin<Box<dyn Future<Output = IssuePresenceNonceReturn> + Send + 'a>>`.
//!   - `UnixSocketConsentTraceRecord { pub operation: IpcOperationIdentifier, pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH], pub principal: PrincipalId, pub confirmation_surface: Option<IpcPresenceConfirmationSurface>, pub nonce_digest: Option<KeyedDigest>, pub recorded_at_unix_millis: u64, pub confirmed: bool }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`).
//!   - `UnixSocketAdapterSnapshot { pub member_id: IpcIdentifier, pub transport_mode: UnixSocketTransportMode, pub active_connections: u16, pub inbound_queue_depth: u16, pub pending_presence_nonce_count: usize, pub consumed_presence_nonce_count: usize, pub recorded_consent_traces: Vec<UnixSocketConsentTraceRecord>, pub completed_call_count: u64 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
//!   - `UnixSocketIpcAdapterReturn = Result<UnixSocketIpcAdapter, UnixSocketIpcError>` and `UnixSocketAdapterSnapshotReturn = Result<UnixSocketAdapterSnapshot, UnixSocketIpcError>`.
//!   - `UnixSocketIpcAdapter` exposing `try_new`, `try_new_live_unix_socket`, `settings(&self) -> &UnixSocketIpcSettings`, `declaration_bundle(&self) -> &UnixSocketIpcDeclarationBundle`, `transport_mode(&self) -> UnixSocketTransportMode`, `snapshot(&self) -> UnixSocketAdapterSnapshotReturn`, `issue_presence_nonce<'a>(&'a self, params: IssuePresenceNonceParams) -> IssuePresenceNonceFuture<'a>`, and implementing `IIpcPort` from [`ipc_port::port`].
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and `build_*` builders for `EncodeUnixSocketWireFrameDeps`, `EncodeUnixSocketWireFrameParams`, `EncodeUnixSocketWireFramePayload`, `DecodeUnixSocketWireFrameDeps`, `DecodeUnixSocketWireFrameParams`, `UnixSocketPresencePromptRequest`, `UnixSocketPeerVerificationOutcome`, `UnixSocketWireExchangeRequest`, `UnixSocketWireExchangeResponse`, `UnixSocketExchangeFinalizeRequest`, `IssuePresenceNonceParams`, `UnixSocketConsentTraceRecord`, and `UnixSocketAdapterSnapshot` (zero enum builders on closed sets `UnixSocketPromptDecision` and `UnixSocketTransportMode`, zero `Default` bounds on generic parameters).
//!   - Shrinking `proptest` malformed-wire-frame byte generators (`arb_malformed_unix_socket_wire_frame_bytes`) producing empty, truncated-prefix, oversized-prefix, truncated-body, unsupported-version, invalid-direction, invalid-operation, trailing-byte, and malformed-idempotency-key frames, with persisted minimal regression fixtures replayed ahead of seeded generation in `test.rs` and feeding `fuzz/fuzz_targets/adapter.rs`.
//!   - `#[cfg(test)]` verification covering `run_ipc_producer_contract`, `run_ipc_consumer_contract`, and `run_ipc_port_contract` from `ipc_port::call` and `ipc_port::port_substitute`, inner `entropy_port::call` issuance over `entropy_port::port_substitute`, live POSIX `0o700`/`0o600` Unix domain socket round-trip and permission-rejection tests on `#[cfg(unix)]`, cancel-safety tests verifying RAII counter release and unconsumed nonce preservation, and secret-free zero-duration `tracing` span and event assertions exclusively via `telemetry_capture::capture`.
//!
//! Branches (closed-set identifiers canonical `Ord`, `ALL`, `name`, and `Display` across `UnixSocketPromptDecision` and `UnixSocketTransportMode`):
//! - `BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-NAME`: Condition: `ALL`, `name(self)`, and `std::fmt::Display` are evaluated across `UnixSocketPromptDecision` and `UnixSocketTransportMode`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending `ALL` order, exhaustive `match` maps every variant to its canonical lowercase snake-case `&'static str` spelling, and `Display` writes `self.name()`.
//!   Dependency: `Ord::cmp` and `std::fmt::Formatter::write_str`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name` / `Display` emit each variant's exact canonical spelling.
//!
//! Branches (`encode_unix_socket_wire_frame` and `decode_unix_socket_wire_frame`):
//! - `BRANCH-WIRE-ENCODE-BOUND-OR-SCHEMA-REFUSAL`: Condition: `params.frame_bound.validate()` fails, `payload.view` violates `IpcFrameEnvelopeView` invariants (zero `correlation_id`, payload exceeding `MAX_IPC_PAYLOAD_BODY_BYTES`, or missing/unexpected `StageIdempotencyKey`), or the `FieldFrameCodec`-encoded frame length fails `params.frame_bound.check_pre_parse_frame_size` (`payload.view.direction`).
//!   Decision: validates `frame_bound`, constructs the canonical `6`-field `FieldFrame` over `FieldFrameSchema`, encodes via `FieldFrameCodec::encode_frame`, and enforces `max_inbound_frame_bytes` / `max_outbound_frame_bytes` before prepending the `4`-byte big-endian `u32` length prefix (`XA-01@v2`, `XA-09@v2`).
//!   Dependency: `IpcFrameBoundFormDescriptor::validate`, `IpcFrameBoundFormDescriptor::check_pre_parse_frame_size`, `FieldFrameSchema::try_new`, `FieldFrame::try_new`, and `FieldFrameCodec::encode_frame` from [`canonical_codec::field_frame`].
//!   Outcome: returns `Err(UnixSocketIpcError)` carrying `PreParseFrameBoundExceeded` or `BoundaryDeclaration` with empty `IpcUnconsumedInputs`.
//! - `BRANCH-WIRE-ENCODE-VALID`: Condition: `params.frame_bound` and `payload.view` conform and the canonical `FieldFrameCodec` encoding lies within `1..=max_bound_bytes`.
//!   Decision: prepends the `4`-byte big-endian `u32` byte length of the encoded `FieldFrame` ahead of the canonical `FieldFrameCodec` bytes using checked arithmetic (`usize::checked_add`, `u32::try_from`) (`XA-01@v2`).
//!   Dependency: `FieldFrameCodec::encode_frame` from [`canonical_codec::field_frame`], `u32::try_from`, and `usize::checked_add`.
//!   Outcome: returns `Ok(Vec<u8>)` holding `[length_be_u32 || canonical_field_frame_bytes]`.
//! - `BRANCH-WIRE-DECODE-PREFIX-TRUNCATED-OR-BOUND-EXCEEDED`: Condition: `payload.len() < IPC_FRAME_LENGTH_PREFIX_BYTES` (`4`), or the big-endian `u32` length prefix in `payload[0..4]` is `0` (`EmptyFrame`) or exceeds `params.frame_bound.check_pre_parse_frame_size(params.direction)` (`PreParseFrameBoundExceeded`), or `payload.len() - 4 != declared_frame_bytes` (`TruncatedEncoding` / `TrailingBytes`).
//!   Decision: inspects only the `4`-byte length prefix and slice length strictly BEFORE allocating or invoking `FieldFrameCodec::decode_frame`, refusing oversized, empty, truncated, or trailing-byte wire inputs fail-closed (`XA-01@v2`, `XA-09@v2`).
//!   Dependency: `u32::from_be_bytes`, `usize::try_from`, `usize::checked_sub`, and `IpcFrameBoundFormDescriptor::check_pre_parse_frame_size` from [`ipc_port::declaration`].
//!   Outcome: returns `Err(UnixSocketIpcError)` carrying `PreParseFrameBoundExceeded` or `BoundaryDeclaration`.
//! - `BRANCH-WIRE-DECODE-FIELD-FRAME-OR-SEMANTIC-REFUSAL`: Condition: the length prefix conforms and `FieldFrameCodec::decode_frame` fails, or decoded fields carry an unsupported wire version (`!= 1_u8`), unknown or mismatched `IpcFrameDirection` wire code, unknown `IpcOperationIdentifier` wire code, zero `correlation_id`, invalid `StageIdempotencyKey` bytes, or idempotency-key policy mismatch.
//!   Decision: decodes the bounded slice through `FieldFrameCodec::decode_frame` against the `6`-field `FieldFrameSchema`, admits closed-set wire codes via `IpcFrameDirection::try_from_wire_code` and `IpcOperationIdentifier::try_from_wire_code`, and validates `StageIdempotencyKey` and correlation invariants (`XA-01@v2`, `XA-09@v2`).
//!   Dependency: `FieldFrameCodec::decode_frame` from [`canonical_codec::field_frame`], `IpcFrameDirection::try_from_wire_code`, `IpcOperationIdentifier::try_from_wire_code`, and `StageIdempotencyKey::try_new` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(UnixSocketIpcError)` carrying `BoundaryDeclaration` or `IdempotencyPrimitive`.
//! - `BRANCH-WIRE-DECODE-VALID`: Condition: the `4`-byte length prefix, `FieldFrameCodec::decode_frame`, wire version (`1_u8`), direction, operation, non-zero `correlation_id`, optional `StageIdempotencyKey`, and payload body all conform.
//!   Decision: assembles `IpcFrameEnvelopeView` with exact decoded direction, operation, `correlation_id`, `idempotency_key`, and `payload_body` (`XA-01@v2`).
//!   Dependency: `FieldFrameCodec::decode_frame` from [`canonical_codec::field_frame`].
//!   Outcome: returns `Ok(IpcFrameEnvelopeView)`.
//!
//! Branches (`UnixSocketIpcAdapter::try_new`, `try_new_live_unix_socket`, `snapshot`, and secret-free `Debug`):
//! - `BRANCH-ADAPTER-TRY-NEW-SETTINGS-BUNDLE-OR-KEY-MISMATCH`: Condition: `params.declaration_bundle.plan_parameters() != params.settings.plan_parameters()`, `params.declaration_bundle.control_auth_mechanism() != params.settings.control_auth_mechanism()`, `params.fingerprint_digest_key.form_descriptor().material_kind() != SecretMaterialKind::VerificationSecret`, a `UserOnlyTokenFile` token in `params.control_auth_tokens` is missing or mismatched against `params.declaration_bundle.control_auth_token_secret_form()`, `UnixSocketInnerEntropySelection::PresenceNonceDraw` is active while `params.entropy_deps.is_none()` or `params.presence_prompt.is_none()`, or `UnixSocketInnerEntropySelection::NotRequired` is active while `params.entropy_deps.is_some()` or `params.presence_prompt.is_some()`.
//!   Decision: enforces strict alignment between admitted [`crate::settings`], sealed [`crate::declaration`], memory-only `VerificationSecret` wrappers from [`boundary_wrappers::secret_wrapper`], and least-authority inner `entropy-port` / presence-prompt collaborators before constructing the adapter (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
//!   Dependency: `UnixSocketIpcSettings`, `UnixSocketIpcDeclarationBundle`, `SecretWrapper::form_descriptor`, and `SecretFormDescriptor::material_kind`.
//!   Outcome: returns `Err(UnixSocketIpcError)` carrying `BoundaryDeclaration` with empty `IpcUnconsumedInputs`.
//! - `BRANCH-ADAPTER-TRY-NEW-LIVE-PLATFORM-OR-DIR-REFUSAL`: Condition: `try_new_live_unix_socket` runs on a non-Unix host (`#[cfg(not(unix))]`) where POSIX Unix domain sockets are unavailable, or on `#[cfg(unix)]` the private runtime directory fails owner-only `0o700` creation/permission verification or socket `0o600` binding.
//!   Decision: confines OS filesystem and socket setup failures locally without leaking raw descriptors or paths into the error (`XA-02@v2`, `XA-04`, `XA-09@v2`).
//!   Dependency: OS socket/directory verification on `#[cfg(unix)]`.
//!   Outcome: returns `Err(UnixSocketIpcError)` carrying `OsTransport { operation: RuntimeDirectorySetup | SocketBindAndListen, failure_kind: PermissionOrOwnershipViolation | EndpointUnavailable, deadline_millis: None }`.
//! - `BRANCH-ADAPTER-TRY-NEW-VALID-SNAPSHOT-AND-DEBUG`: Condition: all constructor invariants pass (and on `try_new_live_unix_socket` under `#[cfg(unix)]` the `0o700` directory and `0o600` socket bind cleanly); callers then inspect `settings`, `declaration_bundle`, `transport_mode`, `snapshot`, or `std::fmt::Debug`.
//!   Decision: initializes single-`Mutex` `UnixSocketAdapterState` with zero active connections, zero queued frames, empty pending/consumed nonce sets, empty consent trace, and `completed_call_count: 0`; `snapshot` acquires and drops the `MutexGuard` synchronously (failing closed with `OsTransport { failure_kind: TransportClosed, .. }` if poisoned), and `Debug` renders member ID, endpoint label, transport mode, and `SecretFormDescriptor` keys alone with zero raw secret or nonce bytes (`XA-01@v2`, `XA-04`).
//!   Dependency: `std::sync::Mutex::lock` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `Ok(UnixSocketIpcAdapter)`, `Ok(UnixSocketAdapterSnapshot)` (or `Err(UnixSocketIpcError)` on poisoned lock), and secret-free `Debug` output.
//!
//! Branches (`UnixSocketIpcAdapter::issue_presence_nonce`):
//! - `BRANCH-ISSUE-NONCE-ESCALATION-OR-INPUT-REFUSAL`: Condition: `self.declaration_bundle.inner_entropy_selection()` is `NotRequired`, `!params.operation.requires_local_presence()`, `!self.settings.allowed_operations().contains(&params.operation)`, `!self.settings.required_presence_surfaces().contains(&params.allowed_surface)`, `params.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH]`, `params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, or `params.issued_at_unix_millis.checked_add(presence_ttl_millis)` overflows.
//!   Decision: opens the `tracing` span (`stage_id = "presence.issue_nonce"`, `member_id = "unix_socket"`, `endpoint_label`, `run_key`), refuses invalid escalation or nonce issuance parameters fail-closed before calling `entropy-port`, and emits a structured error outcome event (`XA-02@v2`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `UnixSocketIpcDeclarationBundle::inner_entropy_selection`, `IpcOperationIdentifier::requires_local_presence`, `u64::checked_add`, and `tracing`.
//!   Outcome: returns `IssuePresenceNonceFuture` resolving to `Err(UnixSocketIpcError)` carrying `BoundaryDeclaration`.
//! - `BRANCH-ISSUE-NONCE-PENDING-CEILING-REACHED`: Condition: escalation parameters conform and acquiring the synchronous `MutexGuard` finds `pending_presence_nonces.len() >= usize::from(max_pending_presence_nonces)` (after pruning entries expired at `params.issued_at_unix_millis`).
//!   Decision: drops the `MutexGuard` synchronously, emits a setting-named `tracing` bound event (`setting = "max_pending_presence_nonces"`) plus structured error outcome event, and refuses unbounded pending nonce allocation (`XA-02@v2`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `std::sync::Mutex::lock` and `tracing`.
//!   Outcome: returns `IssuePresenceNonceFuture` resolving to `Err(UnixSocketIpcError)` carrying `ResourceCeilingReached { ceiling_kind: PendingPresenceNonces, limit }`.
//! - `BRANCH-ISSUE-NONCE-INNER-ENTROPY-ERROR`: Condition: pending-nonce capacity is available, `accept_entropy` and `EntropyRequestProduct::encode` succeed over the narrowed `PresenceNonceDraw` scope, and awaiting `call_entropy` under `request_deadline_millis` (`tokio::time::timeout`) returns `Err(entropy_error)` (or elapses deadline before draw).
//!   Decision: runs the inner `call_entropy` inside a child `tracing` span (`member_id = "os"`) with zero lock guard held across `.await`, emits a setting-named deadline event (`setting = "request_deadline_millis"`) on timeout or preserves `entropy_error` unchanged via `UnixSocketIpcError::from_inner_entropy`, and emits the structured error outcome event (`XA-02@v2`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_entropy` from [`entropy_port::acceptance`], `call_entropy` from [`entropy_port::call`], `tokio::time::timeout`, `UnixSocketIpcError::from_inner_entropy`, and `tracing`.
//!   Outcome: returns `IssuePresenceNonceFuture` resolving to `Err(UnixSocketIpcError)` with `inner_entropy_error() == Some(&entropy_error)` (or `OsTransport { operation: PresenceNonceGeneration, failure_kind: CallDeadlineExceeded, .. }` on timeout).
//! - `BRANCH-ISSUE-NONCE-SUCCESS`: Condition: inner `call_entropy` resolves to `Ok(entropy_output)` passing `EntropyDrawProduct::decode_receipt(draw_form)`, `SingleUsePresenceNonce::try_new` encodes the daemon-issued pending nonce, and registering its `KeyedDigest` in `pending_presence_nonces` inside a synchronous `MutexGuard` succeeds (dropped before returning).
//!   Decision: zeroizes the temporary `EntropyDrawView` on drop, records only the `KeyedDigest` and expiry metadata in `pending_presence_nonces` (never raw nonce bytes), emits a secret-free structured success outcome event in the span, and returns the move-only `SingleUsePresenceNonce` (`XA-02@v2`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `EntropyDrawProduct::decode_receipt` from [`entropy_port::declaration`], `SingleUsePresenceNonce::try_new` and `SingleUsePresenceNonce::keyed_digest` from [`ipc_port::declaration`], `std::sync::Mutex::lock`, and `tracing`.
//!   Outcome: returns `IssuePresenceNonceFuture` resolving to `Ok(SingleUsePresenceNonce)`.
//!
//! Branches (`UnixSocketIpcAdapter::invoke` implementing `IIpcPort`):
//! - `BRANCH-INVOKE-ZERO-TIMESTAMP-OR-PRE-PARSE-BOUND-EXCEEDED`: Condition: `payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`ZeroTimestamp`), or `u32::try_from(payload.input.inbound_frame.encoded_byte_length())` fails `params.plan_params.frame_bound().check_pre_parse_frame_size(IpcFrameDirection::Inbound)` (`PreParseFrameBoundExceeded` or `BoundaryDeclaration`).
//!   Decision: enters the `tracing` span (`run_key`, `stage_id`, `member_id = "unix_socket"`, `endpoint_label`), checks clock observation and pre-parse inbound frame size strictly BEFORE acquiring slots or decoding wrapped bytes, emits a setting-named bound event (`setting = "max_inbound_frame_bytes"`) when exceeded plus a structured error outcome event, and returns unconsumed move-only inputs intact (`XA-01@v2`, `XA-04`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `IpcFrameEnvelopeProduct::encoded_byte_length`, `IpcFrameBoundFormDescriptor::check_pre_parse_frame_size`, `IpcError::from_pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Err(IpcError)` (`ValueRefusal`, `ZeroTimestamp` or `PreParseFrameBoundExceeded`) carrying unconsumed `Some(caller_principal)` and `presence_nonce` by move.
//! - `BRANCH-INVOKE-QUEUE-OR-CONNECTION-CEILING-SATURATED`: Condition: pre-parse size passes and acquiring the synchronous `MutexGuard` finds `inbound_queue_depth >= max_inbound_queue_depth` (`InboundQueueSaturated`) or `active_connections >= max_concurrent_connections` (`UnixSocketIpcError` `ResourceCeilingReached { ceiling_kind: ConcurrentConnections, .. }`).
//!   Decision: drops the `MutexGuard` synchronously, emits a setting-named bound event (`setting = "max_inbound_queue_depth"` or `"max_concurrent_connections"`) plus structured error outcome event, and refuses intake prior to parsing or socket exchange (`XA-01@v2`, `XA-04`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `std::sync::Mutex::lock`, `IpcError::from_pre_effect_refusal`, `UnixSocketIpcError::into_ipc_error`, and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Err(IpcError)` (`ValueRefusal`) carrying unconsumed `Some(caller_principal)` and `presence_nonce` by move.
//! - `BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-AND-RECEIPT-DECODE-REFUSAL`: Condition: bounded queue and connection reservation succeeds (guarded by an RAII cancel-safe drop guard), and pre-decode form validation (`params.accepted_inbound_frame_forms`, `params.authority_binding`, `accept_ipc_forms`) or conformance receipt decoding (`inbound_frame.decode_receipt`, `caller_principal.decode_receipt`, borrow-only `presence_nonce.decode_receipt`) fails.
//!   Decision: checks all slot descriptors through [`ipc_port::acceptance`] strictly prior to calling `decode_receipt`, decodes all present inputs before any single-use commit, emits a structured error outcome event in the span, releases the RAII slot guard, and preserves unconsumed move-only inputs (`XA-01@v2`, `XA-02@v2`, `XA-04`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_ipc_forms` from [`ipc_port::acceptance`], `decode_receipt` methods from [`ipc_port::declaration`], `IpcError::from_pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Err(IpcError)` (`ValueRefusal`, carrying `ReceiptFormRefusal`, `PrincipalFormMismatch`, `ControlTokenFormMismatch`, `PresenceNonceFormMismatch`, `OperationNotPermitted`, `UnselectedIdentifier`, or `BoundaryDeclaration`) with unconsumed move-only inputs intact.
//! - `BRANCH-INVOKE-AUTHORITY-PRINCIPAL-AUTH-OR-FINGERPRINT-REFUSAL`: Condition: all inputs decode cleanly and one of the following fails: `frame_view.operation` is not permitted (`OperationNotPermitted`); caller or plan authority tier is insufficient (`InsufficientCallerAuthority`); `presence_nonce` presence disagrees with `operation.requires_local_presence()` (`OperationDoesNotRequireLocalPresence` or `PresenceConfirmationRequired`); `principal_view.principal != installing_principal` (`PrincipalIdentityMismatch`); `UserOnlyTokenFile` `SecretWrapper` fails constant-time equality (`subtle::ConstantTimeEq`) against `self.control_auth_tokens` (`ControlPrincipalAuthenticationFailed`); or on a mutating operation `frame_view.idempotency_key != Some(payload.idempotency_key)` or `InputFingerprint::verify_matches` fails (`KeyPayloadMismatch`).
//!   Decision: evaluates least-authority isolation, constant-time `VerificationSecret` verification, and mutating `StageIdempotencyKey` / `InputFingerprint` integrity prior to interactive prompts or socket I/O, emits a structured error outcome event carrying `failed_capability`, `recovery_action`, and `countered_threat`, and returns unconsumed inputs by move (`XA-01@v2`, `XA-02@v2`, `XA-04`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `PrincipalId::eq`, `SecretWrapper::expose_secret_bytes`, `subtle::ConstantTimeEq`, `IpcFrameEnvelopeProduct::input_fingerprint`, `InputFingerprint::verify_matches`, `IpcError::from_pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Err(IpcError)` (`ValueRefusal`) carrying unconsumed `Some(caller_principal)` and `presence_nonce` by move.
//! - `BRANCH-INVOKE-PRESENCE-BINDING-TTL-REPLAY-OR-PROMPT-REFUSAL`: Condition: `frame_view.operation.requires_local_presence()` is `true` with decoded `nonce_view` and binding mismatches `operation`, `correlation_id`, `installing_principal`, or `required_presence_surfaces` (`PresenceBindingMismatch`), `observed_at_unix_millis` lies outside `[issued_at_unix_millis, expires_at_unix_millis)` (`PresenceConfirmationExpired`, emitting `setting = "presence_ttl_millis"`), or `nonce_digest` is already in `consumed_presence_nonce_digests` (`AlreadyClaimedSingleUseOutput`);
//!   or awaiting `presence_prompt.confirm_presence` under `request_deadline_millis` (with zero lock guard held across `.await`) returns `Ok(UnixSocketPromptDecision::Declined)` (`PresenceConfirmationRejected`), elapses deadline (`DeadlineExceeded`, emitting `setting = "request_deadline_millis"`), or returns `Err(prompt_error)` (propagated as opaque `UnixSocketIpcError` member source).
//!   Decision: completes all non-consuming binding, TTL, replay, and daemon-owned interactive surface checks strictly BEFORE committing `SingleUsePresenceNonce`, emits structured error and setting-named `tracing` events, and returns unconsumed inputs by move (`XA-02@v2`, `XA-04`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `IUnixSocketPresencePrompt::confirm_presence`, `tokio::time::timeout`, `std::sync::Mutex::lock`, `IpcError::from_pre_effect_refusal`, `UnixSocketIpcError::into_ipc_error`, and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Err(IpcError)` (`ValueRefusal` or `PreEffectFailure`) carrying unconsumed `Some(caller_principal)` and `Some(presence_nonce)` by move.
//! - `BRANCH-INVOKE-PRE-EFFECT-TRANSPORT-OR-PEER-CRED-FAILURE`: Condition: request validation (and, for `ControlPrincipalWithLocalPresence`, interactive prompt approval) passes, outbound request wire framing succeeds via `encode_unix_socket_wire_frame`, and awaiting `transport.exchange_frame` under `tokio::time::timeout(request_deadline_millis)` (with zero lock guard held across `.await`) elapses deadline (`DeadlineExceeded`, emitting `setting = "request_deadline_millis"`), rejects OS peer credentials (`ControlPrincipalAuthenticationFailed { mechanism: OsPeerCredentials }` when `OsPeerCredentials` is active and `!peer_verification.peer_credentials_verified`), returns an invalid/oversized response wire frame (`PreParseFrameBoundExceeded` or `BoundaryDeclaration`), or fails with a pre-effect `UnixSocketIpcError` (`OsTransport` boxed as opaque member source).
//!   Decision: performs the bounded socket exchange strictly BEFORE committing `SingleUsePresenceNonce` so pre-effect transport timeouts, OS peer-credential rejections, and malformed peer responses leave single-use custody intact, emits structured error and setting-named `tracing` events, and returns unconsumed inputs by move (`XA-01@v2`, `XA-02@v2`, `XA-04`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `encode_unix_socket_wire_frame`, `IUnixSocketTransport::exchange_frame`, `decode_unix_socket_wire_frame`, `tokio::time::timeout`, `IpcError::from_pre_effect_refusal`, `UnixSocketIpcError::into_ipc_error`, and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Err(IpcError)` (`ValueRefusal` or `PreEffectFailure`, with `UnixSocketIpcError` reference-downcastable on transport faults) carrying unconsumed `Some(caller_principal)` and `presence_nonce` by move.
//! - `BRANCH-INVOKE-POST-CUSTODY-COMMIT-OR-TRANSPORT-FAULT`: Condition: outbound `IpcFrameEnvelopeProduct` and `IpcPresenceReceiptProduct` are pre-validated, (for `ControlPrincipalWithLocalPresence` operations) `SingleUsePresenceNonce::commit` under `SingleUseCommitMode::OutputEmission` succeeds inside the synchronous `Mutex` block (recording `nonce_digest` in `consumed_presence_nonce_digests` and removing it from `pending_presence_nonces`), the `MutexGuard` is dropped, and awaiting `transport.finalize_exchange` under `tokio::time::timeout(request_deadline_millis)` returns `Err(transport_error)` or elapses deadline (`CallDeadlineExceeded`).
//!   Decision: constructs `IpcError::from_post_custody_member_source` (`IpcPostCustodyDisposition::SettledPostEffect`, `UNIX_SOCKET_IPC_IDENTIFIER`, uniquely owned `Box<UnixSocketIpcError>` with empty `IpcUnconsumedInputs`), emits a setting-named deadline event (`setting = "request_deadline_millis"`) on timeout plus a structured error outcome event in the span (`XA-01@v2`, `XA-02@v2`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SingleUsePresenceNonce::commit` from [`ipc_port::declaration`], `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], `IUnixSocketTransport::finalize_exchange`, `tokio::time::timeout`, `IpcError::from_post_custody_member_source` from [`ipc_port::error`], and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Err(IpcError)` (`SettledPostEffectFailure`, `has_unconsumed_inputs() == false`, `downcast_member_source::<UnixSocketIpcError>().is_some()`).
//! - `BRANCH-INVOKE-NON-PRESENCE-SUCCESS`: Condition: `!frame_view.operation.requires_local_presence()`, pre-decode acceptance, receipt decode, authority, principal authentication, mutating fingerprint, bounded transport `exchange_frame`, outbound `IpcFrameEnvelopeProduct` encoding, and post-commit `transport.finalize_exchange` all succeed.
//!   Decision: inside a synchronous `Mutex` block (dropped before awaiting `transport.finalize_exchange`), increments `completed_call_count` via `u64::checked_add` and appends a bounded `UnixSocketConsentTraceRecord` (`confirmed: true`, `confirmation_surface: None`, `nonce_digest: None`) when `frame_view.operation.requires_consent_trace_record()` is `true`; awaits `transport.finalize_exchange`, releases the RAII slot guard, and emits a secret-free structured success outcome event (`outcome = "ok"`, `presence_outcome = "not_required"`) in the span with zero measured durations (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `IpcFrameEnvelopeProduct::try_new` from [`ipc_port::declaration`], `IUnixSocketTransport::finalize_exchange`, `std::sync::Mutex::lock`, `u64::checked_add`, and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Ok(IpcOutput { outbound_frame, presence_outcome: IpcPresenceConfirmationOutcome::NotRequired })`.
//! - `BRANCH-INVOKE-CONFIRMED-PRESENCE-SUCCESS`: Condition: `frame_view.operation.requires_local_presence()` is `true`, daemon-owned interactive confirmation returned `UnixSocketPromptDecision::Approved`, bounded transport `exchange_frame` succeeded, outbound `IpcFrameEnvelopeProduct` and `IpcPresenceReceiptProduct` (`consent_trace_recorded: true`) validated, `nonce_digest` is unconsumed, and post-commit `transport.finalize_exchange` succeeds.
//!   Decision: inside a synchronous `Mutex` block (dropped before awaiting `transport.finalize_exchange`), verifies non-replay, commits `SingleUsePresenceNonce` once via `SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission }`, moves `nonce_digest` from `pending_presence_nonces` into `consumed_presence_nonce_digests`, appends a bounded `UnixSocketConsentTraceRecord` (`confirmation_surface: Some(surface)`, `nonce_digest: Some(nonce_digest)`, `confirmed: true`), and increments `completed_call_count` via `u64::checked_add`; awaits `transport.finalize_exchange`, releases the RAII slot guard, and emits a secret-free structured success outcome event (`outcome = "ok"`, `presence_outcome = "confirmed"`) in the span with zero measured durations (`XA-02@v2`, `XA-09@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SingleUsePresenceNonce::commit`, `IpcPresenceReceiptProduct::try_new`, and `IpcFrameEnvelopeProduct::try_new` from [`ipc_port::declaration`], `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], `IUnixSocketTransport::finalize_exchange`, `std::sync::Mutex::lock`, `u64::checked_add`, and `tracing`.
//!   Outcome: returns `IpcCallFuture` resolving to `Ok(IpcOutput { outbound_frame, presence_outcome: IpcPresenceConfirmationOutcome::Confirmed(IpcConfirmedPresenceOutput { presence_receipt, commit_receipt }) })`.

mod commit;
mod interface;
mod invoke;
mod live_transport;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_harnesses;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod nonce;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts_and_telemetry;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_nonce_and_config;
#[cfg(test)]
mod test_wire;
mod validate;
mod validate_forms;
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Display, Formatter, Result as FmtResult};
use std::sync::Mutex;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind, SecretWrapper};
use entropy_port::call::EntropyCallDeps;
use ipc_port::declaration::{
    IpcDeclarationError, IpcPrincipalAuthMechanism, MAX_CONTROL_AUTH_TOKEN_BYTES,
    MIN_CONTROL_AUTH_TOKEN_BYTES,
};
use ipc_port::error::IpcUnconsumedInputs;

use crate::declaration::{
    UNIX_SOCKET_IPC_IDENTIFIER, UnixSocketInnerEntropySelection, UnixSocketIpcDeclarationBundle,
};
use crate::error::{
    UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
    UnixSocketOperation, UnixSocketOsFailureKind,
};
use crate::settings::UnixSocketIpcSettings;

pub use self::interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::*;
pub use self::wire::{decode_unix_socket_wire_frame, encode_unix_socket_wire_frame};

impl UnixSocketPromptDecision {
    /// Complete strictly ascending `Ord`-ordered set of closed [`UnixSocketPromptDecision`] variants.
    pub const ALL: [Self; 2] = [Self::Approved, Self::Declined];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Declined => "declined",
        }
    }
}

impl Display for UnixSocketPromptDecision {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.name())
    }
}

impl UnixSocketTransportMode {
    /// Complete strictly ascending `Ord`-ordered set of closed [`UnixSocketTransportMode`] variants.
    pub const ALL: [Self; 2] = [Self::PrivateUnixDomainSocket, Self::InjectedLocalExchange];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrivateUnixDomainSocket => "private_unix_domain_socket",
            Self::InjectedLocalExchange => "injected_local_exchange",
        }
    }
}

impl Display for UnixSocketTransportMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.name())
    }
}

fn boundary_decl_error(err: IpcDeclarationError) -> UnixSocketIpcError {
    UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
        cause: UnixSocketIpcErrorCause::BoundaryDeclaration(err),
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    })
}

fn validate_constructor_invariants(
    settings: &UnixSocketIpcSettings,
    declaration_bundle: &UnixSocketIpcDeclarationBundle,
    fingerprint_digest_key: &SecretWrapper,
    control_auth_tokens: &UnixSocketControlAuthTokenMap,
    entropy_deps: Option<&EntropyCallDeps>,
    presence_prompt: Option<&SharedUnixSocketPresencePrompt>,
) -> Result<(), UnixSocketIpcError> {
    if declaration_bundle.plan_parameters() != settings.plan_parameters() {
        return Err(boundary_decl_error(IpcDeclarationError::EmptyOperationSet));
    }
    if declaration_bundle.control_auth_mechanism() != settings.control_auth_mechanism() {
        return Err(boundary_decl_error(
            IpcDeclarationError::AuthMechanismMismatch {
                expected: declaration_bundle.control_auth_mechanism(),
                actual: settings.control_auth_mechanism(),
            },
        ));
    }
    let key_kind = fingerprint_digest_key.form_descriptor().material_kind();
    if key_kind != SecretMaterialKind::VerificationSecret {
        return Err(boundary_decl_error(
            IpcDeclarationError::ControlTokenMaterialKindInvalid {
                actual_kind: key_kind,
            },
        ));
    }
    for (&key_form, wrapper) in control_auth_tokens {
        if key_form.material_kind() != SecretMaterialKind::VerificationSecret {
            return Err(boundary_decl_error(
                IpcDeclarationError::ControlTokenMaterialKindInvalid {
                    actual_kind: key_form.material_kind(),
                },
            ));
        }
        let len = key_form.declared_byte_length();
        if !(MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES).contains(&len) {
            return Err(boundary_decl_error(
                IpcDeclarationError::ControlTokenLengthOutOfRange {
                    declared_bytes: len,
                    min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
                    max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
                },
            ));
        }
        if wrapper.form_descriptor() != key_form {
            return Err(boundary_decl_error(
                IpcDeclarationError::AuthTokenFormMismatch {
                    expected: key_form,
                    actual: wrapper.form_descriptor(),
                },
            ));
        }
    }
    if declaration_bundle.control_auth_mechanism() == IpcPrincipalAuthMechanism::UserOnlyTokenFile {
        let Some(expected_form) = declaration_bundle.control_auth_token_secret_form() else {
            return Err(boundary_decl_error(
                IpcDeclarationError::MissingAuthTokenForTokenFile,
            ));
        };
        if !control_auth_tokens.contains_key(&expected_form) {
            return Err(boundary_decl_error(
                IpcDeclarationError::MissingAuthTokenForTokenFile,
            ));
        }
    }
    match declaration_bundle.inner_entropy_selection() {
        UnixSocketInnerEntropySelection::PresenceNonceDraw { .. } => {
            if entropy_deps.is_none() || presence_prompt.is_none() {
                return Err(boundary_decl_error(
                    IpcDeclarationError::MissingPresenceSurfaceForEscalation,
                ));
            }
        }
        UnixSocketInnerEntropySelection::NotRequired => {
            if entropy_deps.is_some() || presence_prompt.is_some() {
                return Err(boundary_decl_error(
                    IpcDeclarationError::UnexpectedPresenceSurfaceWithoutEscalation,
                ));
            }
        }
    }
    Ok(())
}

impl UnixSocketIpcAdapter {
    /// Constructs a [`UnixSocketIpcAdapter`] over an injected [`IUnixSocketTransport`] collaborator.
    pub fn try_new(params: UnixSocketIpcAdapterConstructorParams) -> UnixSocketIpcAdapterReturn {
        validate_constructor_invariants(
            &params.settings,
            &params.declaration_bundle,
            &params.fingerprint_digest_key,
            &params.control_auth_tokens,
            params.entropy_deps.as_ref(),
            params.presence_prompt.as_ref(),
        )?;
        Ok(Self {
            settings: params.settings,
            declaration_bundle: params.declaration_bundle,
            transport_mode: UnixSocketTransportMode::InjectedLocalExchange,
            fingerprint_digest_key: params.fingerprint_digest_key,
            control_auth_tokens: params.control_auth_tokens,
            entropy_deps: params.entropy_deps,
            presence_prompt: params.presence_prompt,
            transport: params.transport,
            state: Mutex::new(UnixSocketAdapterState {
                active_connections: 0,
                inbound_queue_depth: 0,
                pending_presence_nonces: BTreeMap::new(),
                consumed_presence_nonce_digests: BTreeSet::new(),
                recorded_consent_traces: Vec::new(),
                completed_call_count: 0,
            }),
        })
    }

    /// Constructs a [`UnixSocketIpcAdapter`] backed by a private owner-only (`0o700`/`0o600`) live POSIX Unix domain socket.
    pub fn try_new_live_unix_socket(
        params: UnixSocketLiveAdapterConstructorParams,
    ) -> UnixSocketIpcAdapterReturn {
        validate_constructor_invariants(
            &params.settings,
            &params.declaration_bundle,
            &params.fingerprint_digest_key,
            &params.control_auth_tokens,
            params.entropy_deps.as_ref(),
            params.presence_prompt.as_ref(),
        )?;
        let transport = live_transport::build_live_unix_socket_transport(
            &params.settings,
            &params.runtime_directory,
        )?;
        Ok(Self {
            settings: params.settings,
            declaration_bundle: params.declaration_bundle,
            transport_mode: UnixSocketTransportMode::PrivateUnixDomainSocket,
            fingerprint_digest_key: params.fingerprint_digest_key,
            control_auth_tokens: params.control_auth_tokens,
            entropy_deps: params.entropy_deps,
            presence_prompt: params.presence_prompt,
            transport,
            state: Mutex::new(UnixSocketAdapterState {
                active_connections: 0,
                inbound_queue_depth: 0,
                pending_presence_nonces: BTreeMap::new(),
                consumed_presence_nonce_digests: BTreeSet::new(),
                recorded_consent_traces: Vec::new(),
                completed_call_count: 0,
            }),
        })
    }

    /// Borrows the admitted [`UnixSocketIpcSettings`].
    #[must_use]
    pub const fn settings(&self) -> &UnixSocketIpcSettings {
        &self.settings
    }

    /// Borrows the sealed [`UnixSocketIpcDeclarationBundle`].
    #[must_use]
    pub const fn declaration_bundle(&self) -> &UnixSocketIpcDeclarationBundle {
        &self.declaration_bundle
    }

    /// Returns the active [`UnixSocketTransportMode`].
    #[must_use]
    pub const fn transport_mode(&self) -> UnixSocketTransportMode {
        self.transport_mode
    }

    /// Captures a secret-free immutable [`UnixSocketAdapterSnapshot`] under a brief synchronous `Mutex` lock.
    pub fn snapshot(&self) -> UnixSocketAdapterSnapshotReturn {
        let guard = self.state.lock().map_err(|_| {
            UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
                cause: UnixSocketIpcErrorCause::OsTransport {
                    operation: UnixSocketOperation::FrameExchange,
                    failure_kind: UnixSocketOsFailureKind::TransportClosed,
                    deadline_millis: None,
                },
                unconsumed_inputs: IpcUnconsumedInputs::empty(),
            })
        })?;
        let snapshot = UnixSocketAdapterSnapshot {
            member_id: UNIX_SOCKET_IPC_IDENTIFIER,
            transport_mode: self.transport_mode,
            active_connections: guard.active_connections,
            inbound_queue_depth: guard.inbound_queue_depth,
            pending_presence_nonce_count: guard.pending_presence_nonces.len(),
            consumed_presence_nonce_count: guard.consumed_presence_nonce_digests.len(),
            recorded_consent_traces: guard.recorded_consent_traces.clone(),
            completed_call_count: guard.completed_call_count,
        };
        drop(guard);
        Ok(snapshot)
    }
}

impl Debug for UnixSocketIpcAdapterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        let token_forms: Vec<SecretFormDescriptor> =
            self.control_auth_tokens.keys().copied().collect();
        f.debug_struct("UnixSocketIpcAdapterConstructorParams")
            .field("endpoint_label", self.settings.endpoint_label())
            .field(
                "control_auth_mechanism",
                &self.settings.control_auth_mechanism(),
            )
            .field(
                "fingerprint_digest_key_form",
                &self.fingerprint_digest_key.form_descriptor(),
            )
            .field("control_auth_token_forms", &token_forms)
            .field("has_entropy_deps", &self.entropy_deps.is_some())
            .field("has_presence_prompt", &self.presence_prompt.is_some())
            .finish()
    }
}

impl Debug for UnixSocketLiveAdapterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        let token_forms: Vec<SecretFormDescriptor> =
            self.control_auth_tokens.keys().copied().collect();
        f.debug_struct("UnixSocketLiveAdapterConstructorParams")
            .field("endpoint_label", self.settings.endpoint_label())
            .field(
                "control_auth_mechanism",
                &self.settings.control_auth_mechanism(),
            )
            .field(
                "fingerprint_digest_key_form",
                &self.fingerprint_digest_key.form_descriptor(),
            )
            .field("control_auth_token_forms", &token_forms)
            .field("has_entropy_deps", &self.entropy_deps.is_some())
            .field("has_presence_prompt", &self.presence_prompt.is_some())
            .finish()
    }
}

impl Debug for UnixSocketIpcAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        let token_forms: Vec<SecretFormDescriptor> =
            self.control_auth_tokens.keys().copied().collect();
        f.debug_struct("UnixSocketIpcAdapter")
            .field("member_id", &UNIX_SOCKET_IPC_IDENTIFIER)
            .field("endpoint_label", self.settings.endpoint_label())
            .field("transport_mode", &self.transport_mode)
            .field(
                "fingerprint_digest_key_form",
                &self.fingerprint_digest_key.form_descriptor(),
            )
            .field("control_auth_token_forms", &token_forms)
            .field("has_entropy_deps", &self.entropy_deps.is_some())
            .field("has_presence_prompt", &self.presence_prompt.is_some())
            .finish()
    }
}
