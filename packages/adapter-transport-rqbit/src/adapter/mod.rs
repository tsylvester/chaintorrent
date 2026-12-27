//! Swarm object transport `ITransportPort` adapter over private `librqbit` `9.0.1` `chaintorrent-overlay`, [`crate::settings`], [`crate::declaration`], [`crate::error`], [`crate::piece_verifier`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::piece_geometry`], [`protocol_products::swarm_locators`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`transport_port::declaration`], [`transport_port::error`], [`transport_port::port`], [`transport_port::acceptance`], and [`transport_port::call`].
//!
//! This top-level adapter folder implements the cohesive dynamically dispatchable `ITransportPort` trait from [`transport_port::port`] for `TransportIdentifier::Rqbit` over the private `librqbit` `9.0.1` workspace overlay (`https://github.com/tsylvester/rqbit`, branch `chaintorrent-overlay` three-hook contract), keeping all `librqbit` session, torrent, peer-socket, and metadata types strictly private inside `adapter-transport-rqbit/adapter`, sharing zero torrent-engine handle with peer discovery, and holding zero production `Default` implementations, zero `unsafe`, zero `Arc` or `Rc` inside error types, zero raw secret bytes per [`boundary_wrappers::secret_wrapper`], and zero single-use wrapper custody per [`boundary_wrappers::single_use_wrapper`] (`TransportFinalityProfile::NonIrreversible`).
//! It creates independent swarm torrents per ciphertext object and per live-parameter-set header-sidecar object (`DeploymentCiphertext`, `HeaderSidecar` bound to `(DeploymentId, ParameterSetDigest)` from [`protocol_products::deployment_identity`], and `RootScopedCiphertext`), owns `bytes64`-root-to-`BitTorrentV1`-locator translation (`SwarmLocatorKind::MerkleStreamNative` reserved for V2; `SW-01@v3`), and injects data-only `CandidatePeerProduct` endpoints from [`protocol_products::swarm_locators`] without importing any discovery adapter.
//! Every received or staged piece and `0`-byte `EmptyObjectRootLeaf` passes through `verify_transport_piece` in [`crate::piece_verifier`] (`CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao` via [`hashing_port::call`]) after `librqbit`'s SHA-1 piece check and before any bytes enter storage or output emission (`SW-01@v3`, `EC-02@v3`).
//! It executes split [`clock_port::call`] direct no-deadline `read_clock` reads and separate future-returning deadlined `wait_clock_retry` exponential-backoff waits (`XA-10@v3`), preserves drop-based cancel safety with zero pre-poll mutation and zero lock guards across `.await` so interrupted transfers halt cleanly at verified piece boundaries (`SW-06@v2`), surfaces secret-free actionable diagnostics (`XA-04@v4`), and reports required spans and structured outcome, retry, deadline, and bound events directly via `tracing` with zero measured durations (`RO-04`, `RO-05@v2`).
//! Test-only instrumentation assertions consume `telemetry-capture/capture` strictly via `[dev-dependencies]` (zero production dependency, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache`), and contract tests wire real in-process `concrete-hashing-ct-merkle` and `concrete-hashing-blake3-bao` alongside `clock-port` `test-support` substitutes to run `run_transport_producer_contract` and `run_transport_consumer_contract` from [`transport_port::call`] and `run_transport_port_contract` from `transport_port::port_substitute`.
//!
//! Requirements:
//! - `SW-01@v3`
//! - `SW-06@v2`
//! - `EC-02@v3`
//! - `XA-04@v4`
//! - `XA-10@v3`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero leaked `librqbit` types, zero raw secret bytes, zero measured durations):
//! - Instrumentation target and setting-event field constants (`RO-04`, `RO-05@v2`, `XA-10@v3`):
//!   - `RQBIT_TRANSPORT_TELEMETRY_TARGET: &str = "adapter_transport_rqbit::adapter"` — fixed `tracing` target attached to every adapter operation span, inner-call span, and structured outcome, retry, deadline, or bound event so `telemetry-capture/capture` filters adapter telemetry deterministically without ambient global noise.
//!   - Rationale for zero duration fields: the collector timestamps span starts and events and computes durations out-of-band, so `adapter-transport-rqbit/adapter` never calls `Instant::now()`, `.elapsed()`, or telemetry-only `MonotonicSample` clock reads and never emits `duration_micros` or `duration_millis` fields.
//! - Adapter constructor parameter struct `RqbitTransportAdapterConstructorParams` (`Debug`, omitting `Clone` and `Default` because `CallClockDeps` from [`clock_port::call`] uniquely owns `Box<dyn IClockPort>` handles):
//!   - `pub settings: RqbitTransportSettings` — pre-fold admitted settings from [`crate::settings`] fixing `holder_scope` (restricted to `SwarmLocatorKind::BitTorrentV1`), `listen_interface`, `listen_port`, `enable_upnp_port_mapping`, `max_peer_connections_per_object`, `max_total_peer_connections`, `peer_encryption_policy`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts`.
//!   - `pub hashing_deps: HashingCallDeps` — constructed [`hashing_port::call`] collaborator map carrying wired `HashingIdentifier::CtMerkle` and `HashingIdentifier::Blake3Bao` members validated against `RqbitInnerHashingSelection::fixed_v1()` from [`crate::declaration`].
//!   - `pub clock_deps: CallClockDeps` — constructed [`clock_port::call`] collaborator map carrying wired `ClockIdentifier::OsClock` with authority permitting direct `MonotonicSample` deadline tracking via `read_clock` and `RetryBackoffWait` backoff waits via `wait_clock_retry` matching `settings` (`XA-10@v3`).
//! - Named adapter construction return alias:
//!   - `RqbitTransportAdapterTryNewReturn = Result<RqbitTransportAdapter, RqbitTransportError>` (direct two-arm return over [`crate::error`] with zero per-function return wrapper struct).
//! - Cohesive swarm transport adapter struct `RqbitTransportAdapter` (`Send + Sync`, custom secret-free metadata-only `std::fmt::Debug`, omitting `Clone` and `Default`):
//!   - Holds private `settings: RqbitTransportSettings` ([`crate::settings`]), private `declaration: RqbitTransportDeclaration` (derived via `declare_rqbit_transport` with `DeclareRqbitTransportPayload::HolderScoped(settings)` from [`crate::declaration`]), private `hashing_deps: HashingCallDeps` ([`hashing_port::call`]), private `clock_deps: CallClockDeps` ([`clock_port::call`]), private `retry_bounds: Option<RetryBackoffBounds>` ([`clock_port::declaration`]; `None` when `settings.max_retry_attempts() == 0`, `Some` when `settings.max_retry_attempts() > 0`), and private `librqbit` `chaintorrent-overlay` session engine state (strictly encapsulated behind private module internals, zero vendor types on any public item).
//!   - Rationale for storing `clock_deps: CallClockDeps` directly on `RqbitTransportAdapter`: `CallClockDeps` is `Send + Sync` and `!Clone`, and `ITransportPort::invoke<'a>(&'a self, ...)` borrows `&'a self` for `'a`, so borrowing `&self.clock_deps` inside the returned `TransportPortCallFuture<'a>` avoids mutex guards across `.await` and avoids reference-counted wrappers.
//!   - Constructed exclusively via `RqbitTransportAdapter::try_new(params: RqbitTransportAdapterConstructorParams) -> RqbitTransportAdapterTryNewReturn`.
//!   - Exposes read-only metadata accessors `pub const fn settings(&self) -> &RqbitTransportSettings` and `pub const fn declaration(&self) -> &RqbitTransportDeclaration`, plus explicit port-handle conversions `pub fn into_owned_port(self) -> OwnedTransportPort` and `pub fn into_shared_port(self) -> SharedTransportPort` over [`transport_port::port`].
//!   - Implements `ITransportPort` from [`transport_port::port`] (`fn invoke<'a>(&'a self, params: TransportPortParams, payload: TransportPortPayload) -> TransportPortCallFuture<'a>`) covering all variants of `TransportOperationKind::ALL` (`TranslateRootToLocator`, `AcquireVerifiedPieces`, and `StageVerifiedObjectForSeeding`) whole with zero pre-poll mutation, zero lock guards across `.await`, and drop-based cancel safety (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`).
//! - Private `librqbit` `chaintorrent-overlay` three-hook integration boundary (strictly private inside `adapter-transport-rqbit/adapter`, zero public vendor types):
//!   - Uses the overlay's three hooks for (a) deterministic BitTorrent v1 torrent metainfo creation and BTIH derivation from verified object bytes without embedding `x.pe=` or raw IP literals, (b) injecting data-only dialable `CandidatePeerProduct` endpoints received in call payloads into independent per-object torrents while enforcing `max_peer_connections_per_object` and `max_total_peer_connections`, and (c) post-SHA-1 piece-verification gating invoking `verify_transport_piece` ([`crate::piece_verifier`]) before any piece enters storage or is emitted to callers.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Handed-collaborator `#[derive(Default)]` overrides struct `RqbitTransportAdapterConstructorParamsOverrides { pub settings: Option<RqbitTransportSettings> }` (omitting handed `hashing_deps` and `clock_deps` because neither has a constant default) and builders `build_rqbit_transport_adapter_constructor_params(hashing_deps: HashingCallDeps, clock_deps: CallClockDeps, overrides: RqbitTransportAdapterConstructorParamsOverrides) -> RqbitTransportAdapterConstructorParams` and `build_rqbit_transport_adapter(hashing_deps: HashingCallDeps, clock_deps: CallClockDeps, overrides: RqbitTransportAdapterConstructorParamsOverrides) -> RqbitTransportAdapter`.
//!
//! Branches (`RqbitTransportAdapter::try_new`, read-only accessors, `into_owned_port`, `into_shared_port`, and `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-NEW-INNER-HASHING-UNWIRED-OR-INCOMPATIBLE`: Condition: `params.hashing_deps.members` omits `HashingIdentifier::CtMerkle` or `HashingIdentifier::Blake3Bao`, or a wired member's `HashingMemberDeclaration` fails `RqbitInnerHashingSelection::fixed_v1().accepts_hashing_member(&member.declaration)`.
//!   Decision: enforces pre-engine inner `hashing-port` presence and compatibility before binding any network socket or starting the `librqbit` session (`SW-01@v3`, `EC-02@v3`).
//!   Dependency: `RqbitInnerHashingSelection::fixed_v1`, `RqbitInnerHashingSelection::accepts_hashing_member` from [`crate::declaration`], `HashingError::new` from [`hashing_port::error`], `RqbitTransportError::from_hashing_error`, `RqbitTransportError::from_declaration_error` from [`crate::error`].
//!   Outcome: returns `Err(RqbitTransportError)` (`Hashing` carrying `UnselectedIdentifier` `HashingError` unchanged when absent, or `Declaration` carrying `RqbitTransportDeclarationError` unchanged when incompatible) with zero sockets bound.
//! - `BRANCH-ADAPTER-NEW-INNER-CLOCK-UNWIRED-OR-SCOPE-REFUSED`: Condition: `params.clock_deps.members.get(&ClockIdentifier::OsClock)` is `None`, `RetryBackoffBounds::try_new` from `params.settings` fails (when `max_retry_attempts > 0`), or `accept_clock_forms` from [`clock_port::acceptance`] refuses `ClockRequestForm::MonotonicSample` under `ClockAuthorityScope::MonotonicReadOnly` or (when `max_retry_attempts > 0`) `ClockRequestForm::RetryBackoffWait(retry_bounds)` under `ClockAuthorityScope::MonotonicReadAndWait` against the wired `ClockDeclaration`.
//!   Decision: verifies split [`clock_port::call`] availability and least-authority scope (`read_clock` for monotonic deadline tracking and `wait_clock_retry` for `XA-10@v3` exponential-backoff waits) before starting the transport engine.
//!   Dependency: `RetryBackoffBounds::try_new` from [`clock_port::declaration`], `accept_clock_forms` from [`clock_port::acceptance`], `ClockError::new` from [`clock_port::error`], `RqbitTransportError::from_clock_error` from [`crate::error`].
//!   Outcome: returns `Err(RqbitTransportError)` (`Clock` carrying `ClockError` unchanged) with zero sockets bound.
//! - `BRANCH-ADAPTER-NEW-ENGINE-BIND-OR-SESSION-FAILED`: Condition: inner hashing and clock checks succeed, and initializing the private `librqbit` `chaintorrent-overlay` session with `params.settings` (`listen_interface`, `listen_port`, `enable_upnp_port_mapping`, `max_peer_connections_per_object`, `max_total_peer_connections`, `peer_encryption_policy`) fails to bind the configured socket, fails to enforce peer encryption, or fails session startup.
//!   Decision: confines every private `librqbit` startup failure into a secret-free bounded `RqbitEngineDiagnosticSummary` and closed `RqbitEngineFaultKind` (`BindPortRefused`, `PeerEncryptionRequired`, `SessionUnavailable`, or `RuntimeTrapContained`) without leaking vendor types (`XA-04@v4`).
//!   Dependency: `declare_rqbit_transport` from [`crate::declaration`], `RqbitEngineDiagnosticSummary::try_new` / `from_static_fault`, `RqbitTransportError::from_engine_fault` from [`crate::error`].
//!   Outcome: returns `Err(RqbitTransportError)` (`Engine` with actionable `RqbitRecoveryAction`).
//! - `BRANCH-ADAPTER-NEW-VALID-AND-PROJECTIONS`: Condition: inner hashing members, split `clock-port` declaration, and private `librqbit` `chaintorrent-overlay` session initialize cleanly (or `settings`, `declaration`, `into_owned_port`, `into_shared_port`, or `std::fmt::Debug` is called on a constructed `RqbitTransportAdapter`).
//!   Decision: stores `settings`, holder-scoped `RqbitTransportDeclaration` from `declare_rqbit_transport`, `hashing_deps`, `clock_deps`, `retry_bounds`, and private session handle; `settings()` and `declaration()` borrow metadata read-only; `into_owned_port` / `into_shared_port` box or `Arc`-wrap `self` as `dyn ITransportPort`; `Debug` formats only `declaration` and `settings` without exposing private engine handles or secrets (`RO-05@v2`).
//!   Dependency: `declare_rqbit_transport` from [`crate::declaration`].
//!   Outcome: returns `Ok(RqbitTransportAdapter)` (or the borrowed metadata reference, `OwnedTransportPort`, `SharedTransportPort`, or secret-free `std::fmt::Result`).
//!
//! Branches (`ITransportPort::invoke` — pre-poll cancel safety, pre-decode gating, and receipt validation):
//! - `BRANCH-INVOKE-DROP-BEFORE-POLL-NO-EFFECT`: Condition: caller invokes `ITransportPort::invoke(&self, params, payload)` and drops the returned `TransportPortCallFuture<'a>` before polling it once.
//!   Decision: defers all span creation, clock reads, receipt validation, `librqbit` calls, and peer activity strictly inside the `async move` future body (`SW-06@v2`).
//!   Dependency: none.
//!   Outcome: performs zero observable state mutation, emits zero `tracing` spans or events, and starts zero network or storage operations.
//! - `BRANCH-INVOKE-HOLDER-SCOPE-REFUSED`: Condition: when polled inside the operation `tracing` span, `self.declaration.holder_scope()` does not permit `params.plan_params` (`operation_kind`, `target_form.object_kind`, `locator_kind`, or `peer_dial_policy`).
//!   Decision: refuses least-authority capability violations ahead of wrapper decoding or `librqbit` engine access, emits a structured outcome event carrying `disposition = "value_refusal"` and `holder_scope_refusal` identifiers (`RO-04`, `RO-05@v2`), and builds `TransportError::holder_scope_refusal` infallibly.
//!   Dependency: `TransportHolderScope` accessors from [`transport_port::declaration`], `TransportError::holder_scope_refusal` from [`transport_port::error`].
//!   Outcome: resolves to `Err(TransportError)` (`TransportDisposition::ValueRefusal`, `TransportRefusalDetail::HolderScopeRefusal`).
//! - `BRANCH-INVOKE-INPUT-ENVELOPE-FORM-MISMATCH`: Condition: holder scope passes, and `DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams { expected_form: params.plan_params.expected_input_form(), actual_form: payload.envelope.form() })` returns `InputEnvelopeFormComparison::Distinct(forms)`.
//!   Decision: refuses mismatched input envelope form descriptors ahead of payload decoding, emits a structured outcome event (`RO-04`, `RO-05@v2`), and builds `TransportError::input_envelope_form_refusal` infallibly.
//!   Dependency: `TransportStagePlanParams::expected_input_form`, `TransportTransferEnvelope::form` from [`transport_port::declaration`], `DistinctInputEnvelopeForms::compare`, `TransportError::input_envelope_form_refusal` from [`transport_port::error`].
//!   Outcome: resolves to `Err(TransportError)` (`TransportDisposition::ValueRefusal`, `TransportRefusalDetail::ReceiptFormRefusal`).
//! - `BRANCH-INVOKE-ACCEPTANCE-REFUSED`: Condition: holder scope and outer envelope form pass, and `accept_transport_composition` from [`transport_port::acceptance`] (called with `dag_provenance: None`, `execution_scope: payload.execution_context.idempotency_key.scope_kind()`, `declaration: self.declaration.member_declaration().clone()`, `holder_scope: Some(self.declaration.holder_scope().clone())`, and slot forms projected from `payload.envelope` ahead of decoding) returns `Err(refusal)` (including unsupported `IdempotencyScopeKind`, V2-reserved `SwarmLocatorKind::MerkleStreamNative`, or `CandidatePeerPolicy::ObservedUnfiltered`).
//!   Decision: refuses unaccepted stage compositions ahead of wrapper decoding or `librqbit` engine access, emits a structured outcome event (`RO-04`, `RO-05@v2`), and maps `refusal` to `TransportError` under `TransportDisposition::ValueRefusal` (`SW-01@v3`).
//!   Dependency: `accept_transport_composition` from [`transport_port::acceptance`], `TransportError::{holder_scope_refusal, input_slot_capability_refusal, slot_relation_refusal, input_envelope_form_refusal}` from [`transport_port::error`].
//!   Outcome: resolves to `Err(TransportError)` (`TransportDisposition::ValueRefusal`).
//! - `BRANCH-INVOKE-RECEIPT-VALIDATION-REFUSED`: Condition: pre-decode acceptance passes, and `payload.envelope.validate_receipt(ValidateTransportTransferEnvelopeParams { accepted_form: params.plan_params.expected_input_form() })` returns `Err(decl_err)`.
//!   Decision: refuses malformed product encodings, out-of-range extents/counts, cross-slot root/extent/identity/locator/peer disagreements, or forbidden relay hints before touching `librqbit`, emits a structured outcome event (`RO-04`, `RO-05@v2`), and wraps `decl_err` intact at `TransportReceiptBoundary::InputEnvelope`.
//!   Dependency: `TransportTransferEnvelope::validate_receipt` from [`transport_port::declaration`], `TransportError::declaration_validation_refusal` from [`transport_port::error`].
//!   Outcome: resolves to `Err(TransportError)` (`TransportDisposition::ValueRefusal`, `TransportRefusalDetail::DeclarationValidation`).
//!
//! Branches (`ITransportPort::invoke` — `TransportOperationKind::TranslateRootToLocator`):
//! - `BRANCH-TRANSLATE-VERIFICATION-OR-HASHING-REFUSED`: Condition: validated `RootToLocatorTranslationEnvelope` is verified piece-by-piece (or as `EmptyObjectRootLeaf`) through `verify_transport_piece` in [`crate::piece_verifier`], and any piece or root leaf returns `Err(PieceVerifierError)` (corrupt Merkle proof, scheme/role mismatch, extent/span divergence, or inner `HashingError`).
//!   Decision: refuses to derive a `BitTorrentV1` locator from unauthenticated bytes (`SW-01@v3`, `EC-02@v3`), lifts `PieceVerifierError` losslessly into `RqbitTransportError` (`from_verification_defect`, `from_hashing_error`, or `from_declaration_error`) and `TransportError` (`into_transport_error`), and emits a structured error outcome event inside the operation span (`RO-04`, `RO-05@v2`, `XA-04@v4`).
//!   Dependency: `verify_transport_piece` from [`crate::piece_verifier`], `RqbitTransportError::{from_verification_defect, from_hashing_error, from_declaration_error, into_transport_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(TransportError)` carrying `&RqbitTransportError` as opaque `MemberSource` with zero locator emitted.
//! - `BRANCH-TRANSLATE-ENGINE-OR-LOCATOR-FAILED`: Condition: all verified bytes pass `verify_transport_piece`, and deriving the private BitTorrent v1 metainfo / `20`-byte SHA-1 BTIH or constructing `SwarmLocatorProduct` / `TransportLocatorTranslationProduct` fails (for example degenerate all-zero BTIH or metainfo fault).
//!   Decision: confines private `librqbit` metainfo faults into `RqbitTransportError::from_engine_fault` (`TorrentMetadataInvalid`), emits a structured error outcome event (`RO-04`, `RO-05@v2`, `XA-04@v4`), and lifts into `TransportError`.
//!   Dependency: `SwarmLocatorProduct::try_new` from [`protocol_products::swarm_locators`], `TransportLocatorTranslationProduct::try_new` from [`transport_port::declaration`], `RqbitTransportError::{from_engine_fault, into_transport_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(TransportError)` carrying `&RqbitTransportError` as opaque `MemberSource`.
//! - `BRANCH-TRANSLATE-SUCCESS`: Condition: all pieces (or `0`-byte `EmptyObjectRootLeaf`) pass `verify_transport_piece`, adapter-owned BitTorrent v1 metainfo derivation yields a valid non-zero `20`-byte BTIH and canonical `magnet:?xt=urn:btih:<40-lowercase-hex>` URI (zero `x.pe=`, zero raw IP literals), and `TransportLocatorTranslationProduct::try_new` binds `target` (`DeploymentCiphertext`, independent per-live-set `HeaderSidecar`, or `RootScopedCiphertext`) to the produced `SwarmLocatorProduct` (`SW-01@v3`, `EC-02@v3`).
//!   Decision: emits a structured success outcome event inside the operation span with zero durations (`RO-04`, `RO-05@v2`) and returns the translated product directly.
//!   Dependency: `verify_transport_piece` from [`crate::piece_verifier`], `SwarmLocatorProduct::try_new` from [`protocol_products::swarm_locators`], `TransportLocatorTranslationProduct::try_new` from [`transport_port::declaration`].
//!   Outcome: resolves to `Ok(TransportFamilyOutput::LocatorTranslated(product))`.
//!
//! Branches (`ITransportPort::invoke` — `TransportOperationKind::AcquireVerifiedPieces`):
//! - `BRANCH-ACQUIRE-EMPTY-OBJECT-ROOT-LEAF`: Condition: validated `PieceAcquisitionTransferEnvelope` targets a `0`-byte object (`PieceAcquisitionSelection::EmptyObjectRootLeaf`, `piece_count == 0`).
//!   Decision: verifies the `0`-byte `EmptyObjectRootLeaf` through `verify_transport_piece` (`PieceVerificationTarget::EmptyObjectRootLeaf`; `SW-01@v3`, `EC-02@v3`), selects the first admitted `BitTorrentV1` locator as `active_locator`, constructs `VerifiedPieceAcquisitionOutput` with `remaining_unfetched_piece_count == 0`, and emits a structured outcome event (`RO-04`, `RO-05@v2`).
//!   Dependency: `verify_transport_piece` from [`crate::piece_verifier`], `VerifiedPieceAcquisitionOutput::try_new` from [`transport_port::declaration`].
//!   Outcome: resolves to `Ok(TransportFamilyOutput::VerifiedPiecesAcquired(output))` on valid root leaf, or `Err(TransportError)` (`RqbitTransportError` `MemberSource`) on verification failure.
//! - `BRANCH-ACQUIRE-PEER-BOUND-AND-MERKLE-REJECTED`: Condition: validated `PieceAcquisitionTransferEnvelope` requests `PieceAcquisitionSelection::MissingPieces { piece_indices }`, injects dialable `CandidatePeerProduct` endpoints (emitting a structured bound-reached event naming `max_peer_connections_per_object` or `max_total_peer_connections` whenever candidate peers exceed configured limits), receives piece bytes through the private `librqbit` `chaintorrent-overlay` torrent after `librqbit`'s SHA-1 piece check, and `verify_transport_piece` rejects any piece (including a SHA-1-passing Merkle-corrupt piece).
//!   Decision: discards the unverified piece immediately before any bytes enter storage or output assembly (`SW-01@v3`, `EC-02@v3`), lifts `PieceVerifierError` into `RqbitTransportError` (`from_verification_defect`, `from_hashing_error`, or `from_declaration_error`) and `TransportError`, and emits a structured error outcome event (`RO-04`, `RO-05@v2`, `XA-04@v4`).
//!   Dependency: `verify_transport_piece` from [`crate::piece_verifier`], `RqbitTransportError::{from_verification_defect, from_hashing_error, from_declaration_error, into_transport_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(TransportError)` (`TransportDisposition::ValueRefusal` on verification/hashing value refusal, opaque `&RqbitTransportError` `MemberSource`) with zero corrupt bytes stored or emitted.
//! - `BRANCH-ACQUIRE-RETRY-BACKOFF-AND-INTERRUPTION`: Condition: during `AcquireVerifiedPieces`, a peer disconnects, no reachable dialable candidate peers remain, or `settings.call_deadline_millis()` elapses (monitored via `read_clock` monotonic ticks from [`clock_port::call`] with zero lock guards held across `.await`); while retries remain within `settings.max_retry_attempts()` and `settings.call_deadline_millis()`, the adapter computes bounded exponential backoff via `RetryBackoffBounds::compute_backoff_delay`, emits a structured retry event naming `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts`, and awaits `wait_clock_retry` from [`clock_port::call`] (`XA-10@v3`); when retries exhaust or the deadline elapses, acquisition halts at the last verified piece boundary.
//!   Decision: builds `TransportResumableWindowProgress` recording verified piece count and `next_missing_piece_index` with zero unauthenticated partial bytes stored or exposed (`SW-06@v2`), emits a structured deadline/interruption event naming `call_deadline_millis` and a structured error outcome event (`RO-04`, `RO-05@v2`, `XA-04@v4`), and lifts `RqbitTransportError::from_transfer_interruption` (or `from_clock_error` if `read_clock` / `wait_clock_retry` itself fails, or `from_engine_fault` on private engine fault) into `TransportError`.
//!   Dependency: `read_clock`, `wait_clock_retry` from [`clock_port::call`], `RetryBackoffBounds::compute_backoff_delay` from [`clock_port::declaration`], `TransportResumableWindowProgress::from_window_state` from [`transport_port::error`], `RqbitTransportError::{from_transfer_interruption, from_clock_error, from_engine_fault, into_transport_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(TransportError)` (`TransportDisposition::PreEffectFailure`, opaque `&RqbitTransportError` `MemberSource` carrying `resumable_progress()` or unchanged inner `ClockError`).
//! - `BRANCH-ACQUIRE-VERIFIED-PIECES-SUCCESS`: Condition: every requested piece in `PieceAcquisitionSelection::MissingPieces { piece_indices }` passes both `librqbit`'s SHA-1 framing check and post-SHA-1 `verify_transport_piece` (`CT-MERKLE-512-4K-V1` or `BLAKE3`/`Bao`) against `target.object_root_product()` and `piece_geometry` within `call_deadline_millis` (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`).
//!   Decision: assembles `VerifiedTransportPiece` entries in strictly ascending `PieceIndex` order and `VerifiedPieceAcquisitionOutput` with checked `remaining_unfetched_piece_count` (`target.piece_count().checked_sub(delivered_count)`), emits a structured success outcome event with zero durations (`RO-04`, `RO-05@v2`), and returns the authenticated output directly.
//!   Dependency: `verify_transport_piece` from [`crate::piece_verifier`], `VerifiedTransportPiece::try_new`, `VerifiedPieceAcquisitionOutput::try_new` from [`transport_port::declaration`].
//!   Outcome: resolves to `Ok(TransportFamilyOutput::VerifiedPiecesAcquired(output))`.
//!
//! Branches (`ITransportPort::invoke` — `TransportOperationKind::StageVerifiedObjectForSeeding`):
//! - `BRANCH-STAGE-VERIFICATION-REFUSED`: Condition: validated `ObjectSeedingTransferEnvelope` submits `VerifiedPieceBatchPayload` (`EmptyObjectRootLeaf` or incremental/complete `Pieces`), and `verify_transport_piece` rejects any supplied piece or root leaf ahead of staging into `librqbit`.
//!   Decision: refuses to stage unauthenticated bytes into the private `librqbit` torrent store (`SW-01@v3`, `EC-02@v3`), lifts `PieceVerifierError` into `RqbitTransportError` and `TransportError`, and emits a structured error outcome event (`RO-04`, `RO-05@v2`, `XA-04@v4`).
//!   Dependency: `verify_transport_piece` from [`crate::piece_verifier`], `RqbitTransportError::{from_verification_defect, from_hashing_error, from_declaration_error, into_transport_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(TransportError)` carrying opaque `&RqbitTransportError` `MemberSource` with zero unverified bytes staged.
//! - `BRANCH-STAGE-RETRY-BACKOFF-OR-ENGINE-INTERRUPTION`: Condition: all supplied pieces pass `verify_transport_piece`, and staging the independent per-object torrent(s) or injecting dialable `CandidatePeerProduct` endpoints (capping connections at `max_peer_connections_per_object` / `max_total_peer_connections` with a setting-named bound event) encounters a transient engine/peer interruption, elapsed `call_deadline_millis` (monitored via `read_clock` and backed off via `wait_clock_retry` under `XA-10@v3`), inner `ClockError`, or private `librqbit` fault.
//!   Decision: halts cleanly without exposing unauthenticated partial bytes (`SW-06@v2`), emits setting-named retry/deadline/bound and error outcome events (`RO-04`, `RO-05@v2`, `XA-04@v4`), and lifts `RqbitTransportError` (`from_transfer_interruption`, `from_clock_error`, or `from_engine_fault`) into `TransportError`.
//!   Dependency: `read_clock`, `wait_clock_retry` from [`clock_port::call`], `TransportResumableWindowProgress::from_window_state` from [`transport_port::error`], `RqbitTransportError::{from_transfer_interruption, from_clock_error, from_engine_fault, into_transport_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(TransportError)` carrying opaque `&RqbitTransportError` `MemberSource`.
//! - `BRANCH-STAGE-SEEDING-SUCCESS`: Condition: all supplied pieces (or `EmptyObjectRootLeaf`) pass `verify_transport_piece`, every admitted `BitTorrentV1` locator in `locators` (`1..=MAX_TRANSPORT_LOCATOR_SET_COUNT`) is registered on its independent private `librqbit` `chaintorrent-overlay` torrent for `target` (`DeploymentCiphertext`, per-live-set `HeaderSidecar`, or `RootScopedCiphertext`), and dialable candidate peers are injected within configured limits (`SW-01@v3`, `SW-06@v2`, `EC-02@v3`).
//!   Decision: constructs `VerifiedSeedStagingOutput` recording `registered_locators`, cumulative `staged_piece_count`, and `complete_object_staged == (staged_piece_count == target.piece_count())`, emits a structured success outcome event with zero durations (`RO-04`, `RO-05@v2`), and returns the receipt directly.
//!   Dependency: `verify_transport_piece` from [`crate::piece_verifier`], `VerifiedSeedStagingOutput::try_new` from [`transport_port::declaration`].
//!   Outcome: resolves to `Ok(TransportFamilyOutput::ObjectStagedForSeeding(output))`.

mod acquire;
mod clock_ops;
mod engine;
mod gates;
mod interface;
mod metainfo;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod operations;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_acquire_retry;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_invoke_gates;
#[cfg(test)]
mod test_operations;
mod verify;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::fmt;
use std::sync::Arc;

use clock_port::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockStagePlanParams, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use tracing::Instrument;
use transport_port::declaration::{TransportFamilyOutput, TransportTransferEnvelope};
use transport_port::port::{
    ITransportPort, OwnedTransportPort, SharedTransportPort, TransportPortCallFuture,
    TransportPortParams, TransportPortPayload,
};

use crate::declaration::{
    DeclareRqbitTransportDeps, DeclareRqbitTransportParams, DeclareRqbitTransportPayload,
    RqbitInnerHashingSelection, RqbitTransportDeclaration, declare_rqbit_transport,
};
use crate::error::{
    RqbitClockErrorParams, RqbitDeclarationErrorParams, RqbitHashingErrorParams,
    RqbitTransportError,
};
use crate::settings::RqbitTransportSettings;

use self::engine::RqbitSessionEngine;

fn validate_inner_hashing_deps(
    hashing_deps: &hashing_port::call::HashingCallDeps,
) -> Result<(), RqbitTransportError> {
    let selection = RqbitInnerHashingSelection::fixed_v1();
    for identifier in HashingIdentifier::ALL {
        let Some(member) = hashing_deps.members.get(&identifier) else {
            let source = HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectRefusal {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    detail: HashingRecoverableRefusalDetail::UnselectedIdentifier { identifier },
                    unconsumed_single_use_inputs: Vec::new(),
                },
            });
            return Err(RqbitTransportError::from_hashing_error(
                RqbitHashingErrorParams {
                    transport_operation: None,
                    hashing_operation: HashingOperationKind::VerifySliceProof,
                    source,
                },
            ));
        };
        selection
            .accepts_hashing_member(&member.declaration)
            .map_err(|error| {
                RqbitTransportError::from_declaration_error(RqbitDeclarationErrorParams {
                    operation_kind: None,
                    error,
                })
            })?;
    }
    Ok(())
}

fn validate_inner_clock_deps(
    clock_deps: &clock_port::call::CallClockDeps,
    settings: &RqbitTransportSettings,
) -> Result<Option<RetryBackoffBounds>, RqbitTransportError> {
    let Some(clock_member) = clock_deps.members.get(&ClockIdentifier::OsClock) else {
        let source = ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            }),
        });
        return Err(RqbitTransportError::from_clock_error(
            RqbitClockErrorParams {
                transport_operation: None,
                clock_operation: ClockOperationKind::MonotonicSample,
                source,
            },
        ));
    };

    accept_clock_forms(
        &AcceptClockFormsDeps {},
        AcceptClockFormsParams {
            declaration: clock_member.declaration.clone(),
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        },
        AcceptClockFormsPayload {
            request_form: ClockRequestForm::MonotonicSample,
        },
    )
    .map_err(|_| {
        let source = ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
        });
        RqbitTransportError::from_clock_error(RqbitClockErrorParams {
            transport_operation: None,
            clock_operation: ClockOperationKind::MonotonicSample,
            source,
        })
    })?;

    if settings.max_retry_attempts() == 0 {
        return Ok(None);
    }

    let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: settings.retry_initial_backoff_millis(),
        max_ceiling_millis: settings.retry_backoff_ceiling_millis(),
        max_attempts: u32::from(settings.max_retry_attempts()),
    })
    .map_err(|_| {
        let source = ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
        });
        RqbitTransportError::from_clock_error(RqbitClockErrorParams {
            transport_operation: None,
            clock_operation: ClockOperationKind::RetryBackoffWait,
            source,
        })
    })?;

    accept_clock_forms(
        &AcceptClockFormsDeps {},
        AcceptClockFormsParams {
            declaration: clock_member.declaration.clone(),
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                requested_form: ClockRequestForm::RetryBackoffWait(retry_bounds),
            },
        },
        AcceptClockFormsPayload {
            request_form: ClockRequestForm::RetryBackoffWait(retry_bounds),
        },
    )
    .map_err(|_| {
        let source = ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
        });
        RqbitTransportError::from_clock_error(RqbitClockErrorParams {
            transport_operation: None,
            clock_operation: ClockOperationKind::RetryBackoffWait,
            source,
        })
    })?;

    Ok(Some(retry_bounds))
}

impl RqbitTransportAdapter {
    /// Validates wired inner `hashing-port` and split `clock-port` collaborators and initializes
    /// the private `librqbit` `chaintorrent-overlay` session engine.
    pub fn try_new(
        params: RqbitTransportAdapterConstructorParams,
    ) -> RqbitTransportAdapterTryNewReturn {
        validate_inner_hashing_deps(&params.hashing_deps)?;
        let retry_bounds = validate_inner_clock_deps(&params.clock_deps, &params.settings)?;
        let engine = RqbitSessionEngine::initialize(&params.settings)?;
        let declaration = declare_rqbit_transport(
            &DeclareRqbitTransportDeps {},
            DeclareRqbitTransportParams {},
            DeclareRqbitTransportPayload::HolderScoped(params.settings.clone()),
        );
        Ok(Self {
            settings: params.settings,
            declaration,
            hashing_deps: params.hashing_deps,
            clock_deps: params.clock_deps,
            retry_bounds,
            engine: RqbitEngineState { inner: engine },
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn from_built_params(params: RqbitTransportAdapterConstructorParams) -> Self {
        let retry_bounds = if params.settings.max_retry_attempts() > 0 {
            RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
                base_delay_millis: params.settings.retry_initial_backoff_millis(),
                max_ceiling_millis: params.settings.retry_backoff_ceiling_millis(),
                max_attempts: u32::from(params.settings.max_retry_attempts()),
            })
            .ok()
        } else {
            None
        };
        let declaration = declare_rqbit_transport(
            &DeclareRqbitTransportDeps {},
            DeclareRqbitTransportParams {},
            DeclareRqbitTransportPayload::HolderScoped(params.settings.clone()),
        );
        let engine = RqbitSessionEngine::from_built_settings(&params.settings);
        Self {
            settings: params.settings,
            declaration,
            hashing_deps: params.hashing_deps,
            clock_deps: params.clock_deps,
            retry_bounds,
            engine: RqbitEngineState { inner: engine },
        }
    }

    /// Borrows the admitted operational [`RqbitTransportSettings`] read-only.
    #[must_use]
    pub const fn settings(&self) -> &RqbitTransportSettings {
        &self.settings
    }

    /// Borrows the holder-scoped [`RqbitTransportDeclaration`] read-only.
    #[must_use]
    pub const fn declaration(&self) -> &RqbitTransportDeclaration {
        &self.declaration
    }

    #[cfg(test)]
    pub(super) fn set_contract_test_declaration(
        &mut self,
        member_declaration: transport_port::declaration::TransportDeclaration,
    ) {
        self.declaration = crate::declaration::build_rqbit_transport_declaration(
            crate::declaration::RqbitTransportDeclarationOverrides {
                scope_kind: Some(self.declaration.scope_kind()),
                member_declaration: Some(member_declaration),
                holder_scope: Some(self.declaration.holder_scope().clone()),
                ..Default::default()
            },
        );
    }

    /// Converts `self` into an [`OwnedTransportPort`] trait-object handle.
    #[must_use]
    pub fn into_owned_port(self) -> OwnedTransportPort {
        Box::new(self)
    }

    /// Converts `self` into a [`SharedTransportPort`] trait-object handle.
    #[must_use]
    pub fn into_shared_port(self) -> SharedTransportPort {
        Arc::new(self)
    }

    async fn invoke_inner(
        &self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> InternalAdapterReturn<TransportFamilyOutput> {
        let op = params.plan_params.operation_kind();
        let idempotency_key = payload.execution_context.idempotency_key;

        if let Err(err) = gates::check_holder_scope(
            self.declaration.holder_scope(),
            params.plan_params,
            idempotency_key,
        ) {
            telemetry::emit_error_outcome(op, &err);
            return Err(err);
        }

        if let Err(err) =
            gates::check_envelope_form(params.plan_params, &payload.envelope, idempotency_key)
        {
            telemetry::emit_error_outcome(op, &err);
            return Err(err);
        }

        if let Err(err) = gates::check_acceptance_and_validate_receipt(
            self.declaration.member_declaration(),
            self.declaration.holder_scope(),
            params.plan_params,
            idempotency_key,
            &payload.envelope,
        ) {
            telemetry::emit_error_outcome(op, &err);
            return Err(err);
        }

        let outcome = match payload.envelope {
            TransportTransferEnvelope::TranslateRootToLocator(req) => {
                operations::execute_translate(self, params.plan_params, idempotency_key, req)
            }
            TransportTransferEnvelope::AcquireVerifiedPieces(req) => {
                acquire::execute_acquire(self, params.plan_params, idempotency_key, req).await
            }
            TransportTransferEnvelope::StageVerifiedObjectForSeeding(req) => {
                operations::execute_stage(self, params.plan_params, idempotency_key, req).await
            }
        };

        if let Err(ref err) = outcome {
            telemetry::emit_error_outcome(op, err);
        }
        outcome
    }
}

impl fmt::Debug for RqbitTransportAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RqbitTransportAdapter")
            .field("declaration", &self.declaration)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl ITransportPort for RqbitTransportAdapter {
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a> {
        Box::pin(async move {
            let span = telemetry::operation_span(
                &payload.execution_context.idempotency_key,
                params.plan_params.operation_kind(),
            );
            self.invoke_inner(params, payload)
                .instrument(span)
                .await
                .map_err(|err| *err)
        })
    }
}
