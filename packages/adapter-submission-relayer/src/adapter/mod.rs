//! Sponsored explicit-`IntentNonce` `ISubmissionPort` adapter folder for `adapter-submission-relayer` (`SubmissionIdentifier::Relayer`, `SubmissionFundingMode::Sponsored`, `Send`-future `Fresh` and `ResumeByKey` execution over private `0-RTT`-rejecting `XA-11` TLS 1.3 authenticated by a pinned pure `ML-DSA-87` server key for Stage-1 `Base` `ERC-4337` and Stage-2 `Chain_PQ` native `LC07` `SponsorshipEnvelope`/`QuotaAllowance`, zero separate `bundler` family `RO-01`, nonzero paid intents and `IntentActionKind::Lock` refused `RO-02`, explicit `IntentNonce` deduplication `X33`, bounded calls and cancel-safety `RO-04`, and secret-free direct `tracing` instrumentation with zero durations `RO-05`).
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`].
//! Also cross-references [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::call`], [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::call`], [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], [`submission_port::call`], and [`submission_port::reconcile`].
//!
//! This folder is the terminal execution folder of `adapter-submission-relayer`, depending strictly inward on its sibling folders, Ring 1 shared products and canonical codecs, its declared inner-call family ports, `submission-port`, and workspace-pinned runtime/serialization/tracing crates (`tokio`, `serde_json`, `tracing`) with zero production edges to sibling concrete or adapter packages, zero `rustls`/`aws-lc-rs`/`tokio-rustls` crate dependencies, and zero HTTP or TLS vendor handle types exposed on its public API.
//! It owns `RelayerSubmissionAdapter` implementing `ISubmissionPort` from [`submission_port::port`], the bounded untrusted relayer wire-response decoder `decode_relayer_wire_response` exercised by both live transport responses and `fuzz/fuzz_targets/adapter.rs`, and the private `0-RTT`-rejecting `XA-11` TLS 1.3 + pinned pure `ML-DSA-87` transport exchange over `tokio::net`/`tokio::io` and `tokio::time::timeout`.
//!
//! Requirements:
//! - `LC-10`
//! - `LC-13@v3`
//! - `LC07@v3`
//! - `RO-01@v3`
//! - `RO-02@v2`
//! - `XA-03@v3`
//! - `XA-04`
//! - `XA-11@v2`
//! - `X33@v3`
//! - `CR-03@v4`
//! - `CR-09@v4`
//! - `RO-04`
//! - `RO-05`
//!
//! Architectural surface and owned types (strictly data-only configuration and wire views, zero production `Default` implementations, zero `Arc` or `Rc` in error types, zero HTTP/TLS vendor handles on the public surface, and zero shared prefix or suffix across any closed enum's variants):
//! - Telemetry target, span/event names, and fuzz bound constants:
//!   - `RELAYER_ADAPTER_TRACING_TARGET: &str = "adapter_submission_relayer::adapter"`, `RELAYER_INVOKE_SPAN_NAME: &str = "adapter_submission_relayer.invoke"`, and `RELAYER_INNER_CALL_SPAN_NAME: &str = "adapter_submission_relayer.inner_call"` (`RO-05`).
//!   - `MAX_RELAYER_ADAPTER_FUZZ_INPUT_BYTES: usize = MAX_RELAYER_RESPONSE_BODY_BYTES + 1_024` (`263_168` bytes, reusing `MAX_RELAYER_RESPONSE_BODY_BYTES` from [`crate::settings`] so coverage-guided fuzzing covers both maximum valid `256 KiB` responses and just-over-ceiling refusals without unbounded allocation, `RO-04`).
//!   - `RELAYER_WIRE_ENVELOPE_SCHEMA_VERSION_V1: &str = "v1"` identifying the additive relayer HTTP/JSON response envelope schema version admitted by `decode_relayer_wire_response`.
//! - Closed wire-response status identifier `RelayerWireResponseStatus` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), declaring `ALL` (`[Self; 6]`) in strictly ascending `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused), total lowercase snake-case `const fn name(self) -> &'static str` (delegated by `Display::fmt`), distinct nonzero `const fn wire_code(self) -> u8`, `try_from_name(name: &str)` (`TryFrom<&str>`), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning `RelayerWireResponseStatusAdmissionReturn = Result<RelayerWireResponseStatus, RelayerSubmissionError>`:
//!   - `AcceptedReceipt` (`"accepted_receipt"`, `1_u8`), `Pending` (`"pending"`, `2_u8`), `Absent` (`"absent"`, `3_u8`), `ObservedRefusal` (`"observed_refusal"`, `4_u8`), `PolicyRefused` (`"policy_refused"`, `5_u8`), and `TransientUnavailable` (`"transient_unavailable"`, `6_u8`).
//! - Bounded relayer wire-response decoder surface (`decode_relayer_wire_response`, narrowing untrusted remote HTTP/JSON wire bytes into concrete-independent `submission-port` outputs before any commitment or settlement step):
//!   - `RelayerWireDecodeDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because wire decoding is pure bounded validation).
//!   - `RelayerWireDecodeParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `pub operation: SubmissionOperationKind`, `pub finality_mode: SubmissionFinalityMode`, `pub minimum_confirmation_tier: SettlementTierIdentifier`, `pub deduplication_key: SubmissionDeduplicationKey`, `pub max_response_body_bytes: usize`, `pub max_sponsor_units: u64`, `pub min_observed_at_unix_millis: u64`).
//!   - `RelayerWireDecodePayload<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub http_status_code: u16`, `pub raw_body: &'a [u8]`).
//!   - `RelayerWireResponse` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; closed four-arm sum matching `SubmissionOutput` in [`submission_port::port`]: `Receipt(SubmissionReceipt)`, `Pending(SubmissionPendingStatus)`, `Absent(SubmissionAbsentStatus)`, `ObservedRefusal(SubmissionObservedRefusal)`).
//!   - `RelayerWireDecodeReturn = Result<RelayerWireResponse, RelayerSubmissionError>` and `DecodeRelayerWireResponseFn = fn(&RelayerWireDecodeDeps, RelayerWireDecodeParams, RelayerWireDecodePayload<'_>) -> RelayerWireDecodeReturn`.
//!   - `decode_relayer_wire_response(deps: &RelayerWireDecodeDeps, params: RelayerWireDecodeParams, payload: RelayerWireDecodePayload<'_>) -> RelayerWireDecodeReturn`:
//!     - Enforces `1..=MAX_RELAYER_RESPONSE_BODY_BYTES` on `params.max_response_body_bytes` and refuses empty or oversized `payload.raw_body` ahead of UTF-8 or JSON parsing (`RO-04`, `XA-04`), mapping non-`2xx` HTTP statuses (`429`, `502`, `503`, `504` as transient `TransportFault`; other non-`2xx` as `WireResponseRejected { rejection: HttpStatusFailure }`).
//!     - Parses JSON with strict envelope-shape and unknown-field refusal, decodes `RelayerWireResponseStatus` via `try_from_name`, and validates `SubmissionReceipt::try_new` + `decode_receipt` (enforcing `SubmissionIdentifier::Relayer`, `SubmissionFundingMode::Sponsored`, `deduplication_key` commitment match, `tx_or_operation_id != [0_u8; 64]`, `sponsorship_units_consumed <= params.max_sponsor_units`, `settlement_tier.satisfies_minimum(params.minimum_confirmation_tier)` on `ConfirmedSettlement`, and `settled_at_unix_millis >= params.min_observed_at_unix_millis`) or constructs `SubmissionPendingStatus`, `SubmissionAbsentStatus`, or data-only `SubmissionObservedRefusal` (`ObservedServiceSettlement` from [`boundary_wrappers::idempotency_primitives`]).
//! - Adapter constructor, inner-call dependency bundle, and `ISubmissionPort` implementation:
//!   - `RelayerChainTargetBinding` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub identifier: ChainIdentifier`, `pub endpoint_ordinal: ChainEndpointOrdinal` from [`chain_port::declaration`] and [`chain_port::call`]) binding each admitted `Caip2ChainNamespace` (`Eip155` or `ChainPq`) to its pre-folded `chain-port` target endpoint without holding raw `IChainPort` handles.
//!   - `RelayerSubmissionAdapterInnerDeps` (`Send + Sync`, custom secret-free `std::fmt::Debug` delegating strictly to inner `Call*Deps` debug summaries; `pub clock_deps: CallClockDeps`, `pub clock_identifier: ClockIdentifier`, `pub clock_authority_scope: ClockAuthorityScope`, `pub idempotency_store_deps: IdempotencyStoreCallDeps`, `pub idempotency_store_call_params: IdempotencyStoreCallParams`, `pub signature_deps: SignatureCallDeps`, `pub chain_forms_deps: ChainFormsCallDeps`, `pub chain_deps: ChainCallDeps`, `pub chain_targets: BTreeMap<Caip2ChainNamespace, RelayerChainTargetBinding>`):
//!     Holds solely the declared inner family-port call tables (`clock-port/call`, `idempotency-store-port/call`, `signature-port/call`, `chain-forms-port/call`, `chain-port/call`) with zero unused collaborators and zero concrete or vendor handles.
//!   - `RelayerSubmissionAdapterConstructorParams` (`Send + Sync`, custom secret-free `std::fmt::Debug`; `pub settings: RelayerSubmissionSettings` from [`crate::settings`], `pub finality_mode: SubmissionFinalityMode` from [`submission_port::declaration`], `pub inner_deps: RelayerSubmissionAdapterInnerDeps`).
//!   - `RelayerSubmissionAdapterTryNewReturn = Result<RelayerSubmissionAdapter, RelayerSubmissionError>`.
//!   - `RelayerSubmissionAdapter` (`Send + Sync`, custom secret-free `std::fmt::Debug` rendering `declaration`, `settings.endpoint_url()`, and `settings.tls_profile().form_descriptor()` alone):
//!     - Constructed via `RelayerSubmissionAdapter::try_new(params: RelayerSubmissionAdapterConstructorParams) -> RelayerSubmissionAdapterTryNewReturn`:
//!       Validates `declare_relayer_submission_member` from [`crate::declaration`] (refusing `SubmissionFinalityMode::Terminal` and confirming `PinnedMlDsa87Channel` `0-RTT`-rejecting `XA-11@v2` TLS 1.3 profile admission) and verifies every namespace in `settings.accepted_chain_namespaces()` has a bound `RelayerChainTargetBinding` registered in `inner_deps.chain_deps`.
//!       Initializes private single-owner `std::sync::Mutex<RelayerAccountingState>` (holding monotonic `IntentNonce` replay floors per `(Caip2ChainId, PrincipalId)`, per-identity window spend/intent counters, global window spend counter, and provisional-reservation ledger indexed by `SubmissionDeduplicationKey`), and binds the private `XA-11@v2` `0-RTT`-rejecting TLS 1.3 + pinned pure `ML-DSA-87` transport over `tokio::net`/`tokio::io` and `tokio::time::timeout`.
//!     - Exposes read-only `pub fn declaration(&self) -> &SubmissionMemberDeclaration` and `pub fn settings(&self) -> &RelayerSubmissionSettings`.
//!     - Implements `ISubmissionPort` from [`submission_port::port`] (`fn invoke<'a>(&'a self, params: SubmissionPortParams, payload: SubmissionPortPayload) -> SubmissionPortFuture<'a>`):
//!       - **TLS 1.3 + pinned pure `ML-DSA-87` transport contract (`XA-11@v2`, `CR-03@v4`):** Every outbound exchange verifies `TlsProfileDescriptor::decode_receipt` for `TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel` (`0-RTT` early data disabled, `0x11ED` primary group, `0x11ED` or `0x11EC` fallback floor, `0x1302` cipher suite, classical ECDHE and `KyberDraft` disabled, `FIPS 203` `ek` validation and hedged RNG enabled) and enforces exact pinned pure `ML-DSA-87` server key commitment agreement with `self.settings.tls_profile()`.
//!         Verifies server handshake transcript signatures via `call_signature` (`SignatureIdentifier::MlDsa87`) in [`signature_port::call`], runs under `tokio::time::timeout` bounded by `effective_deadline_millis = params.plan_params.deadline_millis().min(self.settings.retry_backoff().request_deadline_millis())`, and caps response reads at `self.settings.max_response_body_bytes()`.
//!       - **Canonical framing and signature verification (`CR-09@v4`, `CR-03@v4`, `LC-13@v3`, `LC07@v3`):** Frames Stage-1 `Base` `ERC-4337` (`EvmWords256` via `EvmAbiCodec` in [`canonical_codec::evm_abi`] and `ChainFormsIdentifier::Evm` via `call_chain_forms` in [`chain_forms_port::call`]) and Stage-2 `Chain_PQ` native `LC07` `SponsorshipEnvelope`/`QuotaAllowance` (`PqWords512` via `Canonical512WordCodec` in [`canonical_codec::field_frame`] and `ChainFormsIdentifier::Pq` via `call_chain_forms`), and verifies sponsor signatures on `SponsorshipEnvelopeView::encode_unsigned_envelope_frame` through `call_signature` in [`signature_port::call`] (`MlDsa87` solely on `ChainPqNativeMlDsa87`; admitted scheme on `BaseErc4337Paymaster`).
//!       - **Lock-free `.await` and single-owner state (`RO-04`):** `std::sync::Mutex<RelayerAccountingState>` is acquired strictly in synchronous helper blocks that drop the guard before any `.await` point (zero lock guards or borrowed cells held across `.await`, zero `#[allow(clippy::await_holding_lock)]`, zero blocking calls on async worker threads).
//!       - **Cancel/drop safety (`RO-04`, `XA-03@v3`):** Dropping `SubmissionPortFuture<'a>` before irreversible outbound dispatch commits leaves zero durable `idempotency-store-port` custody and zero mutated `RelayerAccountingState` entries (via pre-effect rollback on drop ahead of custody/dispatch); dropping the future after durable custody and outbound dispatch cancels inner `clock-port`/`chain-port`/`idempotency-store-port` futures and leaves the in-flight lease in `idempotency-store-port` to lapse for `reconcile_submission_lapsed_lease` in [`submission_port::reconcile`].
//!       - **Direct secret-free `tracing` instrumentation (`RO-05`, `XA-04`):** Every `ISubmissionPort::invoke` runs inside `RELAYER_INVOKE_SPAN_NAME` carrying closed identifiers (`member`, `funding_mode`, `operation`, `finality_mode`, `chain_namespace`, `payment_class`, `stage_key_scope`, `envelope_kind`) and emits a structured outcome event on every `Ok` and `Err` (including `disposition`, `recovery_action`, `failure_category`, and closed `unconsumed_signed_intent_form` with zero raw secret/payload/signature bytes).
//!         Emits a structured warning event naming the exact `RelayerSettingsField::name()` on every elapsed deadline, retry attempt, reached bound, and lapsed lease, and measures/stores/reports zero durations or timers (zero `Instant::now()`, `.elapsed()`, `duration_millis`, or telemetry-only `MonotonicSample`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Private-vendor-free test transport injection trait `IRelayerWireTransport: Send + Sync` (`RelayerWireTransportRequest`, `RelayerWireTransportResponse`, `RelayerWireTransportFailure`, `RelayerWireTransportFuture<'a>`) and `RelayerSubmissionAdapter::try_new_with_transport` enabling deterministic in-process testing of TLS refusal, HTTP/JSON responses, deadlines, retries, cancel-safety, and `submission-port/call` + `submission-port/reconcile` contract runners without network I/O.
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `RelayerWireDecodeDeps`, `RelayerWireDecodeParams`, `RelayerWireDecodePayload` (taking handed borrow `raw_body: &'a [u8]`), `RelayerChainTargetBinding`, `RelayerSubmissionAdapterInnerDeps`, `RelayerSubmissionAdapterConstructorParams`, `RelayerWireTransportRequest`, `RelayerWireTransportResponse`, and `RelayerAdapterFuzzRegressionCase { pub http_status_code: u16, pub raw_body: Vec<u8> }`.
//!   - Standalone function mock `mock_decode_relayer_wire_response` (`DecodeRelayerWireResponseFn`).
//!   - Multi-sample seeded `proptest` strategy `arb_malformed_relayer_wire_response_bytes` (`RelayerWireBytesStrategy = BoxedStrategy<(u16, Vec<u8>)>`) generating empty bodies, oversized bodies past `MAX_RELAYER_RESPONSE_BODY_BYTES`, invalid UTF-8/JSON, unknown fields, non-`2xx` statuses, zero `tx_or_operation_id`, wrong `SubmissionIdentifier`/`SubmissionFundingMode`, mismatched deduplication commitments, and below-minimum settlement tiers.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/adapter.rs` in `packages/adapter-submission-relayer/fuzz`:
//!   - Bounded by `MAX_RELAYER_ADAPTER_FUZZ_INPUT_BYTES` (`263_168` bytes) with bounded run count (`10_000` runs) and bounded duration (`60` seconds) in `fuzz/Cargo.toml` target configuration, dispatched exclusively by `orchestrate` via `run-checks` at its configured fuzz cadence.
//!   - Exercises strictly the public and `test-support` surface (`decode_relayer_wire_response` and `RelayerWireResponseStatus::{try_from_name, try_from_wire_code}`), seeded from `arb_malformed_relayer_wire_response_bytes`, with every reduced failing input persisted as a `RelayerAdapterFuzzRegressionCase` fixture replayed by the unit tests (`RO-04`, `XA-04`, `LC-13@v3`, `LC07@v3`).
//! - `#[cfg(test)]` verification matrix:
//!   - Runs `run_submission_producer_contract` and `run_submission_consumer_contract` from [`submission_port::call`] (including sequential execution on one stateful `RelayerSubmissionAdapter` instance) and `reconcile_submission_lapsed_lease` from [`submission_port::reconcile`] over real declared inner in-process concretes (`concrete-signature-{ml-dsa-87,secp256k1,p256}`, `concrete-chain-forms-{evm,pq}`) and `test-support` `port_substitute`s (`clock-port`, `idempotency-store-port`, `chain-port`).
//!   - Verifies direct `tracing` spans, outcome events, bound/deadline/retry/lease-lapse events, zero secret/payload leakage, and zero duration fields exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero local subscribers or capture harnesses, `RO-05`).
//!
//! Branches (`RelayerWireResponseStatus` `ALL`, `Ord`, `name`, `wire_code`, `Display::fmt`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, `TryFrom<u8>`):
//! - `BRANCH-ADAPTER-WIRE-STATUS-ORDER-SPELLING-AND-CODE`: Condition: `ALL`, `Ord::cmp`, `name(self)`, `wire_code(self)`, or `Display::fmt` is evaluated on `RelayerWireResponseStatus`.
//!   Decision: derived `Ord` matches strictly ascending `ALL` and nonzero `u8` `wire_code` order (`1_u8..=6_u8`, `0_u8` reserved), exhaustive `match` maps each variant to its distinct lowercase snake-case `&'static str` spelling and `u8` code, and `Display::fmt` delegates to `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the canonical `&'static str`, nonzero `u8`, ascending ordering, or `std::fmt::Result`.
//! - `BRANCH-ADAPTER-WIRE-STATUS-ADMIT-OR-REFUSE`: Condition: boundary `name: &str` or `wire_code: u8` is admitted via `try_from_name` (`TryFrom<&str>`) or `try_from_wire_code` (`TryFrom<u8>`).
//!   Decision: matches exact declared spellings or nonzero wire codes to their unique variant and fails closed on any unrecognized text, reserved `0_u8`, or out-of-range code.
//!   Dependency: `RelayerSubmissionError::new` from [`crate::error`].
//!   Outcome: returns `Ok(RelayerWireResponseStatus)` on a known spelling/code, or `Err(RelayerSubmissionError)` (`WireResponseRejected { rejection: UnknownFieldCode }`, `ValueRefusal`, `CorrectInputAndRetry`).
//!
//! Branches (`decode_relayer_wire_response`):
//! - `BRANCH-ADAPTER-WIRE-DECODE-BOUNDS-OR-HTTP-STATUS-REFUSED`: Condition: `params.max_response_body_bytes` lies outside `1..=MAX_RELAYER_RESPONSE_BODY_BYTES`, `payload.raw_body` is empty or exceeds `params.max_response_body_bytes`, or `payload.http_status_code` is outside `200..=299`.
//!   Decision: refuses empty or oversized wire payloads before UTF-8/JSON parsing (`RO-04`, `XA-04`), classifies HTTP `429`/`502`/`503`/`504` as transient `TransportFault` (`PreEffectFailure`, `QueueUntilSponsorshipReturns`), and refuses all other non-`2xx` HTTP statuses as `WireResponseRejected { rejection: HttpStatusFailure }` (`ValueRefusal`, `InspectMemberDiagnostics`).
//!   Dependency: `RelayerSubmissionError::new` from [`crate::error`].
//!   Outcome: returns `Err(RelayerSubmissionError)` carrying bounded `http_status_code` and `observed_body_bytes` with zero raw wire bytes.
//! - `BRANCH-ADAPTER-WIRE-DECODE-JSON-OR-SCHEMA-REFUSED`: Condition: body bounds and `2xx` HTTP status pass, and `serde_json::from_slice` fails, the root value is not a JSON object, `"schema_version"` is not `"v1"`, unknown fields are present, required fields are missing, or `"status"` fails `RelayerWireResponseStatus::try_from_name` or equals `PolicyRefused` / `TransientUnavailable`.
//!   Decision: fails closed on malformed JSON, unknown fields, missing required fields, or relayer policy/transient status envelopes without leaking raw wire bytes (`LC-13@v3`, `LC07@v3`, `XA-04`).
//!   Dependency: `serde_json::from_slice`, `RelayerWireResponseStatus::try_from_name`, and `RelayerSubmissionError::new` from [`crate::error`].
//!   Outcome: returns `Err(RelayerSubmissionError)` (`WireResponseRejected` or `TransportFault`).
//! - `BRANCH-ADAPTER-WIRE-DECODE-COMMITMENT-OR-RECEIPT-REFUSED`: Condition: JSON envelope parses cleanly with `AcceptedReceipt`, `Pending`, `Absent`, or `ObservedRefusal`, and receipt/status validation fails `SubmissionReceipt::try_new` / `decode_receipt`, `ObservedServiceSettlement::try_new`, `SubmissionIdentifier::Relayer` or `SubmissionFundingMode::Sponsored` identity, `params.deduplication_key` commitment match, `sponsorship_units_consumed <= params.max_sponsor_units`, `settlement_tier.satisfies_minimum(params.minimum_confirmation_tier)` on `ConfirmedSettlement`, or `observed_at_unix_millis >= params.min_observed_at_unix_millis`.
//!   Decision: refuses forged, commitment-mismatched, over-budget, under-confirmed, or backdated relayer responses fail-closed (`LC-10`, `LC-13@v3`, `LC07@v3`, `X33@v3`, `XA-04`).
//!   Dependency: `SubmissionReceipt::{try_new, decode_receipt}` from [`submission_port::declaration`], `ObservedServiceSettlement::try_new` from [`boundary_wrappers::idempotency_primitives`], and `RelayerSubmissionError::new` from [`crate::error`].
//!   Outcome: returns `Err(RelayerSubmissionError)` (`WireResponseRejected { rejection: ReceiptCommitmentMismatch }`, `SettledPostEffectFailure` on settled commitment mismatch or `ValueRefusal` on query mismatch).
//! - `BRANCH-ADAPTER-WIRE-DECODE-VALID`: Condition: all size, HTTP status, JSON schema, status-code, receipt/observation conformance, and deduplication-commitment checks succeed.
//!   Decision: constructs the exact `RelayerWireResponse` arm (`Receipt`, `Pending`, `Absent`, or `ObservedRefusal`) matching the validated relayer envelope.
//!   Dependency: `serde_json::from_slice`, `SubmissionReceipt::{try_new, decode_receipt}`, and `ObservedServiceSettlement::try_new`.
//!   Outcome: returns `Ok(RelayerWireResponse)`.
//!
//! Branches (`RelayerSubmissionAdapter::try_new` and `RelayerSubmissionAdapter::try_new_with_transport`):
//! - `BRANCH-ADAPTER-CONSTRUCT-DECLARATION-OR-DEPS-REFUSED`: Condition: `declare_relayer_submission_member` from [`crate::declaration`] refuses `params.finality_mode` (including `SubmissionFinalityMode::Terminal`) or `params.settings`, or any `Caip2ChainNamespace` in `params.settings.accepted_chain_namespaces()` is absent from `params.inner_deps.chain_targets` or unregistered in `params.inner_deps.chain_deps`.
//!   Decision: validates static member declaration (`RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`) and inner `chain-port` target bindings ahead of constructing the adapter.
//!   Dependency: `declare_relayer_submission_member` from [`crate::declaration`], `ChainCallDeps::has_chain` from [`chain_port::call`], and `RelayerSubmissionError::new` from [`crate::error`].
//!   Outcome: returns `Err(RelayerSubmissionError)` (`DeclarationMismatch` or `ChainPort`, `PreEffectFailure`, `CorrectInputAndRetry`).
//! - `BRANCH-ADAPTER-CONSTRUCT-VALID`: Condition: `declare_relayer_submission_member` succeeds for `Compensable` or `Resumable` finality and every accepted chain namespace is bound in `chain_targets` and `chain_deps`.
//!   Decision: initializes immutable `settings`, `declaration`, `inner_deps`, private single-owner `Mutex<RelayerAccountingState>`, and the private `XA-11@v2` TLS 1.3 + pinned pure `ML-DSA-87` transport (or test-injected `IRelayerWireTransport` under `test-support`).
//!   Dependency: `declare_relayer_submission_member` from [`crate::declaration`] and `ChainCallDeps::has_chain` from [`chain_port::call`].
//!   Outcome: returns `Ok(RelayerSubmissionAdapter)`.
//!
//! Branches (`RelayerSubmissionAdapter::invoke` implementing `ISubmissionPort::invoke`):
//! - `BRANCH-ADAPTER-INVOKE-PRE-DECODE-POLICY-OR-ACCEPTANCE-REFUSED`: Condition: inside `RELAYER_INVOKE_SPAN_NAME`, `params.plan_params.payment_class().is_nonzero_paid()` (`RO-02@v2`), `input_forms.intent_action == IntentActionKind::Lock` (`RO-02@v2`), `params.plan_params.replay_keying_mode() != ReplayKeyingModeIdentifier::IntentCounter` (`X33@v3`), `tls_profile` fails `self.declaration.admits_tls_profile` or pinned pure `ML-DSA-87` key commitment equality with `self.settings.tls_profile()` (`XA-11@v2`), `admit_submission_composition` from [`submission_port::acceptance`] refuses the `(declaration, plan_params, input_forms)` tuple, or `Fresh`/`ResumeByKey` envelope disagrees with `params.plan_params.operation_kind()`.
//!   Decision: refuses disallowed paid routing, unsponsorable actions, non-`IntentCounter` replay modes, `0-RTT`-enabled or unpinned TLS profiles, and composition mismatches before decoding any product wrapper or touching any inner port, emits a secret-free failure event (plus a bound event naming the governing `RelayerSettingsField` when a declared bound is exceeded), and moves any `Fresh` `SignedIntentProduct` intact into `RelayerSubmissionError`.
//!   Dependency: `SubmissionMemberDeclaration::admits_tls_profile`, `admit_submission_composition` from [`submission_port::acceptance`], `RelayerSubmissionError::{new, into_submission_error}` from [`crate::error`], and `tracing` span/event macros (`RO-05`).
//!   Outcome: returns `Err(SubmissionError)` (`ValueRefusal`, `NonzeroPaidIntentRefused` / `UnsponsorableActionRefused` / `TlsChannelRejected` / `SponsorshipFormRejected`, with `downcast_member_source::<RelayerSubmissionError>()` and any `SignedIntentProduct` recovered intact by move).
//! - `BRANCH-ADAPTER-INVOKE-RECEIPT-DECODE-OR-FRAMING-REFUSED`: Condition: pre-decode acceptance passes on `Fresh(SubmissionFreshInput)` `SubmitIntent`, and `SignedIntentProduct::decode_receipt`, `SponsorshipEnvelope::decode_receipt`, `QuotaAllowance::decode_receipt`, `SubmissionDeduplicationKey::from_signed_intent_view`, payload length against `effective_max_call_payload_bytes`, canonical framing (`EvmAbiCodec` in [`canonical_codec::evm_abi`], `Canonical512WordCodec` in [`canonical_codec::field_frame`], `call_chain_forms` in [`chain_forms_port::call`]), or sponsor signature verification via `call_signature` in [`signature_port::call`] fails.
//!   Also triggers when sponsorship/quota principals, chain IDs, nonces, digests, or `QuotaAllowance::admits_action` disagree with the signed intent.
//!   Decision: refuses malformed encodings, cross-slot mismatches, oversized call payloads, canonical framing errors, and invalid sponsor signatures ahead of custody or transport (`LC-13@v3`, `LC07@v3`, `CR-03@v4`, `CR-09@v4`, `X33@v3`, `XA-04`), emits secret-free outcome and bound events (`RO-05`), and recovers `signed_intent` intact by move.
//!   Dependency: `SignedIntentProduct::decode_receipt`, `SponsorshipEnvelope::decode_receipt`, `QuotaAllowance::{decode_receipt, admits_action}`, `SubmissionDeduplicationKey::from_signed_intent_view`, `EvmAbiCodec::encode_frame`, `Canonical512WordCodec::encode_frame`, `call_chain_forms`, `call_signature`, `RelayerSubmissionError::{new, into_submission_error}`, and `tracing`.
//!   Outcome: returns `Err(SubmissionError)` (`ValueRefusal`, preserving inner `ChainFormsError`/`SignatureError` unchanged where applicable and recovering `Some(signed_intent)` intact by move).
//! - `BRANCH-ADAPTER-INVOKE-CLOCK-EXPIRY-NONCE-OR-CEILING-REFUSED`: Condition: receipt decode, framing, and sponsor signature verification succeed on `Fresh` `SubmitIntent`, and `read_clock` from [`clock_port::call`] fails, the signed intent, sponsorship envelope, or quota allowance is expired against the clock reading, `IntentNonce` is a replay or below the monotonic floor for `(chain_id, acting_identity)` (`X33@v3`), `QuotaAllowance::checked_debit` fails (`LC07@v3`), or checked-arithmetic `LC-10` ceilings (`max_per_intent_sponsor_units`, `max_per_identity_window_units`, `max_global_window_units`, `max_intents_per_identity_per_window`) are exceeded under a short synchronous lock block dropped before any `.await`.
//!   Decision: refuses expired intents/allowances, replayed or non-monotonic `IntentNonce` values, insufficient quota balances, and `LC-10` liability ceiling breaches ahead of durable custody or outbound transport, emits secret-free failure and governing `RelayerSettingsField` bound events (`RO-05`), and recovers `signed_intent` intact by move.
//!   Dependency: `read_clock` from [`clock_port::call`], `QuotaAllowance::checked_debit` from [`submission_port::declaration`], synchronous `Mutex<RelayerAccountingState>` block, `RelayerSubmissionError::{new, into_submission_error}`, and `tracing`.
//!   Outcome: returns `Err(SubmissionError)` (`ValueRefusal` or `PreEffectFailure`, `ClockPort` / `NonceReplayRejected` / `LiabilityCeilingBreached`, carrying `Some(signed_intent)` intact by move).
//! - `BRANCH-ADAPTER-INVOKE-PRE-EFFECT-CUSTODY-OR-TLS-REFUSED`: Condition: pre-effect checks pass on `SubmitIntent` (`Fresh` or `ResumeByKey`), `CompensateProvisional`, or `FinalizeProvisional`, and acquiring/verifying durable custody via `call_idempotency_store` in [`idempotency_store_port::call`], reading chain pre-state via `call_chain` in [`chain_port::call`], performing the `XA-11@v2` `0-RTT`-rejecting TLS 1.3 + pinned pure `ML-DSA-87` server-key handshake (`call_signature`), or waiting before outbound transmission hits the `request_deadline_millis` timeout (`RO-04`).
//!   Decision: classifies any failure occurring strictly before irreversible outbound transmission as `PreEffectFailure` (`IdempotencyStorePort`, `ChainPort`, `TlsChannelRejected`, or `TransportFault`), emits secret-free error and deadline/lease events naming the governing `RelayerSettingsField` (`RO-05`), rolls back any provisional local accounting reservation, and recovers any `Fresh` `SignedIntentProduct` intact by move.
//!   Dependency: `call_idempotency_store`, `call_chain`, `call_signature`, `tokio::time::timeout`, `RelayerSubmissionError::{new, into_submission_error}`, and `tracing`.
//!   Outcome: returns `Err(SubmissionError)` (`PreEffectFailure`, preserving inner family error unchanged and recovering `Some(signed_intent)` on `Fresh` calls).
//! - `BRANCH-ADAPTER-INVOKE-IN-FLIGHT-AMBIGUOUS-OR-SETTLED-FAILURE`: Condition: irreversible outbound transmission for `SubmitIntent`, `CompensateProvisional`, or `FinalizeProvisional` has started after durable custody, and the `request_deadline_millis` timeout elapses, the transport connection drops mid-exchange, or `decode_relayer_wire_response` rejects a settled commitment mismatch.
//!   Decision: classifies unsettled post-dispatch transport/deadline faults as `AmbiguousInFlightFailure` (`ReconcileInFlightSubmission`, leaving the in-flight lease in `idempotency-store-port` for `reconcile_submission_lapsed_lease` in [`submission_port::reconcile`]) and settled commitment mismatches as `SettledPostEffectFailure` (`InspectObservedSettlement`), never carrying any unconsumed `SignedIntentProduct` (`None`), and emits secret-free failure and deadline/lease-lapse events (`RO-04`, `RO-05`, `XA-03@v3`).
//!   Dependency: `tokio::time::timeout`, `decode_relayer_wire_response`, `RelayerSubmissionError::{new, into_submission_error}`, and `tracing`.
//!   Outcome: returns `Err(SubmissionError)` (`AmbiguousInFlightFailure` or `SettledPostEffectFailure`, `unconsumed_signed_intent: None`, `downcast_member_source::<RelayerSubmissionError>()` returning `Some`).
//! - `BRANCH-ADAPTER-INVOKE-SUBMIT-OR-PROVISIONAL-SUCCESS`: Condition: `SubmitIntent` (`Fresh` or `ResumeByKey`), `CompensateProvisional`, or `FinalizeProvisional` completes its `XA-11@v2` TLS 1.3 + pinned `ML-DSA-87` exchange within `effective_deadline_millis`, `decode_relayer_wire_response` returns a conforming `RelayerWireResponse::Receipt(receipt)` (matching `SubmissionReceiptFormDescriptor::ProvisionalReservation` with `ProvisionalReserved`, `Compensated`, or `Finalized` status, `SubmissionIdentifier::Relayer`, `SubmissionFundingMode::Sponsored`, `deduplication_key`, and `sponsorship_units_consumed <= effective_max_sponsor_units`), and local `RelayerAccountingState` commits the monotonic `IntentNonce` floor and checked `LC-10` window counters in a short lock block after `.await`.
//!   Decision: commits the non-negative sponsored receipt (`RO-01@v3`, `LC-10`, `LC-13@v3`, `LC07@v3`, `X33@v3`) and emits a secret-free `tracing::info!` success event inside `RELAYER_INVOKE_SPAN_NAME` with zero durations (`RO-05`).
//!   Dependency: private `XA-11@v2` TLS 1.3 transport, `decode_relayer_wire_response`, synchronous `Mutex<RelayerAccountingState>` block, and `tracing`.
//!   Outcome: returns `Ok(SubmissionOutput::Receipt(receipt))`.
//! - `BRANCH-ADAPTER-INVOKE-QUERY-RECEIPT-RETRY-AND-OUTCOME`: Condition: `params.plan_params.operation_kind() == SubmissionOperationKind::QueryReceipt` with `SubmissionInvocationEnvelope::ResumeByKey(keyed)` and `Resumable` finality passes pre-decode acceptance and `XA-11@v2` TLS profile validation.
//!   Decision: executes read-only receipt queries under `effective_deadline_millis` over the `XA-11@v2` TLS 1.3 + pinned `ML-DSA-87` transport, retrying transient transport or `TransientUnavailable` failures up to `self.settings.retry_backoff().max_retry_attempts()` using `backoff_delay_millis_for_attempt` via `wait_clock_retry` in [`clock_port::call`] (`RO-04`) while emitting a structured retry event naming `max_retry_attempts` and `initial_backoff_millis`/`max_backoff_millis` (`RO-05`).
//!   Fails with `PreEffectFailure` (`TransportFault { stage: RetryBudgetExhausted }`) if retries exhaust, and on a conforming `RelayerWireResponse` emits a secret-free outcome event and returns the matching `SubmissionOutput` (`Receipt`, `Pending`, `Absent`, or `ObservedRefusal`).
//!   Dependency: private `XA-11@v2` TLS 1.3 transport, `RelayerRetryBackoffPolicy::backoff_delay_millis_for_attempt` from [`crate::settings`], `wait_clock_retry` from [`clock_port::call`], `decode_relayer_wire_response`, and `tracing`.
//!   Outcome: returns `Ok(SubmissionOutput::{Receipt, Pending, Absent, ObservedRefusal})` or `Err(SubmissionError)` (`PreEffectFailure` or `ValueRefusal`).
//!
//! Branches (`RelayerSubmissionAdapter::fmt` for `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-DEBUG-SECRET-FREE`: Condition: `std::fmt::Debug::fmt` is evaluated on `RelayerSubmissionAdapter`, `RelayerSubmissionAdapterInnerDeps`, or `RelayerSubmissionAdapterConstructorParams`.
//!   Decision: renders only `declaration`, normalized `endpoint_url`, closed `TlsProfileDescriptorFormDescriptor`, and inner `Call*Deps` identifier summaries without exposing raw transport handles, secret bytes, or payload bytes (`XA-04`).
//!   Dependency: `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod accounting;
mod interface;
mod invoke;
mod invoke_fresh;
mod invoke_helpers;
mod invoke_ports;
mod invoke_resume;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts_and_telemetry;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_invoke_faults;
#[cfg(test)]
mod test_telemetry;
mod transport;
mod wire_decode;
mod wire_status;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock_proptest::*;
pub use wire_decode::decode_relayer_wire_response;
