//! `Send`-future `IIngestPort` adapter over a private `0-RTT`-rejecting WebPKI TLS 1.3 `rustls` HTTP client, `hashing-port/call` (`CT-MERKLE-512-4K-V1`), and `signature-port/call` (`ECDSA P-256`/`P-384` `LC08`) with direct secret-free `tracing` spans and events (zero measured durations).
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::merkle_commitment`]
//! - [`protocol_products::key_commitment`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::error`]
//! - [`hashing_port::port`]
//! - [`hashing_port::call`]
//! - [`signature_port::declaration`]
//! - [`signature_port::error`]
//! - [`signature_port::port`]
//! - [`signature_port::call`]
//! - [`package_host_port::declaration`]
//! - [`ingest_port::declaration`]
//! - [`ingest_port::error`]
//! - [`ingest_port::port`]
//! - [`ingest_port::acceptance`]
//! - [`ingest_port::call`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`ingest_port::port_substitute`]"
)]
#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]
//!
//! This process-boundary adapter folder sits at the top of `adapter-ingest-npm` (`settings` -> `declaration` -> `error` -> `adapter`) and is imported in production code exclusively by composition roots, with zero production edges to sibling concretes or adapters.
//! It owns `NpmIngestAdapter` implementing dynamically dispatchable `IIngestPort` from [`ingest_port::port`] for `IngestIdentifier::Npm` (`PackageNamespaceIdentifier::Npm` from [`package_host_port::declaration`]), wiring pre-fold validated `NpmIngestSettings` from [`crate::settings`], the static `IngestMemberDeclaration` and `NpmIngestInnerSelectionBindings` from [`crate::declaration`], uniquely owned thread-safe `NpmIngestError` from [`crate::error`], inner `call_hashing` from [`hashing_port::call`] (`HashingIdentifier::CtMerkle` over universal Option C1 `CommitmentSchemeId::CtMerkle512_4kV1`), inner `call_signature` from [`signature_port::call`] (`SignatureIdentifier::{P256, P384}` on `SignatureLayerRole::UpstreamIngestAttestation` for `LC08`/`S30` release attestations), and a private `0-RTT`-rejecting WebPKI TLS 1.3 `rustls` + `hyper` HTTP client (`XA-11`, `FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`).
//! It also owns the bounded pure untrusted-wire admission function `admit_upstream_wire_payload` shared between live upstream HTTP response handling and the coverage-guided fuzz target `fuzz/fuzz_targets/adapter.rs`.
//! Every port invocation and every inner family call runs inside a secret-free direct `tracing` span with structured outcome, deadline, retry, and bound-reached events naming the governing setting from [`crate::settings`] and recording zero measured durations or timers (`RO-04`, `RO-05@v2`).
//!
//! Requirements:
//! - `FF-01`
//! - `PC-02`
//! - `XA-04`
//! - `XA-11`
//! - `LC08`
//! - `S30`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Untrusted upstream wire admission ceilings:
//!   - `MAX_UPSTREAM_ATTESTATION_JSON_BYTES` (`65_536`, `64 KiB` pre-parse JSON byte ceiling enforced ahead of UTF-8 and `serde_json` parsing on untrusted upstream registry attestation payloads, enclosing `MAX_RELEASE_ATTESTATION_ENCODED_BYTES` `65_536` from [`ingest_port::declaration`] without permitting unbounded allocation, `FF-01`, `LC08`).
//!   - `MAX_UPSTREAM_RESPONSE_HEADERS` (`64`, upper ceiling on inspected HTTP response headers per upstream tarball fetch so hostile upstream servers cannot trigger unbounded header scans, `FF-01`).
//! - Adapter constructor collaborators, parameters, return alias, and `IIngestPort` implementation (`Send + Sync + 'static`):
//!   - `NpmIngestAdapterDeps { pub hashing: HashingCallDeps, pub signature: SignatureCallDeps }` (`Clone`, custom secret-free `std::fmt::Debug` formatting only sorted registered `HashingIdentifier` and `SignatureIdentifier` keys, `Send + Sync + 'static`, holding only the declared inner family call tables from [`hashing_port::call`] and [`signature_port::call`] with zero concrete or unused handles).
//!   - `NpmIngestAdapterParams { pub settings: NpmIngestSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`) taking pre-fold validated operational bounds from [`crate::settings`].
//!   - `NpmIngestAdapterReturn = Result<NpmIngestAdapter, NpmIngestError>`.
//!   - `NpmIngestAdapter` (`Send + Sync + 'static`, custom secret-free `std::fmt::Debug` rendering `settings`, `declaration`, and `inner_selections` without exposing private HTTP/TLS client handles or raw secret bytes):
//!     - Holds private validated `settings: NpmIngestSettings`, static `declaration: IngestMemberDeclaration`, `inner_selections: NpmIngestInnerSelectionBindings`, `deps: NpmIngestAdapterDeps`, and a private `0-RTT`-rejecting WebPKI TLS 1.3 `rustls` + `hyper` HTTP client handle (`enable_early_data = false`, `XA-11`, keeping `rustls`, `tokio-rustls`, `hyper`, `hyper-util`, `http`, and `http-body-util` types strictly private).
//!     - Constructed via `NpmIngestAdapter::try_new(deps: NpmIngestAdapterDeps, params: NpmIngestAdapterParams) -> NpmIngestAdapterReturn`:
//!       Assembles `(member_declaration, inner_selections)` via `build_npm_ingest_member_declaration` from [`crate::declaration`], verifies that `deps.hashing.members` provides `HashingIdentifier::CtMerkle` (with matching `declaration.identifier()`) and `deps.signature.members` provides every `SignatureIdentifier` required by `inner_selections.signature_members()` (`{P256}` under `EcdsaP256Only`; `{P256, P384}` under `EcdsaP256OrP384`), and initializes the private `0-RTT`-rejecting WebPKI TLS 1.3 client (`FF-01`, `PC-02`, `XA-04`, `XA-11`, `LC08`, `S30`).
//!     - Exposes read-only accessors `const fn settings(&self) -> &NpmIngestSettings`, `const fn declaration(&self) -> &IngestMemberDeclaration`, and `const fn inner_selections(&self) -> &NpmIngestInnerSelectionBindings`.
//!     - Implements `IIngestPort` from [`ingest_port::port`] (`fn invoke<'a>(&'a self, params: IngestPortParams, payload: IngestPortPayload) -> IngestCallFuture<'a>`) holding zero lock guards or borrowed cells across `.await` points and remaining cancel-safe prior to output return.
//! - Standalone four-slot pure untrusted-wire admission function shared by `NpmIngestAdapter` and `fuzz/fuzz_targets/adapter.rs`:
//!   - `admit_upstream_wire_payload(deps: &NpmUpstreamWireAdmissionDeps, params: NpmUpstreamWireAdmissionParams, payload: NpmUpstreamWirePayload) -> NpmUpstreamWireAdmissionReturn` (`NpmUpstreamWireAdmissionFn`, `Result<NpmAdmittedUpstreamWirePayload, NpmIngestError>`).
//!   - `NpmUpstreamWireAdmissionDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because wire-framing admission is pure and deterministic).
//!   - `NpmUpstreamWireAdmissionParams { pub operation_kind: IngestOperationKind, pub alias_key: PackageAliasKey, pub tarball_ceiling: UpstreamTarballSizeCeiling, pub scheme_policy: IngestAttestationSchemePolicy, pub expected_lockfile_integrity: Option<PackageIntegrityDigest> }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`ingest_port::declaration`] and [`package_host_port::declaration`].
//!   - `NpmUpstreamWirePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `TarballHttpResponse { pub http_status: u16, pub declared_content_length: Option<u64>, pub cache_control_header: Option<String>, pub raw_body_bytes: Vec<u8> }` admitting immutable upstream HTTP tarball responses under `params.tarball_ceiling` and optional `params.expected_lockfile_integrity` (`FF-01`).
//!     - `AttestationJsonEnvelope { pub raw_json_bytes: Vec<u8> }` admitting untrusted upstream npm release-attestation JSON payloads under `MAX_UPSTREAM_ATTESTATION_JSON_BYTES` and `params.scheme_policy` (`FF-01`, `LC08`, `S30`).
//!   - `NpmAdmittedUpstreamWirePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `Tarball { pub immutable_bytes: Vec<u8>, pub computed_integrity: PackageIntegrityDigest }` carrying verified immutable tarball bytes and their `SHA-512` `PackageIntegrityDigest` with zero tarball-interior metadata extracted (`FF-01`).
//!     - `Attestation { pub candidate: CandidateUpstreamAttestation }` carrying either `CandidateUpstreamAttestation::Absent` or a syntactically validated `CandidateUpstreamAttestation::Signed` (`signature_verified_by_cryptography: false` until verified through `signature-port/call`, `FF-01`, `LC08`, `S30`).
//! - Required adapter-only instrumentation (`RO-04`, `RO-05@v2`, zero measured durations):
//!   - Direct `tracing` spans (`target: "adapter_ingest_npm"`) wrap every `IIngestPort::invoke` call (`member = "npm"`, `operation = params.plan_params.operation_kind.name()`, `idempotency_scope = payload.stage_idempotency_key.scope_kind().name()`) and every inner `call_hashing` / `call_signature` dispatch (`member`, `operation`, inner member identifier).
//!   - Every outcome emits a structured `tracing` event inside its span; error events report `disposition`, `failed_capability`, `recovery_action`, and refusal or member classification strictly as canonical `.name()` spellings and `SingleUseFormDescriptor` / `SecretFormDescriptor` metadata from [`boundary_wrappers::single_use_wrapper`] and [`boundary_wrappers::secret_wrapper`] with zero raw secret bytes.
//!   - Every elapsed deadline (`setting = "deadline_millis"`), bounded retry (`setting = "max_retry_attempts"`, `backoff_setting = "base_retry_backoff_millis"`), and reached tarball ceiling (`setting = "tarball_ceiling_bytes"`) emits a structured `tracing` event naming the governing setting from [`crate::settings`].
//!   - Zero `Instant::now()`, `.elapsed()`, `duration_micros`, `duration_millis`, or telemetry-only `MonotonicSample` exists anywhere in the adapter; the collector timestamps spans and events directly.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `NpmIngestAdapterDeps` (taking handed `hashing: HashingCallDeps` and `signature: SignatureCallDeps` ahead of `overrides`), `NpmIngestAdapterParams`, `NpmUpstreamWireAdmissionDeps`, `NpmUpstreamWireAdmissionParams`, and `NpmUpstreamWireRegressionCase`, plus shrinking malformed-wire `proptest` generators (`arb_malformed_upstream_tarball_wire_payload`, `arb_malformed_upstream_attestation_wire_payload`) and standalone function mock `mock_admit_upstream_wire_payload` implementing `NpmUpstreamWireAdmissionFn`.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/adapter.rs` in `packages/adapter-ingest-npm/fuzz` exercising `admit_upstream_wire_payload` across untrusted upstream HTTP tarball responses and attestation JSON payloads through the public and `test-support` surface alone, seeded from `arb_malformed_upstream_*_wire_payload`, with reduced failing inputs persisted as `NpmUpstreamWireRegressionCase` fixtures replayed by unit tests (`FF-01`, `XA-04`, `LC08`, `S30`).
//! - In `#[cfg(test)]`:
//!   - Executes `run_ingest_producer_contract` and `run_ingest_consumer_contract` from [`ingest_port::call`] and `run_ingest_port_contract` from `ingest_port::port_substitute` against `NpmIngestAdapter` wired with in-process `concrete-hashing-ct-merkle` and `concrete-signature-p256` and deterministic loopback TLS 1.3 fixture endpoints.
//!   - Asserts all required spans, structured outcome events, deadline/retry/bound setting events, secret redaction, and zero duration fields exclusively through `telemetry_capture::capture` (`arm`, `ArmCaptureParams`, `CaptureGuard::finish`, zero local `tracing::Subscriber` or global-default calls).
//!
//! Branches (`NpmIngestAdapter::try_new`, read-only accessors, and secret-free `std::fmt::Debug`):
//! - `BRANCH-ADAPTER-TRY-NEW-DECLARATION-OR-INNER-MEMBER-REFUSAL`:
//!   Condition: `build_npm_ingest_member_declaration` from [`crate::declaration`] fails, `deps.hashing.members.get(&HashingIdentifier::CtMerkle)` is absent or carries a mismatched declaration identifier, `deps.signature.members` omits any `SignatureIdentifier` required by `inner_selections.signature_members()` (`{P256}` under `EcdsaP256Only`; `{P256, P384}` under `EcdsaP256OrP384`), or private `0-RTT`-rejecting WebPKI TLS 1.3 `rustls` client construction fails.
//!   Decision: fails closed ahead of adapter activation without panicking, wrapping declaration refusals in `NpmIngestError::MemberDeclaration`, missing inner `hashing-port` or `signature-port` members in `NpmIngestError::InnerHashing` (`HashingRefusalDetail::UnselectedIdentifier`) or `NpmIngestError::InnerSignature` (`SignatureRefusalDetail::UnselectedIdentifier`), and TLS client initialization errors in `NpmIngestError::UpstreamTransport` (`TlsHandshakeOrZeroRttRejected`) (`FF-01`, `XA-04`, `XA-11`, `LC08`, `S30`).
//!   Dependency: `build_npm_ingest_member_declaration` from [`crate::declaration`], `HashingError::new` from [`hashing_port::error`], `SignatureError::new` from [`signature_port::error`].
//!   Outcome: returns `Err(NpmIngestError)`.
//! - `BRANCH-ADAPTER-TRY-NEW-VALID-AND-PROJECTIONS`:
//!   Condition: `params.settings` yields a valid `(member_declaration, inner_selections)`, `deps.hashing` provides `HashingIdentifier::CtMerkle`, `deps.signature` provides all `inner_selections.signature_members()`, and the private WebPKI TLS 1.3 client initializes with `enable_early_data = false` (`0-RTT` disabled, `XA-11`).
//!   Decision: seals `settings`, `declaration`, `inner_selections`, `deps`, and the private HTTP/TLS client inside `NpmIngestAdapter`, exposing read-only `settings()`, `declaration()`, and `inner_selections()` and secret-free `std::fmt::Debug` without exposing private client handles (`FF-01`, `PC-02`, `XA-11`, `LC08`, `S30`).
//!   Dependency: `build_npm_ingest_member_declaration` from [`crate::declaration`].
//!   Outcome: returns `Ok(NpmIngestAdapter)` and exact read-only references or secret-free `Debug` output.
//!
//! Branches (`admit_upstream_wire_payload`):
//! - `BRANCH-WIRE-TARBALL-HTTP-STATUS-OR-MUTABLE-REFUSAL`:
//!   Condition: `payload` is `TarballHttpResponse { http_status, cache_control_header, .. }` where `http_status == 404`, `http_status == 429`, `http_status` is `500..=599`, `http_status != 200`, or `cache_control_header` declares mutable directives (`no-store`, `no-cache`, or `must-revalidate`) violating `TarballMutabilityPosture::ImmutableBytesRequired`.
//!   Decision: classifies `404` as non-retryable `NpmIngestError::UpstreamNotFound { alias_key: params.alias_key }`, `429` as `UpstreamRateLimited`, `502`/`503`/`504` (and `5xx`) as `UpstreamGatewayUnavailable`, other non-`200` statuses as non-retryable `UnexpectedHttpStatus`, and mutable cache posture as `MalformedUpstreamResponse` ahead of body hashing (`FF-01`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(NpmIngestError)` (`UpstreamNotFound` or `UpstreamTransport`).
//! - `BRANCH-WIRE-TARBALL-BYTE-BOUND-OR-INTEGRITY-REFUSAL`:
//!   Condition: `payload` is `TarballHttpResponse` with `http_status == 200` and immutable posture, and either `params.tarball_ceiling.admit_tarball_bytes` refuses an empty (`0`-byte), oversized (`> params.tarball_ceiling.max_bytes()`), or `Content-Length`-mismatched body, or `params.expected_lockfile_integrity` is `Some(expected)` whose `64`-byte `SHA-512` digest disagrees in constant time (`subtle::ConstantTimeEq`) with `sha2::Sha512::digest(&raw_body_bytes)`.
//!   Decision: fails closed before CAS commit or Merkle hashing, mapping byte-ceiling or length mismatches to `NpmIngestError::TarballSizeOrLengthRefused` and `SHA-512` mismatches to `NpmIngestError::DeclarationOrProduct(IngestDeclarationError::TarballIntegrityMismatch)` (`FF-01`, `XA-04`).
//!   Dependency: `UpstreamTarballSizeCeiling::admit_tarball_bytes` from [`ingest_port::declaration`], `PackageIntegrityDigest::try_new` from [`package_host_port::declaration`], `sha2::Sha512`, `subtle::ConstantTimeEq`.
//!   Outcome: returns `Err(NpmIngestError)` (`TarballSizeOrLengthRefused` or `DeclarationOrProduct`).
//! - `BRANCH-WIRE-TARBALL-ADMITTED`:
//!   Condition: `payload` is `TarballHttpResponse` with `http_status == 200`, immutable posture, valid non-empty body within `params.tarball_ceiling` matching `declared_content_length` when `Some`, and computed `SHA-512` `PackageIntegrityDigest` matching `params.expected_lockfile_integrity` when `Some`.
//!   Decision: wraps the immutable tarball bytes and computed `PackageIntegrityDigest` without inspecting or extracting any metadata from inside `raw_body_bytes` (`FF-01`).
//!   Dependency: `UpstreamTarballSizeCeiling::admit_tarball_bytes` from [`ingest_port::declaration`], `PackageIntegrityDigest::try_new` from [`package_host_port::declaration`], `sha2::Sha512`, `subtle::ConstantTimeEq`.
//!   Outcome: returns `Ok(NpmAdmittedUpstreamWirePayload::Tarball { immutable_bytes, computed_integrity })`.
//! - `BRANCH-WIRE-ATTESTATION-JSON-CEILING-OR-SCHEMA-REFUSAL`:
//!   Condition: `payload` is `AttestationJsonEnvelope { raw_json_bytes }` where `raw_json_bytes.len() > MAX_UPSTREAM_ATTESTATION_JSON_BYTES`, JSON parsing fails, required attestation fields are malformed, `scheme_id` is unrecognized or refused by `params.scheme_policy.admits_signature_scheme`, `source_key_id` is all-zero or non-`64`-byte, `statement` fails `AttestationStatementPreimage::try_new` or disagrees with `params.alias_key`, or `signature_bytes` fails `SignedAliasStatement::try_new`.
//!   Decision: enforces the pre-parse byte ceiling ahead of JSON parsing and refuses malformed envelopes, disallowed schemes (`LC08`, `S30`), or invalid statements fail-closed (`FF-01`, `XA-04`, `LC08`, `S30`).
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme` and `AttestationStatementPreimage::try_new` from [`ingest_port::declaration`], `SignedAliasStatement::try_new` from [`package_host_port::declaration`], `serde_json::from_slice`.
//!   Outcome: returns `Err(NpmIngestError)` (`UpstreamTransport` with `MalformedUpstreamResponse`, `AttestationPolicyOrKeyRefused`, `DeclarationOrProduct`, or `PackageHostDeclaration`).
//! - `BRANCH-WIRE-ATTESTATION-ADMITTED`:
//!   Condition: `payload` is `AttestationJsonEnvelope` within `MAX_UPSTREAM_ATTESTATION_JSON_BYTES` encoding either an explicit absence of upstream signatures or a well-formed `ECDSA P-256` / `P-384` `SignedAliasStatement` admitted by `params.scheme_policy` covering `params.alias_key`.
//!   Decision: returns `CandidateUpstreamAttestation::Absent` or `CandidateUpstreamAttestation::Signed { scheme_id, signed_statement, signature_verified_by_cryptography: false }` leaving cryptographic signature verification strictly to `signature-port/call` (`FF-01`, `LC08`, `S30`).
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme` and `AttestationStatementPreimage::try_new` from [`ingest_port::declaration`], `SignedAliasStatement::try_new` from [`package_host_port::declaration`].
//!   Outcome: returns `Ok(NpmAdmittedUpstreamWirePayload::Attestation { candidate })`.
//!
//! Branches (`<NpmIngestAdapter as IIngestPort>::invoke`):
//! - `BRANCH-INVOKE-PRE-DECODE-SCOPE-OR-COMPOSITION-REFUSAL`:
//!   Condition: `admit_ingest_composition` from [`ingest_port::acceptance`] (over `self.declaration`, `params.plan_params`, `IngestAcceptanceInputForms::ActiveSlot`, `PlaintextRootDisclosureMode::Public`, `None`-only single-use and secret slot maps, and `execution_key: Some(payload.stage_idempotency_key)`) or `payload.validate_invocation` from [`ingest_port::port`] refuses the invocation on disallowed idempotency scope (`SagaRun`, `SagaCompensation`, `SagaFinalizer`), disallowed attestation scheme policy (`LC08`, `S30`), out-of-bounds tarball ceiling or call budget, non-`WebPkiBrowserEndpoint` TLS profile (`XA-11`), non-`CtMerkle512_4kV1` commitment scheme, or mismatched input slot/form descriptor.
//!   Decision: enters the secret-free direct `tracing` span, fails closed ahead of `decode_receipt` and ahead of any network I/O, maps the refusal via `NpmIngestError::PortValidation` / `into_ingest_error` (preserving any unconsumed single-use wrapper custody by move), and emits a structured error outcome event naming `disposition`, `failed_capability`, and `recovery_action` with zero measured durations (`FF-01`, `PC-02`, `XA-04`, `XA-11`, `LC08`, `S30`, `RO-04`, `RO-05@v2`).
//!   Dependency: `admit_ingest_composition` from [`ingest_port::acceptance`], `IngestPortPayload::validate_invocation` from [`ingest_port::port`], `NpmIngestError::into_ingest_error` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` (`PreEffectFailure` on disallowed idempotency scope; `ValueRefusal` on protocol, policy, bound, or receipt-form refusals).
//! - `BRANCH-INVOKE-MALFORMED-PRODUCT-DECODE-REFUSAL`:
//!   Condition: pre-decode composition and invocation validation succeed, and `UpstreamTarballProduct::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, or `EscrowProvenanceProduct::decode_receipt` refuses the received `IngestInput` wrapper's canonical encoding.
//!   Decision: wraps `IngestDeclarationError` in `NpmIngestError::DeclarationOrProduct` lifted into `IngestError` (`ValueRefusal`), emits a structured error outcome event inside the invocation span with zero measured durations, and performs zero network I/O (`FF-01`, `PC-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `UpstreamTarballProduct::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, and `EscrowProvenanceProduct::decode_receipt` from [`ingest_port::declaration`], `NpmIngestError::into_ingest_error` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` carrying `NpmIngestError::DeclarationOrProduct` as an opaque member source under `IngestDisposition::ValueRefusal`.
//! - `BRANCH-INVOKE-TARBALL-FETCH-TLS-OR-UPSTREAM-FAULT`:
//!   Condition: `IngestInput::TarballFetchRequest` decodes to `TarballFetchRequestView`, and either `request_view.canonical_tarball_url.canonical_host() != self.settings.upstream_registry_url()`, the private `0-RTT`-rejecting WebPKI TLS 1.3 handshake fails (`XA-11`), upstream returns `404` (`UpstreamNotFound`), bounded retries (`1..=params.plan_params.call_budget.max_attempts()`) with `tokio::time::timeout` (`deadline_millis`) and exponential `base_backoff_millis` exhaust on declared `IngestTransientFailureKind` failures (`ConnectTimeout`, `ReadDeadlineElapsed`, `UpstreamRateLimited`, `UpstreamGatewayUnavailable`), or `admit_upstream_wire_payload` refuses mutable headers, `0`-byte/oversized/`Content-Length`-mismatched body, or `SHA-512` lockfile integrity mismatch.
//!   Decision: emits structured `tracing` events naming `deadline_millis`, `max_retry_attempts`, `base_retry_backoff_millis`, or `tarball_ceiling_bytes` whenever a deadline elapses, retry occurs, or byte ceiling is reached (zero measured durations), confines all `hyper`/`rustls`/`tokio` errors locally inside `NpmIngestError`, lifts into `IngestError` via `into_ingest_error`, and emits the structured error outcome event (`FF-01`, `XA-04`, `XA-11`, `RO-04`, `RO-05@v2`).
//!   Dependency: private `rustls`/`hyper` client, `admit_upstream_wire_payload`, `NpmIngestError::into_ingest_error` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` carrying `NpmIngestError` (`UpstreamTransport`, `UpstreamNotFound`, `RetryBudgetExhausted`, `TarballSizeOrLengthRefused`, or `DeclarationOrProduct`) as an opaque member source (`PreEffectFailure` on transient exhaustion; `ValueRefusal` on `404`, TLS/`0-RTT`, host mismatch, mutability, byte-bound, or integrity refusal).
//! - `BRANCH-INVOKE-TARBALL-FETCH-HASHING-REFUSAL-OR-SUCCESS`:
//!   Condition: upstream tarball fetch and `admit_upstream_wire_payload` produce verified immutable tarball bytes and `PackageIntegrityDigest`, and `call_hashing` from [`hashing_port::call`] runs `HashingIdentifier::CtMerkle` (`HashingStagePlanParams::CommitMerkle`, `MerkleRootForm::PlaintextPublic` under universal Option C1 `CommitmentSchemeId::CtMerkle512_4kV1`, `HashingByteInputRole::AsServedPlaintext`, child `InnerFamilyCall` execution key derived via `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`]).
//!   Decision: wraps the inner `call_hashing` dispatch in a child direct `tracing` span; on `Err(hashing_error)`, preserves `hashing_error` unchanged inside `NpmIngestError::InnerHashing` and lifts into `IngestError`; on `Ok(HashingOutput::CommitMerkle { root, .. })`, decodes `CtMerkle512Root` from [`protocol_products::merkle_commitment`], seals `UpstreamTarballProduct` (`VerifiedTarball`) via `request_view.admit_fetched_tarball` extracting zero metadata from inside `tarball_bytes`, and emits a structured success event with zero measured durations (`FF-01`, `XA-04`, `XA-11`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_hashing` from [`hashing_port::call`], `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`], `TarballFetchRequestView::admit_fetched_tarball` from [`ingest_port::declaration`], `NpmIngestError::into_ingest_error` from [`crate::error`].
//!   Outcome: returns `Ok(IngestOutput::VerifiedUpstreamTarball(product))` on success, or `Err(IngestError)` carrying `NpmIngestError::InnerHashing` (with `HashingError` intact via `Error::source`) on inner hashing failure.
//! - `BRANCH-INVOKE-ATTESTATION-POLICY-KEY-OR-SIGNATURE-REFUSAL`:
//!   Condition: `IngestInput::AttestationVerificationQuery` decodes to `AttestationVerificationQueryView` carrying `CandidateUpstreamAttestation::Signed { scheme_id, signed_statement, .. }`, and `!params.plan_params.scheme_policy.admits_signature_scheme(scheme_id)` or `!self.inner_selections.admits_signature_scheme(scheme_id)`, `signed_statement` disagrees with `(query_view.alias_key, query_view.tarball_integrity)`, `query_view.published_source_keys` lacks an active scheme-matching `PublishedSourceKey` at `query_view.observed_at_unix_millis`, or inner `call_signature` (`SignatureIdentifier::P256` or `SignatureIdentifier::P384` on `SignatureLayerRole::UpstreamIngestAttestation`, `SignatureOperationKind::Verify`, `SignatureMessageFormDescriptor::UpstreamIngestEmptyContext`, child `InnerFamilyCall` execution key) returns `Err(signature_error)`.
//!   Decision: refuses disallowed curves and protocol-owned schemes (`DisallowedScheme`), preimage mismatches (`StatementPreimageMismatch`), and unknown/inactive/revoked source keys (`UntrustedOrInactiveSourceKey`) ahead of cryptographic verification; wraps inner `call_signature` inside a child direct `tracing` span and preserves any `SignatureError` unchanged inside `NpmIngestError::InnerSignature` so forged signatures never produce `VerifiedSignature`, emitting a structured error outcome event with zero measured durations (`FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`, `RO-04`, `RO-05@v2`).
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme`, `PublishedSourceKey::is_active_at`, and `AttestationStatementPreimage::from_alias_and_integrity` from [`ingest_port::declaration`], `call_signature` from [`signature_port::call`], `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `NpmIngestError::into_ingest_error` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` (`ValueRefusal` or `PreEffectFailure` from inner `SignatureError`) carrying `NpmIngestError::AttestationPolicyOrKeyRefused` or `NpmIngestError::InnerSignature` (with `SignatureError` intact via `Error::source`) as an opaque member source.
//! - `BRANCH-INVOKE-ATTESTATION-VERIFIED-OR-RECORDED-ABSENCE-SUCCESS`:
//!   Condition: `IngestInput::AttestationVerificationQuery` decodes to `AttestationVerificationQueryView` carrying either `CandidateUpstreamAttestation::Absent` or `CandidateUpstreamAttestation::Signed` whose policy, preimage, active `PublishedSourceKey`, and inner `call_signature` (`SignatureCallOutput::VerificationReceipt(_)`) checks all succeed.
//!   Decision: delegates to `query_view.evaluate_attestation` (setting `signature_verified_by_cryptography: true` solely after `call_signature` returns `Ok(SignatureCallOutput::VerificationReceipt(_))`) to seal `UpstreamReleaseAttestation::RecordedAbsence` (`verifying_key_commitment: None`) or `UpstreamReleaseAttestation::VerifiedSignature` (`verifying_key_commitment: Some(HandshakeKeyCommitment)` over [`protocol_products::key_commitment`]) into `ReleaseAttestationProduct`, and emits a structured success outcome event with zero measured durations (`FF-01`, `PC-02`, `LC08`, `S30`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_signature` from [`signature_port::call`], `AttestationVerificationQueryView::evaluate_attestation` from [`ingest_port::declaration`].
//!   Outcome: returns `Ok(IngestOutput::ValidatedReleaseAttestation(product))`.
//! - `BRANCH-INVOKE-ESCROW-DEAD-ROOT-OR-IDENTITY-REFUSAL`:
//!   Condition: `IngestInput::EscrowProvenanceBindingInput` decodes to `EscrowProvenanceInputView`, and either `deployment_id` or `escrow_parameter_set` disagrees with `CanonicalBytes64` from [`protocol_products::deployment_identity`], the live `asset_root` from `validated_attestation` is listed in `superseded_dead_roots`, or `escrow_input.bind_escrow_provenance` refuses validation.
//!   Decision: refuses dead-root collisions (`NpmIngestError::EscrowProvenanceRefused { reason: DeadRootConflict }`), identity-form mismatches (`IdentityFormMismatch`), or declaration refusals (`DeclarationOrProduct`), lifts into `IngestError` (`ValueRefusal`), and emits a structured error outcome event with zero measured durations (`PC-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `ReleaseAttestationProduct::decode_receipt` and `EscrowProvenanceInputView::bind_escrow_provenance` from [`ingest_port::declaration`], `NpmIngestError::into_ingest_error` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` carrying `NpmIngestError` (`EscrowProvenanceRefused` or `DeclarationOrProduct`) as an opaque member source under `IngestDisposition::ValueRefusal`.
//! - `BRANCH-INVOKE-ESCROW-BINDING-SUCCESS`:
//!   Condition: `IngestInput::EscrowProvenanceBindingInput` decodes to `EscrowProvenanceInputView` with `CanonicalBytes64` `DeploymentId` and `ParameterSetDigest`, a validated `ReleaseAttestationProduct` whose live `asset_root` is absent from `superseded_dead_roots`, and `escrow_input.bind_escrow_provenance` succeeds (admitting coexisting escrow deployments and dead-root corrective registrations).
//!   Decision: seals `EscrowProvenanceProduct` (`EscrowRecord`) with zero commitment to any maintainer identity and zero finder publisher rights (`EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant`), and emits a structured success outcome event with zero measured durations (`PC-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `EscrowProvenanceInputView::bind_escrow_provenance` from [`ingest_port::declaration`].
//!   Outcome: returns `Ok(IngestOutput::EscrowProvenanceRecord(product))`.
