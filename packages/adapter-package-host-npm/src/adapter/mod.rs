//! Loopback read-only npm registry `IPackageHostPort` adapter over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::call`], [`storage_port::declaration`], [`storage_port::error`], [`storage_port::port`], [`storage_port::call`], [`cas_port::declaration`], [`cas_port::error`], [`cas_port::port`], [`cas_port::call`], [`package_host_port::declaration`], [`package_host_port::error`], [`package_host_port::port`], [`package_host_port::acceptance`], and [`package_host_port::call`], asserting adapter-only `tracing` instrumentation through `telemetry_capture::capture` in `#[cfg(test)]`.
//!
//! This process-boundary adapter folder sits at the top of `adapter-package-host-npm` above [`crate::settings`], [`crate::declaration`], and [`crate::error`] and is imported in production code exclusively by composition roots.
//! It implements the dynamically dispatchable `Send`-future `IPackageHostPort` trait from [`package_host_port::port`] for `PackageHostIdentifier::Npm` (`NPM_PACKAGE_HOST_MEMBER_IDENTIFIER` from [`crate::declaration`]) over a private loopback `127.0.0.1` HTTP/1.1 parser and listener (`tokio::net::TcpListener`), inner family call entrypoints `call_hashing` ([`hashing_port::call`]), `call_storage` ([`storage_port::call`]), and `call_cas` ([`cas_port::call`]), and direct secret-free `tracing` spans and structured outcome events carrying zero measured durations (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`, `RO-04`, `RO-05@v2`).
//! Every inbound call enforces holder-scoped least authority (`ReadOnlyResolutionAndCasServe`, returning any misrouted `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] by move and refusing secret exposure over [`boundary_wrappers::secret_wrapper`]), gates receipt descriptors through `accept_package_host` ([`package_host_port::acceptance`]) ahead of `decode_receipt`, holds zero lock guard or borrowed cell across `.await`, fails closed on competing or unverified alias roots in canonical `CtMerkle512Root` order (`PR-02`), and synthesizes portable canonical-host packuments without a local metadata store (`PR-09`).
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `XA-04@v2`
//! - `PR-01`
//! - `PR-02`
//! - `PR-09`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Fixed adapter constants, loopback binding address, and direct `tracing` target:
//!   - `NPM_PACKAGE_HOST_TRACE_TARGET: &str = "adapter_package_host_npm::adapter"` targeting all direct `tracing` spans and structured events emitted by this adapter with zero measured durations (`RO-04`, `RO-05@v2`).
//!   - `NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4: std::net::Ipv4Addr = std::net::Ipv4Addr::LOCALHOST` (`127.0.0.1`), fixing loopback-only binding so external network exposure is unrepresentable (`XA-02`, `PR-01`).
//!   - `MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 4_096` and `MAX_LOOPBACK_RAW_HTTP_RESPONSE_BYTES: usize = MAX_HTTP_RESPONSE_HEADER_BYTES + MAX_LOOPBACK_REGISTRY_ENCODED_BYTES` (`790_528` over [`package_host_port::declaration`]), bounding serialized loopback HTTP/1.1 responses.
//!   - `NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA: StorageTableSchemaForm = StorageTableSchemaForm::Resolutions { schema_version: StorageSchemaVersion::V1 }` and `NPM_PACKAGE_HOST_RESOLUTION_TX_FORM: StorageTransactionForm = StorageTransactionForm::ReadSnapshot { table_schema: NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA }` from [`storage_port::declaration`], paired with `NPM_PACKAGE_HOST_CAS_ROOT_FORM: CasRootFormDescriptor = CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind: MerkleCodecKind::FieldFrame }` from [`cas_port::declaration`] and [`protocol_products::merkle_commitment`], matching `NpmPackageHostInnerExpectations::fixed()` from [`crate::declaration`].
//!   - `RESOLUTION_INDEX_RECORD_VERSION_V1: u8 = 1_u8` and `RESOLUTION_STORAGE_KEY_DOMAIN_TAG: &[u8] = b"chaintorrent.adapter-package-host-npm.resolution-key.v1"`, framing read-only `Resolutions` `V1` storage index entries and local table lookup keys (never deriving any asset identity from a package name under `PR-02`).
//! - Closed telemetry and loopback HTTP status identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`):
//!   - `NpmPackageHostOutcomeKind` (`ALL: [Self; 2]`): `Succeeded` (`"succeeded"`) and `Refused` (`"refused"`), classifying structured outcome events inside every adapter span (`RO-04`, `RO-05@v2`).
//!   - `NpmPackageHostBoundSettingKind` (`ALL: [Self; 3]`): `PreParseRequestCeilingBytes` (`"pre_parse_request_ceiling_bytes"`), `CallDeadlineMillis` (`"call_deadline_millis"`), and `MaxConcurrentLoopbackRequests` (`"max_concurrent_loopback_requests"`), naming the exact governing [`crate::settings`] parameter on every reached-bound or elapsed-deadline structured event (`RO-04`, `RO-05@v2`).
//!   - `LoopbackHttpStatusCode` (`ALL: [Self; 7]`): `Ok200` (`"200_ok"`, `200_u16`, `"OK"`), `BadRequest400` (`"400_bad_request"`, `400_u16`, `"Bad Request"`), `NotFound404` (`"404_not_found"`, `404_u16`, `"Not Found"`), `MethodNotAllowed405` (`"405_method_not_allowed"`, `405_u16`, `"Method Not Allowed"`), `Conflict409` (`"409_conflict"`, `409_u16`, `"Conflict"`), `PayloadTooLarge413` (`"413_payload_too_large"`, `413_u16`, `"Payload Too Large"`), and `ServiceUnavailable503` (`"503_service_unavailable"`, `503_u16`, `"Service Unavailable"`), exposing `const fn status_code(self) -> u16` and `const fn reason_phrase(self) -> &'static str`.
//! - Inner-family collaborator bundle, adapter constructor parameters, and `NpmPackageHostAdapter` (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`):
//!   - `NpmPackageHostInnerDeps` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, holding `pub hashing_identifier: HashingIdentifier`, `pub hashing_deps: HashingCallDeps`, `pub storage_identifier: StorageIdentifier`, `pub storage_deps: StorageCallDeps`, `pub cas_identifier: CasIdentifier`, `pub cas_deps: CasCallDeps` over [`hashing_port::declaration`], [`hashing_port::call`], [`storage_port::declaration`], [`storage_port::call`], [`cas_port::declaration`], and [`cas_port::call`]).
//!     Rationale: owning `HashingCallDeps`, `StorageCallDeps`, and `CasCallDeps` directly lets `NpmPackageHostAdapter` dispatch every inner family call through `call_hashing`, `call_storage`, and `call_cas` by shared `&self` borrow with zero mutexes around inner ports and zero concrete or sibling-adapter imports.
//!   - `NpmPackageHostAdapterConstructorParams` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`; `{ pub declaration_bundle: NpmPackageHostDeclarationBundle, pub inner_deps: NpmPackageHostInnerDeps }` over [`crate::declaration`]) and `pub type NpmPackageHostAdapterReturn = Result<NpmPackageHostAdapter, NpmPackageHostError>;` over [`crate::error`].
//!   - `NpmPackageHostAdapter` (manual secret-free `std::fmt::Debug`, `Send + Sync + 'static`, implementing `IPackageHostPort` from [`package_host_port::port`], keeping `Arc<tokio::sync::Semaphore>` concurrency limiter and all loopback socket handles strictly private):
//!     - Construction: `NpmPackageHostAdapter::try_new(params: NpmPackageHostAdapterConstructorParams) -> NpmPackageHostAdapterReturn` confirms that `hashing_identifier`, `storage_identifier`, and `cas_identifier` are registered in their respective call-deps tables (surfacing missing members via `HashingError`, `StorageError`, or `CasError` `UnselectedIdentifier` wrapped unchanged in `NpmPackageHostError`), verifies all three inner declarations through `verify_npm_package_host_inner_declarations` from [`crate::declaration`], and initializes the private bounded concurrency semaphore to `usize::from(settings.max_concurrent_loopback_requests())`.
//!     - Accessors and wiring: `declaration_bundle(&self) -> &NpmPackageHostDeclarationBundle`, `settings(&self) -> &NpmPackageHostSettings`, `member_declaration(&self) -> &PackageHostMemberDeclaration`, `into_shared_port(self) -> SharedPackageHostPort`, and `into_call_deps(self) -> PackageHostCallDeps` (registering `PackageHostRegisteredMember::from_validated` into `PackageHostCallDeps::from_single_member` from [`package_host_port::call`]).
//! - Handle-free loopback HTTP/1.1 wire parser, response formatter, and private-listener handle (`XA-01`, `XA-02`, `PR-01`, `PR-09`):
//!   - `ParseLoopbackHttpRequestParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub pre_parse_ceiling: PreParseRequestCeiling, pub authority_scope: PackageHostAuthorityScope, pub namespace: PackageNamespaceIdentifier }` over [`package_host_port::declaration`]) and `pub type ParseLoopbackHttpRequestReturn = Result<LoopbackRegistryProduct, NpmPackageHostError>;`.
//!   - `pub fn parse_loopback_http_request(params: ParseLoopbackHttpRequestParams, raw_request_bytes: &[u8]) -> ParseLoopbackHttpRequestReturn`: enforces `params.pre_parse_ceiling.admit_raw_bytes(raw_request_bytes)` ahead of UTF-8 or HTTP parsing, refuses write HTTP verbs (`PUT`, `POST`, `DELETE`, `PATCH`, `OPTIONS`, `CONNECT`, `TRACE`), non-loopback `Host` headers (admitting only `127.0.0.1[:<port>]` or `localhost[:<port>]` to prevent DNS rebinding under `XA-02`), and non-zero request bodies on read-only endpoints, strips any `Authorization` or credential headers from all error diagnostics (`XA-04@v2`), and encodes the validated `LoopbackRegistryProduct` via `LoopbackRegistryProduct::try_from_raw_request`.
//!   - `FormatLoopbackHttpResponseParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub method: LoopbackHttpMethod, pub response: LoopbackOutboundResponseView }`), `FormattedLoopbackHttpResponse` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub status: LoopbackHttpStatusCode, pub raw_bytes: Vec<u8> }`), `pub fn format_loopback_http_response(params: FormatLoopbackHttpResponseParams) -> Result<FormattedLoopbackHttpResponse, NpmPackageHostError>`, and `pub fn format_loopback_http_error_response(error: &NpmPackageHostError, method: LoopbackHttpMethod) -> FormattedLoopbackHttpResponse`: serializes bounded HTTP/1.1 responses (`200 OK` JSON readiness or portable packument, `200 OK` `application/octet-stream` verified tarball, or secret-free JSON error envelopes with body omitted on `LoopbackHttpMethod::Head` while preserving exact `Content-Length`).
//!   - `StartLoopbackListenerParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub plan_params: PackageHostStagePlanParams, pub base_execution_key: ExecutionStageIdempotencyKey }` over [`package_host_port::declaration`] and [`boundary_wrappers::idempotency_primitives`]), `NpmPackageHostLoopbackServer` (manual secret-free `Debug`, `Send + Sync + 'static`, confining `tokio::net::TcpListener`, `TcpStream`, and task handles strictly privately while exposing `bound_port(&self) -> u16` and `shutdown(self) -> ShutdownLoopbackServerFuture`), `StartLoopbackListenerReturn = Result<NpmPackageHostLoopbackServer, NpmPackageHostError>`, `StartLoopbackListenerFuture`, `ShutdownLoopbackServerFuture`, and `NpmPackageHostAdapter::start_loopback_listener(self: &Arc<Self>, params: StartLoopbackListenerParams) -> StartLoopbackListenerFuture`.
//! - Local `Resolutions` `V1` storage index entry codec (carrying zero package metadata store under `PR-09`):
//!   - `NpmResolutionIndexEntry` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub alias_key: PackageAliasKey, pub asset_root: CtMerkle512Root, pub deployment_id: DeploymentId, pub integrity: PackageIntegrityDigest, pub statement: AliasStatementRecord, pub dist_tags: BTreeSet<DistTagName> }` over [`package_host_port::declaration`], [`protocol_products::merkle_commitment`], and [`protocol_products::deployment_identity`]), `pub fn encode_resolution_index_entry(entry: &NpmResolutionIndexEntry) -> Result<Vec<u8>, NpmPackageHostError>`, and `pub fn decode_resolution_index_entry(raw_bytes: &[u8]) -> Result<NpmResolutionIndexEntry, NpmPackageHostError>` (framed with leading `RESOLUTION_INDEX_RECORD_VERSION_V1` within `MAX_TABLE_RECORD_VALUE_BYTES` (`4_096`) from [`storage_port::declaration`], storing zero `package.json` metadata so packument synthesis reads manifests exclusively from verified CAS tarballs under `PR-09`).
//! - Direct `tracing` instrumentation contract (`RO-04`, `RO-05@v2`, `XA-04@v2`):
//!   - Every `IPackageHostPort::invoke` call runs inside span `package_host.invoke` (`target: NPM_PACKAGE_HOST_TRACE_TARGET`, fields `member`, `operation`, `scope`) and emits a structured `package_host_invoke_outcome` event (`Succeeded` with `output_slot`, or `Refused` with `disposition` and closed refusal detail or failure category).
//!   - Every inner family call (`call_hashing`, `call_storage`, `call_cas`) runs inside child span `package_host.inner_call` (`member`, `inner_family`, `operation`) and emits a structured `package_host_inner_call_outcome` event.
//!   - Every reached bound (`PreParseRequestCeilingBytes`, `MaxConcurrentLoopbackRequests`) and elapsed deadline (`CallDeadlineMillis`) emits a structured `package_host_bound_or_deadline` warning event naming the governing `NpmPackageHostBoundSettingKind` and configured limit.
//!   - Zero duration measurement or timer storage exists anywhere in the adapter (no `Instant::now()`, `.elapsed()`, `duration_micros`, `duration_millis`, or timing fields; the collector timestamps span starts and events).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `NpmPackageHostInnerDeps` (taking handed `HashingCallDeps`, `StorageCallDeps`, and `CasCallDeps` ahead of overrides), `NpmPackageHostAdapterConstructorParams`, `ParseLoopbackHttpRequestParams`, `FormatLoopbackHttpResponseParams`, `FormattedLoopbackHttpResponse`, `StartLoopbackListenerParams`, and `NpmResolutionIndexEntry`.
//!   - Shrinking malformed loopback HTTP request `proptest` generator `arb_malformed_loopback_http_request_bytes` and persisted `LoopbackHttpRequestRegressionCase` fixtures replayed by the unit tests (`XA-01`, `XA-02`).
//! - Verification in `#[cfg(test)]` and coverage-guided fuzzing:
//!   - Unit and contract tests wire real in-process `concrete-hashing-ct-merkle` (`CtMerkle512_4kV1`) alongside `storage_port::port_substitute` and `cas_port::port_substitute`, verify refusal of incompatible `concrete-hashing-blake3-bao`, pass `run_package_host_producer_contract` and `run_package_host_consumer_contract` from [`package_host_port::call`] and `run_package_host_port_contract` from `package_host_port::port_substitute`, and assert all spans, structured outcome events, bound/deadline setting events, secret redaction, and zero duration fields exclusively through `telemetry_capture::capture::arm` (`RO-04`, `RO-05@v2`, `XA-04@v2`).
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/adapter.rs` in `packages/adapter-package-host-npm/fuzz` exercises only the public and `test-support` surface across `parse_loopback_http_request`, `LoopbackRegistryProduct::try_from_raw_request`, `LoopbackRegistryRoute::try_from_request_target`, and `decode_resolution_index_entry`, seeded from `arb_malformed_loopback_http_request_bytes` with reduced failing inputs persisted as `LoopbackHttpRequestRegressionCase` fixtures replayed by the unit tests (`XA-01`).
//!
//! Branches (`NpmPackageHostOutcomeKind`, `NpmPackageHostBoundSettingKind`, and `LoopbackHttpStatusCode` canonical `Ord`, `ALL`, `name`, `status_code`, and `reason_phrase`):
//! - `BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-SPELLING`:
//!   Condition: `NpmPackageHostOutcomeKind::ALL`, `NpmPackageHostBoundSettingKind::ALL`, and `LoopbackHttpStatusCode::ALL` are inspected via `Ord`, `BTreeSet`, `name(self)`, `status_code(self)`, or `reason_phrase(self)`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending `ALL` declaration order and exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling and exact HTTP/1.1 numeric status code and reason phrase.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and every variant returns its exact static spelling, status code, or reason phrase.
//!
//! Branches (`NpmPackageHostAdapter::try_new`, accessors, `into_shared_port`, `into_call_deps`, and `Debug`):
//! - `BRANCH-ADAPTER-TRY-NEW-MISSING-INNER-MEMBER`:
//!   Condition: `params.inner_deps.hashing_deps.members.get(&hashing_identifier)`, `params.inner_deps.storage_deps.member(storage_identifier)`, or `params.inner_deps.cas_deps.members.get(&cas_identifier)` returns `None`.
//!   Decision: refuses adapter construction ahead of declaration verification and preserves the missing family's `UnselectedIdentifier` error unchanged inside `NpmPackageHostError` (`XA-01`, `XA-04@v2`).
//!   Dependency: `HashingError::new` from [`hashing_port::error`], `StorageError::from_pre_custody_refusal` from [`storage_port::error`], `CasError::from_unselected_member` from [`cas_port::error`], `NpmPackageHostError::{from_hashing_error, from_storage_error, from_cas_error}` from [`crate::error`].
//!   Outcome: returns `Err(NpmPackageHostError)` carrying `InnerHashing`, `InnerStorage`, or `InnerCas` with `ValueRefusal` disposition.
//! - `BRANCH-ADAPTER-TRY-NEW-INCOMPATIBLE-INNER-DECLARATION`:
//!   Condition: all three inner members are registered and `verify_npm_package_host_inner_declarations` from [`crate::declaration`] returns `Err(decl_error)` (for example `concrete-hashing-blake3-bao`, missing `Resolutions` `V1` `ReadSnapshot`, or non-compliant CAS policy).
//!   Decision: fails closed ahead of runtime wiring and preserves `NpmPackageHostDeclarationError` unchanged inside `NpmPackageHostLocalCause::AdapterDeclaration` (`XA-01`, `XA-02`, `PR-02`, `PR-09`).
//!   Dependency: `verify_npm_package_host_inner_declarations` from [`crate::declaration`], `NpmPackageHostError::from_local` from [`crate::error`].
//!   Outcome: returns `Err(NpmPackageHostError)` with `ValueRefusal` disposition and `DeclarationRefusal` category.
//! - `BRANCH-ADAPTER-TRY-NEW-VALID-AND-WIRE`:
//!   Condition: all three inner members are registered and pass `verify_npm_package_host_inner_declarations`, and the caller inspects accessors, `Debug`, `into_shared_port`, or `into_call_deps`.
//!   Decision: initializes private `Arc::new(tokio::sync::Semaphore::new(usize::from(settings.max_concurrent_loopback_requests())))`, seals `NpmPackageHostAdapter`, renders secret-free metadata in `Debug`, and wraps `Arc::new(self)` into `SharedPackageHostPort` or `PackageHostCallDeps::from_single_member` without adding any mock variant to `PackageHostIdentifier` (`XA-01`, `XA-02`, `PR-01`).
//!   Dependency: `verify_npm_package_host_inner_declarations` from [`crate::declaration`], `PackageHostRegisteredMember::from_validated` and `PackageHostCallDeps::from_single_member` from [`package_host_port::call`].
//!   Outcome: returns `Ok(NpmPackageHostAdapter)`, borrowed metadata, `SharedPackageHostPort`, or `PackageHostCallDeps`.
//!
//! Branches (`parse_loopback_http_request`, `format_loopback_http_response`, and `format_loopback_http_error_response`):
//! - `BRANCH-HTTP-PARSE-PRE-PARSE-CEILING-OR-EMPTY-REFUSAL`:
//!   Condition: `raw_request_bytes` is empty (`0` bytes) or exceeds `params.pre_parse_ceiling.max_bytes()` when `parse_loopback_http_request` is called.
//!   Decision: runs `params.pre_parse_ceiling.admit_raw_bytes(raw_request_bytes)` ahead of UTF-8 or HTTP parsing; on ceiling breach emits a structured `package_host_bound_or_deadline` warning naming `PreParseRequestCeilingBytes` and returns `NpmPackageHostLocalCause::PreParseRequestBounds`, and on empty bytes returns `NpmPackageHostLocalCause::MalformedHttpRequest` (`XA-01`, `XA-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `PreParseRequestCeiling::admit_raw_bytes` from [`package_host_port::declaration`], `NpmPackageHostError::from_local` from [`crate::error`], `tracing::warn!`.
//!   Outcome: returns `Err(NpmPackageHostError)` (`ValueRefusal`, `PreParseRequestBounds` or `MalformedHttpRequest`).
//! - `BRANCH-HTTP-PARSE-WRITE-VERB-OR-AUTHORITY-REFUSAL`:
//!   Condition: `raw_request_bytes` passes pre-parse size gating and carries a non-read-only HTTP method (`PUT`, `POST`, `DELETE`, `PATCH`, `OPTIONS`, `CONNECT`, `TRACE`), a non-loopback `Host` header (not `127.0.0.1[:<port>]` or `localhost[:<port>]`), or a non-zero `Content-Length` / `Transfer-Encoding` request body on a read-only endpoint.
//!   Decision: fails closed under `XA-02` least authority without reading or echoing `Authorization` or credential headers (`XA-02`, `XA-04@v2`).
//!   Dependency: `NpmPackageHostError::from_local` from [`crate::error`].
//!   Outcome: returns `Err(NpmPackageHostError)` (`ValueRefusal`, `LeastAuthorityViolation { scope: params.authority_scope, violation: WriteVerbOnReadOnlyEndpoint }` or `MalformedHttpRequest`).
//! - `BRANCH-HTTP-PARSE-MALFORMED-LINE-HEADERS-OR-ROUTE-REFUSAL`:
//!   Condition: `raw_request_bytes` passes pre-parse ceiling and verb/host authority checks, and carries invalid UTF-8, a malformed HTTP/1.1 request line or header syntax, or a route refused by `LoopbackRegistryRoute::try_from_request_target` / `LoopbackRegistryProduct::try_from_raw_request`.
//!   Decision: rejects malformed wire framing fail-closed without echoing raw untrusted header values (`XA-01`, `XA-04@v2`, `PR-01`).
//!   Dependency: `LoopbackRegistryProduct::try_from_raw_request` from [`package_host_port::declaration`], `NpmPackageHostError::from_local` from [`crate::error`].
//!   Outcome: returns `Err(NpmPackageHostError)` (`ValueRefusal`, `MalformedHttpRequest` or `PortDeclaration`).
//! - `BRANCH-HTTP-PARSE-VALID-GET-OR-HEAD`:
//!   Condition: `raw_request_bytes` is a valid bounded loopback HTTP/1.1 `GET` or `HEAD` request targeting `/-/ping`, `/<package>`, or `/<package>/-/<unscoped>-<version>.tgz` with valid loopback `Host` header and zero body.
//!   Decision: delegates canonical `V1` product encoding to `LoopbackRegistryProduct::try_from_raw_request` under `LoopbackRegistryFormDescriptor::InboundRequest` (`XA-01`, `PR-01`).
//!   Dependency: `LoopbackRegistryProduct::try_from_raw_request` from [`package_host_port::declaration`].
//!   Outcome: returns `Ok(LoopbackRegistryProduct)`.
//! - `BRANCH-HTTP-FORMAT-RESPONSE-AND-ERROR-STATUS`:
//!   Condition: `format_loopback_http_response` serializes `ReadinessAck`, `PackumentServed`, or `TarballServed` for `GET` or `HEAD`, or `format_loopback_http_error_response` maps any `NpmPackageHostError` category onto HTTP/1.1 status and secret-free JSON body.
//!   Decision: builds bounded HTTP/1.1 headers and body (portable `dist.tarball` URLs and `sha512` SRI integrity on `PackumentServed` from decrypted `package.json`, `PR-09`; exact `Content-Length` with empty body on `HEAD`, `PR-01`; exhaustive `NpmPackageHostFailureCategory` to `LoopbackHttpStatusCode` mapping with zero raw secret bytes, `XA-04@v2`).
//!   Dependency: `NpmPackageHostError::category`, `NpmPackageHostError::disposition`, `PortablePackumentProduct::decode_receipt` from [`package_host_port::declaration`], `serde_json::to_vec`.
//!   Outcome: returns `Ok(FormattedLoopbackHttpResponse)` within `MAX_LOOPBACK_RAW_HTTP_RESPONSE_BYTES` or secret-free error `FormattedLoopbackHttpResponse`.
//!
//! Branches (`encode_resolution_index_entry` and `decode_resolution_index_entry`):
//! - `BRANCH-RESOLUTION-INDEX-CODEC-VALID-AND-MALFORMED`:
//!   Condition: `encode_resolution_index_entry` encodes an `NpmResolutionIndexEntry` within `MAX_TABLE_RECORD_VALUE_BYTES` (`4_096`), or `decode_resolution_index_entry` validates a `RESOLUTION_INDEX_RECORD_VERSION_V1`-prefixed byte slice (admitting valid canonical entries and refusing empty, wrong-version, truncated, trailing, or oversized frames).
//!   Decision: encodes deterministic big-endian length-framed `V1` index fields storing zero `package.json` metadata (`PR-09`) and validates every decoded identifier (`PackageAliasKey`, `CtMerkle512Root`, `DeploymentId`, `PackageIntegrityDigest`, `AliasStatementRecord`, `DistTagName`) fail-closed on decode (`XA-01`, `PR-02`).
//!   Dependency: `PackageAliasKey::try_new`, `PackageIntegrityDigest::try_new`, `SignedAliasStatement::try_new`, and `DistTagName::try_new` from [`package_host_port::declaration`], `CtMerkle512Root::try_new` from [`protocol_products::merkle_commitment`], `DeploymentId::decode_receipt` from [`protocol_products::deployment_identity`], `NpmPackageHostError::from_local` from [`crate::error`].
//!   Outcome: returns `Ok(Vec<u8>)`, `Ok(NpmResolutionIndexEntry)`, or `Err(NpmPackageHostError)` (`ValueRefusal`, `PortDeclaration` or `PackumentSynthesis`).
//!
//! Branches (`IPackageHostPort::invoke` on `NpmPackageHostAdapter`):
//! - `BRANCH-INVOKE-CONCURRENCY-LIMIT-REACHED`:
//!   Condition: `self.concurrency_limiter.clone().try_acquire_owned()` returns `Err(_)` because `max_concurrent_loopback_requests` permits are already active.
//!   Decision: emits `package_host_bound_or_deadline` naming `MaxConcurrentLoopbackRequests` and `package_host_invoke_outcome` (`Refused`, `PreEffectFailure`), and moves `payload.single_use_inputs` unchanged into `NpmPackageHostError::from_local(ConcurrencyLimitReached)` lifted into `PackageHostError` without holding any guard across `.await` (`XA-01`, `XA-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `tokio::sync::Semaphore::try_acquire_owned`, `NpmPackageHostError::from_local` and `NpmPackageHostError::into_package_host_error` from [`crate::error`], `tracing::warn!`.
//!   Outcome: returns `Err(PackageHostError)` (`PreEffectFailure`, opaque `NpmPackageHostError` source, all moved `SingleUseWrapper`s intact).
//! - `BRANCH-INVOKE-MISROUTED-SINGLE-USE-RECOVERY`:
//!   Condition: concurrency permit is acquired and `!payload.single_use_inputs.is_empty()`.
//!   Decision: inspects the lowest-ordered `(slot, wrapper)`'s `SingleUseWrapper::form_descriptor()` without reading raw bytes, emits `package_host_invoke_outcome` (`Refused`, `ValueRefusal`), and lifts `NpmPackageHostError::from_misrouted_single_use` (or `from_local` when multiple wrappers are attached) into `PackageHostError` preserving every `SingleUseWrapper` intact by move (`XA-02`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`], `NpmPackageHostError::{from_misrouted_single_use, from_local, into_package_host_error}` from [`crate::error`], `tracing::warn!`.
//!   Outcome: returns `Err(PackageHostError)` (`ValueRefusal`, opaque `NpmPackageHostError` source, all moved `SingleUseWrapper`s recoverable via `into_unconsumed_single_use_inputs`).
//! - `BRANCH-INVOKE-PRE-DECODE-ADMISSION-OR-ACCEPTANCE-REFUSAL`:
//!   Condition: concurrency permit is acquired, `payload.single_use_inputs` is empty, and `payload.admit_for_invocation(params)` from [`package_host_port::port`], `self.member_declaration().admits_execution_key(&admitted.execution_key)`, or `accept_package_host` from [`package_host_port::acceptance`] fails ahead of product `decode_receipt`.
//!   Decision: emits `package_host_invoke_outcome` (`Refused`, `ValueRefusal`) and returns the pre-decode refusal without decoding untrusted product bytes or invoking inner ports (`XA-01`, `XA-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `PackageHostPortPayload::admit_for_invocation` from [`package_host_port::port`], `PackageHostMemberDeclaration::admits_execution_key` from [`package_host_port::declaration`], `accept_package_host` from [`package_host_port::acceptance`], `NpmPackageHostError::from_local` from [`crate::error`], `tracing::warn!`.
//!   Outcome: returns `Err(PackageHostError)` (`ValueRefusal`).
//! - `BRANCH-INVOKE-CALL-DEADLINE-EXCEEDED`:
//!   Condition: pre-decode admission and acceptance succeed and the inner-port execution future fails to complete within `Duration::from_millis(u64::from(self.settings().call_deadline_millis()))` under `tokio::time::timeout`.
//!   Decision: cancels the in-flight read-only future cleanly (cancel-safe with zero irreversible effects), emits `package_host_bound_or_deadline` naming `CallDeadlineMillis` and `package_host_invoke_outcome` (`Refused`, `PreEffectFailure`), and lifts `NpmPackageHostLocalCause::CallDeadlineExceeded` into `PackageHostError` (`XA-01`, `PR-01`, `RO-04`, `RO-05@v2`).
//!   Dependency: `tokio::time::timeout`, `NpmPackageHostError::from_local` and `NpmPackageHostError::into_package_host_error` from [`crate::error`], `tracing::warn!`.
//!   Outcome: returns `Err(PackageHostError)` (`PreEffectFailure`, opaque `NpmPackageHostError` source).
//! - `BRANCH-INVOKE-INNER-FAMILY-ERROR-PROPAGATED`:
//!   Condition: an inner call to `call_hashing` ([`hashing_port::call`]), `call_storage` ([`storage_port::call`]), or `call_cas` ([`cas_port::call`]) returns `Err(inner_error)`.
//!   Decision: emits `package_host_inner_call_outcome` and `package_host_invoke_outcome` (`Refused`) with the mapped `PackageHostDisposition` and lifts `NpmPackageHostError::{from_hashing_error, from_storage_error, from_cas_error}` unchanged into `PackageHostError` preserving full `downcast_member_source::<NpmPackageHostError>()` and `Error::source()` chaining (`XA-04@v2`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_hashing` from [`hashing_port::call`], `call_storage` from [`storage_port::call`], `call_cas` from [`cas_port::call`], `NpmPackageHostError::{from_hashing_error, from_storage_error, from_cas_error, into_package_host_error}` from [`crate::error`], `tracing::warn!`.
//!   Outcome: returns `Err(PackageHostError)` carrying the intact inner `HashingError`, `StorageError`, or `CasError` inside `NpmPackageHostError`.
//! - `BRANCH-INVOKE-ALIAS-RESOLVED-OR-ABSENT`:
//!   Condition: admitted `PackageHostInput::ResolveClientEvidenceAlias { alias_lookup }` passes `decode_receipt`, optional `Resolutions` `V1` snapshot lookup via `call_storage` succeeds, and `AliasLookupQueryView::evaluate_candidates` returns `Ok(AbsentFromLedger | SelectedByClientEvidence)` independent of candidate registration order (`PR-02`).
//!   Decision: encodes `ClientEvidenceAliasProduct::try_new` under `admitted.expected_output_forms.alias_resolution` and emits `package_host_invoke_outcome` (`Succeeded`, `AliasResolutionRecord`) (`PR-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `ClientEvidenceAliasProduct::{decode_receipt, try_new}` and `AliasLookupQueryView::evaluate_candidates` from [`package_host_port::declaration`], `call_hashing` from [`hashing_port::call`], `call_storage` from [`storage_port::call`], `tracing::info!`.
//!   Outcome: returns `Ok(PackageHostOutput::ClientEvidenceAliasResolved { alias_resolution })`.
//! - `BRANCH-INVOKE-ALIAS-COMPETING-ROOTS-REFUSAL`:
//!   Condition: admitted `ResolveClientEvidenceAlias` fails closed in `AliasLookupQueryView::evaluate_candidates` with `PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots { alias_key, competing_roots }` (`0` evidenced candidates on a non-empty candidate set, `>= 2` distinct evidenced `CtMerkle512Root` values, or unsigned `RecordedAbsence` under `SignedStatementOnly`).
//!   Decision: emits `package_host_invoke_outcome` (`Refused`, `ValueRefusal`, `"competing_alias_roots"`) and constructs `PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams { detail: PreEffectPackageHostRefusalDetail::CompetingAliasRoots { alias_key, evidence_policy: params.plan_params.evidence_policy, competing_roots }, unconsumed_single_use_inputs: BTreeMap::new() })` so `PackageHostError::competing_roots()` surfaces the deterministic ascending `CompetingAssetRoots` set (`PR-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `AliasLookupQueryView::evaluate_candidates` from [`package_host_port::declaration`], `PackageHostError::from_pre_effect_refusal` from [`package_host_port::error`], `tracing::warn!`.
//!   Outcome: returns `Err(PackageHostError)` (`ValueRefusal`, `PackageHostRefusalDetail::CompetingAliasRoots` with `competing_roots().is_some()`).
//! - `BRANCH-INVOKE-PACKUMENT-SYNTHESIZED-ONLINE-OR-OUTAGE`:
//!   Condition: admitted `PackageHostInput::SynthesizePortablePackument { packument_input }` passes `decode_receipt` and `PackumentSynthesisInputView::synthesize_portable_packument` succeeds under `UpstreamRegistryAvailability::Available` (all `source_dist_tags` present in `decryptable_versions`) or `UpstreamRegistryAvailability::Outage` (pruning non-decryptable `source_dist_tags` as `BestEffortMutableSourceState`) with zero local metadata store (`PR-09`).
//!   Decision: emits `package_host_invoke_outcome` (`Succeeded`, `AssembledPortablePackument`) and returns the canonical-host portable packument (`PR-09`, `RO-04`, `RO-05@v2`).
//!   Dependency: `PortablePackumentProduct::decode_receipt` and `PackumentSynthesisInputView::synthesize_portable_packument` from [`package_host_port::declaration`], `tracing::info!`.
//!   Outcome: returns `Ok(PackageHostOutput::PortablePackumentSynthesized { assembled_packument })`.
//! - `BRANCH-INVOKE-PACKUMENT-SYNTHESIS-REFUSAL`:
//!   Condition: admitted `SynthesizePortablePackument` fails `decode_receipt` or `synthesize_portable_packument` (empty `decryptable_versions`, online `DistTagReferencesMissingVersion`, or non-canonical host/URL).
//!   Decision: emits `package_host_invoke_outcome` (`Refused`, `ValueRefusal`) and maps decode failures to `NpmPackageHostLocalCause::PortDeclaration` and post-decode synthesis failures to `NpmPackageHostLocalCause::PackumentSynthesis` lifted into `PackageHostError` (`PR-09`, `XA-01`, `RO-04`, `RO-05@v2`).
//!   Dependency: `PortablePackumentProduct::decode_receipt` and `PackumentSynthesisInputView::synthesize_portable_packument` from [`package_host_port::declaration`], `NpmPackageHostError::from_local` and `NpmPackageHostError::into_package_host_error` from [`crate::error`], `tracing::warn!`.
//!   Outcome: returns `Err(PackageHostError)` (`ValueRefusal`, opaque `NpmPackageHostError` source).
//! - `BRANCH-INVOKE-LOOPBACK-READINESS-PING`:
//!   Condition: admitted `PackageHostInput::ServeLoopbackRequest { loopback_request }` decodes to `LoopbackRegistryRoute::ReadinessPing`.
//!   Decision: encodes `LoopbackOutboundResponseView::ReadinessAck { namespace, authority_scope }` via `LoopbackRegistryProduct::try_new` and emits `package_host_invoke_outcome` (`Succeeded`, `LoopbackOutboundResponse`) (`PR-01`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LoopbackRegistryProduct::{decode_receipt, try_new}` from [`package_host_port::declaration`], `tracing::info!`.
//!   Outcome: returns `Ok(PackageHostOutput::LoopbackRequestServed { loopback_response })`.
//! - `BRANCH-INVOKE-LOOPBACK-TARBALL-VERIFIED-OR-REFUSED`:
//!   Condition: admitted `ServeLoopbackRequest` decodes to `LoopbackRegistryRoute::Tarball { alias_key }`.
//!   Decision: queries `call_storage` (`ReadSnapshot` on `Resolutions` `V1`) for the registered binding (refusing absent entries with `UnregisteredAlias`), fetches `CasServedTarball` via `call_cas` (`ServeHit`, zero remote/chain/auth under `PR-01` and `PR-06`), verifies Option C1 `CtMerkle512_4kV1` commitment over assembled tarball bytes via `call_hashing` (`CommitMerkle`, `AsServedPlaintext`) and `subtle::ConstantTimeEq` against the resolved `asset_root` (refusing mismatches with `VerifiedTarballMismatch`), encodes `LoopbackOutboundResponseView::TarballServed`, and emits `package_host_invoke_outcome` (`PR-01`, `PR-02`, `XA-01`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_storage` from [`storage_port::call`], `call_cas` from [`cas_port::call`], `call_hashing` from [`hashing_port::call`], `subtle::ConstantTimeEq`, `LoopbackRegistryProduct::try_new` from [`package_host_port::declaration`], `NpmPackageHostError::from_local` from [`crate::error`], `tracing::{info!, warn!}`.
//!   Outcome: returns `Ok(PackageHostOutput::LoopbackRequestServed { loopback_response })` or `Err(PackageHostError)` (`ValueRefusal` on unregistered/mismatched tarball or intact inner family error).
//! - `BRANCH-INVOKE-LOOPBACK-PACKUMENT-SERVED-OR-REFUSED`:
//!   Condition: admitted `ServeLoopbackRequest` decodes to `LoopbackRegistryRoute::Packument { package_name }`.
//!   Decision: scans `Resolutions` `V1` via `call_storage` (`ReadSnapshot` `RangeScan`) for resolved versions of `package_name`, fetches and `CtMerkle512_4kV1`-verifies each version's tarball via `call_cas` (`ServeHit`) and `call_hashing` (`CommitMerkle`), extracts each version's `package.json` manifest from verified tarball bytes with zero local metadata store (`PR-09`), synthesizes `PortablePackumentProduct` on `self.settings().canonical_registry_host()` via `PackumentSynthesisInputView::synthesize_portable_packument`, encodes `LoopbackOutboundResponseView::PackumentServed`, and emits `package_host_invoke_outcome` (`PR-01`, `PR-09`, `RO-04`, `RO-05@v2`).
//!   Dependency: `call_storage` from [`storage_port::call`], `call_cas` from [`cas_port::call`], `call_hashing` from [`hashing_port::call`], `PackumentSynthesisInputView::synthesize_portable_packument` and `LoopbackRegistryProduct::try_new` from [`package_host_port::declaration`], `NpmPackageHostError::from_local` from [`crate::error`], `tracing::{info!, warn!}`.
//!   Outcome: returns `Ok(PackageHostOutput::LoopbackRequestServed { loopback_response })` or `Err(PackageHostError)` (`ValueRefusal` on missing/unsynthesizable versions or intact inner family error).
//!
//! Branches (`NpmPackageHostAdapter::start_loopback_listener`, `NpmPackageHostLoopbackServer::bound_port`, and `NpmPackageHostLoopbackServer::shutdown`):
//! - `BRANCH-LISTENER-BIND-TRANSPORT-FAILURE`:
//!   Condition: private `tokio::net::TcpListener::bind` on `(NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4, self.settings().loopback_bind_port())` returns `Err(io_err)`.
//!   Decision: confines `std::io::Error` into `LoopbackTransportFailureKind` (`AddrInUse -> BindAddressInUse`, `PermissionDenied -> BindPermissionDenied`, other -> `IoFailure`) inside `NpmPackageHostLocalCause::LoopbackTransport` with zero leaked socket handle (`XA-01`, `XA-02`, `PR-01`).
//!   Dependency: `tokio::net::TcpListener::bind`, `NpmPackageHostError::from_local` from [`crate::error`].
//!   Outcome: returns `Err(NpmPackageHostError)` (`PreEffectFailure`, `LoopbackTransport`).
//! - `BRANCH-LISTENER-SERVE-LOOPBACK-AND-SHUTDOWN`:
//!   Condition: private `tokio::net::TcpListener` binds cleanly on `127.0.0.1:<port>`, accepts loopback HTTP/1.1 connections bounded by `pre_parse_request_ceiling` (`take(ceiling + 1)`), `call_deadline_millis`, and `max_concurrent_loopback_requests`, dispatches `parse_loopback_http_request` -> `IPackageHostPort::invoke` -> `format_loopback_http_response` / `format_loopback_http_error_response`, and receives `shutdown(self)`.
//!   Decision: serves loopback `GET`/`HEAD` requests strictly on `127.0.0.1` without holding any lock guard across `.await`, returns `bound_port()`, and cleanly signals shutdown and joins the listener task (`XA-01`, `XA-02`, `PR-01`, `PR-09`).
//!   Dependency: `tokio::net::TcpListener`, `tokio::io::{AsyncReadExt, AsyncWriteExt}`, `tokio::time::timeout`, `parse_loopback_http_request`, `IPackageHostPort::invoke`, `format_loopback_http_response`, `format_loopback_http_error_response`.
//!   Outcome: returns `Ok(NpmPackageHostLoopbackServer)` serving loopback traffic until `shutdown(self)` completes cleanly.
//!
//! Branches (direct `tracing` instrumentation verification through `telemetry_capture::capture` in `#[cfg(test)]`):
//! - `BRANCH-INSTRUMENTATION-SPANS-OUTCOMES-BOUNDS-ZERO-DURATIONS`:
//!   Condition: `#[cfg(test)]` arms `telemetry_capture::capture::arm` targeting `NPM_PACKAGE_HOST_TRACE_TARGET` and drives `NpmPackageHostAdapter` across success, refusal, inner-family call, pre-parse ceiling breach, concurrency-limit refusal, and elapsed-deadline cases.
//!   Decision: asserts `package_host.invoke` and `package_host.inner_call` spans, `package_host_invoke_outcome` and `package_host_inner_call_outcome` structured events, `package_host_bound_or_deadline` setting events, secret-free form-descriptor-only fields (`XA-04@v2`), and total absence of duration or timing fields (`RO-04`, `RO-05@v2`).
//!   Dependency: `telemetry_capture::capture::arm` (in `#[cfg(test)]` only).
//!   Outcome: proves required adapter-only instrumentation with zero measured durations and zero local `tracing::Subscriber` harness.

mod adapter_impl;
mod adapter_ops;
mod http_wire;
mod inner_calls;
mod interface;
mod listener;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod resolution_index;
#[cfg(test)]
mod test_adapter_guards;
#[cfg(test)]
mod test_adapter_operations;
#[cfg(test)]
mod test_http_and_codec;
#[cfg(test)]
mod test_listener_contracts_and_telemetry;
#[cfg(test)]
mod test_support_harness;
#[cfg(test)]
mod test_support_seeding;

pub use http_wire::{
    format_loopback_http_error_response, format_loopback_http_response, parse_loopback_http_request,
};
pub use interface::{
    FormatLoopbackHttpResponseParams, FormattedLoopbackHttpResponse, LoopbackHttpStatusCode,
    MAX_HTTP_RESPONSE_HEADER_BYTES, MAX_LOOPBACK_RAW_HTTP_RESPONSE_BYTES,
    NPM_PACKAGE_HOST_CAS_ROOT_FORM, NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4,
    NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA, NPM_PACKAGE_HOST_RESOLUTION_TX_FORM,
    NPM_PACKAGE_HOST_TRACE_TARGET, NpmPackageHostAdapter, NpmPackageHostAdapterConstructorParams,
    NpmPackageHostAdapterReturn, NpmPackageHostBoundSettingKind, NpmPackageHostInnerDeps,
    NpmPackageHostLoopbackServer, NpmPackageHostOutcomeKind, NpmResolutionIndexEntry,
    ParseLoopbackHttpRequestParams, ParseLoopbackHttpRequestReturn,
    RESOLUTION_INDEX_RECORD_VERSION_V1, RESOLUTION_STORAGE_KEY_DOMAIN_TAG,
    ShutdownLoopbackServerFuture, StartLoopbackListenerFuture, StartLoopbackListenerParams,
    StartLoopbackListenerReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    FormatLoopbackHttpResponseParamsOverrides, FormattedLoopbackHttpResponseOverrides,
    LoopbackHttpRequestRegressionCase, NpmPackageHostAdapterConstructorParamsOverrides,
    NpmPackageHostInnerDepsOverrides, NpmResolutionIndexEntryOverrides,
    ParseLoopbackHttpRequestParamsOverrides, StartLoopbackListenerParamsOverrides,
    arb_malformed_loopback_http_request_bytes, build_format_loopback_http_response_params,
    build_formatted_loopback_http_response, build_npm_package_host_adapter_constructor_params,
    build_npm_package_host_inner_deps, build_npm_resolution_index_entry,
    build_parse_loopback_http_request_params, build_start_loopback_listener_params,
    persisted_loopback_http_request_regressions,
};
pub use resolution_index::{decode_resolution_index_entry, encode_resolution_index_entry};
