//! Single `platform-paths-port` family call entrypoint and `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This family-call folder owns the sole production entrypoint into `platform-paths-port` (`call_platform_paths` over `PlatformPathsCallDeps` keyed by `PlatformPathsIdentifier`) together with the reusable `test-support` producer-contract and consumer-contract runners executed by `platform-paths-port/port_substitute` and operating-system adapters (`adapter-platform-paths-{linux,macos,windows}`), leaking zero concrete or vendor types to callers (`SI-03`, `SI-05`, `ST-02`):
//! - Upstream cross-reference invariants and rationale:
//!   - Member selection, plan parameters, slot identifiers, path-syntax rules, permission scopes, store-root descriptors, and static member declarations come from [`crate::declaration`]; `PlatformPathsCallDeps` keys registered members in a `BTreeMap<PlatformPathsIdentifier, PlatformPathsRegisteredMember>` without matching over `PlatformPathsIdentifier` variants (`linux`, `macos`, `windows`), so adding a further operating-system adapter member requires zero edits to `call` (`SI-03`, `ST-02`).
//!   - Pre-decode descriptor acceptance runs through `accept_platform_paths` from [`crate::acceptance`] before any product receipt decoding or `IPlatformPathsPort::discover` dispatch, computing the expected six-root `PlatformPathsOutputForms` and attributing input-slot descriptor mismatches via `PlatformPathsCompositionRefusal::failed_slot` (`SI-03`, `SI-05`, `ST-02`).
//!   - Port dispatch, boundary input/output wrappers, receipt-decoder conformance checks (`DiscoveredPlatformPaths::decode_receipt`), and `test-support` seeded form builders, shrinking malformed-encoding generators, and persisted regression fixtures come from [`crate::port`] (`SI-03`, `SI-05`, `ST-02`).
//!   - Unselected member identifiers, pre-decode slot-form and stage refusals, post-call output conformance refusals, and propagated adapter errors surface as `PlatformPathsError` from [`crate::error`], preserving `PlatformPathsDisposition`, `PlatformPathsFailureContext`, opaque member sources, and family-level `PlatformPathsRefusalDetail` intact.
//!   - Per-call execution keys and non-`SagaRun` execution scopes come from `ExecutionStageIdempotencyKey` and `ExecutionIdempotencyScopeKind` in [`boundary_wrappers::idempotency_primitives`], and holder-principal slot descriptors, `PrincipalId` wrappers, and `test-support` principal form builders and malformed-encoding generators come from [`protocol_products::deployment_identity`] (`SI-05`).
//!   - Because `platform-paths-port` is a non-irreversible read-only host-boundary family (`PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly`, zero `reconcile` surface), `PlatformPathsInvocationEnvelope` admits `Fresh(PlatformPathsDiscoveryInput)` alone (making key-only store-custody resume unrepresentable), pre-effect refusals pass empty `SingleUseWrapper` / `SingleUseFormDescriptor` recovery from [`boundary_wrappers::single_use_wrapper`], and contract runners verify `KMAC256` product/input digests and empty secret recovery metadata via `SecretWrapper` and `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] without exposing raw secret bytes or private product encodings.
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//!
//! Architectural surface and owned types:
//! - Named map, return, and function aliases (reusing `PlatformPathsCallReturn` and `PlatformPathsCallFuture<'a>` from [`crate::port`] with zero per-function return wrapper):
//!   - `PlatformPathsRegisteredMemberMap` (`BTreeMap<PlatformPathsIdentifier, PlatformPathsRegisteredMember>`), `PlatformPathsCallDepsReturn` (`Result<PlatformPathsCallDeps, PlatformPathsCallDepsError>`), and `PlatformPathsCallFn` (`for<'a> fn(&'a PlatformPathsCallDeps, PlatformPathsCallParams, PlatformPathsCallPayload) -> PlatformPathsCallFuture<'a>`).
//! - Registered port member, `BTreeMap`-backed family call dependencies, and validation error (zero production `Default` derives):
//!   - `PlatformPathsRegisteredMember` (`Clone`, metadata-only `std::fmt::Debug` rendering `member` and `declaration` via `debug_struct` without requiring `Debug` on `dyn IPlatformPathsPort`):
//!     - Holds private `declaration: PlatformPathsMemberDeclaration` from [`crate::declaration`] and private `port: Arc<dyn IPlatformPathsPort>` from [`crate::port`].
//!     - Constructed infallibly from validated owned state via `PlatformPathsRegisteredMember::from_validated(params: ValidatedPlatformPathsRegisteredMemberParams) -> PlatformPathsRegisteredMember` (`ValidatedPlatformPathsRegisteredMemberParams { pub declaration: PlatformPathsMemberDeclaration, pub port: Arc<dyn IPlatformPathsPort> }`, `Clone`, metadata-only `std::fmt::Debug` rendering `member` and `declaration` via `finish_non_exhaustive` without requiring `Debug` on `dyn IPlatformPathsPort`).
//!     - Exposes `const fn member(&self) -> PlatformPathsIdentifier`, `const fn declaration(&self) -> &PlatformPathsMemberDeclaration`, `fn port(&self) -> &dyn IPlatformPathsPort`, and `const fn port_arc(&self) -> &Arc<dyn IPlatformPathsPort>`.
//!   - `PlatformPathsCallDeps` (`Clone`, metadata-only `std::fmt::Debug` rendering registered `PlatformPathsIdentifier` keys and member declarations):
//!     - Holds private `members: PlatformPathsRegisteredMemberMap` enforcing `registered.member() == map_key` for every entry so member lookup keys strictly by `PlatformPathsIdentifier` (`SI-03`).
//!     - Constructed infallibly in typed composition roots via `PlatformPathsCallDeps::from_empty(params: EmptyPlatformPathsCallDepsParams) -> PlatformPathsCallDeps` (fieldless `EmptyPlatformPathsCallDepsParams {}` deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) or `PlatformPathsCallDeps::from_single_member(params: SinglePlatformPathsMemberDepsParams) -> PlatformPathsCallDeps` (`SinglePlatformPathsMemberDepsParams { pub registered: PlatformPathsRegisteredMember }`, `Clone`, metadata-only `std::fmt::Debug` rendering `registered`), and extended infallibly via consuming `fn with_registered_member(self, params: SinglePlatformPathsMemberDepsParams) -> PlatformPathsCallDeps` keying directly by `params.registered.member()`.
//!     - Validated from an external map via `PlatformPathsCallDeps::try_new(params: PlatformPathsCallDepsConstructorParams) -> PlatformPathsCallDepsReturn` (`PlatformPathsCallDepsConstructorParams { pub members: PlatformPathsRegisteredMemberMap }`, `Clone`, metadata-only `std::fmt::Debug` rendering `members`), refusing key-to-declaration mismatches in deterministic `BTreeMap` key order.
//!     - Exposes `const fn members(&self) -> &PlatformPathsRegisteredMemberMap`, `fn get_member(&self, identifier: PlatformPathsIdentifier) -> Option<&PlatformPathsRegisteredMember>`, `fn registered_identifiers(&self) -> BTreeSet<PlatformPathsIdentifier>`, `fn len(&self) -> usize`, and `fn is_empty(&self) -> bool`.
//!   - `PlatformPathsCallDepsError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free) enumerating `MemberDeclarationIdentifierMismatch { map_key: PlatformPathsIdentifier, declared_member: PlatformPathsIdentifier }`.
//! - Family call `params`, `payload`, and sole production entrypoint (`SI-03`, `SI-05`, `ST-02`):
//!   - `PlatformPathsCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub identifier: PlatformPathsIdentifier` and `pub plan_parameters: PlatformPathsPlanParameters` from [`crate::declaration`], exposing `const fn to_port_params(self) -> PlatformPathsPortParams`.
//!   - `PlatformPathsCallPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub execution_key: ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and `pub envelope: PlatformPathsInvocationEnvelope` from [`crate::port`], exposing `const fn execution_scope_kind(&self) -> ExecutionIdempotencyScopeKind`, `const fn input(&self) -> &PlatformPathsDiscoveryInput`, `fn input_forms(&self) -> PlatformPathsInputForms`, and consuming `fn into_port_payload(self) -> PlatformPathsPortPayload`.
//!   - `call_platform_paths<'a>(deps: &'a PlatformPathsCallDeps, params: PlatformPathsCallParams, payload: PlatformPathsCallPayload) -> PlatformPathsCallFuture<'a>` (`PlatformPathsCallFn`):
//!     - Instruments every invocation through the direct workspace `tracing` facade by attaching a `"platform_paths_port.call"` `tracing::info_span!` via `tracing::Instrument::instrument` (holding zero non-`Send` span guard across `.await`) carrying `run_key` (`correlation_id`), `stage_id` (`stage_identity_digest` and `execution_scope_kind.name()`), and `member_id` (`params.identifier.name()`).
//!     - Emits a structured outcome event in that span carrying elapsed telemetry duration (recorded exclusively for operational telemetry without entering any branch decision, output product, or error value, because Ring 2a family-port packages sit alongside `clock-port` with zero `clock-port` dependency) and, on `Err`, canonical `disposition.name()`, refusal-detail identifier/slot spellings, and closed form descriptors (`PrincipalIdFormDescriptor::name`, `StoreRootKind::name`, `SingleUseFormDescriptor`, `SecretFormDescriptor`) with zero raw secret or directory-path bytes.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and function mock (with `#[derive(Default)]` `*Overrides` structs for every owned struct and constructor-params struct, taking injected `Arc<dyn IPlatformPathsPort>` handles as leading handed parameters ahead of `overrides` rather than declaring a stateless port stub in `call`, and zero enum builders on enum types):
//!   - `EmptyPlatformPathsCallDepsParamsOverrides` and `build_empty_platform_paths_call_deps_params`.
//!   - `ValidatedPlatformPathsRegisteredMemberParamsOverrides` (holding `pub declaration: Option<PlatformPathsMemberDeclaration>`), `build_validated_platform_paths_registered_member_params(port: Arc<dyn IPlatformPathsPort>, overrides: ValidatedPlatformPathsRegisteredMemberParamsOverrides)`, and `build_platform_paths_registered_member(port: Arc<dyn IPlatformPathsPort>, overrides: ValidatedPlatformPathsRegisteredMemberParamsOverrides)`.
//!   - `SinglePlatformPathsMemberDepsParamsOverrides` (`Clone`, `Default`, metadata-only `Debug` rendering `registered`, holding `pub registered: Option<PlatformPathsRegisteredMember>`) and `build_single_platform_paths_member_deps_params(port: Arc<dyn IPlatformPathsPort>, overrides: SinglePlatformPathsMemberDepsParamsOverrides)`.
//!   - `PlatformPathsCallDepsConstructorParamsOverrides` (`Clone`, `Default`, metadata-only `Debug` rendering `members`, holding `pub members: Option<PlatformPathsRegisteredMemberMap>`), `build_platform_paths_call_deps_constructor_params`, and `build_platform_paths_call_deps` (defaulting `members` to `BTreeMap::new()`).
//!   - `PlatformPathsCallParamsOverrides`, `build_platform_paths_call_params`, `PlatformPathsCallPayloadOverrides`, `build_platform_paths_call_payload` (composing mutually compatible defaults from [`crate::declaration`], [`crate::port`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`]), and `mock_call_platform_paths` implementing `PlatformPathsCallFn` with identical signature and zero extra parameters or call-recording state.
//! - `#[cfg(any(test, feature = "test-support"))]` reusable four-slot producer-contract and consumer-contract runners (`SI-03`, `SI-05`, `ST-02`):
//!   - Bounded sample-count constants: `MIN_CONTRACT_CASES_PER_COMBINATION: u16 = 1`, `DEFAULT_CONTRACT_CASES_PER_COMBINATION: u16 = 4`, and `MAX_CONTRACT_CASES_PER_COMBINATION: u16 = 64` bounding per-combination `proptest` sample generation so multi-dimensional operating-system form sweeps execute deterministically in bounded memory.
//!   - Closed-set contract check stage identifier `PlatformPathsContractCheckStage` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ALL: [Self; 7]` in strictly ascending derived `Ord`: `RunnerParameterBounds` `"runner_parameter_bounds"`, `PersistedRegressionReplay` `"persisted_regression_replay"`, `AcceptedInputCombination` `"accepted_input_combination"`, `OutputConformanceAndDigest` `"output_conformance_and_digest"`, `UnacceptedDescriptorRefusal` `"unaccepted_descriptor_refusal"`, `UnselectedMemberAndBoundsRefusal` `"unselected_member_and_bounds_refusal"`, `MalformedEncodingValueRefusal` `"malformed_encoding_value_refusal"`), exposing total `const fn name(self) -> &'static str` and boundary text admission `try_from_name(name: &str) -> PlatformPathsContractStageAdmissionReturn` (delegated by `TryFrom<&str>`).
//!   - Four-slot contract-runner inputs, outcome reports, and `#[derive(Default)]` `*Overrides` / `build_*` builders:
//!     - `PlatformPathsContractRunnerDeps` (`Clone`, metadata-only `Debug` rendering `registered_member`, holding `pub registered_member: PlatformPathsRegisteredMember`), `PlatformPathsContractRunnerDepsOverrides` (`Clone`, `Default`, metadata-only `Debug` rendering `registered_member`), and `build_platform_paths_contract_runner_deps` (taking handed `port: Arc<dyn IPlatformPathsPort>` ahead of `overrides`).
//!     - `PlatformPathsContractRunnerParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` holding `pub cases_per_combination: u16` and `pub deterministic_seed: [u8; 32]`), `PlatformPathsContractRunnerParamsOverrides`, and `build_platform_paths_contract_runner_params`.
//!     - `PlatformPathsContractRunnerPayload` (`Clone`, metadata-only `Debug` rendering `base_execution_key`, `digest_secret`, and `digest_key_len` without raw `digest_key` bytes, `PartialEq`, `Eq`, holding `pub base_execution_key: ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], `pub digest_secret: SecretWrapper` from [`boundary_wrappers::secret_wrapper`], and `pub digest_key: Vec<u8>`), `PlatformPathsContractRunnerPayloadOverrides` (`Clone`, `Default`, metadata-only `Debug` rendering `base_execution_key`, `digest_secret`, and `digest_key_len` without raw `digest_key` bytes, `PartialEq`, `Eq`), and `build_platform_paths_contract_runner_payload`.
//!     - `PlatformPathsProducerContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` holding `pub member: PlatformPathsIdentifier`, `pub verified_combinations: usize`, and `pub verified_samples: usize`), `PlatformPathsProducerContractReportOverrides`, and `build_platform_paths_producer_contract_report`.
//!     - `PlatformPathsConsumerContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` holding `pub member: PlatformPathsIdentifier`, `pub accepted_samples: usize`, `pub refused_unaccepted_descriptors: usize`, `pub refused_out_of_bounds_cases: usize`, and `pub refused_malformed_encodings: usize`), `PlatformPathsConsumerContractReportOverrides`, and `build_platform_paths_consumer_contract_report`.
//!   - Secret-free, uniquely owned contract violation error `PlatformPathsContractViolation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secrets or stored error strings):
//!     - Stage, bound, and setup variants: `UnrecognizedContractStageName`, `CasesPerCombinationOutOfBounds { cases_per_combination: u16, min_allowed: u16, max_allowed: u16 }`, `EmptyDigestKey`, `PersistedRegressionFailed { stage: PlatformPathsContractCheckStage, product_error: PlatformPathsPortProductError }`, `UnexpectedAcceptanceFailure { refusal: PlatformPathsCompositionRefusal }`, and `SampleGenerationFailed { stage: PlatformPathsContractCheckStage }`.
//!     - Producer contract-assertion variants: `AcceptedCallRefused { stage: PlatformPathsContractCheckStage, member: PlatformPathsIdentifier, disposition: PlatformPathsDisposition }`, `EmittedOutputFormsMismatch { member: PlatformPathsIdentifier, expected_forms: PlatformPathsOutputForms, actual_forms: PlatformPathsOutputForms }`, `OutputReceiptConformanceFailed { member: PlatformPathsIdentifier, product_error: PlatformPathsPortProductError }`, and `DigestOrFingerprintFailed { stage: PlatformPathsContractCheckStage, product_error: PlatformPathsPortProductError }`.
//!     - Consumer contract-assertion variants: `ExpectedRefusalSucceeded { stage: PlatformPathsContractCheckStage, member: PlatformPathsIdentifier }`, `WrongFailureDisposition { stage: PlatformPathsContractCheckStage, expected_disposition: PlatformPathsDisposition, actual_disposition: PlatformPathsDisposition }`, `MissingExpectedReceiptFormRefusal { expected_slot: PlatformPathsSlot }`, `MissingExpectedUnselectedIdentifier { expected_identifier: PlatformPathsIdentifier }`, and `UnexpectedSingleUseRecoveryItems { stage: PlatformPathsContractCheckStage, count: usize }`.
//!   - Named runner aliases, contract-runner entrypoints, and function mocks (returning heap-allocated `Send` futures with zero thread-blocking calls):
//!     - `PlatformPathsContractStageAdmissionReturn` (`Result<PlatformPathsContractCheckStage, PlatformPathsContractViolation>`), `PlatformPathsProducerContractReturn` (`Result<PlatformPathsProducerContractReport, PlatformPathsContractViolation>`), `PlatformPathsProducerContractFuture<'a>` (`Pin<Box<dyn Future<Output = PlatformPathsProducerContractReturn> + Send + 'a>>`), and `PlatformPathsProducerContractFn` (`for<'a> fn(&'a PlatformPathsContractRunnerDeps, PlatformPathsContractRunnerParams, PlatformPathsContractRunnerPayload) -> PlatformPathsProducerContractFuture<'a>`).
//!     - `PlatformPathsConsumerContractReturn` (`Result<PlatformPathsConsumerContractReport, PlatformPathsContractViolation>`), `PlatformPathsConsumerContractFuture<'a>` (`Pin<Box<dyn Future<Output = PlatformPathsConsumerContractReturn> + Send + 'a>>`), and `PlatformPathsConsumerContractFn` (`for<'a> fn(&'a PlatformPathsContractRunnerDeps, PlatformPathsContractRunnerParams, PlatformPathsContractRunnerPayload) -> PlatformPathsConsumerContractFuture<'a>`).
//!     - `run_platform_paths_producer_contract` (paired with `mock_run_platform_paths_producer_contract`) and `run_platform_paths_consumer_contract` (paired with `mock_run_platform_paths_consumer_contract`).
//!
//! Branches (canonical `Ord` ordering across `EmptyPlatformPathsCallDepsParams`, `PlatformPathsCallParams`, `PlatformPathsCallPayload`, and `PlatformPathsCallDepsError`):
//! - `BRANCH-CALL-TYPES-ORDER`: Condition: `EmptyPlatformPathsCallDepsParams`, `PlatformPathsCallParams`, `PlatformPathsCallPayload`, and `PlatformPathsCallDepsError` values are compared across equal instances and single-field differences.
//!   Decision: derived `Ord` orders every field deterministically in declaration order (`identifier` then `plan_parameters` on `PlatformPathsCallParams`; `execution_key` then `envelope` on `PlatformPathsCallPayload`; `map_key` then `declared_member` on `PlatformPathsCallDepsError`).
//!   Dependency: `Ord::cmp` over [`crate::declaration`], [`crate::port`], and [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: produces deterministic total ordering consistent with `BTreeSet` and `BTreeMap` iteration.
//!
//! Branches (`PlatformPathsRegisteredMember::from_validated`, accessors `member`, `declaration`, `port`, `port_arc`, and metadata-only `Debug`):
//! - `BRANCH-REGISTERED-MEMBER-CONSTRUCT-AND-INSPECT`: Condition: `params` is any `ValidatedPlatformPathsRegisteredMemberParams` pairing a `PlatformPathsMemberDeclaration` and an `Arc<dyn IPlatformPathsPort>`.
//!   Decision: constructs `PlatformPathsRegisteredMember` infallibly with zero runtime checks, projects `member()` from `declaration.member()`, borrows `declaration()`, `&dyn IPlatformPathsPort`, and `&Arc<dyn IPlatformPathsPort>`, and renders metadata-only `std::fmt::Debug` (`member` and `declaration` alone) without requiring `Debug` on `dyn IPlatformPathsPort`.
//!   Dependency: `PlatformPathsMemberDeclaration::member` from [`crate::declaration`] and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `PlatformPathsRegisteredMember` exposing exact `member`, `declaration`, and dynamically dispatchable `IPlatformPathsPort` borrows alongside secret-free `Debug` output.
//!
//! Branches (`PlatformPathsCallDeps::from_empty`, `from_single_member`, `with_registered_member`, `try_new`, accessors, metadata-only `Debug`, and `PlatformPathsCallDepsError` `Display` and `Error::source`):
//! - `BRANCH-CALL-DEPS-INFALLIBLE-WIRING`: Condition: `PlatformPathsCallDeps::from_empty`, `PlatformPathsCallDeps::from_single_member`, or consuming `with_registered_member` is invoked, and `members`, `get_member`, `registered_identifiers`, `len`, `is_empty`, or `std::fmt::Debug` is inspected.
//!   Decision: `from_empty` initializes an empty `BTreeMap`; `from_single_member` and `with_registered_member` insert each `PlatformPathsRegisteredMember` under `registered.member()` so map keys match `registered.declaration().member()` by construction; accessors project the ordered map, member lookup, `BTreeSet<PlatformPathsIdentifier>` key set, entry count, emptiness predicate, and metadata-only `Debug` output (`SI-03`).
//!   Dependency: `PlatformPathsRegisteredMember::member` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `PlatformPathsCallDeps` with exact key-to-declaration alignment, ascending `BTreeSet` identifier enumeration, and secret-free `Debug` output.
//! - `BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH`: Condition: `params.members` in `PlatformPathsCallDeps::try_new` contains at least one `(map_key, registered)` entry where `registered.member() != *map_key`.
//!   Decision: scans `params.members` in ascending `PlatformPathsIdentifier` key order and refuses key-to-declaration misalignment fail-closed (`SI-03`); `PlatformPathsCallDepsError::fmt` formats canonical `PlatformPathsIdentifier::name` spellings without `Debug` formatting and `std::error::Error::source` returns `None`.
//!   Dependency: `PlatformPathsRegisteredMember::member` and `PlatformPathsIdentifier::name` from [`crate::declaration`].
//!   Outcome: returns `Err(PlatformPathsCallDepsError::MemberDeclarationIdentifierMismatch { map_key, declared_member })` for the lowest-ordered mismatched key, with secret-free `Display` output and `None` from `Error::source`.
//! - `BRANCH-CALL-DEPS-TRY-NEW-VALID`: Condition: `params.members` in `PlatformPathsCallDeps::try_new` is empty or every `(map_key, registered)` entry satisfies `registered.member() == *map_key`.
//!   Decision: verifies key-to-declaration equality across every entry and admits `PlatformPathsCallDeps`.
//!   Dependency: `PlatformPathsRegisteredMember::member`.
//!   Outcome: returns `Ok(PlatformPathsCallDeps)` preserving all registered entries in `BTreeMap` key order.
//!
//! Branches (`PlatformPathsCallParams::to_port_params` and `PlatformPathsCallPayload` helpers `execution_scope_kind`, `input`, `input_forms`, and `into_port_payload`):
//! - `BRANCH-CALL-PARAMS-AND-PAYLOAD-PROJECTION`: Condition: any `PlatformPathsCallParams` and `PlatformPathsCallPayload` carrying `ExecutionStageIdempotencyKey` and `PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput)` are projected for port dispatch.
//!   Decision: `to_port_params` constructs `PlatformPathsPortParams { plan_parameters: self.plan_parameters }`, `execution_scope_kind` delegates to `ExecutionStageIdempotencyKey::execution_scope_kind`, `input` and `input_forms` project `&PlatformPathsDiscoveryInput` and `PlatformPathsInputForms`, and `into_port_payload` moves `execution_key` and `envelope` into `PlatformPathsPortPayload` without cloning.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`] and `PlatformPathsInvocationEnvelope::input` / `PlatformPathsDiscoveryInput::input_forms` from [`crate::port`].
//!   Outcome: returns exact `PlatformPathsPortParams`, `ExecutionIdempotencyScopeKind`, `&PlatformPathsDiscoveryInput`, `PlatformPathsInputForms`, and `PlatformPathsPortPayload`.
//!
//! Branches (`call_platform_paths`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER`: Condition: `deps.get_member(params.identifier)` returns `None`.
//!   Decision: refuses dispatching to an unregistered `PlatformPathsIdentifier` fail-closed before acceptance or port invocation (`SI-03`), building `PlatformPathsFailureContext` (`execution_key: Some(payload.execution_key)`, `member: Some(params.identifier)`, `principal_form: Some(payload.input_forms().holder_principal)`, `store_root: None`, `failed_capability: PlatformPathsFailedCapability::AdapterSelectionAndHostDetection`, `recovery_action: PlatformPathsRecoveryAction::SelectSupportedPlatformMember`) and `NonReplayPlatformPathsRefusalDetail::UnselectedIdentifier { identifier: params.identifier }` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()`, and emitting the span's structured error event.
//!   Dependency: `PlatformPathsCallDeps::get_member`, `PlatformPathsCallPayload::input_forms`, `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`crate::port`] over [`boundary_wrappers::single_use_wrapper`], `PlatformPathsError::from_pre_effect_refusal_with_recovery` from [`crate::error`], and `tracing` span/event instrumentation.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and zero unconsumed single-use wrappers.
//! - `BRANCH-CALL-RECEIPT-INPUT-SLOT-FORM-REFUSAL`: Condition: `deps.get_member(params.identifier)` returns `Some(registered)`, `accept_platform_paths` returns `Err(composition_refusal)`, and `composition_refusal.failed_slot()` returns `Some(expected_slot)` (`PlatformPathsSlot::Input(HolderPrincipal)` on `UnsupportedHolderPrincipalForm`, or `PlatformPathsSlot::Input(HostTarget)` on `HostTargetPathSyntaxMismatch`, `UnsupportedHostTargetArchitecture`, `HostTargetArchitectureMismatch`, `UnsupportedHostTargetPermissionScope`, or `HostTargetPermissionScopeMismatch`).
//!   Decision: refuses the unaccepted input-slot form descriptor ahead of product receipt decoding or port invocation (`SI-03`, `SI-05`), classifying `PlatformPathsFailureContext` exhaustively (`HolderPrincipalScope` / `VerifyHolderPrincipalPermissions` on `UnsupportedHolderPrincipalForm`, `UnsupportedHostTargetPermissionScope`, and `HostTargetPermissionScopeMismatch`; `AdapterSelectionAndHostDetection` / `SelectSupportedPlatformMember` on `HostTargetPathSyntaxMismatch`, `UnsupportedHostTargetArchitecture`, and `HostTargetArchitectureMismatch`), constructing `NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }` under `PreEffectPlatformPathsDisposition::ValueRefusal` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()`, and emitting the span's structured error event.
//!   Dependency: `accept_platform_paths` and `PlatformPathsCompositionRefusal::failed_slot` from [`crate::acceptance`], `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`crate::port`], `PlatformPathsError::from_pre_effect_refusal_with_recovery` from [`crate::error`], and `tracing` span/event instrumentation.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }`, and zero unconsumed single-use wrappers without invoking `IPlatformPathsPort::discover`.
//! - `BRANCH-CALL-STAGE-ACCEPTANCE-REFUSAL`: Condition: `deps.get_member(params.identifier)` returns `Some(registered)`, `accept_platform_paths` returns `Err(composition_refusal)`, and `composition_refusal.failed_slot()` returns `None` (`UnadmittedExecutionScope`, `PlanPathSyntaxMismatch`, `UnsupportedPlanArchitecture`, `UnsupportedPlanPermissionScope`, or `PathByteLimitExceedsMemberMaximum`).
//!   Decision: refuses invoking `IPlatformPathsPort::discover` under an unadmitted execution scope or incompatible stage plan parameters without misclassifying a non-slot refusal as `ReceiptFormRefusal` (`SI-03`, `SI-05`, `ST-02`).
//!   Maps `PlatformPathsFailureContext` exhaustively (`ExecutionIdempotencyGuard` / `InspectExecutionStateWithFreshKey` on `UnadmittedExecutionScope`, `AdapterSelectionAndHostDetection` / `SelectSupportedPlatformMember` on `PlanPathSyntaxMismatch` and `UnsupportedPlanArchitecture`, `HolderPrincipalScope` / `VerifyHolderPrincipalPermissions` on `UnsupportedPlanPermissionScope`, and `StoreRootDirectoryLayout` / `ConfigureDistinctBoundedStoreRoots` on `PathByteLimitExceedsMemberMaximum`), boxes `composition_refusal` intact into `PlatformPathsError::from_pre_effect_member_source_with_recovery` under `PreEffectPlatformPathsDisposition::ValueRefusal` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()`, and emits the span's structured error event.
//!   Dependency: `accept_platform_paths` and `PlatformPathsCompositionRefusal::failed_slot` from [`crate::acceptance`], `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`crate::port`], `PlatformPathsError::from_pre_effect_member_source_with_recovery` from [`crate::error`], and `tracing` span/event instrumentation.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal` whose opaque member source downcasts via `downcast_member_source::<PlatformPathsCompositionRefusal>()` to the exact `PlatformPathsCompositionRefusal`, without invoking `IPlatformPathsPort::discover`.
//! - `BRANCH-CALL-PORT-ERROR-PROPAGATED`: Condition: `deps.get_member(params.identifier)` returns `Some(registered)`, `accept_platform_paths` returns `Ok(expected_output_forms)`, and `registered.port().discover(params.to_port_params(), payload.into_port_payload()).await` returns `Err(port_error)`.
//!   Decision: emits the span's structured error event from `port_error`'s non-secret disposition, context, refusal detail, and wrapper form descriptors, and propagates `port_error` unchanged without altering its disposition, opaque member source, refusal detail, or unconsumed single-use wrapper custody.
//!   Dependency: `accept_platform_paths` from [`crate::acceptance`], `IPlatformPathsPort::discover` from [`crate::port`], `PlatformPathsError` accessors from [`crate::error`], and `tracing` span/event instrumentation.
//!   Outcome: returns `Err(port_error)` unchanged inside `PlatformPathsCallFuture`.
//! - `BRANCH-CALL-OUTPUT-RECEIPT-CONFORMANCE-REFUSAL`: Condition: `deps.get_member(params.identifier)` returns `Some(registered)`, `accept_platform_paths` returns `Ok(expected_output_forms)`, `registered.port().discover(params.to_port_params(), payload.into_port_payload()).await` returns `Ok(discovered_paths)`, and `discovered_paths.decode_receipt(DiscoveredPlatformPathsReceiptParams { expected_output_forms })` returns `Err(product_error)`.
//!   Decision: refuses non-conformant member output (mismatched `PlatformPathsOutputForms`, corrupt store-root frames, broken principal/syntax/permission/byte-limit inheritance, or coinciding store-root directory trees) fail-closed before returning to the caller (`SI-03`, `SI-05`, `ST-02`), converting `product_error` via `PlatformPathsPortProductError::into_platform_paths_error` with `ProductErrorToFamilyErrorParams { execution_key: Some(execution_key), member: Some(params.identifier), principal_form: Some(holder_principal_form) }` and emitting the span's structured error event.
//!   Dependency: `accept_platform_paths` from [`crate::acceptance`], `IPlatformPathsPort::discover`, `DiscoveredPlatformPaths::decode_receipt`, and `PlatformPathsPortProductError::into_platform_paths_error` from [`crate::port`], and `tracing` span/event instrumentation.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal` (`ReceiptFormRefusal` on an outer output-slot form mismatch, or opaque member source downcasting to `&PlatformPathsPortProductError`) and zero unconsumed single-use wrappers.
//! - `BRANCH-CALL-DISCOVER-SIX-STORE-ROOTS-SUCCESS`: Condition: `deps.get_member(params.identifier)` returns `Some(registered)`, `accept_platform_paths` returns `Ok(expected_output_forms)`, `registered.port().discover(params.to_port_params(), payload.into_port_payload()).await` returns `Ok(discovered_paths)`, and `discovered_paths.decode_receipt(DiscoveredPlatformPathsReceiptParams { expected_output_forms })` succeeds.
//!   Decision: verifies all six `ST-02` `StoreRootKind::ALL` directory products conform to `expected_output_forms` and satisfy pairwise non-coincidence (`AllSixStoreRootsDistinctAndNonCoincident`), emits the span's structured success outcome event carrying telemetry duration and non-secret form-descriptor identifiers, and returns `discovered_paths` (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `accept_platform_paths` from [`crate::acceptance`], `IPlatformPathsPort::discover` and `DiscoveredPlatformPaths::decode_receipt` from [`crate::port`], and `tracing` span/event instrumentation.
//!   Outcome: returns `Ok(DiscoveredPlatformPaths)` inside `PlatformPathsCallFuture` covering all six non-coincident holder-scoped `ST-02` store-root directory products.
//!
//! Branches (`test-support` contract stage identifier `PlatformPathsContractCheckStage`, report ordering, and `PlatformPathsContractViolation` `Display` and `Error::source`):
//! - `BRANCH-CONTRACT-STAGE-ORDER-SPELLING-AND-VIOLATION-DISPLAY`: Condition: `PlatformPathsContractCheckStage::ALL` is inspected across adjacent pairs, `BTreeSet` insertion, `name()`, and `try_from_name` / `TryFrom<&str>` (for canonical spellings and unrecognized text), ordered contract records (`PlatformPathsContractRunnerParams`, `PlatformPathsProducerContractReport`, `PlatformPathsConsumerContractReport`) are compared via `Ord`, and any `PlatformPathsContractViolation` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: derived `Ord` ranks `PlatformPathsContractCheckStage` in strictly ascending `ALL` order, `name` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling, `try_from_name` / `TryFrom<&str>` admits valid spellings and refuses unrecognized text with `Err(PlatformPathsContractViolation::UnrecognizedContractStageName)`, and `PlatformPathsContractViolation` formats secret-free `Display` output using canonical identifier spellings while `Error::source` returns `Some(&product_error)` or `Some(&refusal)` on wrapped variants and `None` on leaf variants.
//!   Dependency: `Ord::cmp`, `PlatformPathsContractCheckStage::name`, `PlatformPathsIdentifier::name` and `PlatformPathsSlot::name` from [`crate::declaration`], `PlatformPathsDisposition::name` from [`crate::error`], `PlatformPathsPortProductError` from [`crate::port`], and `PlatformPathsCompositionRefusal` from [`crate::acceptance`].
//!   Outcome: confirms canonical ordering, distinct spellings, fail-closed text admission, and secret-free `Display` output with exact `Error::source` chaining.
//!
//! Branches (`run_platform_paths_producer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-RUNNER-INPUTS`: Condition: `params.cases_per_combination` lies outside `[MIN_CONTRACT_CASES_PER_COMBINATION, MAX_CONTRACT_CASES_PER_COMBINATION]` or `payload.digest_key.is_empty()`.
//!   Decision: refuses zero-sample, oversized, or unkeyed-digest runner configurations before invoking the registered member.
//!   Dependency: none.
//!   Outcome: returns `Err(PlatformPathsContractViolation::CasesPerCombinationOutOfBounds { cases_per_combination: params.cases_per_combination, min_allowed: MIN_CONTRACT_CASES_PER_COMBINATION, max_allowed: MAX_CONTRACT_CASES_PER_COMBINATION })` or `Err(PlatformPathsContractViolation::EmptyDigestKey)` inside `PlatformPathsProducerContractFuture`.
//! - `BRANCH-PRODUCER-CONTRACT-DETECTS-NON-COMPLIANT-PRODUCER`: Condition: runner parameters are valid, and persisted product regression replay fails, `accept_platform_paths` refuses a declaration-derived combination, seeded `proptest` sample generation fails, or on any accepted `(execution_scope, holder_principal_form, architecture, permission_scope, path_byte_limit)` combination in `deps.registered_member.declaration()` the member refuses an accepted `IPlatformPathsPort::discover` or `call_platform_paths` invocation, emits `DiscoveredPlatformPaths` with `output_forms() != &expected_output_forms` or failing `DiscoveredPlatformPaths::decode_receipt`, or fails `PlatformPathsDiscoveryInput::compute_input_fingerprint` or `DiscoveredPlatformPaths::keyed_digest`.
//!   Decision: inspects the producer's emitted `DiscoveredPlatformPaths` directly from `IPlatformPathsPort::discover` ahead of verifying end-to-end `call_platform_paths` execution (so mismatched `output_forms` and receipt-conformance failures surface as `EmittedOutputFormsMismatch` and `OutputReceiptConformanceFailed` instead of being masked behind `call_platform_paths`'s post-call refusal), stops at the first failure, and returns the typed `PlatformPathsContractViolation` identifying the violated stage, member, refusal, or underlying `PlatformPathsPortProductError` (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `persisted_platform_paths_product_regressions`, `PlatformPathsProductRegressionCase::verify`, `IPlatformPathsPort::discover`, `arb_platform_paths_discovery_input_for_forms`, `PlatformPathsDiscoveryInput::compute_input_fingerprint`, `DiscoveredPlatformPaths::decode_receipt`, and `DiscoveredPlatformPaths::keyed_digest` from [`crate::port`] over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`], `accept_platform_paths` from [`crate::acceptance`], and `call_platform_paths`.
//!   Outcome: returns `Err(PlatformPathsContractViolation)` (`PersistedRegressionFailed`, `UnexpectedAcceptanceFailure`, `SampleGenerationFailed`, `AcceptedCallRefused`, `EmittedOutputFormsMismatch`, `OutputReceiptConformanceFailed`, or `DigestOrFingerprintFailed`) inside `PlatformPathsProducerContractFuture`.
//! - `BRANCH-PRODUCER-CONTRACT-VERIFIES-ALL-ACCEPTED-COMBINATIONS`: Condition: runner parameters are valid, persisted product regressions replay cleanly, and across every accepted `(execution_scope, holder_principal_form, architecture, permission_scope, path_byte_limit)` combination (covering lower, interior, and upper admitted `StoreRootPathByteLimit` ceilings) all `params.cases_per_combination` seeded `arb_platform_paths_discovery_input_for_forms` instances succeed through `IPlatformPathsPort::discover` and `call_platform_paths` with `output_forms() == &expected_output_forms` and pass `DiscoveredPlatformPaths::decode_receipt`, `PlatformPathsDiscoveryInput::compute_input_fingerprint`, and `DiscoveredPlatformPaths::keyed_digest`.
//!   Decision: accumulates `verified_combinations` and `verified_samples` across every accepted input combination and confirms six-root `ST-02` conformance (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `persisted_platform_paths_product_regressions`, `PlatformPathsProductRegressionCase::verify`, `IPlatformPathsPort::discover`, `arb_platform_paths_discovery_input_for_forms`, `PlatformPathsDiscoveryInput::compute_input_fingerprint`, `DiscoveredPlatformPaths::decode_receipt`, and `DiscoveredPlatformPaths::keyed_digest` from [`crate::port`], `accept_platform_paths` from [`crate::acceptance`], and `call_platform_paths`.
//!   Outcome: returns `Ok(PlatformPathsProducerContractReport)` inside `PlatformPathsProducerContractFuture` with non-zero `verified_combinations` and `verified_samples`.
//!
//! Branches (`run_platform_paths_consumer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-RUNNER-INPUTS`: Condition: `params.cases_per_combination` lies outside `[MIN_CONTRACT_CASES_PER_COMBINATION, MAX_CONTRACT_CASES_PER_COMBINATION]` or `payload.digest_key.is_empty()`.
//!   Decision: refuses zero-sample, oversized, or unkeyed-digest runner configurations before invoking the registered member.
//!   Dependency: none.
//!   Outcome: returns `Err(PlatformPathsContractViolation::CasesPerCombinationOutOfBounds { cases_per_combination: params.cases_per_combination, min_allowed: MIN_CONTRACT_CASES_PER_COMBINATION, max_allowed: MAX_CONTRACT_CASES_PER_COMBINATION })` or `Err(PlatformPathsContractViolation::EmptyDigestKey)` inside `PlatformPathsConsumerContractFuture`.
//! - `BRANCH-CONSUMER-CONTRACT-DETECTS-NON-COMPLIANT-CONSUMER`: Condition: runner parameters are valid, and persisted product regression replay fails, `accept_platform_paths` refuses a declaration-derived combination, seeded `proptest` sample generation fails, or the member under test refuses an accepted boundary or interior input combination, emits `DiscoveredPlatformPaths` with `output_forms() != &expected_output_forms` or failing `DiscoveredPlatformPaths::decode_receipt`, succeeds on an unaccepted closed descriptor variant or cross-slot mismatch or unselected `PlatformPathsIdentifier` or out-of-bounds `StoreRootPathByteLimit` or malformed product encoding, fails with a `PlatformPathsDisposition` other than `ValueRefusal`, omits `ReceiptFormRefusal` on an outer input-slot descriptor mismatch or `UnselectedIdentifier` on an unselected member call, or returns non-empty single-use recovery wrappers.
//!   Decision: catches the consumer-contract violation directly against `IPlatformPathsPort::discover` and `call_platform_paths` and returns the matching typed `PlatformPathsContractViolation` (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `persisted_platform_paths_product_regressions`, `PlatformPathsProductRegressionCase::verify`, `IPlatformPathsPort::discover`, `arb_platform_paths_discovery_input_for_forms`, `arb_malformed_host_target_product`, and `DiscoveredPlatformPaths::decode_receipt` from [`crate::port`], `arb_malformed_principal_id` from [`protocol_products::deployment_identity`], `PlatformPathsError` accessors and `into_unconsumed_single_use_inputs` from [`crate::error`] over [`boundary_wrappers::single_use_wrapper`] and [`boundary_wrappers::secret_wrapper`], `accept_platform_paths` from [`crate::acceptance`], and `call_platform_paths`.
//!   Outcome: returns `Err(PlatformPathsContractViolation)` (`PersistedRegressionFailed`, `UnexpectedAcceptanceFailure`, `SampleGenerationFailed`, `AcceptedCallRefused`, `EmittedOutputFormsMismatch`, `OutputReceiptConformanceFailed`, `ExpectedRefusalSucceeded`, `WrongFailureDisposition`, `MissingExpectedReceiptFormRefusal`, `MissingExpectedUnselectedIdentifier`, or `UnexpectedSingleUseRecoveryItems`) inside `PlatformPathsConsumerContractFuture`.
//! - `BRANCH-CONSUMER-CONTRACT-VERIFIES-BOUNDS-DESCRIPTORS-AND-MALFORMED-REFUSALS`: Condition: runner parameters are valid, persisted product regressions replay cleanly, and accepted boundary and interior combinations succeed on `IPlatformPathsPort::discover` and pass `DiscoveredPlatformPaths::decode_receipt`.
//!   Unaccepted closed variants across `ExecutionIdempotencyScopeKind::ALL`, `PrincipalIdFormDescriptor::ALL`, `PathSyntaxKind::ALL`, `HostArchitectureIdentifier::ALL`, and `PrincipalPermissionScope::ALL` (plus cross-slot mismatches and unselected `PlatformPathsIdentifier::ALL` members) fail with `PlatformPathsDisposition::ValueRefusal` (`ReceiptFormRefusal` on outer input-slot mismatches and `UnselectedIdentifier` on unselected members), and out-of-bounds path-byte ceilings (`MIN_STORE_ROOT_PATH_BYTES - 1`, `MAX_STORE_ROOT_PATH_BYTES + 1`, and `declaration.max_supported_path_bytes_u16() + 1` when `< MAX_STORE_ROOT_PATH_BYTES`) are refused.
//!   Malformed `PrincipalId` (`arb_malformed_principal_id`) and `HostTargetProduct` (`arb_malformed_host_target_product`) encodings under accepted form descriptors fail closed on `IPlatformPathsPort::discover` and `call_platform_paths` with `ValueRefusal` and empty `unconsumed_single_use_forms()`, `unconsumed_secret_forms()`, and `into_unconsumed_single_use_inputs()`.
//!   Decision: tallies `accepted_samples`, `refused_unaccepted_descriptors`, `refused_out_of_bounds_cases`, and `refused_malformed_encodings` and confirms complete consumer-contract conformance (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `persisted_platform_paths_product_regressions`, `PlatformPathsProductRegressionCase::verify`, `IPlatformPathsPort::discover`, `arb_platform_paths_discovery_input_for_forms`, `arb_malformed_host_target_product`, and `DiscoveredPlatformPaths::decode_receipt` from [`crate::port`], `StoreRootPathByteLimit::try_new` and `PlatformPathsPlanParameters::try_new` from [`crate::declaration`], `arb_malformed_principal_id` from [`protocol_products::deployment_identity`], `PlatformPathsError` accessors and `into_unconsumed_single_use_inputs` from [`crate::error`] over [`boundary_wrappers::single_use_wrapper`] and [`boundary_wrappers::secret_wrapper`], `accept_platform_paths` from [`crate::acceptance`], and `call_platform_paths`.
//!   Outcome: returns `Ok(PlatformPathsConsumerContractReport)` inside `PlatformPathsConsumerContractFuture` with non-zero accepted, unaccepted-descriptor, out-of-bounds, and malformed-encoding counts.

#[cfg(any(test, feature = "test-support"))]
mod consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod consumer_contract_phases;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod deps_ops;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod producer_contract;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_dispatch;
#[cfg(test)]
mod test_dispatch_refusals;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_producer_contract;

use std::time::Instant;

use tracing::Instrument;

use crate::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use crate::error::{
    NonReplayPlatformPathsRefusalDetail, PlatformPathsError, PlatformPathsFailedCapability,
    PlatformPathsFailureContext, PlatformPathsRecoveryAction, PreEffectMemberSourceRecoveryParams,
    PreEffectPlatformPathsDisposition, PreEffectRefusalRecoveryParams,
};
use crate::port::{
    DiscoveredPlatformPathsReceiptParams, PlatformPathsCallFuture, PlatformPathsDiscoveryInput,
    ProductErrorToFamilyErrorParams,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::consumer_contract::run_platform_paths_consumer_contract;
pub use self::interface::{
    EmptyPlatformPathsCallDepsParams, PlatformPathsCallDeps,
    PlatformPathsCallDepsConstructorParams, PlatformPathsCallDepsError,
    PlatformPathsCallDepsReturn, PlatformPathsCallFn, PlatformPathsCallParams,
    PlatformPathsCallPayload, PlatformPathsRegisteredMember, PlatformPathsRegisteredMemberMap,
    SinglePlatformPathsMemberDepsParams, ValidatedPlatformPathsRegisteredMemberParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    DEFAULT_CONTRACT_CASES_PER_COMBINATION, MAX_CONTRACT_CASES_PER_COMBINATION,
    MIN_CONTRACT_CASES_PER_COMBINATION, PlatformPathsConsumerContractFn,
    PlatformPathsConsumerContractFuture, PlatformPathsConsumerContractReport,
    PlatformPathsConsumerContractReturn, PlatformPathsContractCheckStage,
    PlatformPathsContractRunnerDeps, PlatformPathsContractRunnerParams,
    PlatformPathsContractRunnerPayload, PlatformPathsContractStageAdmissionReturn,
    PlatformPathsContractViolation, PlatformPathsProducerContractFn,
    PlatformPathsProducerContractFuture, PlatformPathsProducerContractReport,
    PlatformPathsProducerContractReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EmptyPlatformPathsCallDepsParamsOverrides, PlatformPathsCallDepsConstructorParamsOverrides,
    PlatformPathsCallParamsOverrides, PlatformPathsCallPayloadOverrides,
    PlatformPathsConsumerContractReportOverrides, PlatformPathsContractRunnerDepsOverrides,
    PlatformPathsContractRunnerParamsOverrides, PlatformPathsContractRunnerPayloadOverrides,
    PlatformPathsProducerContractReportOverrides, SinglePlatformPathsMemberDepsParamsOverrides,
    ValidatedPlatformPathsRegisteredMemberParamsOverrides,
    build_empty_platform_paths_call_deps_params, build_platform_paths_call_deps,
    build_platform_paths_call_deps_constructor_params, build_platform_paths_call_params,
    build_platform_paths_call_payload, build_platform_paths_consumer_contract_report,
    build_platform_paths_contract_runner_deps, build_platform_paths_contract_runner_params,
    build_platform_paths_contract_runner_payload, build_platform_paths_producer_contract_report,
    build_platform_paths_registered_member, build_single_platform_paths_member_deps_params,
    build_validated_platform_paths_registered_member_params, mock_call_platform_paths,
    mock_run_platform_paths_consumer_contract, mock_run_platform_paths_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::producer_contract::run_platform_paths_producer_contract;

use self::telemetry::{
    build_call_span, classify_composition_refusal, emit_call_error_event, emit_call_ok_event,
};

/// Sole production entrypoint into `platform-paths-port` performing pre-decode descriptor acceptance, dynamic [`crate::port::IPlatformPathsPort::discover`] dispatch, and post-call six-root receipt verification inside a direct `tracing` span (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-DISCOVER-SIX-STORE-ROOTS-SUCCESS
/// // Contract: call_platform_paths refuses unselected identifiers fail-closed and returns conformant six-root DiscoveredPlatformPaths for registered members.
/// // Arrange: an empty PlatformPathsCallDeps and a Linux-wired PlatformPathsCallDeps with a unit-struct IPlatformPathsPort.
/// // Act: poll call_platform_paths on both deps with matching POSIX X86_64 EvmBytes20 inputs.
/// // Assert: empty deps fails with ValueRefusal UnselectedIdentifier(Linux), while Linux-wired deps resolves to Ok covering all 6 ST-02 store roots.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams,
/// };
/// use platform_paths_port::call::{
///     EmptyPlatformPathsCallDepsParams, PlatformPathsCallDeps, PlatformPathsCallParams,
///     PlatformPathsCallPayload, PlatformPathsRegisteredMember, SinglePlatformPathsMemberDepsParams,
///     ValidatedPlatformPathsRegisteredMemberParams, call_platform_paths,
/// };
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier,
///     PlatformPathsMemberDeclaration, PlatformPathsOutputForms, PlatformPathsPlanParameters,
///     PlatformPathsPlanParametersConstructorParams, PrincipalPermissionScope,
///     ST02_STORE_ROOT_COUNT, StoreRootKind, StoreRootPathByteLimit, UniformOutputFormsParams,
///     ValidatedPlatformPathsMemberDeclarationParams,
/// };
/// use platform_paths_port::error::{
///     NonReplayPlatformPathsRefusalDetail, PlatformPathsError, PlatformPathsFailedCapability,
///     PlatformPathsFailureContext, PlatformPathsRecoveryAction,
///     PreEffectPlatformPathsDisposition, PreEffectRefusalRecoveryParams,
/// };
/// use platform_paths_port::port::{
///     DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams, HostTargetProduct,
///     HostTargetProductConstructorParams, HostTargetView, IPlatformPathsPort,
///     PlatformPathsCallFuture, PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope,
///     PlatformPathsPortParams, PlatformPathsPortPayload, ProductErrorToFamilyErrorParams,
///     StoreRootDirectoryProduct, StoreRootDirectoryProductConstructorParams,
///     StoreRootDirectoryView,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// struct DocLinuxPort;
/// impl IPlatformPathsPort for DocLinuxPort {
///     fn discover<'a>(
///         &'a self,
///         params: PlatformPathsPortParams,
///         payload: PlatformPathsPortPayload,
///     ) -> PlatformPathsCallFuture<'a> {
///         Box::pin(async move {
///             let slot_spec = params.plan_parameters.to_store_root_slot_spec();
///             let principal_form = payload.input_forms().holder_principal;
///             let output_forms = PlatformPathsOutputForms::from_uniform_slot_spec(
///                 UniformOutputFormsParams {
///                     holder_principal: principal_form,
///                     slot_spec,
///                 },
///             );
///             let err_ctx = ProductErrorToFamilyErrorParams {
///                 execution_key: Some(payload.execution_key),
///                 member: Some(PlatformPathsIdentifier::Linux),
///                 principal_form: Some(principal_form),
///             };
///             let mut store_roots = BTreeMap::new();
///             for kind in StoreRootKind::ALL {
///                 let view = StoreRootDirectoryView {
///                     store_root_kind: kind,
///                     holder_principal_form: principal_form,
///                     path_syntax: slot_spec.path_syntax(),
///                     permission_scope: slot_spec.permission_scope(),
///                     path_byte_limit: slot_spec.path_byte_limit(),
///                     directory_path: format!("/var/lib/ct/{}", kind.name()),
///                 };
///                 let product = StoreRootDirectoryProduct::try_new(
///                     StoreRootDirectoryProductConstructorParams {
///                         form_descriptor: output_forms.store_root(kind),
///                         view,
///                     },
///                 )
///                 .map_err(|e| e.into_platform_paths_error(err_ctx))?;
///                 store_roots.insert(kind, product);
///             }
///             DiscoveredPlatformPaths::try_new(DiscoveredPlatformPathsConstructorParams {
///                 output_forms,
///                 store_roots,
///             })
///             .map_err(|e| e.into_platform_paths_error(err_ctx))
///         })
///     }
/// }
///
/// // Arrange
/// let declaration = PlatformPathsMemberDeclaration::from_validated(
///     ValidatedPlatformPathsMemberDeclarationParams {
///         member: PlatformPathsIdentifier::Linux,
///         path_syntax: PathSyntaxKind::PosixAbsolute,
///         primary_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         additional_principal_forms: BTreeSet::new(),
///         primary_architecture: HostArchitectureIdentifier::X86_64,
///         additional_architectures: BTreeSet::new(),
///         primary_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///         additional_permission_scopes: BTreeSet::new(),
///         max_supported_path_bytes: StoreRootPathByteLimit::max_limit(),
///         primary_execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         additional_execution_scopes: BTreeSet::new(),
///         retryable_transient_failures: BTreeSet::new(),
///     },
/// );
/// let empty_deps = PlatformPathsCallDeps::from_empty(EmptyPlatformPathsCallDepsParams {});
/// let linux_deps = PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
///     registered: PlatformPathsRegisteredMember::from_validated(
///         ValidatedPlatformPathsRegisteredMemberParams {
///             declaration,
///             port: Arc::new(DocLinuxPort),
///         },
///     ),
/// });
/// let plan_parameters = PlatformPathsPlanParameters::try_new(
///     PlatformPathsPlanParametersConstructorParams {
///         target_path_syntax: PathSyntaxKind::PosixAbsolute,
///         target_architecture: HostArchitectureIdentifier::X86_64,
///         permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///         max_path_bytes: 512,
///     },
/// )?;
/// let execution_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; 32],
///         stage_identity_digest: [0x22_u8; 64],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let holder_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let host_view = HostTargetView {
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     architecture: HostArchitectureIdentifier::X86_64,
///     permission_scope: PrincipalPermissionScope::HolderUserExclusive,
/// };
/// let host_target = HostTargetProduct::try_new(HostTargetProductConstructorParams {
///     form_descriptor: host_view.form_descriptor(),
///     view: host_view,
/// })?;
/// let call_params = PlatformPathsCallParams {
///     identifier: PlatformPathsIdentifier::Linux,
///     plan_parameters,
/// };
/// let call_payload = PlatformPathsCallPayload {
///     execution_key,
///     envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
///         holder_principal,
///         host_target,
///     }),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut unselected_fut = call_platform_paths(&empty_deps, call_params, call_payload.clone());
/// let mut ok_fut = call_platform_paths(&linux_deps, call_params, call_payload);
/// let unselected_poll = unselected_fut.as_mut().poll(&mut cx);
/// let ok_poll = ok_fut.as_mut().poll(&mut cx);
///
/// // Assert
/// let expected_unselected_err = PlatformPathsError::from_pre_effect_refusal_with_recovery(
///     PreEffectRefusalRecoveryParams {
///         disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
///         context: PlatformPathsFailureContext {
///             execution_key: Some(execution_key),
///             member: Some(PlatformPathsIdentifier::Linux),
///             principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
///             store_root: None,
///             failed_capability: PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
///             recovery_action: PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
///         },
///         detail: NonReplayPlatformPathsRefusalDetail::UnselectedIdentifier {
///             identifier: PlatformPathsIdentifier::Linux,
///         },
///         unconsumed_single_use_inputs: PlatformPathsDiscoveryInput::empty_single_use_recovery(),
///     },
/// );
/// assert_eq!(unselected_poll, Poll::Ready(Err(expected_unselected_err)));
/// assert!(matches!(
///     &ok_poll,
///     Poll::Ready(Ok(discovered)) if discovered.store_roots().len() == ST02_STORE_ROOT_COUNT
/// ));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_platform_paths<'a>(
    deps: &'a PlatformPathsCallDeps,
    params: PlatformPathsCallParams,
    payload: PlatformPathsCallPayload,
) -> PlatformPathsCallFuture<'a> {
    let span = build_call_span(&payload.execution_key, params.identifier);
    Box::pin(
        async move {
            let started_at = Instant::now();
            let execution_key = payload.execution_key;
            let input_forms = payload.input_forms();
            let holder_principal_form = input_forms.holder_principal;

            let Some(registered) = deps.get_member(params.identifier) else {
                let err = PlatformPathsError::from_pre_effect_refusal_with_recovery(
                    PreEffectRefusalRecoveryParams {
                        disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                        context: PlatformPathsFailureContext {
                            execution_key: Some(execution_key),
                            member: Some(params.identifier),
                            principal_form: Some(holder_principal_form),
                            store_root: None,
                            failed_capability:
                                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                            recovery_action:
                                PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
                        },
                        detail: NonReplayPlatformPathsRefusalDetail::UnselectedIdentifier {
                            identifier: params.identifier,
                        },
                        unconsumed_single_use_inputs:
                            PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                    },
                );
                emit_call_error_event(started_at, &err);
                return Err(err);
            };

            let expected_output_forms = match accept_platform_paths(
                &PlatformPathsAcceptanceDeps {},
                PlatformPathsAcceptanceParams {
                    declaration: registered.declaration().clone(),
                    plan_parameters: params.plan_parameters,
                },
                PlatformPathsAcceptancePayload {
                    execution_scope: payload.execution_scope_kind(),
                    input_forms,
                },
            ) {
                Ok(forms) => forms,
                Err(composition_refusal) => {
                    let (failed_capability, recovery_action) =
                        classify_composition_refusal(composition_refusal);
                    let context = PlatformPathsFailureContext {
                        execution_key: Some(execution_key),
                        member: Some(params.identifier),
                        principal_form: Some(holder_principal_form),
                        store_root: None,
                        failed_capability,
                        recovery_action,
                    };
                    let err = match composition_refusal.failed_slot() {
                        Some(expected_slot) => {
                            PlatformPathsError::from_pre_effect_refusal_with_recovery(
                                PreEffectRefusalRecoveryParams {
                                    disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                    context,
                                    detail:
                                        NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
                                            expected_slot,
                                        },
                                    unconsumed_single_use_inputs:
                                        PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                                },
                            )
                        }
                        None => PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                context,
                                source: Box::new(composition_refusal),
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ),
                    };
                    emit_call_error_event(started_at, &err);
                    return Err(err);
                }
            };

            let discovered_paths = match registered
                .port()
                .discover(params.to_port_params(), payload.into_port_payload())
                .await
            {
                Ok(paths) => paths,
                Err(port_error) => {
                    emit_call_error_event(started_at, &port_error);
                    return Err(port_error);
                }
            };

            if let Err(product_error) =
                discovered_paths.decode_receipt(DiscoveredPlatformPathsReceiptParams {
                    expected_output_forms: expected_output_forms.clone(),
                })
            {
                let err =
                    product_error.into_platform_paths_error(ProductErrorToFamilyErrorParams {
                        execution_key: Some(execution_key),
                        member: Some(params.identifier),
                        principal_form: Some(holder_principal_form),
                    });
                emit_call_error_event(started_at, &err);
                return Err(err);
            }

            emit_call_ok_event(started_at, &expected_output_forms);
            Ok(discovered_paths)
        }
        .instrument(span),
    )
}
