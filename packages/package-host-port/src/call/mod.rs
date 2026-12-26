//! Single `package-host-port` family call entrypoint (`call_package_host`) alongside `test-support` reusable producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! Coupled: `crate::acceptance`, `crate::port_substitute`
//!
//! This family-entry folder sits above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] with zero concrete, adapter, vendor, or ambient OS process-boundary dependencies and owns the sole runtime entrypoint into `package-host-port` so composition roots, resolution stages, and loopback daemon surfaces dispatch exclusively by `PackageHostIdentifier` (`npm`) over an injected `BTreeMap`-backed `PackageHostCallDeps` table without ever receiving or naming `adapter-package-host-npm`.
//! Rationale (declaration-paired `Arc` registration): pairing `PackageHostMemberDeclaration` beside `Arc<dyn IPackageHostPort>` inside `PackageHostRegisteredMember` keeps `IPackageHostPort` a single-method `dyn`-compatible port trait while supplying the member's static declaration for pre-decode `accept_package_host` receipt gating and letting `call_package_host` clone the `Arc` handle before `.await` so zero map borrow, lock guard, or borrowed cell spans a suspension point.
//! Rationale (fresh-only read-only payload and fail-closed single-use move recovery): because `package-host-port` declares `PackageHostEffectPosture::ReadOnlyNonIrreversible` (`performs_irreversible_effect() == false`) with zero durable idempotency-store custody and zero `reconcile` surface, `PackageHostCallPayload` carries a fresh `PackageHostInput` with no key-only resume arm (making illegal resume states unrepresentable) and retains `BTreeMap<PackageHostInputSlot, SingleUseWrapper>` solely so any misrouted single-use wrapper is refused fail-closed before dispatch and returned intact by move inside `PackageHostError`.
//! Rationale (acyclic `test-support` contract runners and data-only seed corpus): hosting `run_package_host_producer_contract` and `run_package_host_consumer_contract` in `call` without depending on `port_substitute` keeps the intra-package graph (`declaration -> {error, acceptance} -> port -> call -> port_substitute`) strictly acyclic, while a pure data `PackageHostContractSeedCorpus` supplies valid loopback HTTP, client-evidence alias (`PR-02`), and zero-metadata-store portable packument (`PR-09`) views aligned with the target substitute's or adapter's seeded fixtures alongside `arb_malformed_*` generators from [`crate::declaration`].
//!
//! Requirements:
//! - `XA-01@v3`
//! - `PR-01@v3`
//! - `PR-02@v3`
//! - `PR-09@v3`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero per-function return wrapper on `call_package_host`):
//! - Named port, collection, return, and function-pointer aliases (`interface.rs`, re-exported at `package_host_port::call` with zero package-root `pub use` in `lib.rs` and zero inline nested generics):
//!   - `pub type SharedPackageHostPort = Arc<dyn IPackageHostPort>;`, `pub type PackageHostSingleUseInputMap = BTreeMap<PackageHostInputSlot, SingleUseWrapper>;`, `pub type PackageHostSingleUseFormMap = BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>;`, and `pub type PackageHostRegisteredMemberMap = BTreeMap<PackageHostIdentifier, PackageHostRegisteredMember>;` over [`crate::declaration`], [`crate::port`], and [`boundary_wrappers::single_use_wrapper`].
//!   - `pub type PackageHostCallDepsReturn = Result<PackageHostCallDeps, PackageHostCallDepsError>;`, `pub type PackageHostCallReturn = PackageHostPortReturn;` (`Result<PackageHostOutput, PackageHostError>` over [`crate::port`] and [`crate::error`] directly), and `pub type CallPackageHostFn = for<'a> fn(&'a PackageHostCallDeps, PackageHostCallParams, PackageHostCallPayload) -> PackageHostCallFuture<'a>;` over `PackageHostCallFuture` from [`crate::port`].
//! - Registered port member, `BTreeMap`-backed `PackageHostCallDeps`, and key-alignment error (omitting production `Default`):
//!   - `ValidatedPackageHostRegisteredMemberParams { pub declaration: PackageHostMemberDeclaration, pub port: SharedPackageHostPort }` (`Clone`, manual secret-free `std::fmt::Debug`, `Send + Sync + 'static`) and `PackageHostRegisteredMember` (`Clone`, manual secret-free `std::fmt::Debug`, `Send + Sync + 'static`, holding private `declaration` and `port` without requiring `Debug` on `dyn IPackageHostPort`):
//!     Constructed infallibly via `pub fn from_validated(params: ValidatedPackageHostRegisteredMemberParams) -> Self` and exposing `pub fn identifier(&self) -> PackageHostIdentifier`, `pub const fn declaration(&self) -> &PackageHostMemberDeclaration`, `pub fn port(&self) -> &dyn IPackageHostPort`, and `pub const fn port_arc(&self) -> &SharedPackageHostPort`.
//!   - `PackageHostCallDepsErrorConstructorParams { pub map_key: PackageHostIdentifier, pub declared_identifier: PackageHostIdentifier }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and `PackageHostCallDepsError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, secret-free, holding private `map_key` and `declared_identifier`):
//!     Constructed infallibly via `pub const fn new(params: PackageHostCallDepsErrorConstructorParams) -> Self`, exposing `pub const fn map_key(self) -> PackageHostIdentifier` and `pub const fn declared_identifier(self) -> PackageHostIdentifier`, formatting canonical `PackageHostIdentifier::name` spellings on `Display`, and returning `None` from `std::error::Error::source`.
//!   - `EmptyPackageHostCallDepsParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `SinglePackageHostMemberDepsParams { pub member: PackageHostRegisteredMember }` (`Clone`, `Debug`, `Send + Sync + 'static`), `PackageHostCallDepsConstructorParams { pub members: PackageHostRegisteredMemberMap }` (`Clone`, manual secret-free `std::fmt::Debug`, `Send + Sync + 'static`), and `PackageHostCallDeps` (`Clone`, manual secret-free `std::fmt::Debug`, `Send + Sync + 'static`):
//!     Holds private `members: PackageHostRegisteredMemberMap` enforcing `map_key == member.identifier()` across all entries; constructed infallibly via `pub const fn from_empty(params: EmptyPackageHostCallDepsParams) -> Self` or `pub fn from_single_member(params: SinglePackageHostMemberDepsParams) -> Self`, extended infallibly via consuming `pub fn with_registered_member(self, params: SinglePackageHostMemberDepsParams) -> Self`, or validated via `pub fn try_new(params: PackageHostCallDepsConstructorParams) -> PackageHostCallDepsReturn`, and exposing `pub const fn members(&self) -> &PackageHostRegisteredMemberMap`, `pub fn get_member(&self, identifier: PackageHostIdentifier) -> Option<&PackageHostRegisteredMember>`, `pub fn registered_identifiers(&self) -> BTreeSet<PackageHostIdentifier>`, `pub fn len(&self) -> usize`, and `pub fn is_empty(&self) -> bool`.
//! - Family call `params`, move-only fresh `payload`, and primary entrypoint `call_package_host` (`XA-01`, `PR-01`, `PR-02`, `PR-09`):
//!   - `PackageHostCallParams { pub identifier: PackageHostIdentifier, pub plan_params: PackageHostStagePlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total `Ord` with zero hand-written `Ord`) over [`crate::declaration`], exposing `pub const fn port_params(self) -> PackageHostPortParams` (`PackageHostPortParams { plan_params: self.plan_params }` from [`crate::port`]).
//!   - `PackageHostCallPayload { pub idempotency_key: StageIdempotencyKey, pub observed_at_unix_millis: u64, pub input: PackageHostInput, pub single_use_inputs: PackageHostSingleUseInputMap }` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, zero `Arc` or `Rc`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) over `StageIdempotencyKey` and `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`], `PackageHostInput` from [`crate::port`], and `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`], exposing consuming `pub fn into_port_payload(self) -> PackageHostPortPayload`.
//!   - `pub fn call_package_host<'a>(deps: &'a PackageHostCallDeps, params: PackageHostCallParams, payload: PackageHostCallPayload) -> PackageHostCallFuture<'a>`:
//!     Resolves the registered member by `params.identifier`, validates `payload.observed_at_unix_millis`, gates inbound form descriptors and least-authority bounds through `accept_package_host` and `PackageHostPortPayload::admit_for_invocation` ahead of payload decoding, dispatches `IPackageHostPort::invoke` without holding any map borrow across `.await`, and verifies outbound receipts through `PackageHostOutput::decode_verified_output` before returning `PackageHostOutput` or propagating `PackageHostError` unchanged.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`interface.rs` and `mock.rs`, with zero enum builders, zero mock variants in `PackageHostIdentifier`, and zero stateless `IPackageHostPort` stub, leaving the stateful substitute and port-contract runner exclusively to `port_substitute`):
//!   - Bounded sample-count constants and corpus map aliases: `MIN_CONTRACT_CASES_PER_FORM: u16 = 1`, `DEFAULT_CONTRACT_CASES_PER_FORM: u16 = 4`, `MAX_CONTRACT_CASES_PER_FORM: u16 = 64`, `pub type PackageHostAliasCorpusMap = BTreeMap<AliasEvidencePolicy, Vec<AliasLookupQueryView>>;`, and `pub type PackageHostPackumentCorpusMap = BTreeMap<UpstreamRegistryAvailability, Vec<PackumentSynthesisInputView>>;` over [`crate::declaration`].
//!   - Closed contract-check identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total `Ord` matching `ALL`, exposing `ALL` and total lowercase snake-case `const fn name(self) -> &'static str`):
//!     - `PackageHostProducerContractCheck` (`ALL: [Self; 4]`): `PreRunCompositionAdmission` (`"pre_run_composition_admission"`), `AcceptedCallDispatch` (`"accepted_call_dispatch"`), `OutputReceiptConformance` (`"output_receipt_conformance"`), and `FingerprintAndPortabilitySemantics` (`"fingerprint_and_portability_semantics"`).
//!     - `PackageHostConsumerContractCheck` (`ALL: [Self; 6]`): `PersistedRegressionReplay` (`"persisted_regression_replay"`), `AcceptedFormsAndBounds` (`"accepted_forms_and_bounds"`), `UnacceptedDescriptorRefusal` (`"unaccepted_descriptor_refusal"`), `OutsideDeclaredBound` (`"outside_declared_bound"`), `MalformedOrCompetingValueDisposition` (`"malformed_or_competing_value_disposition"`), and `SingleUsePreEffectRecovery` (`"single_use_pre_effect_recovery"`).
//!   - Shared data-only contract seed corpus and persisted consumer regression fixture (where `Vec` fields hold view or regression fixtures replayed in deterministic sequence order and closed-set keys use `BTreeMap`):
//!     - `PackageHostContractSeedCorpus { pub loopback_requests: Vec<LoopbackInboundRequestView>, pub alias_queries: PackageHostAliasCorpusMap, pub competing_alias_queries: PackageHostAliasCorpusMap, pub packument_inputs: PackageHostPackumentCorpusMap, pub dangling_online_packument_inputs: Vec<PackumentSynthesisInputView>, pub base_execution_key: ExecutionStageIdempotencyKey, pub observed_at_unix_millis: u64, pub fingerprint_secret: Option<SecretWrapper>, pub fingerprint_digest_key: Vec<u8> }` (`Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`) over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], and [`boundary_wrappers::secret_wrapper`].
//!     - `PackageHostConsumerRegressionCase { pub plan_params: PackageHostStagePlanParams, pub malformed_input: PackageHostInput, pub idempotency_key: StageIdempotencyKey, pub observed_at_unix_millis: u64 }` (`Clone`, `Debug`, `PartialEq`, `Eq`) replayed ahead of seeded `proptest` malformed samples.
//!   - Reusable four-slot producer-contract and consumer-contract runners, outcome reports, and typed contract-violation error (materializing `proptest` samples synchronously inside a block that drops every `!Send` strategy, runner, and value-tree handle before `.await` so zero external async-runtime dependency enters `package-host-port`):
//!     - `PackageHostContractRunnerDeps { pub call_deps: PackageHostCallDeps }` (`Clone`, manual secret-free `Debug`, `Send + Sync + 'static`), `PackageHostContractRunnerParams { pub identifier: PackageHostIdentifier, pub cases_per_form: u16, pub proptest_seed: [u8; 32] }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `PackageHostProducerContractPayload { pub corpus: PackageHostContractSeedCorpus }` (`Clone`, `Debug`, `PartialEq`, `Eq`), and `PackageHostConsumerContractPayload { pub corpus: PackageHostContractSeedCorpus, pub persisted_regressions: Vec<PackageHostConsumerRegressionCase> }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!     - `PackageHostProducerContractReport { pub identifier: PackageHostIdentifier, pub cases_verified: usize, pub verified_checks: BTreeSet<PackageHostProducerContractCheck> }` and `PackageHostConsumerContractReport { pub identifier: PackageHostIdentifier, pub accepted_cases_verified: usize, pub refusal_cases_verified: usize, pub recovered_single_use_cases: usize, pub verified_checks: BTreeSet<PackageHostConsumerContractCheck> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - Move-only uniquely owned thread-safe `PackageHostContractViolation` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes):
//!       - Parameter, corpus, and wiring variants: `CasesPerFormOutOfBounds { cases_per_form: u16, min_allowed: u16, max_allowed: u16 }`, `ZeroObservedTimestamp`, `EmptyFingerprintDigestKey`, `EmptyCorpusCoverage { operation_kind: PackageHostOperationKind }`, `UnregisteredTargetMember { identifier: PackageHostIdentifier }`, `SampleEncoding { operation_kind: PackageHostOperationKind, source: PackageHostDeclarationError }`, and `DeclarationRejectedByAcceptance { refusal: PackageHostCompositionRefusal }`.
//!       - Producer assertion variants: `AcceptedCaseRefused { operation_kind: PackageHostOperationKind, source: PackageHostError }`, `OutputFormMismatch { expected_slot: PackageHostOutputSlot, actual_slot: PackageHostOutputSlot }`, `OutputConformance { operation_kind: PackageHostOperationKind, source: PackageHostError }`, `FingerprintCheck { operation_kind: PackageHostOperationKind, source: PackageHostError }`, and `PortabilityOrEvidenceSemantics { check: PackageHostProducerContractCheck, operation_kind: PackageHostOperationKind }`.
//!       - Consumer assertion variants: `InvalidInputUnexpectedlyAdmitted { check: PackageHostConsumerContractCheck, operation_kind: PackageHostOperationKind }`, `WrongRefusalDisposition { check: PackageHostConsumerContractCheck, expected: PackageHostDisposition, actual: PackageHostDisposition, source: PackageHostError }`, `MissingCompetingRootsDetail { alias_key: PackageAliasKey, source: PackageHostError }`, and `SingleUseRecoveryMismatch { expected_forms: PackageHostSingleUseFormMap, actual_forms: PackageHostSingleUseFormMap }`.
//!     - Producer runner aliases and entrypoint: `pub type PackageHostProducerContractReturn = Result<PackageHostProducerContractReport, PackageHostContractViolation>;`, `pub type PackageHostProducerContractFuture<'a> = Pin<Box<dyn Future<Output = PackageHostProducerContractReturn> + Send + 'a>>;`, `pub type RunPackageHostProducerContractFn = for<'a> fn(&'a PackageHostContractRunnerDeps, PackageHostContractRunnerParams, PackageHostProducerContractPayload) -> PackageHostProducerContractFuture<'a>;`, and `pub fn run_package_host_producer_contract<'a>(deps: &'a PackageHostContractRunnerDeps, params: PackageHostContractRunnerParams, payload: PackageHostProducerContractPayload) -> PackageHostProducerContractFuture<'a>`.
//!     - Consumer runner aliases and entrypoint: `pub type PackageHostConsumerContractReturn = Result<PackageHostConsumerContractReport, PackageHostContractViolation>;`, `pub type PackageHostConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = PackageHostConsumerContractReturn> + Send + 'a>>;`, `pub type RunPackageHostConsumerContractFn = for<'a> fn(&'a PackageHostContractRunnerDeps, PackageHostContractRunnerParams, PackageHostConsumerContractPayload) -> PackageHostConsumerContractFuture<'a>;`, and `pub fn run_package_host_consumer_contract<'a>(deps: &'a PackageHostContractRunnerDeps, params: PackageHostContractRunnerParams, payload: PackageHostConsumerContractPayload) -> PackageHostConsumerContractFuture<'a>`.
//!   - Owned-struct builders and standalone function mocks (`#[derive(Default)]` `*Overrides` for every owned struct, taking handed `port: SharedPackageHostPort` ahead of `overrides` where a struct holds a port handle):
//!     - Handed-port builders: `ValidatedPackageHostRegisteredMemberParamsOverrides` + `build_validated_package_host_registered_member_params`, `PackageHostRegisteredMemberOverrides` + `build_package_host_registered_member`, `SinglePackageHostMemberDepsParamsOverrides` + `build_single_package_host_member_deps_params`, and `PackageHostContractRunnerDepsOverrides` + `build_package_host_contract_runner_deps`.
//!     - Call and dependency builders: `PackageHostCallDepsErrorConstructorParamsOverrides` + `build_package_host_call_deps_error_constructor_params`, `PackageHostCallDepsErrorOverrides` + `build_package_host_call_deps_error`, `EmptyPackageHostCallDepsParamsOverrides` + `build_empty_package_host_call_deps_params`, `PackageHostCallDepsConstructorParamsOverrides` + `build_package_host_call_deps_constructor_params`, `PackageHostCallDepsOverrides` + `build_package_host_call_deps` (defaulting `members` to `BTreeMap::new()`), `PackageHostCallParamsOverrides` + `build_package_host_call_params`, and `PackageHostCallPayloadOverrides` + `build_package_host_call_payload`.
//!     - Contract corpus, runner, and report builders: `PackageHostContractSeedCorpusOverrides` + `build_package_host_contract_seed_corpus`, `PackageHostConsumerRegressionCaseOverrides` + `build_package_host_consumer_regression_case`, `PackageHostContractRunnerParamsOverrides` + `build_package_host_contract_runner_params`, `PackageHostProducerContractPayloadOverrides` + `build_package_host_producer_contract_payload`, `PackageHostConsumerContractPayloadOverrides` + `build_package_host_consumer_contract_payload`, `PackageHostProducerContractReportOverrides` + `build_package_host_producer_contract_report`, and `PackageHostConsumerContractReportOverrides` + `build_package_host_consumer_contract_report`.
//!     - Standalone function mocks implementing their `Fn` aliases with identical signatures, zero extra parameters, and zero call-recording state: `mock_call_package_host`, `mock_run_package_host_producer_contract`, and `mock_run_package_host_consumer_contract`.
//!
//! Branches (canonical closed-set and record ordering across `PackageHostCallParams` and `test-support` `PackageHostProducerContractCheck`, `PackageHostConsumerContractCheck`, `PackageHostContractRunnerParams`, `PackageHostProducerContractReport`, and `PackageHostConsumerContractReport`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `PackageHostProducerContractCheck::ALL` and `PackageHostConsumerContractCheck::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and distinct single-field variations of `PackageHostCallParams`, `PackageHostContractRunnerParams`, `PackageHostProducerContractReport`, and `PackageHostConsumerContractReport` are compared via `PartialOrd` and `Ord`.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` declaration order and orders record instances deterministically by their fields in declared order with zero hand-written `Ord` implementations.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and record ordering is total and deterministic across runs.
//!
//! Branches (`PackageHostRegisteredMember::from_validated`, `identifier`, `declaration`, `port`, `port_arc`, and secret-free `std::fmt::Debug`):
//! - `BRANCH-REGISTERED-MEMBER-CONSTRUCT-AND-INSPECT`:
//!   Condition: `PackageHostRegisteredMember::from_validated(params)` is called with `ValidatedPackageHostRegisteredMemberParams` pairing a `PackageHostMemberDeclaration` and `SharedPackageHostPort`, and `identifier`, `declaration`, `port`, `port_arc`, or `std::fmt::Debug` (on `ValidatedPackageHostRegisteredMemberParams` or `PackageHostRegisteredMember`) is inspected.
//!   Decision: seals `(declaration, port)` infallibly, delegates `identifier(&self)` to `self.declaration.identifier()`, borrows `&PackageHostMemberDeclaration`, `&dyn IPackageHostPort`, and `&SharedPackageHostPort`, and renders `identifier.name()` and `&self.declaration` in `Debug` without requiring `IPackageHostPort: Debug` or exposing raw secret bytes.
//!   Dependency: `PackageHostMemberDeclaration::identifier` and `PackageHostIdentifier::name` from [`crate::declaration`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `PackageHostRegisteredMember` exposing exact member metadata and `IPackageHostPort` borrows alongside secret-free `Debug` output.
//!
//! Branches (`PackageHostCallDeps::from_empty`, `from_single_member`, `with_registered_member`, `try_new`, accessors, secret-free `std::fmt::Debug`, and `PackageHostCallDepsError`):
//! - `BRANCH-CALL-DEPS-INFALLIBLE-WIRING-AND-INSPECT`:
//!   Condition: `PackageHostCallDeps::from_empty`, `PackageHostCallDeps::from_single_member`, or consuming `PackageHostCallDeps::with_registered_member` is called, and `members`, `get_member`, `registered_identifiers`, `len`, `is_empty`, or `std::fmt::Debug` (on `PackageHostCallDepsConstructorParams` or `PackageHostCallDeps`) is queried.
//!   Decision: keys every `PackageHostRegisteredMember` under `member.identifier()` inside deterministic `BTreeMap<PackageHostIdentifier, PackageHostRegisteredMember>`, projects `registered_identifiers()` into `BTreeSet<PackageHostIdentifier>`, and formats registered `PackageHostIdentifier::name` entries in ascending `BTreeMap` order without requiring `IPackageHostPort: Debug`.
//!   Dependency: `PackageHostRegisteredMember::identifier`, `PackageHostIdentifier::name` from [`crate::declaration`], `BTreeMap::get`, `BTreeMap::insert`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `PackageHostCallDeps` satisfying `map_key == member.identifier()` across all entries and deterministic secret-free `Debug` output.
//! - `BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH-REFUSED`:
//!   Condition: `PackageHostCallDeps::try_new(params)` receives `PackageHostCallDepsConstructorParams` containing at least one `(map_key, member)` entry where `map_key != member.identifier()`, or `PackageHostCallDepsError` (`new`, `map_key`, `declared_identifier`, `Display`, `Error::source`) is inspected.
//!   Decision: scans `params.members` in deterministic ascending `BTreeMap` key order, refuses the lowest-ordered mismatched `(map_key, member)` entry via `PackageHostCallDepsError::new`, formats canonical `map_key.name()` and `declared_identifier.name()` spellings on `Display`, and reports zero underlying callee error on `std::error::Error::source`.
//!   Dependency: `PackageHostRegisteredMember::identifier`, `PackageHostIdentifier::name` from [`crate::declaration`], and `std::fmt::Formatter`.
//!   Outcome: returns `Err(PackageHostCallDepsError)` exposing `map_key()` and `declared_identifier()` with secret-free `Display` and `None` from `Error::source`.
//! - `BRANCH-CALL-DEPS-TRY-NEW-VALID`:
//!   Condition: `PackageHostCallDeps::try_new(params)` receives `PackageHostCallDepsConstructorParams` in which every `(map_key, member)` entry satisfies `map_key == member.identifier()` (empty map included).
//!   Decision: admits `params.members` without copying port allocations.
//!   Dependency: `PackageHostRegisteredMember::identifier`.
//!   Outcome: returns `Ok(PackageHostCallDeps)`.
//!
//! Branches (`PackageHostCallParams::port_params` and `PackageHostCallPayload::into_port_payload` / secret-free `std::fmt::Debug`):
//! - `BRANCH-CALL-PARAMS-AND-PAYLOAD-CONVERSION`:
//!   Condition: `PackageHostCallParams::port_params(self)` is called, or `PackageHostCallPayload` is consumed via `into_port_payload(self)` or formatted via `std::fmt::Debug` (and compared under `#[cfg(any(test, feature = "test-support"))]` `PartialEq`) while carrying `PackageHostInput` and optional `SingleUseWrapper` entries in `single_use_inputs`.
//!   Decision: `port_params` projects `PackageHostPortParams { plan_params: self.plan_params }`; `into_port_payload` moves `(idempotency_key, input, single_use_inputs)` into `PackageHostPortPayload` without cloning or consuming single-use custody; and `Debug` renders `SingleUseWrapper` entries through their form-descriptor-only `Debug` representation (with test-configuration `PartialEq` delegating to constant-time `SingleUseWrapper` equality).
//!   Dependency: `SingleUseWrapper::fmt` (and test-configuration `SingleUseWrapper::eq`) from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `PackageHostPortParams` or `PackageHostPortPayload` preserving move-only single-use custody alongside secret-free `Debug` output.
//!
//! Branches (`call_package_host`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v3`:
//!   Condition: `deps.get_member(params.identifier)` returns `None`.
//!   Decision: refuses dispatch ahead of timestamp, acceptance, or port work and moves `payload.single_use_inputs` unchanged into `PackageHostError::from_pre_effect_refusal`.
//!   Dependency: `PackageHostCallDeps::get_member` and `PackageHostError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal`, `PackageHostRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and all moved `SingleUseWrapper` inputs.
//! - `BRANCH-CALL-ZERO-OBSERVED-TIMESTAMP-REFUSAL@v3`:
//!   Condition: `deps.get_member(params.identifier)` returns `Some(registered)` and `payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0`).
//!   Decision: refuses the invalid zero observation timestamp ahead of receipt acceptance or port dispatch, wraps `IdempotencyPrimitiveError::ZeroObservationTimestamp` inside `PackageHostDeclarationError::IdempotencyPrimitive` and `PreEffectPackageHostRefusalDetail::Declaration`, and moves `payload.single_use_inputs` unchanged into `PackageHostError` (`XA-01`).
//!   Dependency: `PackageHostError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal`, `PackageHostRefusalDetail::Declaration(PackageHostDeclarationError::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroObservationTimestamp))`, and all moved `SingleUseWrapper` inputs.
//! - `BRANCH-CALL-LEAST-AUTHORITY-SINGLE-USE-OR-SCOPE-REFUSAL@v3`:
//!   Condition: `deps.get_member(params.identifier)` returns `Some(registered)` with `payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and either `!payload.single_use_inputs.is_empty()` or `accept_package_host` / `PackageHostPortPayload::admit_for_invocation` refuses `payload.idempotency_key` because its `IdempotencyScopeKind` is `SagaRun`, `SagaCompensation`, or `SagaFinalizer` (`DisallowedSingleUseSlotBinding` or `DisallowedIdempotencyKeyScope`).
//!   Decision: projects `offered_single_use_forms` via `SingleUseWrapper::form_descriptor` without consuming or exposing payload bytes, runs `accept_package_host` ahead of payload decoding, maps `DisallowedSingleUseSlotBinding { slot, offered_form, .. }` onto `PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot { slot, single_use_form: offered_form }` and `DisallowedIdempotencyKeyScope { actual_scope }` onto `PackageHostAuthorityViolation::NonExecutionIdempotencyScope { scope_kind: actual_scope }`, and moves `payload.single_use_inputs` unchanged into `PackageHostError` (`XA-01`, `PR-01`).
//!   Dependency: `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`], `accept_package_host` from [`crate::acceptance`], `PackageHostPortPayload::admit_for_invocation` from [`crate::port`], and `PackageHostError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal`, `PackageHostRefusalDetail::LeastAuthorityViolation { scope: params.plan_params.authority_scope, violation }`, and all moved `SingleUseWrapper` inputs recoverable via `PackageHostError::into_unconsumed_single_use_inputs`.
//! - `BRANCH-CALL-PRE-DECODE-POLICY-OR-CEILING-REFUSAL@v3`:
//!   Condition: member registration, timestamp, single-use absence, and execution-key scope pass, and `accept_package_host` (or `PackageHostPortParams::validate_commitment_and_deployment_posture`) refuses `(registered.declaration(), params.plan_params)` on `PreParseCeilingOutsideDeclarationRange`, `PlaintextCommitmentPolicyViolation`, `SlotCommitmentSchemeMismatch`, `InnerCollaboratorSetMismatch`, `NamespaceBindingMismatch`, or `UnadmittedAliasEvidencePolicy`.
//!   Decision: maps the plan- and policy-level `PackageHostCompositionRefusal` arms exhaustively with zero wildcard arms ahead of payload decoding or `IPackageHostPort::invoke` (`XA-01`, `PR-01`, `PR-02`, `PR-09`):
//!   `PreParseCeilingOutsideDeclarationRange { requested_ceiling, min_declared_ceiling, max_declared_ceiling }` maps to `PreEffectPackageHostRefusalDetail::Declaration(PackageHostDeclarationError::PreParseCeilingOutOfBounds { attempted_bytes: requested_ceiling.max_bytes(), min_bytes: min_declared_ceiling.max_bytes(), max_bytes: max_declared_ceiling.max_bytes() })`, `PlaintextCommitmentPolicyViolation` and `SlotCommitmentSchemeMismatch` map to `UnsupportedCommitmentOrDeploymentForm`, `InnerCollaboratorSetMismatch` maps to `Declaration(PackageHostDeclarationError::IncompleteMemberDeclaration)`, and `NamespaceBindingMismatch` and `UnadmittedAliasEvidencePolicy` map to `ReceiptFormRefusal { expected_slot: PackageHostSlot::Input(port_params.expected_input_slot()) }`.
//!   Dependency: `accept_package_host` from [`crate::acceptance`], `PreParseRequestCeiling::max_bytes` and `PackageNamespaceIdentifier::namespace_id_bytes32` from [`crate::declaration`], `PlaintextRootDisclosureMode` from [`protocol_products::merkle_commitment`], `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`], `PackageHostPortParams::expected_input_slot` and `PackageHostPortParams::validate_commitment_and_deployment_posture` from [`crate::port`], and `PackageHostError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and the mapped `PackageHostRefusalDetail`.
//! - `BRANCH-CALL-INPUT-RECEIPT-FORM-REFUSAL@v3`:
//!   Condition: member registration, timestamp, single-use, execution-scope, ceiling, and commitment-posture checks pass, and `payload.input` fails pre-decode slot or descriptor gating because `payload.input.input_slot() != port_params.expected_input_slot()`, `accept_package_host` refuses the overlaid active slot form on `InvalidInputSlotFormDirection`, `LoopbackCeilingMismatch`, `SlotEvidencePolicyMismatch`, or `PackumentAvailabilityMismatch`, or `admitted.input_forms != port_params.expected_input_forms()`.
//!   Decision: refuses cross-wired operation inputs, output-direction descriptors presented on input slots, or disagreed inbound descriptor parameters ahead of canonical byte decoding and `IPackageHostPort::invoke`, mapping `InvalidInputSlotFormDirection { slot, .. }` to `PackageHostSlot::Input(slot)`, `LoopbackCeilingMismatch` to `PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest)`, `SlotEvidencePolicyMismatch` to `PackageHostSlot::Input(PackageHostInputSlot::AliasLookupQuery)`, `PackumentAvailabilityMismatch` to `PackageHostSlot::Input(PackageHostInputSlot::PackumentSynthesisInput)`, and cross-wired slots or residual bundle mismatches to `PackageHostSlot::Input(port_params.expected_input_slot())` (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `accept_package_host` from [`crate::acceptance`], `PackageHostPortPayload::admit_for_invocation` and `PackageHostPortParams::expected_input_forms` from [`crate::port`], and `PackageHostError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::ReceiptFormRefusal { expected_slot }`.
//! - `BRANCH-CALL-MEMBER-ERROR-PROPAGATED-INTACT@v3`:
//!   Condition: pre-dispatch acceptance and `PackageHostPortPayload::admit_for_invocation` admit the call, `Arc::clone(registered.port_arc())` is captured prior to `.await`, and `port.invoke(port_params, port_payload).await` returns `Err(member_error)`.
//!   Decision: surfaces `member_error` unchanged with zero wrapping, zero conversion, and zero secret exposure — preserving `PackageHostDisposition`, uniquely owned opaque `MemberSource` (`downcast_member_source::<E>()`), or family-level `PackageHostRefusalDetail` (including `CompetingAliasRoots` in canonical ascending `CtMerkle512Root` order under `PR-02`, `PreParseRequestSizeBounds` under `XA-01`, `UnregisteredPackageAlias`, `VerifiedTarballRootMismatch`, and `PackumentSynthesis` under `PR-09`), and any unconsumed `SingleUseWrapper`s.
//!   Dependency: `IPackageHostPort::invoke` from [`crate::port`].
//!   Outcome: returns `Err(member_error)` unchanged.
//! - `BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSAL@v3`:
//!   Condition: `port.invoke(port_params, port_payload).await` returns `Ok(output)`, and `output.decode_verified_output(port_params)` fails because `output.output_slot()` disagrees with `accepted_forms.active_output_slot` (`port_params.expected_output_slot()`), the carried product's `form_descriptor()` disagrees with `accepted_forms.output_forms` (`FormDescriptorMismatch` / `ViewDoesNotMatchForm`), or the carried `LoopbackRegistryProduct`, `ClientEvidenceAliasProduct`, or `PortablePackumentProduct` fails `decode_receipt` canonical `V1` framing, `CtMerkle512Root` / `DeploymentId` validity, `CanonicalTarballUrl` portability, or `dist-tags` invariants.
//!   Decision: fails closed at the family exit boundary so wrong-slot, wrong-form, non-portable, or corrupt output encodings never reach downstream resolution stages or loopback HTTP clients (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `IPackageHostPort::invoke` and `PackageHostOutput::decode_verified_output` from [`crate::port`].
//!   Outcome: propagates `Err(PackageHostError)` holding `PackageHostDisposition::ValueRefusal` and `PackageHostRefusalDetail::ReceiptFormRefusal { expected_slot: PackageHostSlot::Output(port_params.expected_output_slot()) }` or `PackageHostRefusalDetail::Declaration(declaration_error)`.
//! - `BRANCH-CALL-DISPATCH-AND-OUTPUT-VERIFIED-SUCCESS@v3`:
//!   Condition: `deps.get_member(params.identifier)` finds `registered`, `payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `accept_package_host` and `PackageHostPortPayload::admit_for_invocation` admit the invocation with matching `input_forms`, `port.invoke(port_params, port_payload).await` returns `Ok(output)`, and `output.decode_verified_output(port_params)` succeeds against `accepted_forms.output_forms` across `ServeLoopbackRequest`, `ResolveClientEvidenceAlias`, or `SynthesizePortablePackument`.
//!   Decision: returns the verified `PackageHostOutput` directly (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `accept_package_host` from [`crate::acceptance`], and `PackageHostPortPayload::admit_for_invocation`, `IPackageHostPort::invoke`, and `PackageHostOutput::decode_verified_output` from [`crate::port`].
//!   Outcome: returns `Ok(output)` directly.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `PackageHostProducerContractCheck::name`, `PackageHostConsumerContractCheck::name`, and secret-free `std::fmt::Debug` on `PackageHostContractRunnerDeps` and `PackageHostContractSeedCorpus`):
//! - `BRANCH-CONTRACT-CHECK-SPELLING-AND-DEBUG`:
//!   Condition: any variant of `PackageHostProducerContractCheck` or `PackageHostConsumerContractCheck` is queried via `name(self)`, or `PackageHostContractRunnerDeps` or `PackageHostContractSeedCorpus` is formatted via `std::fmt::Debug`.
//!   Decision: exhaustive `match` maps each check variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Debug` formats `call_deps` member metadata and optional `SecretWrapper` form-descriptor metadata without exposing raw secret bytes or requiring `IPackageHostPort: Debug`.
//!   Dependency: `PackageHostCallDeps::fmt` and `SecretWrapper::fmt` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns each check variant's distinct static `&'static str` spelling or writes secret-free `Debug` output returning `std::fmt::Result`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_package_host_producer_contract`, `run_package_host_consumer_contract`, and `PackageHostContractViolation` `std::fmt::Display` / `std::error::Error::source`):
//! - `BRANCH-PRODUCER-CONTRACT-CORPUS-OR-MEMBER-VIOLATION`:
//!   Condition: `run_package_host_producer_contract` receives `params.cases_per_form` outside `MIN_CONTRACT_CASES_PER_FORM..=MAX_CONTRACT_CASES_PER_FORM`, `payload.corpus.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, `payload.corpus.fingerprint_digest_key.is_empty()`, `deps.call_deps.get_member(params.identifier)` returning `None`, a member declaration rejected by `accept_package_host`, or an incomplete or unencodable `PackageHostContractSeedCorpus` across `ServeLoopbackRequest`, `ResolveClientEvidenceAlias` (`admitted_evidence_policies`), or `SynthesizePortablePackument` (`Available` and `Outage`).
//!   Also triggers whenever the registered `IPackageHostPort` member refuses an accepted `call_package_host` case, emits a mismatched `output_slot()`, fails `PackageHostOutput::decode_verified_output` or `fingerprint`, or violates loopback route alignment (`PR-01`), candidate-order-independent `PR-02` alias evidence selection, or canonical non-loopback `CanonicalTarballUrl` / `Outage` `dist-tags` pruning (`PR-09`).
//!   Decision: fails closed on the violated `PackageHostProducerContractCheck` (`PreRunCompositionAdmission`, `AcceptedCallDispatch`, `OutputReceiptConformance`, or `FingerprintAndPortabilitySemantics`) and captures the intact `PackageHostCompositionRefusal`, `PackageHostDeclarationError`, or `PackageHostError` inside `PackageHostContractViolation` (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `accept_package_host` from [`crate::acceptance`], `call_package_host`, `PackageHostInput::fingerprint`, `PackageHostOutput::fingerprint`, and `PackageHostOutput::decode_verified_output` from [`crate::port`], and `LoopbackRegistryProduct::try_new`, `ClientEvidenceAliasProduct::try_new`, and `PortablePackumentProduct::try_new` from [`crate::declaration`].
//!   Outcome: returns `Err(PackageHostContractViolation)`.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-FORMS-AND-BOUNDS-VERIFIED`:
//!   Condition: `params.cases_per_form` and `payload.corpus` satisfy all bounds and coverage invariants, `deps.call_deps.get_member(params.identifier)` finds `registered`, and across every accepted form variant, declared ceiling boundary (`min_pre_parse_ceiling`, `max_pre_parse_ceiling`), `StageExecution` and `InnerFamilyCall` execution key, and seeded interior sample (`params.cases_per_form`, `params.proptest_seed`), `call_package_host` returns `Ok(output)` passing `decode_verified_output`, `PackageHostInput::fingerprint` / `PackageHostOutput::fingerprint`, `VerifiedPackageHostOutputView::verified_asset_binding` (`CtMerkle512Root` and `DeploymentId`), order-independent `PR-02` alias evidence alignment, and `PR-09` canonical-host `CanonicalTarballUrl` portability across `Available` and `Outage`.
//!   Decision: counts verified producer cases via `saturating_add` and records all `PackageHostProducerContractCheck::ALL` variants in `verified_checks` (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `accept_package_host` from [`crate::acceptance`], `call_package_host`, `PackageHostInput::fingerprint`, `PackageHostOutput::fingerprint`, `PackageHostOutput::decode_verified_output`, and `VerifiedPackageHostOutputView::verified_asset_binding` from [`crate::port`], and product encoders from [`crate::declaration`].
//!   Outcome: returns `Ok(PackageHostProducerContractReport { identifier: params.identifier, cases_verified, verified_checks })`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`:
//!   Condition: `run_package_host_consumer_contract` encounters invalid runner bounds or missing target registration or corpus entries, or `call_package_host` over `deps.call_deps` rejects a valid accepted-form or at-declared-bound sample, admits an unaccepted closed form-descriptor variant (output-direction descriptor on an input slot, cross-wired operation input, `CommitmentSchemeId::Blake3Bao1k`, unadmitted or mismatched `AliasEvidencePolicy`, or mismatched `UpstreamRegistryAvailability`), admits a disallowed `IdempotencyScopeKind` (`SagaRun`, `SagaCompensation`, `SagaFinalizer`), or admits a `PreParseRequestCeiling` just outside `[min_pre_parse_ceiling, max_pre_parse_ceiling]` (`checked_sub(1)` / `checked_add(1)` where representable) or mismatched `InboundRequest.pre_parse_ceiling`.
//!   Also triggers whenever `call_package_host` fails to return `PackageHostDisposition::ValueRefusal` on a persisted `PackageHostConsumerRegressionCase`, a shrinking `arb_malformed_*` sample, a competing or unverified `PR-02` alias query (requiring `error.competing_roots().is_some()`), or an online dangling-`dist-tags` `PR-09` input, or loses move-only `SingleUseWrapper` recovery on pre-effect refusals.
//!   Decision: replays `payload.persisted_regressions` ahead of new seeded `proptest` malformed samples and fails closed with the exact `PackageHostContractViolation` naming the violated `PackageHostConsumerContractCheck` (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `call_package_host`, `PackageHostError::disposition`, `PackageHostError::competing_roots`, `PackageHostError::unconsumed_single_use_forms`, and `PackageHostError::into_unconsumed_single_use_inputs` from [`crate::error`], and `arb_malformed_loopback_registry_product`, `arb_malformed_client_evidence_alias_product`, and `arb_malformed_portable_packument_product` from [`crate::declaration`].
//!   Outcome: returns `Err(PackageHostContractViolation)`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-VERIFIED`:
//!   Condition: `payload.persisted_regressions` replay cleanly with `PackageHostDisposition::ValueRefusal`, every accepted form and declared-bound sample succeeds, and every unaccepted closed descriptor variant, disallowed `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`], and just-outside-declared-bound ceiling (`checked_sub(1)` / `checked_add(1)` where representable, plus mismatched `InboundRequest.pre_parse_ceiling`) is refused.
//!   Also requires every shrinking `arb_malformed_*` sample, competing or unverified `PR-02` alias query (`competing_roots().is_some()` in canonical `CtMerkle512Root` order), and online dangling-`dist-tags` `PR-09` input to fail closed with `PackageHostDisposition::ValueRefusal`, and both secret-backed (`SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]) and public (`DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`]) misrouted `SingleUseWrapper`s from [`boundary_wrappers::single_use_wrapper`] to recover intact by move via `into_unconsumed_single_use_inputs`.
//!   Decision: counts `accepted_cases_verified`, `refusal_cases_verified`, and `recovered_single_use_cases` via `saturating_add` and records all `PackageHostConsumerContractCheck::ALL` variants in `verified_checks` (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `call_package_host`, `PackageHostError::into_unconsumed_single_use_inputs` from [`crate::error`], `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`], and `arb_malformed_loopback_registry_product`, `arb_malformed_client_evidence_alias_product`, and `arb_malformed_portable_packument_product` from [`crate::declaration`].
//!   Outcome: returns `Ok(PackageHostConsumerContractReport { identifier: params.identifier, accepted_cases_verified, refusal_cases_verified, recovered_single_use_cases, verified_checks })`.
//! - `BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE`:
//!   Condition: any variant of `PackageHostContractViolation` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats canonical `.name()` spellings, `PackageAliasKey::opaque_key_string`, form-descriptor-only `SingleUseFormDescriptor` summaries, and secret-free inner error messages with zero raw secret bytes, returning `Some(&source)` or `Some(&refusal)` on `SampleEncoding`, `DeclarationRejectedByAcceptance`, `AcceptedCaseRefused`, `OutputConformance`, `FingerprintCheck`, `WrongRefusalDisposition`, and `MissingCompetingRootsDetail` via trait upcasting with zero `as` casts and `None` on local contract-assertion variants.
//!   Dependency: `PackageHostIdentifier::name`, `PackageHostOperationKind::name`, `PackageHostOutputSlot::name`, `PackageAliasKey::opaque_key_string` from [`crate::declaration`], `PackageHostDisposition::name` from [`crate::error`], `PackageHostProducerContractCheck::name`, `PackageHostConsumerContractCheck::name`, `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and inner `Display` / `Error::source` implementations across [`crate::declaration`], [`crate::error`], and [`crate::acceptance`].
//!   Outcome: writes a secret-free diagnostic summary returning `std::fmt::Result` on `Display` and returns the intact `Option<&(dyn std::error::Error + 'static)>` source.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod deps;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_call_refusals;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_deps_and_order;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_telemetry;

#[cfg(any(test, feature = "test-support"))]
pub use contract_consumer::run_package_host_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use contract_producer::run_package_host_producer_contract;
pub use dispatch::call_package_host;

pub use interface::{
    CallPackageHostFn, EmptyPackageHostCallDepsParams, PackageHostCallDeps,
    PackageHostCallDepsConstructorParams, PackageHostCallDepsError,
    PackageHostCallDepsErrorConstructorParams, PackageHostCallDepsReturn, PackageHostCallParams,
    PackageHostCallPayload, PackageHostCallReturn, PackageHostRegisteredMember,
    PackageHostRegisteredMemberMap, PackageHostSingleUseFormMap, PackageHostSingleUseInputMap,
    SharedPackageHostPort, SinglePackageHostMemberDepsParams,
    ValidatedPackageHostRegisteredMemberParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use interface::{
    DEFAULT_CONTRACT_CASES_PER_FORM, MAX_CONTRACT_CASES_PER_FORM, MIN_CONTRACT_CASES_PER_FORM,
    PackageHostAliasCorpusMap, PackageHostConsumerContractCheck, PackageHostConsumerContractFuture,
    PackageHostConsumerContractPayload, PackageHostConsumerContractReport,
    PackageHostConsumerContractReturn, PackageHostConsumerRegressionCase,
    PackageHostContractRunnerDeps, PackageHostContractRunnerParams, PackageHostContractSeedCorpus,
    PackageHostContractViolation, PackageHostPackumentCorpusMap, PackageHostProducerContractCheck,
    PackageHostProducerContractFuture, PackageHostProducerContractPayload,
    PackageHostProducerContractReport, PackageHostProducerContractReturn,
    RunPackageHostConsumerContractFn, RunPackageHostProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    EmptyPackageHostCallDepsParamsOverrides, PackageHostCallDepsConstructorParamsOverrides,
    PackageHostCallDepsErrorConstructorParamsOverrides, PackageHostCallDepsErrorOverrides,
    PackageHostCallDepsOverrides, PackageHostCallParamsOverrides, PackageHostCallPayloadOverrides,
    PackageHostConsumerContractPayloadOverrides, PackageHostConsumerContractReportOverrides,
    PackageHostConsumerRegressionCaseOverrides, PackageHostContractRunnerDepsOverrides,
    PackageHostContractRunnerParamsOverrides, PackageHostContractSeedCorpusOverrides,
    PackageHostProducerContractPayloadOverrides, PackageHostProducerContractReportOverrides,
    PackageHostRegisteredMemberOverrides, SinglePackageHostMemberDepsParamsOverrides,
    ValidatedPackageHostRegisteredMemberParamsOverrides, build_empty_package_host_call_deps_params,
    build_package_host_call_deps, build_package_host_call_deps_constructor_params,
    build_package_host_call_deps_error, build_package_host_call_deps_error_constructor_params,
    build_package_host_call_params, build_package_host_call_payload,
    build_package_host_consumer_contract_payload, build_package_host_consumer_contract_report,
    build_package_host_consumer_regression_case, build_package_host_contract_runner_deps,
    build_package_host_contract_runner_params, build_package_host_contract_seed_corpus,
    build_package_host_producer_contract_payload, build_package_host_producer_contract_report,
    build_package_host_registered_member, build_single_package_host_member_deps_params,
    build_validated_package_host_registered_member_params, mock_call_package_host,
    mock_run_package_host_consumer_contract, mock_run_package_host_producer_contract,
};
