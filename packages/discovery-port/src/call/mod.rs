//! Single `discovery-port` family call entrypoint and `test-support` reusable producer and consumer contract test runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::aggregate`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This folder sits at the top of the production `discovery-port` hierarchy above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`crate::aggregate`] with zero concrete, adapter, or transport-engine dependencies and owns the sole family call entrypoint `call_discovery` plus `#[cfg(any(test, feature = "test-support"))]` builders, function mock, and reusable producer and consumer contract test runners.
//! Routing both `DiscoveryCallSelection::ConfiguredStageSources` and `DiscoveryCallSelection::SingleMember` through pre-decode `accept_discovery` ([`crate::acceptance`]) and lock-free-across-`.await` `aggregate_discovery` ([`crate::aggregate`]) ensures callers never receive an adapter directly and prevents `CandidatePeerPolicy::ObservedUnfiltered` wire observations from exiting `discovery-port` without family-owned bogon, port-`0`, swarm-object `MerkleRoot`, and source-attribution admission (`SW-02`).
//! Returning `DiscoveryOutput` directly inside `DiscoveryCallReturn` (`Result<DiscoveryOutput, DiscoveryError>`) with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper delivers the stage-admitted `DiscoveryCandidatePeerSet` on `DiscoveryOutputSlot::CandidatePeerSet` while retaining `isolated_source_failures: Option<NonEmptyDiscoverySourceFailures>` ([`crate::error`]) for opaque member-source downcasting whenever honest sibling sources succeed alongside failing non-authoritative adapters, keeping Layer-2 `seeder_map` (`BS16`) and magnet-sufficient `Deployment.locators` (`BS20`) strictly data-only with zero shared transport engine handle and zero Layer-1 `ip:port` literals (`BX09`) or static seeder snapshots (`BX12`).
//!
//! Requirements:
//! - `SW-02`
//!
//! Architectural surface and owned types:
//! - Named direct outcome, sendable future, and function-pointer type aliases (with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper structs and zero inline nested generics):
//!   - `DiscoveryCallReturn` (`Result<DiscoveryOutput, DiscoveryError>` over [`crate::error`], returning the family boundary output object or uniquely owned thread-safe `DiscoveryError` directly).
//!   - `DiscoveryCallFuture<'a>` (`Pin<Box<dyn Future<Output = DiscoveryCallReturn> + Send + 'a>>` over `std::pin::Pin` and `std::future::Future`, tying `'a` strictly to `&'a DiscoveryCallDeps` while taking `params` and `payload` by value so zero caller borrows outside `&'a DiscoveryCallDeps` span `.await` and proving lock-free `Send` safety across `.await` at compile time).
//!   - `CallDiscoveryFn` (`for<'a> fn(&'a DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallPayload) -> DiscoveryCallFuture<'a>`).
//! - Closed member-selection scope `DiscoveryCallSelection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Variants: `ConfiguredStageSources` (selecting the full non-empty `DiscoveryStagePlanParams::configured_sources` set across `MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES` from [`crate::declaration`] for concurrent non-authoritative multi-source peer union `SW-02`) and `SingleMember(DiscoveryIdentifier)` (selecting one explicit `DiscoveryIdentifier` within the admitted `DiscoveryStagePlanParams::configured_sources` set while routing through family-owned acceptance and peer admission).
//!   - Projections: `pub const fn mode_name(self) -> &'static str` (`"configured_stage_sources"` or `"single_member"`) and `pub const fn selected_member(self) -> Option<DiscoveryIdentifier>` (omitting a fixed-length `ALL` array on parameterized `SingleMember(DiscoveryIdentifier)` so adding a further `DiscoveryIdentifier` in [`crate::declaration`] requires zero change to `discovery-port/call`).
//! - Family-call signature structs, direct boundary output object, and primary entrypoint:
//!   - `DiscoveryCallDeps` (`Clone`; custom `std::fmt::Debug` formatting sorted `members.keys()` via `DiscoveryIdentifier::name` because `dyn IDiscoveryPort` requires zero `Debug` supertrait):
//!     - `pub members: DiscoveryMemberPortMap` — injected `Arc<dyn IDiscoveryPort>` collaborators keyed by `DiscoveryIdentifier` (reusing `DiscoveryMemberPortMap` from [`crate::aggregate`] over [`crate::declaration`] and [`crate::port`], holding zero unused handles, zero clocks, and zero locks).
//!   - `DiscoveryCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `pub selection: DiscoveryCallSelection` — target execution scope (`ConfiguredStageSources` or `SingleMember(DiscoveryIdentifier)`).
//!     - `pub declarations: DiscoveryMemberDeclarationMap` — static `DiscoveryDeclaration` map (reusing `DiscoveryMemberDeclarationMap` from [`crate::aggregate`] over [`crate::declaration`]) verified for exact key-and-identifier bijection with `stage_plan.configured_sources()` through `DiscoveryAcceptanceDeclarations::ConfiguredStage` in [`crate::acceptance`].
//!     - `pub stage_plan: DiscoveryStagePlanParams` — validated stage plan parameters from [`crate::declaration`] fixing `configured_sources`, `admitted_peer_policy`, `output_codec_kind` (`SwarmCodecKind` from [`protocol_products::swarm_locators`]), `max_candidates_per_source`, `max_aggregated_candidates`, and `minimum_seeder_map_settlement_tier` (`SettlementTierIdentifier` from [`protocol_products::deployment_identity`]).
//!     - `pub seeder_map_chain_service: Option<SeederMapChainServiceForms>` — optional pre-fold `Deployment.locators` service-form summary from [`crate::acceptance`] over [`protocol_products::deployment_identity`] and [`protocol_products::swarm_locators`] when `DiscoveryIdentifier::SeederMap` (`BS16`, `BS20`) is configured (`None` during runtime receipt checks without chain-service declarations).
//!   - `DiscoveryCallPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `pub invocation: DiscoveryInvocationPayload` — per-run invocation payload from [`crate::declaration`] carrying `idempotency_key: StageIdempotencyKey` (`IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`]) and `envelope: DiscoveryInvocationEnvelope` (`Fresh(DiscoveryLocatorQuery)` or `ResumeByKey`).
//!     - `pub existing_peer_set: Option<DiscoveryCandidatePeerSet>` — optional previously admitted stage `DiscoveryCandidatePeerSet` from [`crate::declaration`] preserving first-arrival `(object_root, endpoint)` deduplication precedence and prior `contributing_sources` across incremental discovery waves.
//!   - `DiscoveryOutput` (`Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, `!Clone` because `NonEmptyDiscoverySourceFailures` uniquely owns `OpaqueDiscoveryMemberSource` errors with zero `Arc` or `Rc` sharing):
//!     - `pub candidate_peer_set: DiscoveryCandidatePeerSet` — validated stage-admitted `DiscoveryCandidatePeerSet` ([`crate::declaration`]) on `DiscoveryOutputSlot::CandidatePeerSet` carrying `accepted_forms.stage_output_form` (structurally excluding `CandidatePeerPolicy::ObservedUnfiltered`), unioned `contributing_sources`, and first-arrival-ordered endpoint-deduplicated `CandidatePeerProduct`s (`0..=MAX_AGGREGATED_CANDIDATE_PEERS`) from [`protocol_products::swarm_locators`].
//!     - `pub accepted_forms: DiscoveryAcceptedForms` — admitted input, per-member, and stage output descriptors and effective candidate ceilings computed by `accept_discovery` ([`crate::acceptance`]), carrying `inherited_scheme_id: CommitmentSchemeId` ([`protocol_products::merkle_commitment`]), `deployment_id_form: Option<DeploymentIdFormDescriptor>`, and `parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>` ([`protocol_products::deployment_identity`]).
//!     - `pub expected_object_root: MerkleRoot` — authenticated `64`-byte swarm-object `MerkleRoot` ([`protocol_products::merkle_commitment`]) receipt-decoded and verified across all locators in `DiscoveryLocatorQuery`.
//!     - `pub succeeded_sources: BTreeSet<DiscoveryIdentifier>` — non-empty (`MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES`) ordered set of invoked `DiscoveryIdentifier`s whose port call, pre-decode `MemberBatchReceipt` acceptance, and per-source peer admission succeeded.
//!     - `pub isolated_source_failures: Option<NonEmptyDiscoverySourceFailures>` — `None` when every invoked source succeeded, or `Some(NonEmptyDiscoverySourceFailures)` ([`crate::error`]) preserving every isolated non-authoritative source failure (`ValueRefusal` or `PreEffectFailure`) when at least one sibling configured source succeeded (`SW-02`), exposing `pub fn downcast_isolated_member_source<E: std::error::Error + 'static>(&self, member: DiscoveryIdentifier) -> Option<&E>`.
//!     - `pub newly_admitted_count: usize`, `pub duplicate_count: usize`, and `pub capacity_dropped_count: usize` — peer-admission counts conserving total candidates across all succeeded batches as `newly_admitted_count + duplicate_count + capacity_dropped_count`.
//!   - `pub fn call_discovery<'a>(deps: &'a DiscoveryCallDeps, params: DiscoveryCallParams, payload: DiscoveryCallPayload) -> DiscoveryCallFuture<'a>`:
//!     - Constructs a `tracing` family-call span carrying lowercase-hex `run_correlation_id` (`idempotency_key.correlation_id()`), lowercase-hex `stage_identity_digest` (`idempotency_key.stage_identity_digest()`), `idempotency_key.scope_kind().name()`, `idempotency_key.issued_at_unix_millis()`, `selection_mode = params.selection.mode_name()`, `selected_member = params.selection.selected_member().map(DiscoveryIdentifier::name)`, configured member `DiscoveryIdentifier::name` spellings from `params.stage_plan.configured_sources()`, and `configured_source_count`.
//!       Enters that span synchronously via `Span::in_scope` around pre-dispatch checks, each `std::future::poll_fn` poll of the inner `AggregateDiscoveryFuture`, and outcome events (naming `"max_aggregated_candidates"` when `capacity_dropped_count > 0` or the aggregated ceiling is reached, and canonical `.name()` disposition, policy, cause, member, and `DiscoveryRefusalDetail` identifier and form-descriptor spellings via `Display` on errors) so zero `!Send` `Entered` guard spans `.await`, zero uninjected OS clock is read, and zero `Debug` output or raw untrusted bytes reach instrumentation.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Family-call builders and function mock:
//!     - `DiscoveryCallDepsOverrides` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq` fieldless unit struct) and `build_discovery_call_deps(members: DiscoveryMemberPortMap, overrides: DiscoveryCallDepsOverrides) -> DiscoveryCallDeps` taking `members` as a handed leading parameter ahead of `overrides` without introducing a duplicate port substitute ahead of `port_substitute`.
//!     - `DiscoveryCallParamsOverrides` (`Clone`, `Debug`, `Default`, `PartialEq`, `Eq`) and `build_discovery_call_params(overrides: DiscoveryCallParamsOverrides) -> DiscoveryCallParams` defaulting `selection` to `DiscoveryCallSelection::ConfiguredStageSources` and delegating `(declarations, stage_plan, seeder_map_chain_service)` defaults to `build_aggregate_discovery_params` ([`crate::aggregate`]) over `AggregateDiscoveryParamsOverrides { declarations: overrides.declarations, stage_plan: overrides.stage_plan, seeder_map_chain_service: overrides.seeder_map_chain_service }` without duplicating per-member `DiscoveryIdentifier` branching inside `discovery-port/call`.
//!     - `DiscoveryCallPayloadOverrides` (`Clone`, `Debug`, `Default`, `PartialEq`, `Eq`) and `build_discovery_call_payload(overrides: DiscoveryCallPayloadOverrides) -> DiscoveryCallPayload` defaulting `invocation` via `build_discovery_invocation_payload(Default::default())` ([`crate::declaration`]) and `existing_peer_set` to `None`.
//!     - `DiscoveryOutputOverrides` (`Debug`, `Default`, `PartialEq`, `Eq`) and `build_discovery_output(overrides: DiscoveryOutputOverrides) -> DiscoveryOutput` composing defaults from `build_discovery_accepted_forms` ([`crate::acceptance`]) and `build_discovery_candidate_peer_set` ([`crate::declaration`]) with `isolated_source_failures: None`, plus production-signature function mock `mock_call_discovery` (`CallDiscoveryFn`).
//!   - Cohesive `dyn`-compatible contract-runner fixture-seeding trait and no-op fixture:
//!     - `DiscoveryContractSeedQuery { pub query: DiscoveryLocatorQuery, pub primary_locator_view: SwarmLocatorView, pub expected_object_root: MerkleRoot, pub expected_member_output_form: DiscoveryMemberOutputForm }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `SeedDiscoveryContractQueryParams { pub declaration: DiscoveryDeclaration, pub stage_plan: DiscoveryStagePlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `SeedDiscoveryContractQueryPayload { pub seed_query: Option<DiscoveryContractSeedQuery> }` (`Clone`, `Debug`, `PartialEq`, `Eq`), and `SeedDiscoveryContractQuerySuccessReturn { pub seeded: bool }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each with `<Type>Overrides` and `build_<type>`.
//!     - `SeedDiscoveryContractQueryReturn` (`Result<SeedDiscoveryContractQuerySuccessReturn, DiscoveryError>`) and cohesive `dyn`-compatible `pub trait IDiscoveryContractFixture: Send + Sync` exposing `fn seed_query(&self, params: SeedDiscoveryContractQueryParams, payload: SeedDiscoveryContractQueryPayload) -> SeedDiscoveryContractQueryReturn;` (requiring zero `Sized` bound, zero associated items, and zero generic methods; returning data-only `SeedDiscoveryContractQuerySuccessReturn` without returning any adapter or port handle while supplying `payload.seed_query: Some(_)` when seeding backing fixture state for stateful or inner-calling adapters such as Layer-2 `seeder_map` `BS16`/`BS20` ahead of an accepted query and `payload.seed_query: None` on unaccepted, unselected, `ResumeByKey`, and malformed refusal probes).
//!     - `NoopDiscoveryContractFixture` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` fieldless unit struct) implementing `IDiscoveryContractFixture` by returning `Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: payload.seed_query.is_some() })` without wrapping another folder's port or substitute, with fieldless `NoopDiscoveryContractFixtureOverrides` and `build_noop_discovery_contract_fixture(overrides: NoopDiscoveryContractFixtureOverrides) -> NoopDiscoveryContractFixture`.
//!   - Reusable four-slot producer-contract test runner `run_discovery_producer_contract` (returning sendable `DiscoveryProducerContractFuture<'a>` so adapter `#[tokio::test]` targets and `std` unit tests poll without blocking async runtime threads):
//!     - Closed check identifier `DiscoveryProducerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PreRunAcceptance`, `PortInvokeSucceeded`, `BatchReceiptAccepted`, `CandidateReceiptDecoded`, `SourceAndRootAttribution`, `FamilyCallOutputConformance`, exposing `ALL` of `6` variants and canonical lowercase snake-case `const fn name(self) -> &'static str` with zero shared prefix or suffix across variants).
//!     - Persisted regression fixture `DiscoveryProducerRegressionCase { pub query_form: DiscoveryLocatorQueryForm, pub output_codec_kind: SwarmCodecKind, pub admitted_peer_policy: DiscoveryAdmittedPeerPolicy, pub query: DiscoveryLocatorQuery }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), replayed alongside `FileFailurePersistence::SourceParallel("proptest-regressions")` ahead of newly generated boundary and `arb_swarm_locator_product_for_form` / `build_swarm_locator_form_samples` ([`protocol_products::swarm_locators`]) cases.
//!     - Runner input slots: `DiscoveryProducerContractDeps { pub port: Arc<dyn IDiscoveryPort>, pub fixture: Arc<dyn IDiscoveryContractFixture> }` (`Clone`, custom `Debug`), `DiscoveryProducerContractParams { pub declaration: DiscoveryDeclaration, pub seeder_map_chain_service: Option<SeederMapChainServiceForms>, pub cases_per_accepted_form: u32 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and `DiscoveryProducerContractPayload { pub idempotency_key: StageIdempotencyKey, pub regression_cases: Vec<DiscoveryProducerRegressionCase> }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!     - Runner outcome and error types: `DiscoveryProducerContractSuccessReturn { pub cases_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `DiscoveryProducerContractError { pub failed_check: DiscoveryProducerContractCheck, pub member: DiscoveryIdentifier, pub regression_case: Option<DiscoveryProducerRegressionCase>, pub diagnostic: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, returning `None` from `Error::source`), and `DiscoveryProducerContractReturn` (`Result<DiscoveryProducerContractSuccessReturn, DiscoveryProducerContractError>`).
//!     - Runner future, builders, and entrypoint: `DiscoveryProducerContractFuture<'a>` (`Pin<Box<dyn Future<Output = DiscoveryProducerContractReturn> + Send + 'a>>`), `DiscoveryProducerContractFn`, `mock_run_discovery_producer_contract`, `<Type>Overrides` and `build_<type>` builders (handing `port` and `fixture` in field order ahead of fieldless `overrides` on `build_discovery_producer_contract_deps`), and `pub fn run_discovery_producer_contract<'a>(deps: &'a DiscoveryProducerContractDeps, params: DiscoveryProducerContractParams, payload: DiscoveryProducerContractPayload) -> DiscoveryProducerContractFuture<'a>`.
//!   - Reusable four-slot consumer-contract and bounded-descriptor-refusal test runner `run_discovery_consumer_contract` (returning sendable `DiscoveryConsumerContractFuture<'a>`):
//!     - Closed check identifier `DiscoveryConsumerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedFormsSucceed`, `UnacceptedDescriptorRefusal`, `UnselectedMemberAndResumeGuard`, `DeclaredBoundaryExtremes`, `MalformedLocatorValueRefusal`, `DivergentMultiHomedRootRejected`, exposing `ALL` of `6` variants and canonical lowercase snake-case `const fn name(self) -> &'static str` with zero shared prefix or suffix across variants).
//!     - Closed regression subject `DiscoveryConsumerRegressionSubject` (`AcceptedQuery { query_form: DiscoveryLocatorQueryForm, output_codec_kind: SwarmCodecKind, query: DiscoveryLocatorQuery }`, `MalformedLocator { query_form: DiscoveryLocatorQueryForm, output_codec_kind: SwarmCodecKind, malformed_locator: SwarmLocatorProduct }`, `DivergentRootTuple { query_form: DiscoveryLocatorQueryForm, output_codec_kind: SwarmCodecKind, primary_locator: SwarmLocatorProduct, conflicting_locator: SwarmLocatorProduct }`; `Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) and persisted regression fixture `DiscoveryConsumerRegressionCase { pub subject: DiscoveryConsumerRegressionSubject }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), replayed alongside `FileFailurePersistence::SourceParallel("proptest-regressions")` ahead of newly generated `arb_swarm_locator_product_for_form` and shrinking `arb_malformed_swarm_locator_product_for_form` ([`protocol_products::swarm_locators`]) cases.
//!     - Runner input slots: `DiscoveryConsumerContractDeps { pub port: Arc<dyn IDiscoveryPort>, pub fixture: Arc<dyn IDiscoveryContractFixture> }` (`Clone`, custom `Debug`), `DiscoveryConsumerContractParams { pub declaration: DiscoveryDeclaration, pub seeder_map_chain_service: Option<SeederMapChainServiceForms>, pub cases_per_accepted_form: u32 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and `DiscoveryConsumerContractPayload { pub idempotency_key: StageIdempotencyKey, pub regression_cases: Vec<DiscoveryConsumerRegressionCase> }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!     - Runner outcome and error types: `DiscoveryConsumerContractSuccessReturn { pub cases_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `DiscoveryConsumerContractError { pub failed_check: DiscoveryConsumerContractCheck, pub member: DiscoveryIdentifier, pub regression_case: Option<DiscoveryConsumerRegressionCase>, pub diagnostic: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, returning `None` from `Error::source`), and `DiscoveryConsumerContractReturn` (`Result<DiscoveryConsumerContractSuccessReturn, DiscoveryConsumerContractError>`).
//!     - Runner future, builders, and entrypoint: `DiscoveryConsumerContractFuture<'a>` (`Pin<Box<dyn Future<Output = DiscoveryConsumerContractReturn> + Send + 'a>>`), `DiscoveryConsumerContractFn`, `mock_run_discovery_consumer_contract`, `<Type>Overrides` and `build_<type>` builders (handing `port` and `fixture` in field order ahead of fieldless `overrides` on `build_discovery_consumer_contract_deps`), and `pub fn run_discovery_consumer_contract<'a>(deps: &'a DiscoveryConsumerContractDeps, params: DiscoveryConsumerContractParams, payload: DiscoveryConsumerContractPayload) -> DiscoveryConsumerContractFuture<'a>`.
//!
//! Branches (`call_discovery`):
//! - `BRANCH-CALL-UNSUPPORTED-RESUME-ENVELOPE`: Condition: `payload.invocation.envelope` is `DiscoveryInvocationEnvelope::ResumeByKey`.
//!   Decision: exhaustive `match` on `payload.invocation.envelope` refuses key-only resumption ahead of member selection, declaration acceptance, or port dispatch because `discovery-port` declares `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero irreversible side effects and zero single-use custody (`DiscoveryCrashRepetition::SafeIdempotentRetry` re-supplies `Fresh` locator queries).
//!   Dependency: `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event inside the family-call span and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: None`, and `DiscoveryRefusalDetail::UnsupportedResumeEnvelope { idempotency_key: payload.invocation.idempotency_key, effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible }`.
//! - `BRANCH-CALL-UNSELECTED-SINGLE-MEMBER`: Condition: `payload.invocation.envelope` is `DiscoveryInvocationEnvelope::Fresh(_)` and `params.selection` is `DiscoveryCallSelection::SingleMember(selected_member)` where `!params.stage_plan.includes_source(selected_member)`.
//!   Decision: membership check against `params.stage_plan.configured_sources()` refuses invoking a `DiscoveryIdentifier` outside the admitted stage plan before declaration evaluation, locator byte decoding, or port dispatch.
//!   Dependency: `DiscoveryStagePlanParams::includes_source` from [`crate::declaration`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event inside the family-call span and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(selected_member)`, and `DiscoveryRefusalDetail::UnselectedIdentifier { identifier: selected_member }`.
//! - `BRANCH-CALL-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL`: Condition: `payload.invocation.envelope` is `DiscoveryInvocationEnvelope::Fresh(query)`, `params.selection` is `ConfiguredStageSources` or `SingleMember(selected_member)` with `params.stage_plan.includes_source(selected_member)`, and pre-decode `accept_discovery` over `AcceptDiscoveryParams { declarations: DiscoveryAcceptanceDeclarations::ConfiguredStage(params.declarations.clone()), stage_plan_params: params.stage_plan.clone(), seeder_map_chain_service: params.seeder_map_chain_service.clone() }` and `AcceptDiscoveryPayload { query_form: query.query_form(), mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors { idempotency_scope: payload.invocation.idempotency_key.scope_kind(), envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh { declared_query_form: query.query_form(), received_locator_forms } }) }` returns `Err(composition_refusal)`.
//!   Decision: maps all twenty-six closed `DiscoveryCompositionRefusal` variants exhaustively (with zero wildcard arm) into a `DiscoveryDisposition::ValueRefusal` `DiscoveryError` ahead of locator byte decoding or port dispatch:
//!   declaration-membership mismatches (`UnconfiguredMemberDeclaration { member }`, `MissingConfiguredMemberDeclaration { member }`) map to `(Some(member), DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member })`, `DeclarationKeyIdentifierMismatch { map_key, declared_identifier }` maps to `(Some(map_key), DiscoveryRefusalDetail::UnselectedIdentifier { identifier: declared_identifier })`, and `UnexpectedSeederMapChainServiceWithoutSeederMapSource` maps to `(None, DiscoveryRefusalDetail::UnselectedIdentifier { identifier: DiscoveryIdentifier::SeederMap })`;
//!   `RootOnlyLocatorInChainServiceForms { offending_form }` maps to `(Some(DiscoveryIdentifier::SeederMap), DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation { offending_form }))`, while remaining `SeederMap` (`BS16`, `BS20`) chain-service and expectation mismatches and `UnsupportedMemberOutputCodec { member, .. }` map to `DiscoveryRefusalDetail::ReceiptFormRefusal` (`DiscoveryReceiptSlotFormMismatch::InputLocatorQuery { slot: DiscoveryInputSlot::LocatorQuery, received_form: query.query_form() }` attributed to `Some(DiscoveryIdentifier::SeederMap)` or `Some(member)`), and `UnacceptedLocatorQueryForm { member, slot, rejected_form }` carries `(Some(member), InputLocatorQuery { slot, received_form: rejected_form })`;
//!   query-receipt mismatches map `InvalidReceiptIdempotencyScope { .. }` (`received_form: query.query_form()`) and `ReceiptQueryFormMismatch { received_query_form, .. }` (`received_form: received_query_form`) to `(None, ReceiptFormRefusal { mismatch: InputLocatorQuery { slot: DiscoveryInputSlot::LocatorQuery, received_form } })`, and `UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture }` to `(None, UnsupportedResumeEnvelope { idempotency_key: payload.invocation.idempotency_key, effect_posture })`;
//!   `ReceiptLocatorCountOutOfBounds { actual_count, max_count, .. }` maps to `(None, DiscoveryRefusalDetail::Declaration(EmptyQueryLocators))` when `actual_count == 0` and `(None, DiscoveryRefusalDetail::Declaration(TooManyQueryLocators { actual_count, max_count }))` otherwise, `ReceiptPrimaryLocatorFormMismatch { expected_locator_form, actual_locator_form }` maps to `(None, DiscoveryRefusalDetail::Declaration(PrimaryQueryLocatorFormMismatch { expected_form: expected_locator_form, actual_form: actual_locator_form }))`, and `ReceiptSecondaryLocatorScopeOrSchemeMismatch { expected_scope, expected_scheme_id, offending_locator_form }` maps to `(None, DiscoveryRefusalDetail::Declaration(SecondaryQueryLocatorScopeOrSchemeMismatch { expected_scope, expected_scheme_id, actual_form: offending_locator_form }))`;
//!   and batch-receipt variants map `UnexpectedBatchSourceMember { received_member }` to `(Some(received_member), UnselectedIdentifier { identifier: received_member })`, `MemberBatchOutputFormMismatch { member, expected_output_form, received_output_form }` to `(Some(member), ReceiptFormRefusal { mismatch: MemberCandidateBatch { slot: DiscoveryOutputSlot::CandidatePeerSet, expected_form: expected_output_form, received_form: received_output_form } })`, `MemberBatchExceedsEffectiveLimit { member, actual_count, effective_limit }` to `(Some(member), DiscoveryRefusalDetail::Declaration(MemberBatchExceedsSourceLimit { actual_count, max_count: effective_limit }))`, and `MemberBatchCandidateFormMismatch { member, expected_candidate_form, offending_candidate_form }` to `(Some(member), DiscoveryRefusalDetail::Declaration(MemberCandidateFormMismatch { expected_form: expected_candidate_form, actual_form: offending_candidate_form }))`.
//!   Dependency: `DiscoveryLocatorQuery::query_form`, `DiscoveryLocatorQuery::locators` from [`crate::declaration`], `StageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `SwarmLocatorProduct::form` from [`protocol_products::swarm_locators`], `accept_discovery` from [`crate::acceptance`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event inside the family-call span and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal` and zero `IDiscoveryPort::invoke` calls made.
//! - `BRANCH-CALL-CONFIGURED-STAGE-PROPAGATE-ERROR`: Condition: `params.selection` is `DiscoveryCallSelection::ConfiguredStageSources`, pre-decode `ConfiguredStage` `QueryReceipt` acceptance succeeds, and `aggregate_discovery` over `AggregateDiscoveryDeps { members: deps.members.clone() }`, `AggregateDiscoveryParams { declarations: params.declarations, stage_plan: params.stage_plan, seeder_map_chain_service: params.seeder_map_chain_service }`, and `AggregateDiscoveryPayload { invocation: payload.invocation, existing_peer_set: payload.existing_peer_set }` returns `Err(agg_err)` (covering missing configured member port `PreEffectFailure` with `UnselectedIdentifier`, pre-dispatch `query` or `existing_peer_set` `ValueRefusal`, concurrent `AbortStageImmediately` `SettledPostEffectFailure` or `AmbiguousInFlightFailure` cancelling remaining sibling futures, `SourceAggregation` attribution conflicts, and `ExhaustedNonAuthoritativeSources` when all configured sources fail).
//!   Decision: polls the inner `AggregateDiscoveryFuture` lock-free inside `std::future::poll_fn` without holding any `!Send` guard across `.await`, records canonical `.name()` failure fields in a structured `tracing` event, and surfaces `agg_err` unchanged.
//!   Dependency: `aggregate_discovery` from [`crate::aggregate`], `DiscoveryError` inspection accessors from [`crate::error`].
//!   Outcome: emits a structured `tracing` error event inside the family-call span and returns `Err(agg_err)` unchanged, preserving `DiscoveryDisposition`, `DiscoveryErrorCauseKind`, and opaque member-source downcasting (`downcast_member_source` and `downcast_source_member_error`) intact.
//! - `BRANCH-CALL-CONFIGURED-STAGE-SUCCESS`: Condition: `params.selection` is `DiscoveryCallSelection::ConfiguredStageSources`, pre-decode `ConfiguredStage` `QueryReceipt` acceptance succeeds, and `aggregate_discovery` over `params.stage_plan.configured_sources()` returns `Ok(agg_out)` (covering clean multi-source union across `MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES` and partial non-authoritative `IsolateNonAuthoritativeSource` isolation when `1..MAX_CONFIGURED_DISCOVERY_SOURCES` sources fail while at least one sibling configured source succeeds `SW-02`).
//!   Decision: moves `(candidate_peer_set, accepted_forms, expected_object_root, succeeded_sources, isolated_source_failures, newly_admitted_count, duplicate_count, capacity_dropped_count)` directly from `agg_out` into `DiscoveryOutput` (emitting `"max_aggregated_candidates"` in the completion `tracing` event when `capacity_dropped_count > 0` or `candidate_peer_set.candidates().len() == max_aggregated_candidates`).
//!   Dependency: `aggregate_discovery` from [`crate::aggregate`].
//!   Outcome: emits a structured `tracing` completion event inside the family-call span and returns `Ok(DiscoveryOutput)` delivering the stage-admitted `DiscoveryCandidatePeerSet` alongside `isolated_source_failures` supporting `downcast_isolated_member_source`.
//! - `BRANCH-CALL-SINGLE-MEMBER-PROPAGATE-ERROR`: Condition: `params.selection` is `DiscoveryCallSelection::SingleMember(selected_member)` with `params.stage_plan.includes_source(selected_member)`, pre-decode `ConfiguredStage` `QueryReceipt` acceptance succeeds, and narrowed single-member execution over `DiscoveryStagePlanParams::from_single_source_of_plan(SingleSourceDiscoveryStagePlanParams { base_plan: params.stage_plan, selected_source: selected_member })`, narrowed `BTreeMap::from([(selected_member, selected_declaration)])`, and `seeder_map_chain_service` (retained iff `selected_declaration.inner_service_expectation()` matches `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`) fails in `aggregate_discovery` (or `selected_member` is absent from `params.declarations`).
//!   Decision: constructs the narrowed single-member `AggregateDiscoveryParams` infallibly via `DiscoveryStagePlanParams::from_single_source_of_plan(SingleSourceDiscoveryStagePlanParams { base_plan: params.stage_plan, selected_source: selected_member })` (mapping any defensive absence from `params.declarations` to `DiscoveryDisposition::ValueRefusal` with `UnselectedIdentifier { identifier: selected_member }`) and delegates to `aggregate_discovery` so missing port handles (`PreEffectFailure` + `UnselectedIdentifier`), pre-dispatch `query` or `existing_peer_set` refusals, `AbortStageImmediately` errors, `MemberBatchReceipt` mismatches, bogon/root/attribution rejections, and adapter `IsolateNonAuthoritativeSource` failures surface unchanged.
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation`, `DiscoveryStagePlanParams::from_single_source_of_plan` from [`crate::declaration`], `aggregate_discovery` from [`crate::aggregate`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` error event inside the family-call span and returns `Err(DiscoveryError)` preserving opaque member-source downcasting via `DiscoveryError::downcast_source_member_error::<E>(selected_member)` (and `DiscoveryError::downcast_member_source::<E>()` on `AbortStageImmediately`).
//! - `BRANCH-CALL-SINGLE-MEMBER-SUCCESS`: Condition: `params.selection` is `DiscoveryCallSelection::SingleMember(selected_member)` with `params.stage_plan.includes_source(selected_member)`, pre-decode `ConfiguredStage` `QueryReceipt` acceptance succeeds, and `aggregate_discovery` over the narrowed `{selected_member}` stage plan constructed infallibly via `DiscoveryStagePlanParams::from_single_source_of_plan(SingleSourceDiscoveryStagePlanParams { base_plan: params.stage_plan, selected_source: selected_member })` returns `Ok(agg_out)`.
//!   Decision: constructs the narrowed single-member `AggregateDiscoveryParams` infallibly via `DiscoveryStagePlanParams::from_single_source_of_plan` and projects `agg_out` into `DiscoveryOutput` with `succeeded_sources == BTreeSet::from([selected_member])`, `isolated_source_failures: None`, and `candidate_peer_set` validated under `DiscoveryCandidatePeerSetForm` (`LocalNetwork` or `GlobalUnicast`, structurally excluding `CandidatePeerPolicy::ObservedUnfiltered`).
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation`, `DiscoveryStagePlanParams::from_single_source_of_plan` from [`crate::declaration`], `aggregate_discovery` from [`crate::aggregate`].
//!   Outcome: emits a structured `tracing` completion event inside the family-call span and returns `Ok(DiscoveryOutput)`.
//!
//! Branches (`DiscoveryCallSelection` projections and `DiscoveryOutput::downcast_isolated_member_source`):
//! - `BRANCH-CALL-SELECTION-PROJECTIONS`: Condition: `DiscoveryCallSelection::mode_name(self)` or `DiscoveryCallSelection::selected_member(self)` inspects `ConfiguredStageSources` or `SingleMember(member)`.
//!   Decision: exhaustive `match` maps `ConfiguredStageSources` to `("configured_stage_sources", None)` and `SingleMember(member)` to `("single_member", Some(member))` with zero wildcard arm.
//!   Dependency: none.
//!   Outcome: returns the canonical lowercase snake-case mode spelling or `Option<DiscoveryIdentifier>`.
//! - `BRANCH-OUTPUT-ISOLATED-SOURCE-DOWNCAST-HIT`: Condition: `self.isolated_source_failures` is `Some(isolated)` and `isolated` holds an `OpaqueMemberSource` entry under `member` whose concrete runtime error type is `E: std::error::Error + 'static`.
//!   Decision: delegates to `isolated.downcast_member_source::<E>(member)` to recover `&E` by shared reference without cloning or altering the isolated failure record.
//!   Dependency: `NonEmptyDiscoverySourceFailures::downcast_member_source` from [`crate::error`].
//!   Outcome: returns `Some(&E)`.
//! - `BRANCH-OUTPUT-ISOLATED-SOURCE-DOWNCAST-MISS`: Condition: `self.isolated_source_failures` is `None`, `member` is absent from `Some(isolated)`, `member`'s isolated failure is a `FamilyRefusalDetail`, or its boxed opaque member error is not of concrete type `E`.
//!   Decision: `Option::and_then` over `NonEmptyDiscoverySourceFailures::downcast_member_source::<E>(member)` returns `None`.
//!   Dependency: `NonEmptyDiscoverySourceFailures::downcast_member_source` from [`crate::error`].
//!   Outcome: returns `None`.
//!
//! Branches (`DiscoveryProducerContractCheck::name`, `DiscoveryConsumerContractCheck::name`, and `Display::fmt` / `std::error::Error::source` on `DiscoveryProducerContractError` and `DiscoveryConsumerContractError`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CHECK-SPELLING-AND-ERROR-DIAGNOSTIC`: Condition: any variant of `DiscoveryProducerContractCheck` or `DiscoveryConsumerContractCheck` is queried via `name(self)`, or `DiscoveryProducerContractError` / `DiscoveryConsumerContractError` is formatted via `Display::fmt` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` maps each check variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"pre_run_acceptance"`, `"port_invoke_succeeded"`, `"batch_receipt_accepted"`, `"candidate_receipt_decoded"`, `"source_and_root_attribution"`, `"family_call_output_conformance"`, and `"accepted_forms_succeed"`, `"unaccepted_descriptor_refusal"`, `"unselected_member_and_resume_guard"`, `"declared_boundary_extremes"`, `"malformed_locator_value_refusal"`, `"divergent_multi_homed_root_rejected"`), `Display::fmt` renders `failed_check.name()`, `member.name()`, and `diagnostic` with zero `Debug` output or raw payload bytes, and `std::error::Error::source` returns `None`.
//!   Dependency: `DiscoveryIdentifier::name` from [`crate::declaration`].
//!   Outcome: returns canonical `&'static str` check spellings, formats secret-free diagnostic text, and returns `None` from `Error::source`.
//!
//! Branches (`run_discovery_producer_contract` and `run_discovery_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-VIOLATION`:
//!   Condition: persisted `payload.regression_cases` replay, boundary sample (`build_swarm_locator_form_samples`), or seeded `proptest` sample (`arb_swarm_locator_product_for_form` from [`protocol_products::swarm_locators`]) across any accepted `DiscoveryLocatorQueryForm` in `params.declaration.accepted_query_forms()`, supported `SwarmCodecKind` in `params.declaration.supported_output_codecs()`, `DiscoveryAdmittedPeerPolicy` in `DiscoveryAdmittedPeerPolicy::ALL`, or single- and multi-homed (`MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY`) locator tuple fails `accept_discovery` (`PreRunAcceptance`), `IDiscoveryContractFixture::seed_query` or `IDiscoveryPort::invoke` on `deps.port` (`PortInvokeSucceeded`), or pre-decode `MemberBatchReceipt` acceptance (`BatchReceiptAccepted`).
//!   Also triggers when any emitted `CandidatePeerProduct` fails `CandidatePeerProduct::decode_receipt` conformance (`CandidateReceiptDecoded`), disagrees in `(DiscoverySourceId, MerkleRoot)` attribution (`SourceAndRootAttribution`), or fails `call_discovery` stage `DiscoveryCandidatePeerSet` conformance (`FamilyCallOutputConformance`).
//!   Decision: replays `payload.regression_cases` ahead of newly generated seeded samples, reduces any failing generated sample to a minimal `DiscoveryProducerRegressionCase`, and halts at the violated `DiscoveryProducerContractCheck`.
//!   Dependency: `IDiscoveryContractFixture::seed_query`, `IDiscoveryPort::invoke` from [`crate::port`], `accept_discovery` from [`crate::acceptance`], `call_discovery`, `SwarmLocatorProduct::decode_receipt`, `CandidatePeerProduct::decode_receipt`, `build_swarm_locator_form_samples`, and `arb_swarm_locator_product_for_form` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(DiscoveryProducerContractError)` naming the violated `DiscoveryProducerContractCheck`, `params.declaration.identifier()`, and minimal `regression_case`.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`: Condition: every replayed `DiscoveryProducerRegressionCase`, boundary sample, and seeded `proptest` sample across every accepted `DiscoveryLocatorQueryForm`, single- and multi-homed locator combination, supported `SwarmCodecKind`, and `DiscoveryAdmittedPeerPolicy` passes `accept_discovery`, `IDiscoveryContractFixture::seed_query`, `IDiscoveryPort::invoke` on `deps.port`, `MemberBatchReceipt` acceptance, `CandidatePeerProduct::decode_receipt` under `DiscoveryMemberOutputForm::candidate_peer_form()`, `(DiscoverySourceId, MerkleRoot)` attribution, and `call_discovery` (`SingleMember` and `ConfiguredStageSources`) `DiscoveryCandidatePeerSet` conformance.
//!   Decision: counts all verified cases via checked integer addition across every accepted form and combination without discrepancy.
//!   Dependency: `IDiscoveryContractFixture::seed_query`, `IDiscoveryPort::invoke` from [`crate::port`], `accept_discovery` from [`crate::acceptance`], `call_discovery`, `SwarmLocatorProduct::decode_receipt`, `CandidatePeerProduct::decode_receipt`, `build_swarm_locator_form_samples`, and `arb_swarm_locator_product_for_form` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Ok(DiscoveryProducerContractSuccessReturn { cases_verified })`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`:
//!   Condition: persisted `payload.regression_cases` replay or consumer-contract evaluation encounters a violation in accepted single- and related multi-homed locator tuples (`AcceptedFormsSucceed`), unaccepted variants in `DiscoveryLocatorQueryForm::ALL` (including all `RootOnly` variants on `SeederMap`) or `SwarmCodecKind::ALL` (`UnacceptedDescriptorRefusal`), or unselected `DiscoveryIdentifier::ALL` probes and `DiscoveryInvocationEnvelope::ResumeByKey` / disallowed `IdempotencyScopeKind` (`SagaRun`, `SagaCompensation`, `SagaFinalizer`) probes (`UnselectedMemberAndResumeGuard`).
//!   Also triggers when an at-bound acceptance or just-outside-bound refusal fails across `MIN_DISCOVERY_LOCATORS_PER_QUERY` (`1`) and `MAX_DISCOVERY_LOCATORS_PER_QUERY` (`16`) versus `0` and `17`, `MIN_CANDIDATES_PER_SOURCE_LIMIT` (`1`) and `MAX_CANDIDATES_PER_SOURCE_LIMIT` (`256`) versus `0` and `257`, `1` and `MAX_AGGREGATED_CANDIDATE_PEERS` (`1_280`) versus `0` and `1_281`, `MIN_MAGNET_URI_BYTES` (`60`) and `MAX_MAGNET_URI_BYTES` (`2_048`) versus `59` and `2_049`, `MIN_RELAY_HINT_URI_BYTES` (`10`) and `MAX_RELAY_HINT_URI_BYTES` (`1_024`) versus `9` and `1_025`, or `SeederMap` `SettlementTierIdentifier` minimum floor (`DeclaredBoundaryExtremes`).
//!   Also triggers when a shrinking malformed `SwarmLocatorProduct` from `arb_malformed_swarm_locator_product_for_form` fails to return `DiscoveryDisposition::ValueRefusal` (`MalformedLocatorValueRefusal`), or when a multi-homed locator tuple carrying distinct `MerkleRoot` values fails to return `DiscoveryDisposition::ValueRefusal` (`DivergentMultiHomedRootRejected`).
//!   Decision: replays `payload.regression_cases` ahead of newly generated seeded samples, shrinks failing generated samples to a minimal `DiscoveryConsumerRegressionCase`, and halts at the violated `DiscoveryConsumerContractCheck`.
//!   Dependency: `IDiscoveryContractFixture::seed_query`, `IDiscoveryPort::invoke` from [`crate::port`], `accept_discovery` from [`crate::acceptance`], `call_discovery`, `DiscoveryLocatorQuery::try_new`, `DiscoveryStagePlanParams::try_new` from [`crate::declaration`], `SwarmLocatorProduct::try_new`, `arb_swarm_locator_product_for_form`, and `arb_malformed_swarm_locator_product_for_form` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(DiscoveryConsumerContractError)` naming the violated `DiscoveryConsumerContractCheck`, `params.declaration.identifier()`, and minimal `regression_case`.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`: Condition: every replayed `DiscoveryConsumerRegressionCase`, accepted single- and multi-homed query sample, unaccepted closed `DiscoveryLocatorQueryForm` and `SwarmCodecKind` refusal, unselected `DiscoveryIdentifier` and `ResumeByKey` / `IdempotencyScopeKind` refusal, exact at-bound acceptance and just-outside-bound refusal, shrinking malformed `SwarmLocatorProduct` `ValueRefusal`, and divergent multi-homed `MerkleRoot` `ValueRefusal` passes across `accept_discovery`, `IDiscoveryContractFixture::seed_query`, `IDiscoveryPort::invoke` on `deps.port`, and `call_discovery`.
//!   Decision: counts all verified cases via checked integer addition across every consumer-contract check category without discrepancy.
//!   Dependency: `IDiscoveryContractFixture::seed_query`, `IDiscoveryPort::invoke` from [`crate::port`], `accept_discovery` from [`crate::acceptance`], `call_discovery`, `DiscoveryLocatorQuery::try_new`, `DiscoveryStagePlanParams::try_new` from [`crate::declaration`], `SwarmLocatorProduct::try_new`, `arb_swarm_locator_product_for_form`, and `arb_malformed_swarm_locator_product_for_form` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Ok(DiscoveryConsumerContractSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `DiscoveryCallSelection`, `DiscoveryProducerContractCheck`, and `DiscoveryConsumerContractCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: parameterized closed-set values of `DiscoveryCallSelection` (`ConfiguredStageSources` followed by `SingleMember` across `DiscoveryIdentifier::ALL` from [`crate::declaration`]), or parameterless `#[cfg(any(test, feature = "test-support"))]` `DiscoveryProducerContractCheck::ALL` and `DiscoveryConsumerContractCheck::ALL`, are compared via `PartialOrd` and `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `DiscoveryCallSelection` by declared variant (`ConfiguredStageSources` before `SingleMember`) and then by its `DiscoveryIdentifier` field, and orders `DiscoveryProducerContractCheck` and `DiscoveryConsumerContractCheck` strictly in ascending declaration order matching their `ALL` slices.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `DiscoveryCallSelection` orders strictly ascending across declared variants and `DiscoveryIdentifier::ALL` field variations, and each `ALL` slice on the contract-check enums is strictly ascending under `Ord` and reproduced by collecting its reversal into `BTreeSet`.

mod execution;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_boundaries;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_checks;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_guards;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_builders;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_shrink;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_execution;
#[cfg(test)]
mod test_call_refusals;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_reference_port;
#[cfg(test)]
mod test_single_member_execution;
#[cfg(test)]
mod test_telemetry_harness;

use std::error::Error;

use crate::declaration::DiscoveryIdentifier;

use self::execution::execute_call_discovery;
use self::telemetry::build_call_span;

pub use self::interface::{
    CallDiscoveryFn, DiscoveryCallDeps, DiscoveryCallFuture, DiscoveryCallParams,
    DiscoveryCallPayload, DiscoveryCallReturn, DiscoveryCallSelection, DiscoveryOutput,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractDeps, DiscoveryConsumerContractError,
    DiscoveryConsumerContractFn, DiscoveryConsumerContractFuture, DiscoveryConsumerContractParams,
    DiscoveryConsumerContractPayload, DiscoveryConsumerContractReturn,
    DiscoveryConsumerContractSuccessReturn, DiscoveryConsumerRegressionCase,
    DiscoveryConsumerRegressionSubject, DiscoveryContractSeedQuery, DiscoveryProducerContractCheck,
    DiscoveryProducerContractDeps, DiscoveryProducerContractError, DiscoveryProducerContractFn,
    DiscoveryProducerContractFuture, DiscoveryProducerContractParams,
    DiscoveryProducerContractPayload, DiscoveryProducerContractReturn,
    DiscoveryProducerContractSuccessReturn, DiscoveryProducerRegressionCase,
    IDiscoveryContractFixture, NoopDiscoveryContractFixture, SeedDiscoveryContractQueryParams,
    SeedDiscoveryContractQueryPayload, SeedDiscoveryContractQueryReturn,
    SeedDiscoveryContractQuerySuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DiscoveryCallDepsOverrides, DiscoveryCallParamsOverrides, DiscoveryCallPayloadOverrides,
    DiscoveryContractSeedQueryOverrides, DiscoveryOutputOverrides,
    NoopDiscoveryContractFixtureOverrides, SeedDiscoveryContractQueryParamsOverrides,
    SeedDiscoveryContractQueryPayloadOverrides, SeedDiscoveryContractQuerySuccessReturnOverrides,
    build_discovery_call_deps, build_discovery_call_params, build_discovery_call_payload,
    build_discovery_contract_seed_query, build_discovery_output,
    build_noop_discovery_contract_fixture, build_seed_discovery_contract_query_params,
    build_seed_discovery_contract_query_payload,
    build_seed_discovery_contract_query_success_return, mock_call_discovery,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_runner::run_discovery_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_contract_builders::{
    DiscoveryConsumerContractDepsOverrides, DiscoveryConsumerContractErrorOverrides,
    DiscoveryConsumerContractParamsOverrides, DiscoveryConsumerContractPayloadOverrides,
    DiscoveryConsumerContractSuccessReturnOverrides, DiscoveryConsumerRegressionCaseOverrides,
    DiscoveryProducerContractDepsOverrides, DiscoveryProducerContractErrorOverrides,
    DiscoveryProducerContractParamsOverrides, DiscoveryProducerContractPayloadOverrides,
    DiscoveryProducerContractSuccessReturnOverrides, DiscoveryProducerRegressionCaseOverrides,
    build_discovery_consumer_contract_deps, build_discovery_consumer_contract_error,
    build_discovery_consumer_contract_params, build_discovery_consumer_contract_payload,
    build_discovery_consumer_contract_success_return, build_discovery_consumer_regression_case,
    build_discovery_producer_contract_deps, build_discovery_producer_contract_error,
    build_discovery_producer_contract_params, build_discovery_producer_contract_payload,
    build_discovery_producer_contract_success_return, build_discovery_producer_regression_case,
    mock_run_discovery_consumer_contract, mock_run_discovery_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer_runner::run_discovery_producer_contract;

impl DiscoveryCallSelection {
    /// Returns the canonical lowercase snake-case mode spelling (`"configured_stage_sources"` or `"single_member"`).
    #[must_use]
    pub const fn mode_name(self) -> &'static str {
        match self {
            Self::ConfiguredStageSources => "configured_stage_sources",
            Self::SingleMember(_) => "single_member",
        }
    }

    /// Returns `Some(member)` on [`Self::SingleMember`] and `None` on [`Self::ConfiguredStageSources`].
    #[must_use]
    pub const fn selected_member(self) -> Option<DiscoveryIdentifier> {
        match self {
            Self::ConfiguredStageSources => None,
            Self::SingleMember(member) => Some(member),
        }
    }
}

impl DiscoveryOutput {
    /// Recovers a shared reference `&E` to `member`'s boxed opaque member error inside `self.isolated_source_failures`.
    #[must_use]
    pub fn downcast_isolated_member_source<E: Error + 'static>(
        &self,
        member: DiscoveryIdentifier,
    ) -> Option<&E> {
        self.isolated_source_failures
            .as_ref()
            .and_then(|isolated| isolated.downcast_member_source::<E>(member))
    }
}

/// Executes the single `discovery-port` family call entrypoint across configured stage sources or one selected member, enforcing pre-decode `accept_discovery` and lock-free-across-`.await` peer admission and union (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02, BRANCH-CALL-UNSUPPORTED-RESUME-ENVELOPE
/// // Contract: call_discovery refuses DiscoveryInvocationEnvelope::ResumeByKey with ValueRefusal and UnsupportedResumeEnvelope ahead of port dispatch.
/// // Arrange: empty DiscoveryCallDeps, default DiscoveryCallParams for {Dht}, and a ResumeByKey DiscoveryCallPayload.
/// // Act: invoke call_discovery and poll the returned sendable DiscoveryCallFuture once.
/// // Assert: resolves Err(DiscoveryError) with DiscoveryDisposition::ValueRefusal, member: None, and DiscoveryRefusalDetail::UnsupportedResumeEnvelope.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use discovery_port::aggregate::DiscoveryMemberPortMap;
/// use discovery_port::call::{
///     DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallPayload, DiscoveryCallSelection,
///     call_discovery,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryEffectPosture, DiscoveryIdentifier,
///     DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryStagePlanParams,
///     DiscoveryStagePlanParamsConstructorParams,
/// };
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail,
///     DiscoveryRefusalDetailErrorParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::swarm_locators::SwarmCodecKind;
///
/// // Arrange
/// let deps = DiscoveryCallDeps {
///     members: DiscoveryMemberPortMap::new(),
/// };
/// let stage_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::FieldFrame,
///         max_candidates_per_source: 64,
///         max_aggregated_candidates: 256,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
/// let params = DiscoveryCallParams {
///     selection: DiscoveryCallSelection::ConfiguredStageSources,
///     declarations: BTreeMap::new(),
///     stage_plan,
///     seeder_map_chain_service: None,
/// };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000,
/// })?;
/// let payload = DiscoveryCallPayload {
///     invocation: DiscoveryInvocationPayload {
///         idempotency_key,
///         envelope: DiscoveryInvocationEnvelope::ResumeByKey,
///     },
///     existing_peer_set: None,
/// };
///
/// // Act
/// let mut future = call_discovery(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = future.as_mut().poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     polled,
///     Poll::Ready(Err(DiscoveryError::from_refusal_detail(
///         DiscoveryRefusalDetailErrorParams {
///             disposition: DiscoveryDisposition::ValueRefusal,
///             member: None,
///             detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
///                 idempotency_key,
///                 effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///             },
///         },
///     )))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_discovery<'a>(
    deps: &'a DiscoveryCallDeps,
    params: DiscoveryCallParams,
    payload: DiscoveryCallPayload,
) -> DiscoveryCallFuture<'a> {
    let span = build_call_span(
        params.selection,
        &params.stage_plan,
        &payload.invocation.idempotency_key,
    );
    Box::pin(execute_call_discovery(deps, params, payload, span))
}
