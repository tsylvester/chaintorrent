//! Stateful in-memory `IDiscoveryPort` substitute injecting overlapping, unavailable, and malicious candidate-peer sets alongside the reusable `discovery-port` port-contract test runner behind `test-support` over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This `#[cfg(any(test, feature = "test-support"))]` folder sits at the verification top of `discovery-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`crate::call`] with zero concrete, adapter, or transport-engine dependencies and owns the stateful in-memory `DiscoveryPortSubstitute`, the `dyn`-compatible `IDiscoveryPortContractHarness` scenario-control trait, the reusable four-slot `run_discovery_port_contract` runner, and test-support builders and function mocks.
//! Parameterizing each `DiscoveryPortSubstitute` instance by a validated `DiscoveryDeclaration` over real `DiscoveryIdentifier` members (`local`, `dht`, `pex`, `tracker`, `seeder_map`) keeps production member selection free of mock variants while letting concrete, family-aggregation, and composition-root plan tests wire heterogeneous multi-source `DiscoveryMemberPortMap` tables injecting overlapping peer observations, unavailable outer-edge failures, and adversarial peer batches (`SW-02`).
//! Modeling outer-edge service failures (`TransportUnavailable`, `RequestDeadlineElapsed`, `RemoteTargetRefusal`, `RemoteProtocolCorruption`) as explicit service states surfacing uniquely owned `DiscoverySubstituteMemberError` values via `DiscoveryError::from_member_source` makes every process-boundary refusal no valid query payload reaches reproducible on demand with full reference downcasting, while separating adversarial batch injections (`MaliciousWireEndpoints`, `ConflictingObjectRoot`, `SpoofedSourceAttribution`, `MismatchedBatchOutputForm`, `OversizedCandidateBatch`, `MalformedCandidateEncoding`) exercises both `ObservedUnfiltered` bogon/port-`0`/SSRF filtering and non-authoritative source isolation through `call_discovery` ([`crate::call`]).
//! Driving scenario transitions through `dyn IDiscoveryPortContractHarness` alongside `dyn IDiscoveryContractFixture` ([`crate::call`]) and `dyn IDiscoveryPort` ([`crate::port`]) lets `run_discovery_port_contract` execute identically against `DiscoveryPortSubstitute` in `discovery-port`, against `adapter-discovery-{local,dht,pex,tracker,seeder-map}` over deterministic local or recorded fixtures in package checks, and against live test discovery services out of band — including Layer-2 `seeder_map` (`BS16`) `64`-byte `OverlayRelay` commitments resolved from magnet-sufficient `Deployment.locators` (`BS20`) with zero Layer-1 `ip:port` literals (`BX09`) or static seeder snapshots (`BX12`) and zero lock guards held across `.await`.
//!
//! Requirements:
//! - `SW-02`
//!
//! Architectural surface and owned types:
//! - In-memory state and audit capacity bounds:
//!   - `MAX_SUBSTITUTE_TRACKED_OBJECTS` (`64`, bounding distinct swarm-object `MerkleRoot` entries retained simultaneously inside `DiscoveryPortSubstitute` so seeded multi-form contract sweeps run in bounded `O(1)` memory via FIFO oldest-object eviction on runtime upserts while refusing oversized initial object maps at construction).
//!   - `MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT` (`256`, matching `MAX_CANDIDATES_PER_SOURCE_LIMIT` from [`crate::declaration`] so a tracked object holds `0..=256` ordered `CandidatePeerEndpoint` observations sufficient to exercise exact ceiling and narrower stage/member truncation without unbounded allocation).
//!   - `MAX_SUBSTITUTE_SCRIPTED_STEPS` (`64`, bounding the FIFO scripted per-call transition queue `VecDeque<DiscoverySubstituteScriptedStep>`).
//!   - `MAX_SUBSTITUTE_RECORDED_INVOCATIONS` (`256`, bounding the FIFO ring buffer of `DiscoverySubstituteInvocationRecord` entries retained for test inspection while `total_invocation_count: u64` tracks cumulative calls via saturating addition).
//! - Closed domain, outer-edge fault, service-mode, malicious-kind, and contract-check identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display` rendering `self.name()`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized buffers never alias a valid variant), and boundary wire-code admission `const fn try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<<Identifier>, DiscoveryPortSubstituteError>`):
//!   - `DiscoveryPortSubstituteDomain` (`DiscoveryPortSubstituteDomainAdmissionReturn`; `Domain`, `OuterEdgeFault`, `ServiceMode`, `MaliciousKind`, `PortContractCheck`, spellings `"domain"`, `"outer_edge_fault"`, `"service_mode"`, `"malicious_kind"`, `"port_contract_check"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `DiscoveryOuterEdgeFault` (`DiscoveryOuterEdgeFaultAdmissionReturn`; `TransportUnavailable`, `RequestDeadlineElapsed`, `RemoteTargetRefusal`, `RemoteProtocolCorruption`, spellings `"transport_unavailable"`, `"request_deadline_elapsed"`, `"remote_target_refusal"`, `"remote_protocol_corruption"`, wire codes `1_u8..=4_u8`), exposing `pub const fn disposition(self) -> DiscoveryDisposition` mapping `TransportUnavailable | RequestDeadlineElapsed` onto `DiscoveryDisposition::PreEffectFailure` and `RemoteTargetRefusal | RemoteProtocolCorruption` onto `DiscoveryDisposition::ValueRefusal` over [`crate::error`].
//!   - `DiscoverySubstituteServiceMode` (`DiscoverySubstituteServiceModeAdmissionReturn`; `Available`, `OuterEdgeFault`, `MaliciousBehavior`, spellings `"available"`, `"outer_edge_fault"`, `"malicious_behavior"`, wire codes `1_u8..=3_u8`) classifying active substitute service states for structured diagnostics and `tracing` events without `Debug` formatting.
//!   - `DiscoveryMaliciousBehaviorKind` (`DiscoveryMaliciousBehaviorKindAdmissionReturn`; `MaliciousWireEndpoints`, `ConflictingObjectRoot`, `SpoofedSourceAttribution`, `MismatchedBatchOutputForm`, `OversizedCandidateBatch`, `MalformedCandidateEncoding`, spellings `"malicious_wire_endpoints"`, `"conflicting_object_root"`, `"spoofed_source_attribution"`, `"mismatched_batch_output_form"`, `"oversized_candidate_batch"`, `"malformed_candidate_encoding"`, wire codes `1_u8..=6_u8`).
//!   - `DiscoveryPortContractCheck` (`DiscoveryPortContractCheckAdmissionReturn`; `ProducerConformance`, `ConsumerAndBoundaryRefusals`, `EmptySwarmAndStatefulAnnouncement`, `OuterEdgeFaultAttribution`, `NonAuthoritativeSiblingResilience`, spellings `"producer_conformance"`, `"consumer_and_boundary_refusals"`, `"empty_swarm_and_stateful_announcement"`, `"outer_edge_fault_attribution"`, `"non_authoritative_sibling_resilience"`, wire codes `1_u8..=5_u8`).
//! - Validated bounded peer-endpoint batch and per-object state value types:
//!   - `DiscoveryBoundedEndpointBatch` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Holds private non-empty `endpoints: Vec<CandidatePeerEndpoint>` (`1..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT` over `CandidatePeerEndpoint` from [`protocol_products::swarm_locators`], ordered by adapter wire observation order where endpoints may repeat prior to downstream deduplication).
//!     - Constructed via `DiscoveryBoundedEndpointBatch::try_new(params: DiscoveryBoundedEndpointBatchConstructorParams) -> DiscoveryBoundedEndpointBatchTryNewReturn` (`Result<DiscoveryBoundedEndpointBatch, DiscoveryPortSubstituteError>`, refusing empty or over-`256` vectors) or infallibly from typed state via `DiscoveryBoundedEndpointBatch::from_single(params: SingleEndpointBatchParams) -> Self` (`{ pub endpoint: CandidatePeerEndpoint }`) and `DiscoveryBoundedEndpointBatch::from_pair(params: PairEndpointBatchParams) -> Self` (`{ pub primary: CandidatePeerEndpoint, pub secondary: CandidatePeerEndpoint }`), exposing `endpoints(&self) -> &[CandidatePeerEndpoint]`, `len(&self) -> usize`, and `const fn is_empty(&self) -> bool` (`false`).
//!   - `DiscoverySubstituteObjectEntry` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!     - Holds private `endpoints: Vec<CandidatePeerEndpoint>` (`0..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`, ordered by observation order allowing repeated endpoints) and `chain_deployment_locators: Vec<SwarmLocatorProduct>` (`0..=MAX_DISCOVERY_LOCATORS_PER_QUERY` from [`crate::declaration`], optional deployment-scoped `BS20` `Deployment.locators` `SwarmLocatorProduct` hints from [`protocol_products::swarm_locators`] for `DiscoveryIdentifier::SeederMap` refusing `SwarmLocatorScope::RootOnly`, Layer-1 `ip:port` literals `BX09`, and static seeder snapshots `BX12`).
//!     - Constructed via `DiscoverySubstituteObjectEntry::try_new(params: DiscoverySubstituteObjectEntryConstructorParams) -> DiscoverySubstituteObjectEntryTryNewReturn` (`Result<DiscoverySubstituteObjectEntry, DiscoveryPortSubstituteError>`) or infallibly from typed state via `DiscoverySubstituteObjectEntry::empty(params: EmptyDiscoverySubstituteObjectEntryParams) -> Self` (fieldless unit struct) and `DiscoverySubstituteObjectEntry::from_single_peer(params: SinglePeerDiscoverySubstituteObjectEntryParams) -> Self` (`{ pub endpoint: CandidatePeerEndpoint }`), exposing `endpoints(&self) -> &[CandidatePeerEndpoint]` and `chain_deployment_locators(&self) -> &[SwarmLocatorProduct]`.
//! - Closed parameterized adversarial-injection, service-state, and scripted-step enums (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `DiscoveryMaliciousBehavior` (exposing `pub const fn kind(&self) -> DiscoveryMaliciousBehaviorKind`):
//!     - `MaliciousWireEndpoints { endpoints: DiscoveryBoundedEndpointBatch }` — emits adversarial `CandidatePeerEndpoint` observations (IANA bogons, wildcard port-`0` sockets, private/loopback SSRF candidates, or all-zero `64`-byte `OverlayRelay` commitments) encoded under `expected_output_form` so `CandidatePeerPolicy::ObservedUnfiltered` adapters deliver them intact to family bogon filtering (`SW-02`).
//!     - `ConflictingObjectRoot { poisoned_root: MerkleRoot, endpoints: DiscoveryBoundedEndpointBatch }` — emits `CandidatePeerProduct`s tagged with `declaration.identifier().source_id()` but committed to `poisoned_root` (`MerkleRoot` from [`protocol_products::merkle_commitment`]) to exercise `CandidateObjectRootMismatch` non-authoritative source isolation.
//!     - `SpoofedSourceAttribution { spoofed_source_id: DiscoverySourceId, endpoints: DiscoveryBoundedEndpointBatch }` — emits `CandidatePeerProduct`s tagged with `spoofed_source_id` (`DiscoverySourceId` from [`protocol_products::swarm_locators`]) disagreeing with `declaration.identifier().source_id()` to exercise `CandidateSourceAttributionMismatch` non-authoritative source isolation.
//!     - `MismatchedBatchOutputForm { override_output_form: DiscoveryMemberOutputForm, endpoints: DiscoveryBoundedEndpointBatch }` — emits a `DiscoveryMemberCandidateBatch` under `override_output_form` (`DiscoveryMemberOutputForm` from [`crate::declaration`]) to exercise pre-decode `MemberBatchReceipt` `ReceiptFormRefusal` isolation.
//!     - `OversizedCandidateBatch { template_endpoint: CandidatePeerEndpoint }` — emits `effective_limit.checked_add(1)` copies of `template_endpoint` (within `MAX_CANDIDATES_PER_SOURCE_LIMIT`) when `effective_limit < MAX_CANDIDATES_PER_SOURCE_LIMIT` to exercise pre-decode `MemberBatchExceedsEffectiveLimit` isolation.
//!     - `MalformedCandidateEncoding { deterministic_seed: u32 }` — deterministically draws a malformed `CandidatePeerProduct` from `arb_malformed_candidate_peer_product_for_form` ([`protocol_products::swarm_locators`]) under `expected_output_form.candidate_peer_form()` using `deterministic_seed` so pre-decode `MemberBatchReceipt` passes while post-acceptance `CandidatePeerProduct::decode_receipt` isolates the source with `DiscoveryRefusalDetail::SwarmLocators`.
//!   - `DiscoverySubstituteServiceState` (`Available`, `OuterEdgeFault(DiscoveryOuterEdgeFault)`, `Malicious(DiscoveryMaliciousBehavior)`), exposing `pub const fn mode(&self) -> DiscoverySubstituteServiceMode`.
//!   - `DiscoverySubstituteScriptedStep` (`OneShot { state: DiscoverySubstituteServiceState }` applying `state` to one accepted query while leaving `active_state` unchanged, and `PersistTransition { next_state: DiscoverySubstituteServiceState }` updating `active_state` to `next_state` for that query and subsequent unscripted calls).
//! - Stateful in-memory substitute `DiscoveryPortSubstitute` (`Debug`, `Send + Sync + 'static`), audit/mutation records, and typed errors:
//!   - Construction and parameters:
//!     - `DiscoveryPortSubstituteStateParams { pub declaration: DiscoveryDeclaration, pub initial_state: DiscoverySubstituteServiceState }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and infallible `DiscoveryPortSubstitute::new_in_state(params: DiscoveryPortSubstituteStateParams) -> Self` initializing empty tracked-object, scripted-step, and recorded-invocation collections with zero runtime checks or panics.
//!     - `DiscoveryPortSubstituteConstructorParams { pub declaration: DiscoveryDeclaration, pub initial_state: DiscoverySubstituteServiceState, pub initial_objects: BTreeMap<MerkleRoot, DiscoverySubstituteObjectEntry>, pub scripted_steps: Vec<DiscoverySubstituteScriptedStep> }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `DiscoveryPortSubstituteTryNewReturn` (`Result<DiscoveryPortSubstitute, DiscoveryPortSubstituteError>`), and `DiscoveryPortSubstitute::try_new(params: DiscoveryPortSubstituteConstructorParams) -> DiscoveryPortSubstituteTryNewReturn` enforcing `MAX_SUBSTITUTE_TRACKED_OBJECTS` and `MAX_SUBSTITUTE_SCRIPTED_STEPS`.
//!   - Inspection and synchronous lock-scoped control operations (acquiring internal `std::sync::Mutex` strictly inside synchronous blocks so zero `MutexGuard` ever spans `.await`):
//!     - `DiscoverySubstituteInvocationRecord { pub invocation_sequence: u64, pub idempotency_key: StageIdempotencyKey, pub stage_plan_params: DiscoveryStagePlanParams, pub received_query_form: Option<DiscoveryLocatorQueryForm>, pub received_locator_count: usize }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and [`crate::declaration`].
//!     - `DiscoveryPortSubstituteSnapshot { pub member: DiscoveryIdentifier, pub active_state: DiscoverySubstituteServiceState, pub tracked_object_count: usize, pub pending_scripted_steps: usize, pub total_invocation_count: u64, pub recorded_invocations: Vec<DiscoverySubstituteInvocationRecord> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and `DiscoveryPortSubstituteSnapshotReturn` (`Result<DiscoveryPortSubstituteSnapshot, DiscoveryPortSubstituteError>`).
//!     - `DiscoverySubstituteStateSummary { pub member: DiscoveryIdentifier, pub active_mode: DiscoverySubstituteServiceMode, pub tracked_object_count: usize, pub pending_scripted_steps: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and `DiscoverySubstituteMutationReturn` (`Result<DiscoverySubstituteStateSummary, DiscoveryPortSubstituteError>`).
//!     - Parameter structs `SetDiscoverySubstituteStateParams { pub state: DiscoverySubstituteServiceState }`, `EnqueueDiscoverySubstituteStepsParams { pub steps: Vec<DiscoverySubstituteScriptedStep> }`, and `UpsertDiscoverySubstituteObjectParams { pub object_root: MerkleRoot, pub entry: DiscoverySubstituteObjectEntry }`.
//!     - Methods on `DiscoveryPortSubstitute`: `pub const fn declaration(&self) -> &DiscoveryDeclaration`, `pub const fn identifier(&self) -> DiscoveryIdentifier`, `pub fn snapshot(&self) -> DiscoveryPortSubstituteSnapshotReturn`, `pub fn set_service_state(&self, params: SetDiscoverySubstituteStateParams) -> DiscoverySubstituteMutationReturn`, `pub fn enqueue_scripted_steps(&self, params: EnqueueDiscoverySubstituteStepsParams) -> DiscoverySubstituteMutationReturn`, `pub fn upsert_object_entry(&self, params: UpsertDiscoverySubstituteObjectParams) -> DiscoverySubstituteMutationReturn`, and `pub fn clear_recorded_state(&self) -> DiscoverySubstituteMutationReturn`, plus implementations of `IDiscoveryPort` ([`crate::port`]), `IDiscoveryContractFixture` ([`crate::call`]), and `IDiscoveryPortContractHarness`.
//!   - Uniquely owned thread-safe errors (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secrets):
//!     - `DiscoveryPortSubstituteError` (returning `None` from `std::error::Error::source`): `UnknownIdentifierName { domain: DiscoveryPortSubstituteDomain, unrecognized_name: String }`, `UnknownWireCode { domain: DiscoveryPortSubstituteDomain, wire_code: u8 }`, `EmptyEndpointBatch`, `TooManyEndpointsInBatch { actual_count: usize, max_count: usize }`, `TooManyChainDeploymentLocators { actual_count: usize, max_count: usize }`, `RootOnlyChainDeploymentLocator { offending_form: SwarmLocatorForm }`, `TooManyTrackedObjects { actual_count: usize, max_count: usize }`, `TooManyScriptedSteps { requested_total: usize, max_count: usize }`, and `StateLockPoisoned { member: DiscoveryIdentifier }`.
//!     - `DiscoverySubstituteMemberError` (boxed into `OpaqueDiscoveryMemberSource` via `DiscoveryError::from_member_source` in [`crate::error`] for reference recovery via `downcast_member_source`, `downcast_source_member_error`, and `downcast_isolated_member_source`):
//!       - Variants: `OuterEdgeFault { member: DiscoveryIdentifier, fault: DiscoveryOuterEdgeFault, invocation_sequence: u64 }`, `InvalidSeededChainLocator { member: DiscoveryIdentifier, invocation_sequence: u64, offending_form: SwarmLocatorForm }`, `MalformedSeededChainLocator { member: DiscoveryIdentifier, invocation_sequence: u64, locator_error: SwarmLocatorsError }`, `SeededChainLocatorTargetMismatch { member: DiscoveryIdentifier, invocation_sequence: u64, expected_root: MerkleRoot, actual_root: MerkleRoot }`, `OversizedInjectionAtHardCeiling { member: DiscoveryIdentifier, invocation_sequence: u64, effective_limit: usize }`, `MalformedCandidateGenerationFailed { member: DiscoveryIdentifier, invocation_sequence: u64, deterministic_seed: u32 }`, and `StateLockPoisoned { member: DiscoveryIdentifier }`.
//!       - Projections and source: exposes `pub const fn member(&self) -> DiscoveryIdentifier` and `pub const fn outer_edge_fault(&self) -> Option<DiscoveryOuterEdgeFault>`, and returns `Some(locator_error)` from `std::error::Error::source` on `MalformedSeededChainLocator` and `None` on pure data variants.
//! - Cohesive `dyn`-compatible port-contract scenario harness trait `IDiscoveryPortContractHarness` (`pub trait IDiscoveryPortContractHarness: Send + Sync`):
//!   - `DiscoveryPortContractScenario` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ResetAvailable`, `EmptySwarm { object_root: MerkleRoot }`, `AnnouncedSwarm { object_root: MerkleRoot, endpoints: DiscoveryBoundedEndpointBatch }`, `OuterEdgeFault(DiscoveryOuterEdgeFault)`).
//!   - `ApplyDiscoveryPortContractScenarioParams { pub declaration: DiscoveryDeclaration, pub stage_plan: DiscoveryStagePlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `ApplyDiscoveryPortContractScenarioPayload { pub scenario: DiscoveryPortContractScenario, pub seed_query: Option<DiscoveryContractSeedQuery> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, reusing `DiscoveryContractSeedQuery` from [`crate::call`]), `ApplyDiscoveryPortContractScenarioSuccessReturn { pub applied: bool }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and `ApplyDiscoveryPortContractScenarioReturn` (`Result<ApplyDiscoveryPortContractScenarioSuccessReturn, DiscoveryError>`).
//!   - Single cohesive operation `fn apply_scenario(&self, params: ApplyDiscoveryPortContractScenarioParams, payload: ApplyDiscoveryPortContractScenarioPayload) -> ApplyDiscoveryPortContractScenarioReturn;` requiring zero `Sized` bound, zero associated items, zero generic methods, and zero returned port or adapter handles.
//! - Reusable four-slot port-contract test runner `run_discovery_port_contract` (returning sendable `DiscoveryPortContractFuture<'a>`):
//!   - Runner input slots: `DiscoveryPortContractDeps { pub port: Arc<dyn IDiscoveryPort>, pub fixture: Arc<dyn IDiscoveryContractFixture>, pub harness: Arc<dyn IDiscoveryPortContractHarness> }` (`Clone`, custom `Debug`), `DiscoveryPortContractParams { pub declaration: DiscoveryDeclaration, pub seeder_map_chain_service: Option<SeederMapChainServiceForms>, pub cases_per_accepted_form: u32 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, reusing `SeederMapChainServiceForms` from [`crate::acceptance`] over [`protocol_products::deployment_identity`] and [`protocol_products::swarm_locators`]), and `DiscoveryPortContractPayload { pub idempotency_key: StageIdempotencyKey, pub producer_regressions: Vec<DiscoveryProducerRegressionCase>, pub consumer_regressions: Vec<DiscoveryConsumerRegressionCase> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, reusing regression fixtures from [`crate::call`]).
//!   - Runner outcome and error types: `DiscoveryPortContractSuccessReturn { pub producer_cases_verified: usize, pub consumer_cases_verified: usize, pub stateful_and_resilience_cases_verified: usize, pub total_cases_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `DiscoveryPortContractError { pub failed_check: DiscoveryPortContractCheck, pub member: DiscoveryIdentifier, pub diagnostic: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, returning `None` from `Error::source`), and `DiscoveryPortContractReturn` (`Result<DiscoveryPortContractSuccessReturn, DiscoveryPortContractError>`).
//!   - Runner future and entrypoint: `DiscoveryPortContractFuture<'a>` (`Pin<Box<dyn Future<Output = DiscoveryPortContractReturn> + Send + 'a>>`), `DiscoveryPortContractFn`, and `pub fn run_discovery_port_contract<'a>(deps: &'a DiscoveryPortContractDeps, params: DiscoveryPortContractParams, payload: DiscoveryPortContractPayload) -> DiscoveryPortContractFuture<'a>`.
//! - Builders and function mock (`mock.rs`):
//!   - Substitute and state builders: standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `SingleEndpointBatchParams`, `PairEndpointBatchParams`, `DiscoveryBoundedEndpointBatchConstructorParams`, `DiscoveryBoundedEndpointBatch`, `EmptyDiscoverySubstituteObjectEntryParams`, `SinglePeerDiscoverySubstituteObjectEntryParams`, `DiscoverySubstituteObjectEntryConstructorParams`, `DiscoverySubstituteObjectEntry`, `DiscoveryPortSubstituteStateParams`, `DiscoveryPortSubstituteConstructorParams`, `DiscoveryPortSubstitute`, `DiscoverySubstituteInvocationRecord`, `DiscoveryPortSubstituteSnapshot`, `DiscoverySubstituteStateSummary`, `SetDiscoverySubstituteStateParams`, `EnqueueDiscoverySubstituteStepsParams`, and `UpsertDiscoverySubstituteObjectParams`.
//!   - Harness and contract-runner builders and function mock: standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `ApplyDiscoveryPortContractScenarioParams`, `ApplyDiscoveryPortContractScenarioPayload`, `ApplyDiscoveryPortContractScenarioSuccessReturn`, `DiscoveryPortContractDeps` (handing `port`, `fixture`, and `harness` in field order ahead of fieldless `DiscoveryPortContractDepsOverrides`), `DiscoveryPortContractParams`, `DiscoveryPortContractPayload`, `DiscoveryPortContractSuccessReturn`, and `DiscoveryPortContractError`, plus production-signature function mock `mock_run_discovery_port_contract` (`DiscoveryPortContractFn`).
//!
//! Branches (canonical `Ord` and `ALL` ordering across `DiscoveryPortSubstituteDomain`, `DiscoveryOuterEdgeFault`, `DiscoverySubstituteServiceMode`, `DiscoveryMaliciousBehaviorKind`, `DiscoveryPortContractCheck`, `DiscoveryMaliciousBehavior`, `DiscoverySubstituteServiceState`, `DiscoverySubstituteScriptedStep`, and `DiscoveryPortContractScenario`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` slices on the five unit-variant identifier enums and representative variant sequences across `DiscoveryMaliciousBehavior`, `DiscoverySubstituteServiceState`, `DiscoverySubstituteScriptedStep`, and `DiscoveryPortContractScenario` are compared under `PartialOrd` / `Ord` and collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every unit-variant closed set in strictly ascending declaration and `wire_code` order (`1_u8..=N_u8`) and orders parameterized closed-set enums by declared variant order and then lexicographically by declared fields.
//!   Dependency: `Ord::cmp` and each unit-variant identifier enum's `wire_code`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and `wire_code`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and parameterized variants order strictly by variant then field.
//!
//! Branches (`name`, `Display::fmt`, `try_from_name` / `TryFrom<&str>`, `wire_code`, and `try_from_wire_code` / `TryFrom<u8>` on `DiscoveryPortSubstituteDomain`, `DiscoveryOuterEdgeFault`, `DiscoverySubstituteServiceMode`, `DiscoveryMaliciousBehaviorKind`, and `DiscoveryPortContractCheck`, plus `DiscoveryOuterEdgeFault::disposition`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY`: Condition: any closed variant of an owned identifier enum is queried via `name(self)` or formatted via `Display::fmt`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()` directly with zero `Debug` formatting.
//!   Dependency: none (`Display::fmt` delegates to `<Identifier>::name` and `std::fmt::Formatter::write_str`).
//!   Outcome: returns or writes the variant's distinct canonical static `&'static str` spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` equals the declared spelling of one variant in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` selects the unique variant whose `name()` matches `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed with the target's typed `DiscoveryPortSubstituteDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code starting at `1_u8` in declaration order.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` lies within `1_u8..=N_u8` for the target identifier enum.
//!   Decision: exhaustive `match` maps the nonzero wire code to its unique closed variant.
//!   Dependency: none.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code == 0_u8` or `wire_code > N_u8` for the target identifier enum.
//!   Decision: refuses zero-initialized sentinel and out-of-range wire codes fail-closed with the target's typed `DiscoveryPortSubstituteDomain`.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-OUTER-EDGE-FAULT-DISPOSITION-PRE-EFFECT`: Condition: `DiscoveryOuterEdgeFault::disposition(self)` inspects `TransportUnavailable` or `RequestDeadlineElapsed`.
//!   Decision: exhaustive `match` classifies transient outer-edge network unreachability and elapsed call deadlines prior to any effect as `DiscoveryDisposition::PreEffectFailure` ([`crate::error`]).
//!   Dependency: none.
//!   Outcome: returns `DiscoveryDisposition::PreEffectFailure`.
//! - `BRANCH-OUTER-EDGE-FAULT-DISPOSITION-VALUE-REFUSAL`: Condition: `DiscoveryOuterEdgeFault::disposition(self)` inspects `RemoteTargetRefusal` or `RemoteProtocolCorruption`.
//!   Decision: exhaustive `match` classifies definitive post-admission remote target refusals and corrupted remote wire responses as `DiscoveryDisposition::ValueRefusal` ([`crate::error`]).
//!   Dependency: none.
//!   Outcome: returns `DiscoveryDisposition::ValueRefusal`.
//!
//! Branches (`DiscoveryBoundedEndpointBatch` and `DiscoverySubstituteObjectEntry` constructors and projections):
//! - `BRANCH-ENDPOINT-BATCH-TRY-NEW-EMPTY`: Condition: `DiscoveryBoundedEndpointBatch::try_new(params)` receives `params.endpoints.is_empty()`.
//!   Decision: rejects empty endpoint vectors so adversarial endpoint batches carry at least one observation.
//!   Dependency: `Vec::is_empty`.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::EmptyEndpointBatch)`.
//! - `BRANCH-ENDPOINT-BATCH-TRY-NEW-EXCEEDS-MAX`: Condition: `DiscoveryBoundedEndpointBatch::try_new(params)` receives `params.endpoints.len() > MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT` (`256`).
//!   Decision: rejects endpoint vectors exceeding `MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::TooManyEndpointsInBatch { actual_count: params.endpoints.len(), max_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT })`.
//! - `BRANCH-ENDPOINT-BATCH-VALID-AND-INFALLIBLE`: Condition: `DiscoveryBoundedEndpointBatch::try_new(params)` receives `1..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT` endpoints, or `from_single` / `from_pair` constructs a batch from one or two `CandidatePeerEndpoint` values (`is_empty` returning `false`, `len` returning `self.endpoints.len()`, and `endpoints` borrowing `&self.endpoints`).
//!   Decision: stores the ordered `CandidatePeerEndpoint` sequence privately without deduplicating repeated adapter observations.
//!   Dependency: none.
//!   Outcome: `try_new` returns `Ok(DiscoveryBoundedEndpointBatch)`, and `from_single` / `from_pair` return `DiscoveryBoundedEndpointBatch` directly.
//! - `BRANCH-OBJECT-ENTRY-TRY-NEW-TOO-MANY-ENDPOINTS`: Condition: `DiscoverySubstituteObjectEntry::try_new(params)` receives `params.endpoints.len() > MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT` (`256`).
//!   Decision: rejects per-object seeded endpoint lists exceeding `MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::TooManyEndpointsInBatch { actual_count: params.endpoints.len(), max_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT })`.
//! - `BRANCH-OBJECT-ENTRY-TRY-NEW-TOO-MANY-CHAIN-LOCATORS`: Condition: `params.endpoints.len() <= MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT` and `params.chain_deployment_locators.len() > MAX_DISCOVERY_LOCATORS_PER_QUERY` (`16`).
//!   Decision: rejects seeded `Deployment.locators` lists exceeding `MAX_DISCOVERY_LOCATORS_PER_QUERY` ([`crate::declaration`]).
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::TooManyChainDeploymentLocators { actual_count: params.chain_deployment_locators.len(), max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY })`.
//! - `BRANCH-OBJECT-ENTRY-TRY-NEW-ROOT-ONLY-CHAIN-LOCATOR`: Condition: endpoint and locator counts lie within bounds, and in priority order a `locator` in `params.chain_deployment_locators` has `locator.form().scope() == SwarmLocatorScope::RootOnly`.
//!   Decision: refuses content-root-only `SwarmLocatorProduct`s in seeded on-chain `Deployment.locators` records because authenticated `Hash-Card` `Deployment.locators` (`BS20`) bind to a `DeploymentId` with zero Layer-1 `ip:port` literals (`BX09`) or static seeder snapshots (`BX12`).
//!   Dependency: `SwarmLocatorProduct::form` and `SwarmLocatorForm::scope` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::RootOnlyChainDeploymentLocator { offending_form: locator.form() })`.
//! - `BRANCH-OBJECT-ENTRY-VALID-AND-INFALLIBLE`: Condition: `DiscoverySubstituteObjectEntry::try_new(params)` receives `0..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT` endpoints and `0..=MAX_DISCOVERY_LOCATORS_PER_QUERY` strictly deployment-scoped `SwarmLocatorProduct`s, or `empty` / `from_single_peer` constructs an entry from typed state.
//!   Decision: admits `endpoints` and `chain_deployment_locators` into private fields exposed via `&[CandidatePeerEndpoint]` and `&[SwarmLocatorProduct]` accessors.
//!   Dependency: `SwarmLocatorProduct::form` and `SwarmLocatorForm::scope` from [`protocol_products::swarm_locators`] (on `try_new`).
//!   Outcome: `try_new` returns `Ok(DiscoverySubstituteObjectEntry)`, and `empty` / `from_single_peer` return `DiscoverySubstituteObjectEntry` directly.
//!
//! Branches (`DiscoveryMaliciousBehavior::kind`, `DiscoverySubstituteServiceState::mode`, `DiscoverySubstituteMemberError` accessors, and `Display::fmt` / `std::error::Error::source` across `DiscoveryPortSubstituteError`, `DiscoverySubstituteMemberError`, and `DiscoveryPortContractError`):
//! - `BRANCH-STATE-AND-MALICIOUS-KIND-PROJECTION`: Condition: `DiscoveryMaliciousBehavior::kind(&self)` or `DiscoverySubstituteServiceState::mode(&self)` inspects any closed variant.
//!   Decision: exhaustive `match` maps each `DiscoveryMaliciousBehavior` variant to its paired `DiscoveryMaliciousBehaviorKind` and maps `Available`, `OuterEdgeFault(_)`, and `Malicious(_)` to `DiscoverySubstituteServiceMode::Available`, `OuterEdgeFault`, and `MaliciousBehavior`.
//!   Dependency: none.
//!   Outcome: returns the matching `DiscoveryMaliciousBehaviorKind` or `DiscoverySubstituteServiceMode`.
//! - `BRANCH-MEMBER-ERROR-PROJECTIONS-AND-SOURCE`: Condition: `DiscoverySubstituteMemberError` is queried via `member(&self)`, `outer_edge_fault(&self)`, or `std::error::Error::source`.
//!   Decision: exhaustive `match` extracts the attributed `DiscoveryIdentifier`, returns `Some(fault)` on `OuterEdgeFault` and `None` on all other variants, and returns `Some(locator_error)` from `Error::source` on `MalformedSeededChainLocator` and `None` on pure data variants.
//!   Dependency: none.
//!   Outcome: returns `DiscoveryIdentifier`, `Option<DiscoveryOuterEdgeFault>`, or `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-ERROR-DISPLAY-DIAGNOSTICS`: Condition: any variant of `DiscoveryPortSubstituteError`, `DiscoverySubstituteMemberError`, or `DiscoveryPortContractError` is formatted via `Display::fmt`, or `std::error::Error::source` is queried on `DiscoveryPortSubstituteError` or `DiscoveryPortContractError`.
//!   Decision: exhaustive `match` renders canonical `.name()` identifier spellings, counts, wire codes, sequence numbers, or inner `SwarmLocatorsError` `Display` text with zero `Debug` formatting and zero raw untrusted bytes, and returns `None` from `Error::source` on `DiscoveryPortSubstituteError` and `DiscoveryPortContractError`.
//!   Dependency: `DiscoveryIdentifier::name` from [`crate::declaration`], owned identifier `name()` methods, `SwarmLocatorsError::fmt` from [`protocol_products::swarm_locators`], and `CommitmentSchemeId::name` from [`protocol_products::merkle_commitment`].
//!   Outcome: writes secret-free canonical diagnostic text and returns `None` from leaf `Error::source`.
//!
//! Branches (`DiscoveryPortSubstitute` construction, inspection, and synchronous state transitions):
//! - `BRANCH-SUBSTITUTE-NEW-IN-STATE`: Condition: `DiscoveryPortSubstitute::new_in_state(params)` receives validated `DiscoveryPortSubstituteStateParams { declaration, initial_state }`.
//!   Decision: stores `declaration` immutably and initializes the `Mutex`-guarded state with `active_state: initial_state`, empty `tracked_objects`, empty FIFO insertion-order queue, empty `scripted_steps`, empty `recorded_invocations`, and `total_invocation_count: 0_u64` (`declaration()` and `identifier()` reading immutable `self.declaration` without locking).
//!   Dependency: `DiscoveryDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `DiscoveryPortSubstitute` directly with zero runtime checks or panics.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-TOO-MANY-OBJECTS`: Condition: `DiscoveryPortSubstitute::try_new(params)` receives `params.initial_objects.len() > MAX_SUBSTITUTE_TRACKED_OBJECTS` (`64`).
//!   Decision: refuses initial object tables exceeding `MAX_SUBSTITUTE_TRACKED_OBJECTS` prior to constructing the substitute.
//!   Dependency: `BTreeMap::len`.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::TooManyTrackedObjects { actual_count: params.initial_objects.len(), max_count: MAX_SUBSTITUTE_TRACKED_OBJECTS })`.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-TOO-MANY-STEPS`: Condition: `params.initial_objects.len() <= MAX_SUBSTITUTE_TRACKED_OBJECTS` and `params.scripted_steps.len() > MAX_SUBSTITUTE_SCRIPTED_STEPS` (`64`).
//!   Decision: refuses scripted transition queues exceeding `MAX_SUBSTITUTE_SCRIPTED_STEPS`.
//!   Dependency: `Vec::len`.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::TooManyScriptedSteps { requested_total: params.scripted_steps.len(), max_count: MAX_SUBSTITUTE_SCRIPTED_STEPS })`.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-VALID`: Condition: `params.initial_objects.len() <= MAX_SUBSTITUTE_TRACKED_OBJECTS` and `params.scripted_steps.len() <= MAX_SUBSTITUTE_SCRIPTED_STEPS`.
//!   Decision: populates the FIFO object-insertion queue in `BTreeMap` key order alongside `params.initial_objects`, moves `params.scripted_steps` into `VecDeque`, and sets `active_state: params.initial_state`.
//!   Dependency: none.
//!   Outcome: returns `Ok(DiscoveryPortSubstitute)`.
//! - `BRANCH-SUBSTITUTE-MUTATE-AND-SNAPSHOT`: Condition: `set_service_state`, `enqueue_scripted_steps` (within `MAX_SUBSTITUTE_SCRIPTED_STEPS`), `upsert_object_entry` (below `MAX_SUBSTITUTE_TRACKED_OBJECTS` or updating an existing `MerkleRoot`), `clear_recorded_state`, or `snapshot` runs against an unpoisoned internal `Mutex`.
//!   Decision: acquires and releases the `MutexGuard` inside a synchronous block, updates `active_state`, appends scripted steps, inserts/updates `object_root`, resets state to `Available` with `0` counters on `clear_recorded_state`, or clones a deterministic `DiscoveryPortSubstituteSnapshot`.
//!   Dependency: `DiscoveryDeclaration::identifier` from [`crate::declaration`], `DiscoverySubstituteServiceState::mode`.
//!   Outcome: returns `Ok(DiscoverySubstituteStateSummary)` on mutations or `Ok(DiscoveryPortSubstituteSnapshot)` on `snapshot`.
//! - `BRANCH-SUBSTITUTE-ENQUEUE-STEPS-OVERFLOW`: Condition: `enqueue_scripted_steps(params)` runs when `pending_steps.len().checked_add(params.steps.len())` overflows `usize` or exceeds `MAX_SUBSTITUTE_SCRIPTED_STEPS` (`64`).
//!   Decision: checked addition detects queue capacity overflow without mutating `pending_steps`.
//!   Dependency: `usize::checked_add`.
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::TooManyScriptedSteps { requested_total, max_count: MAX_SUBSTITUTE_SCRIPTED_STEPS })`.
//! - `BRANCH-SUBSTITUTE-UPSERT-EVICTS-OLDEST-AT-CAPACITY`: Condition: `upsert_object_entry(params)` inserts a fresh `params.object_root` not yet present in `tracked_objects` while `tracked_objects.len() == MAX_SUBSTITUTE_TRACKED_OBJECTS` (`64`).
//!   Decision: pops the oldest `MerkleRoot` from the FIFO insertion-order queue and removes it from `tracked_objects` before inserting `(params.object_root, params.entry)`, keeping `tracked_objects.len() == MAX_SUBSTITUTE_TRACKED_OBJECTS`.
//!   Dependency: `VecDeque::pop_front`, `BTreeMap::remove`, `BTreeMap::insert`.
//!   Outcome: returns `Ok(DiscoverySubstituteStateSummary)` with `tracked_object_count == MAX_SUBSTITUTE_TRACKED_OBJECTS`.
//! - `BRANCH-SUBSTITUTE-LOCK-POISONED-REFUSAL`: Condition: `snapshot`, `set_service_state`, `enqueue_scripted_steps`, `upsert_object_entry`, or `clear_recorded_state` encounters a poisoned internal `std::sync::Mutex`.
//!   Decision: fails closed without calling `unwrap` or `expect`.
//!   Dependency: `DiscoveryDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryPortSubstituteError::StateLockPoisoned { member: self.declaration.identifier() })`.
//!
//! Branches (`<DiscoveryPortSubstitute as IDiscoveryPort>::invoke`):
//! - `BRANCH-INVOKE-LOCK-POISONED`: Condition: acquiring the internal `std::sync::Mutex` inside the synchronous pre-future block fails due to mutex poisoning.
//!   Decision: wraps `DiscoverySubstituteMemberError::StateLockPoisoned { member }` into `DiscoveryError::from_member_source` under `DiscoveryDisposition::PreEffectFailure` inside the `tracing` port-call span without holding any lock or `!Send` span guard across `.await`.
//!   Dependency: `DiscoveryDeclaration::identifier` from [`crate::declaration`], `DiscoveryError::from_member_source` from [`crate::error`].
//!   Outcome: returns a `DiscoveryPortCallFuture` resolving to `Err(DiscoveryError)` with `DiscoveryDisposition::PreEffectFailure`, `DiscoveryErrorCauseKind::OpaqueMemberSource`, and `member == Some(self.identifier())`.
//! - `BRANCH-INVOKE-UNSUPPORTED-RESUME-ENVELOPE`: Condition: internal lock succeeds (recording `DiscoverySubstituteInvocationRecord` with `received_query_form: None`, `received_locator_count: 0`, FIFO eviction at `MAX_SUBSTITUTE_RECORDED_INVOCATIONS`, and `u64::saturating_add(1)` on `total_invocation_count`), and `payload.envelope` is `DiscoveryInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption ahead of outer-edge service execution without consuming any pending `scripted_steps` because `discovery-port` declares `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero single-use custody.
//!   Dependency: `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(self.identifier())`, and `DiscoveryRefusalDetail::UnsupportedResumeEnvelope { idempotency_key: payload.idempotency_key, effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible }`.
//! - `BRANCH-INVOKE-UNSELECTED-MEMBER`: Condition: `payload.envelope` is `DiscoveryInvocationEnvelope::Fresh(query)` (recorded in `recorded_invocations`), and `!params.plan_params.includes_source(self.identifier())`.
//!   Decision: membership check against `params.plan_params.configured_sources()` refuses invoking an unselected member ahead of `accept_discovery`, locator byte decoding, or `scripted_steps` consumption.
//!   Dependency: `DiscoveryStagePlanParams::includes_source` from [`crate::declaration`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(self.identifier())`, and `DiscoveryRefusalDetail::UnselectedIdentifier { identifier: self.identifier() }`.
//! - `BRANCH-INVOKE-PRE-DECODE-QUERY-RECEIPT-REFUSAL`: Condition: `payload.envelope` is `DiscoveryInvocationEnvelope::Fresh(query)` with `params.plan_params.includes_source(self.identifier())`, and `accept_discovery` over `DiscoveryAcceptanceDeclarations::SingleMember(self.declaration.clone())` and `DiscoveryAcceptanceMode::QueryReceipt` (carrying `payload.idempotency_key.scope_kind()` from [`boundary_wrappers::idempotency_primitives`] and `query.locators()` form descriptors) returns `Err(composition_refusal)`.
//!   Decision: maps all twenty-six closed `DiscoveryCompositionRefusal` variants exhaustively (with zero wildcard arm) into a `DiscoveryDisposition::ValueRefusal` `DiscoveryError` attributed to `Some(self.identifier())` (`UnselectedIdentifier`, `Declaration`, `UnsupportedResumeEnvelope`, or `ReceiptFormRefusal` with `DiscoveryReceiptSlotFormMismatch::InputLocatorQuery`) prior to decoding any `SwarmLocatorProduct` or consuming `scripted_steps`.
//!   Dependency: `accept_discovery` from [`crate::acceptance`], `StageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `SwarmLocatorProduct::form` from [`protocol_products::swarm_locators`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal` and `member: Some(self.identifier())`.
//! - `BRANCH-INVOKE-MALFORMED-LOCATOR-VALUE-REFUSAL`: Condition: pre-decode `SingleMember` `QueryReceipt` acceptance succeeds (`Ok(accepted_forms)`), and decoding `query.locators()` in priority order via `SwarmLocatorProduct::decode_receipt` (primary `locators[0]` under `query.query_form().swarm_locator_form()`, secondary `locators[1..]` under each locator's `form()`) returns `Err(locator_err)`.
//!   Decision: fails closed on malformed or non-canonical locator frames (including `x.pe=` or raw IP literals `BX09`/`BX12`) without consuming `scripted_steps`.
//!   Dependency: `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `DiscoveryLocatorQueryForm::swarm_locator_form` from [`crate::declaration`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(self.identifier())`, and `DiscoveryRefusalDetail::SwarmLocators(locator_err)`.
//! - `BRANCH-INVOKE-DIVERGENT-MULTI-HOMED-ROOT-REFUSAL`: Condition: all `SwarmLocatorProduct`s in `query.locators()` decode cleanly, and in priority order a secondary locator's `*view.target.object_root()` (`actual_root`) differs from the primary locator's `*primary_view.target.object_root()` (`expected_root`).
//!   Decision: rejects multi-homed locator tuples committing to distinct `MerkleRoot`s ([`protocol_products::merkle_commitment`]) without consuming `scripted_steps`.
//!   Dependency: `SwarmLocatorTargetView::object_root` from [`protocol_products::swarm_locators`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: Some(self.identifier())`, and `DiscoveryRefusalDetail::QueryObjectRootMismatch { expected_root, actual_root }`.
//! - `BRANCH-INVOKE-OUTER-EDGE-FAULT-MEMBER-SOURCE`: Condition: query receipt acceptance and multi-homed locator decoding succeed, and the effective service state (popped from `scripted_steps`, updating `active_state` on `PersistTransition`, or read from `active_state` when `scripted_steps` is empty) is `DiscoverySubstituteServiceState::OuterEdgeFault(fault)`.
//!   Decision: computes `fault.disposition()` (`PreEffectFailure` on `TransportUnavailable` and `RequestDeadlineElapsed`, emitting `"request_deadline"` in the `tracing` event on `RequestDeadlineElapsed`; `ValueRefusal` on `RemoteTargetRefusal` and `RemoteProtocolCorruption`) and boxes `DiscoverySubstituteMemberError::OuterEdgeFault { member: self.identifier(), fault, invocation_sequence }` into `OpaqueDiscoveryMemberSource`.
//!   Dependency: `DiscoveryOuterEdgeFault::disposition`, `DiscoveryError::from_member_source` from [`crate::error`].
//!   Outcome: returns `Err(DiscoveryError)` carrying `fault.disposition()`, `DiscoveryErrorCauseKind::OpaqueMemberSource`, `member: Some(self.identifier())`, and `DiscoverySubstituteMemberError` recoverable via `downcast_member_source`.
//! - `BRANCH-INVOKE-MALICIOUS-BATCH-INJECTION`: Condition: query receipt acceptance and locator decoding succeed, and the effective service state is `DiscoverySubstituteServiceState::Malicious(behavior)`.
//!   Decision: exhaustively matches `behavior` across `MaliciousWireEndpoints`, `ConflictingObjectRoot`, `SpoofedSourceAttribution`, `MismatchedBatchOutputForm`, `OversizedCandidateBatch` (computing `effective_limit.checked_add(1)` within `MAX_CANDIDATES_PER_SOURCE_LIMIT`, or surfacing `DiscoverySubstituteMemberError::OversizedInjectionAtHardCeiling` under `DiscoveryDisposition::ValueRefusal` when `effective_limit >= MAX_CANDIDATES_PER_SOURCE_LIMIT` or `usize::checked_add` overflows), and `MalformedCandidateEncoding` (drawing from `arb_malformed_candidate_peer_product_for_form` under `expected_output_form.candidate_peer_form()`, or surfacing `DiscoverySubstituteMemberError::MalformedCandidateGenerationFailed` under `DiscoveryDisposition::ValueRefusal` if `Strategy::new_tree` rejects `deterministic_seed`).
//!   Builds the adversarial `DiscoveryMemberCandidateBatch` (mapping any `SwarmLocatorsError` or `DiscoveryDeclarationError` under a stricter member `emission_policy` to `DiscoveryDisposition::ValueRefusal`).
//!   Dependency: `CandidatePeerProduct::try_new` and `arb_malformed_candidate_peer_product_for_form` from [`protocol_products::swarm_locators`], `DiscoveryMemberCandidateBatch::try_new` from [`crate::declaration`], `DiscoveryError::from_member_source` and `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Ok(DiscoveryMemberCandidateBatch)` carrying the adversarial candidate batch (or `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal` when member-level encoding bounds refuse construction) so `call_discovery` exercises bogon filtering and non-authoritative source isolation (`SW-02`).
//! - `BRANCH-INVOKE-SEEDER-MAP-CHAIN-LOCATOR-FAILURE`: Condition: effective service state is `DiscoverySubstituteServiceState::Available`, `self.declaration.inner_service_expectation()` is `DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation)`, and the tracked `DiscoverySubstituteObjectEntry` for `expected_object_root` carries a seeded `SwarmLocatorProduct` in `chain_deployment_locators` whose `form()` lies outside `expectation.expected_chain_locator_forms()`, fails `SwarmLocatorProduct::decode_receipt`, or decodes to a target `MerkleRoot` (or `DeploymentId` from [`protocol_products::deployment_identity`]) disagreeing with the query target.
//!   Decision: fails closed on invalid, malformed, or target-mismatched seeded `Deployment.locators` (`BS20`) records and boxes `DiscoverySubstituteMemberError` (`InvalidSeededChainLocator`, `MalformedSeededChainLocator`, or `SeededChainLocatorTargetMismatch`) into `DiscoveryError::from_member_source` under `DiscoveryDisposition::ValueRefusal`.
//!   Dependency: `SeederMapInnerChainReadExpectation::expected_chain_locator_forms` from [`crate::declaration`], `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `DiscoveryError::from_member_source` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `DiscoveryErrorCauseKind::OpaqueMemberSource`, and `member: Some(DiscoveryIdentifier::SeederMap)`.
//! - `BRANCH-INVOKE-AVAILABLE-SEEDED-ENDPOINT-POLICY-REFUSAL`: Condition: effective service state is `DiscoverySubstituteServiceState::Available` (with valid `SeederMap` `chain_deployment_locators` where applicable), and a seeded `CandidatePeerEndpoint` within the retained `effective_limit` prefix either has `endpoint.kind()` outside `SeederMapInnerChainReadExpectation::supported_endpoint_kinds()` on `SeederMap` or fails `CandidatePeerProduct::try_new` under `expected_output_form.candidate_peer_form()`.
//!   Decision: fails closed without silently dropping caller-seeded endpoints, surfacing `DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint` when `SeederMap` rejects an unsupported `CandidatePeerEndpointKind` and `DiscoveryRefusalDetail::SwarmLocators(err)` when `CandidatePeerProduct::try_new` rejects an endpoint under `declaration.emission_policy()`.
//!   Dependency: `SeederMapInnerChainReadExpectation::supported_endpoint_kinds` from [`crate::declaration`], `CandidatePeerEndpoint::kind` and `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal` and `member: Some(self.identifier())`.
//! - `BRANCH-INVOKE-AVAILABLE-BOUNDED-BATCH-SUCCESS`: Condition: effective service state is `DiscoverySubstituteServiceState::Available`, any `SeederMap` `chain_deployment_locators` validate, and all retained seeded `CandidatePeerEndpoint` observations (up to `effective_limit = accepted_forms.effective_member_candidate_limits[&self.identifier()]`, `0` when `expected_object_root` is unannounced) encode cleanly under `expected_output_form.candidate_peer_form()`.
//!   Decision: truncates observations at `effective_limit` (emitting a structured `tracing` bound-reached event naming `"max_candidates_per_query"` or `"max_candidates_per_source"` when seeded observations exceed or reach `effective_limit`), tags each `CandidatePeerView` with `(self.identifier().source_id(), expected_object_root)`, and constructs `DiscoveryMemberCandidateBatch::try_new` under `expected_output_form`.
//!   Dependency: `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `DiscoveryIdentifier::source_id` and `DiscoveryMemberCandidateBatch::try_new` from [`crate::declaration`].
//!   Outcome: emits a structured `tracing` completion event and returns `Ok(DiscoveryMemberCandidateBatch)`.
//!
//! Branches (`<DiscoveryPortSubstitute as IDiscoveryContractFixture>::seed_query` and `<DiscoveryPortSubstitute as IDiscoveryPortContractHarness>::apply_scenario`):
//! - `BRANCH-FIXTURE-SEED-QUERY-NONE`: Condition: `IDiscoveryContractFixture::seed_query` receives `payload.seed_query == None`.
//!   Decision: synchronously resets `active_state` to `DiscoverySubstituteServiceState::Available` and clears `scripted_steps` (mapping mutex poisoning to `DiscoveryDisposition::PreEffectFailure` via `DiscoverySubstituteMemberError::StateLockPoisoned`) so refusal probes run against a healthy outer-edge posture.
//!   Dependency: `DiscoveryError::from_member_source` from [`crate::error`].
//!   Outcome: returns `Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: false })` (or `Err(DiscoveryError)` on poisoned lock).
//! - `BRANCH-FIXTURE-SEED-QUERY-POPULATED`: Condition: `IDiscoveryContractFixture::seed_query` receives `payload.seed_query == Some(seed_query)`.
//!   Decision: synchronously sets `active_state` to `DiscoverySubstituteServiceState::Available`, clears `scripted_steps`, builds a policy-valid `DiscoverySubstituteObjectEntry` for `seed_query.expected_object_root` (seeding a `64`-byte non-zero `BS16` `OverlayRelayPeerEndpoint` with a global multi-label DNS `iroh://` relay URI plus deployment-scoped `seed_query.query.locators()` in `chain_deployment_locators` when `params.declaration.inner_service_expectation()` carries `SeederMapChainLocators`, or global-unicast `Ipv4` and `2000::/3` `Ipv6` endpoints otherwise), and upserts it with FIFO eviction at `MAX_SUBSTITUTE_TRACKED_OBJECTS`, mapping any lock or entry error to `DiscoveryError`.
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation` and `DiscoveryLocatorQuery::locators` from [`crate::declaration`], `DiscoverySubstituteObjectEntry::try_new`, `DiscoveryError::from_member_source` from [`crate::error`].
//!   Outcome: returns `Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: true })` (or `Err(DiscoveryError)` on poisoned lock or invalid `RootOnly` locator).
//! - `BRANCH-HARNESS-APPLY-SCENARIO`: Condition: `IDiscoveryPortContractHarness::apply_scenario` receives `ResetAvailable`, `EmptySwarm { object_root }`, `AnnouncedSwarm { object_root, endpoints }`, or `OuterEdgeFault(fault)`.
//!   Decision: exhaustively matches `payload.scenario` inside a synchronous lock block to clear state (`ResetAvailable`), upsert an empty `DiscoverySubstituteObjectEntry` under `Available` (`EmptySwarm`), upsert `endpoints` (attaching deployment-scoped `SwarmLocatorProduct` hints from `payload.seed_query` when `params.declaration` carries `SeederMapChainLocators`) under `Available` (`AnnouncedSwarm`), or transition `active_state` to `DiscoverySubstituteServiceState::OuterEdgeFault(fault)` with empty `scripted_steps` (`OuterEdgeFault`), mapping any lock or entry error to `DiscoveryError`.
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation` from [`crate::declaration`], `DiscoverySubstituteObjectEntry::empty`, `DiscoverySubstituteObjectEntry::try_new`, `DiscoveryError::from_member_source` from [`crate::error`].
//!   Outcome: returns `Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })` (or `Err(DiscoveryError)` on poisoned lock or invalid `RootOnly` locator).
//!
//! Branches (`run_discovery_port_contract`):
//! - `BRANCH-PORT-CONTRACT-PRODUCER-FAILURE`: Condition: `run_discovery_producer_contract` ([`crate::call`]) over `(deps.port, deps.fixture)`, `(params.declaration, params.seeder_map_chain_service, params.cases_per_accepted_form)`, and `(payload.idempotency_key, payload.producer_regressions)` returns `Err(producer_err)`.
//!   Decision: maps `producer_err` into `DiscoveryPortContractError` under `DiscoveryPortContractCheck::ProducerConformance` preserving its secret-free diagnostic message.
//!   Dependency: `run_discovery_producer_contract` from [`crate::call`], `DiscoveryDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryPortContractError { failed_check: DiscoveryPortContractCheck::ProducerConformance, member: params.declaration.identifier(), diagnostic })`.
//! - `BRANCH-PORT-CONTRACT-CONSUMER-FAILURE`: Condition: `run_discovery_producer_contract` succeeds, and `run_discovery_consumer_contract` ([`crate::call`]) over `(deps.port, deps.fixture)`, `(params.declaration, params.seeder_map_chain_service, params.cases_per_accepted_form)`, and `(payload.idempotency_key, payload.consumer_regressions)` returns `Err(consumer_err)`.
//!   Decision: maps `consumer_err` into `DiscoveryPortContractError` under `DiscoveryPortContractCheck::ConsumerAndBoundaryRefusals`.
//!   Dependency: `run_discovery_producer_contract` and `run_discovery_consumer_contract` from [`crate::call`], `DiscoveryDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryPortContractError { failed_check: DiscoveryPortContractCheck::ConsumerAndBoundaryRefusals, member: params.declaration.identifier(), diagnostic })`.
//! - `BRANCH-PORT-CONTRACT-STATEFUL-SWARM-FAILURE`: Condition: producer and consumer sweeps succeed, and stateful swarm verification across `EmptySwarm`, `AnnouncedSwarm` (including multi-peer ceiling truncation under a tightened `max_candidates_per_source` and `OverlayRelay` `BS16`/`BS20` resolution on `SeederMap`), distinct-`MerkleRoot` isolation, or `SafeIdempotentRetry` repeated `Fresh` queries fails `IDiscoveryPortContractHarness::apply_scenario` (`Err(_)` or `!applied`), `IDiscoveryPort::invoke`, `CandidatePeerProduct::decode_receipt`, expected candidate cardinality and `(DiscoverySourceId, MerkleRoot)` attribution, or `usize::checked_add` case-count accumulation.
//!   Decision: halts at `DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement` with a canonical secret-free diagnostic.
//!   Dependency: `IDiscoveryPortContractHarness::apply_scenario`, `IDiscoveryPort::invoke` from [`crate::port`], `CandidatePeerProduct::decode_receipt` from [`protocol_products::swarm_locators`], `usize::checked_add`.
//!   Outcome: returns `Err(DiscoveryPortContractError { failed_check: DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement, member: params.declaration.identifier(), diagnostic })`.
//! - `BRANCH-PORT-CONTRACT-OUTER-EDGE-FAULT-FAILURE`: Condition: stateful swarm checks succeed, and iterating `DiscoveryOuterEdgeFault::ALL` (`TransportUnavailable`, `RequestDeadlineElapsed`, `RemoteTargetRefusal`, `RemoteProtocolCorruption`) via `IDiscoveryPortContractHarness::apply_scenario` followed by `IDiscoveryPort::invoke` (plus post-fault `ResetAvailable` recovery verification) fails `apply_scenario` (`Err(_)` or `!applied`), fails to return `Err(DiscoveryError)` with `DiscoveryErrorCauseKind::OpaqueMemberSource`, `member() == Some(params.declaration.identifier())`, `std::error::Error::source().is_some()`, and `err.disposition() == fault.disposition()`, fails to recover after `ResetAvailable`, or overflows `usize::checked_add` case-count accumulation.
//!   Decision: halts at `DiscoveryPortContractCheck::OuterEdgeFaultAttribution` naming `fault.name()`, the recovery mismatch, or the counter overflow.
//!   Dependency: `IDiscoveryPortContractHarness::apply_scenario`, `IDiscoveryPort::invoke` from [`crate::port`], `DiscoveryOuterEdgeFault::disposition`, `DiscoveryError` inspection accessors from [`crate::error`], `usize::checked_add`.
//!   Outcome: returns `Err(DiscoveryPortContractError { failed_check: DiscoveryPortContractCheck::OuterEdgeFaultAttribution, member: params.declaration.identifier(), diagnostic })`.
//! - `BRANCH-PORT-CONTRACT-SIBLING-RESILIENCE-FAILURE`:
//!   Condition: single-port checks succeed, and multi-source stage verification through `call_discovery` (`DiscoveryCallSelection::ConfiguredStageSources` in [`crate::call`]) wires `deps.port` alongside sibling `DiscoveryPortSubstitute` instances for distinct `DiscoveryIdentifier`s injecting overlapping candidate endpoints, unavailable `DiscoveryOuterEdgeFault` states, and all six `DiscoveryMaliciousBehavior` variants (`MaliciousWireEndpoints`, `ConflictingObjectRoot`, `SpoofedSourceAttribution`, `MismatchedBatchOutputForm`, `OversizedCandidateBatch`, `MalformedCandidateEncoding`), plus an all-sources-failing `ExhaustedNonAuthoritativeSources` probe when `deps.port` is also placed in `OuterEdgeFault` followed by `ResetAvailable` restoration.
//!   Triggers when `IDiscoveryPortContractHarness::apply_scenario` fails (`Err(_)` or `!applied`, including final `ResetAvailable` restoration), when execution violates first-arrival overlapping deduplication, bogon/port-`0`/SSRF filtering, `isolated_source_failures` `downcast_isolated_member_source::<DiscoverySubstituteMemberError>` recovery, or `ExhaustedNonAuthoritativeSources` fail-closed synthesis (`SW-02`), or when `usize::checked_add` overflows while incrementing `stateful_and_resilience_cases_verified` or summing `total_cases_verified`.
//!   Decision: halts at `DiscoveryPortContractCheck::NonAuthoritativeSiblingResilience` with a canonical identifier-based diagnostic.
//!   Dependency: `IDiscoveryPortContractHarness::apply_scenario`, `DiscoveryPortSubstitute::new_in_state`, `call_discovery` and `DiscoveryOutput::downcast_isolated_member_source` from [`crate::call`], `DiscoveryError` accessors from [`crate::error`], `usize::checked_add`.
//!   Outcome: returns `Err(DiscoveryPortContractError { failed_check: DiscoveryPortContractCheck::NonAuthoritativeSiblingResilience, member: params.declaration.identifier(), diagnostic })`.
//! - `BRANCH-PORT-CONTRACT-SUCCESS`: Condition: all five `DiscoveryPortContractCheck::ALL` stages (`ProducerConformance`, `ConsumerAndBoundaryRefusals`, `EmptySwarmAndStatefulAnnouncement`, `OuterEdgeFaultAttribution`, and `NonAuthoritativeSiblingResilience`), final `deps.harness.apply_scenario` `ResetAvailable` restoration (`Ok` with `applied == true`), and `usize::checked_add` summation of `total_cases_verified` succeed without discrepancy or overflow.
//!   Decision: sums `producer_cases_verified`, `consumer_cases_verified`, and `stateful_and_resilience_cases_verified` via `usize::checked_add`.
//!   Dependency: `run_discovery_producer_contract`, `run_discovery_consumer_contract`, and `call_discovery` from [`crate::call`], `IDiscoveryPort::invoke` from [`crate::port`], `IDiscoveryPortContractHarness::apply_scenario`, `usize::checked_add`.
//!   Outcome: returns `Ok(DiscoveryPortContractSuccessReturn { producer_cases_verified, consumer_cases_verified, stateful_and_resilience_cases_verified, total_cases_verified })`.

mod contract_resilience;
mod contract_runner;
mod contract_stateful;
mod errors;
mod identifiers;
mod interface;
mod interface_harness;
mod invoke;
mod invoke_helpers;
mod invoke_traits;
mod mock;
mod mock_harness;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_errors;
#[cfg(test)]
mod test_fixture_and_harness;
#[cfg(test)]
mod test_helpers;
#[cfg(test)]
mod test_invoke_behaviors;
#[cfg(test)]
mod test_invoke_guards;
#[cfg(test)]
mod test_port_contract;
#[cfg(test)]
mod test_values_and_state;
mod values;

pub use self::contract_runner::run_discovery_port_contract;

pub use self::interface::{
    DiscoveryBoundedEndpointBatch, DiscoveryBoundedEndpointBatchConstructorParams,
    DiscoveryBoundedEndpointBatchTryNewReturn, DiscoveryMaliciousBehavior,
    DiscoveryMaliciousBehaviorKind, DiscoveryMaliciousBehaviorKindAdmissionReturn,
    DiscoveryOuterEdgeFault, DiscoveryOuterEdgeFaultAdmissionReturn, DiscoveryPortContractCheck,
    DiscoveryPortContractCheckAdmissionReturn, DiscoveryPortSubstitute,
    DiscoveryPortSubstituteConstructorParams, DiscoveryPortSubstituteDomain,
    DiscoveryPortSubstituteDomainAdmissionReturn, DiscoveryPortSubstituteError,
    DiscoveryPortSubstituteSnapshot, DiscoveryPortSubstituteSnapshotReturn,
    DiscoveryPortSubstituteStateParams, DiscoveryPortSubstituteTryNewReturn,
    DiscoverySubstituteInvocationRecord, DiscoverySubstituteMemberError,
    DiscoverySubstituteMutationReturn, DiscoverySubstituteObjectEntry,
    DiscoverySubstituteObjectEntryConstructorParams, DiscoverySubstituteObjectEntryTryNewReturn,
    DiscoverySubstituteScriptedStep, DiscoverySubstituteServiceMode,
    DiscoverySubstituteServiceModeAdmissionReturn, DiscoverySubstituteServiceState,
    DiscoverySubstituteStateSummary, EmptyDiscoverySubstituteObjectEntryParams,
    EnqueueDiscoverySubstituteStepsParams, MAX_SUBSTITUTE_RECORDED_INVOCATIONS,
    MAX_SUBSTITUTE_SCRIPTED_STEPS, MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT,
    MAX_SUBSTITUTE_TRACKED_OBJECTS, PairEndpointBatchParams, SetDiscoverySubstituteStateParams,
    SingleEndpointBatchParams, SinglePeerDiscoverySubstituteObjectEntryParams,
    UpsertDiscoverySubstituteObjectParams,
};
pub use self::interface_harness::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioReturn, ApplyDiscoveryPortContractScenarioSuccessReturn,
    DiscoveryPortContractDeps, DiscoveryPortContractError, DiscoveryPortContractFn,
    DiscoveryPortContractFuture, DiscoveryPortContractParams, DiscoveryPortContractPayload,
    DiscoveryPortContractReturn, DiscoveryPortContractScenario, DiscoveryPortContractSuccessReturn,
    IDiscoveryPortContractHarness,
};
pub use self::mock::{
    ApplyDiscoveryPortContractScenarioParamsOverrides,
    ApplyDiscoveryPortContractScenarioPayloadOverrides,
    ApplyDiscoveryPortContractScenarioSuccessReturnOverrides,
    DiscoveryBoundedEndpointBatchConstructorParamsOverrides,
    DiscoveryBoundedEndpointBatchOverrides, DiscoveryPortContractDepsOverrides,
    DiscoveryPortContractErrorOverrides, DiscoveryPortContractParamsOverrides,
    DiscoveryPortContractPayloadOverrides, DiscoveryPortContractSuccessReturnOverrides,
    DiscoveryPortSubstituteConstructorParamsOverrides, DiscoveryPortSubstituteOverrides,
    DiscoveryPortSubstituteSnapshotOverrides, DiscoveryPortSubstituteStateParamsOverrides,
    DiscoverySubstituteInvocationRecordOverrides,
    DiscoverySubstituteObjectEntryConstructorParamsOverrides,
    DiscoverySubstituteObjectEntryOverrides, DiscoverySubstituteStateSummaryOverrides,
    EmptyDiscoverySubstituteObjectEntryParamsOverrides,
    EnqueueDiscoverySubstituteStepsParamsOverrides, PairEndpointBatchParamsOverrides,
    SetDiscoverySubstituteStateParamsOverrides, SingleEndpointBatchParamsOverrides,
    SinglePeerDiscoverySubstituteObjectEntryParamsOverrides,
    UpsertDiscoverySubstituteObjectParamsOverrides,
    build_apply_discovery_port_contract_scenario_params,
    build_apply_discovery_port_contract_scenario_payload,
    build_apply_discovery_port_contract_scenario_success_return,
    build_discovery_bounded_endpoint_batch,
    build_discovery_bounded_endpoint_batch_constructor_params, build_discovery_port_contract_deps,
    build_discovery_port_contract_error, build_discovery_port_contract_params,
    build_discovery_port_contract_payload, build_discovery_port_contract_success_return,
    build_discovery_port_substitute, build_discovery_port_substitute_constructor_params,
    build_discovery_port_substitute_snapshot, build_discovery_port_substitute_state_params,
    build_discovery_substitute_invocation_record, build_discovery_substitute_object_entry,
    build_discovery_substitute_object_entry_constructor_params,
    build_discovery_substitute_state_summary, build_empty_discovery_substitute_object_entry_params,
    build_enqueue_discovery_substitute_steps_params, build_pair_endpoint_batch_params,
    build_set_discovery_substitute_state_params, build_single_endpoint_batch_params,
    build_single_peer_discovery_substitute_object_entry_params,
    build_upsert_discovery_substitute_object_params, mock_run_discovery_port_contract,
};
