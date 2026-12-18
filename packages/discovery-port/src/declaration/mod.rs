//! Closed `DiscoveryIdentifier` member identifier (`local`, `dht`, `pex`, `tracker`, `seeder_map`), Layer-2 `seeder_map` (`BS16`) and magnet-sufficient locator-query (`BS20`) and source-tagged candidate-peer form descriptors (with zero Layer-1 `ip:port` or static seeder snapshots `BX09`, `BX12` and zero shared transport engine handle), and member declarations over [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This leaf folder sits at the root of `discovery-port` with zero sibling-folder or adapter dependencies and owns the member-selection identifiers, closed bounded input and output form descriptors, service-varying inner `Deployment.locators` form expectations, static member declarations, stage plan parameters, and typed boundary query and candidate-batch value objects shared across `discovery-port`.
//! Separating pure data-product discovery forms from `transport-port` ensures peer discovery and swarm piece transfer share zero transport engine handle across family boundaries, separating member-level `CandidatePeerPolicy` emission (`ObservedUnfiltered`, `LocalNetworkAdmitted`, or `GlobalUnicastAdmitted`) from stage-admitted output forms lets untrusted wire observations reach family peer admission without aborting batch decodes while preventing unfiltered or bogon endpoints from exiting the family, and expressing `seeder_map` (`BS16`) read-only `Deployment.locators` (`BS20`) requirements as shared-product form expectations keeps `discovery-port` decoupled from `chain-port` while excluding volatile Layer-1 `ip:port` literals (`BX09`) and static on-chain seeder snapshots (`BX12`).
//!
//! Requirements:
//! - `SW-02@v2`
//! - `BS16@v2`
//! - `BS20@v2`
//!
//! Architectural surface and owned types:
//! - Collection and intake-bound constants, and bounded candidate-limit value types:
//!   - `MIN_DISCOVERY_LOCATORS_PER_QUERY` (`1`) and `MAX_DISCOVERY_LOCATORS_PER_QUERY` (`16`, requiring at least one locator per query while bounding multi-homed transport-locator sets for one swarm object before dispatch).
//!   - `MAX_ACCEPTED_LOCATOR_FORMS_PER_MEMBER` (`24`, matching the `24` closed variants of `SwarmLocatorForm` from [`protocol_products::swarm_locators`] so a member declaration admits up to the complete closed locator set without duplicate entries or unbounded growth).
//!   - `MIN_CONFIGURED_DISCOVERY_SOURCES` (`1`) and `MAX_CONFIGURED_DISCOVERY_SOURCES` (`5`, matching the `5` real variants of `DiscoveryIdentifier` so every stage plan configures a non-empty deduplicated subset of declared discovery adapters).
//!   - `MIN_CANDIDATES_PER_SOURCE_LIMIT` (`1`) and `MAX_CANDIDATES_PER_SOURCE_LIMIT` (`256`, bounding outside-fed per-source candidate peer batches so flooded DHT, PEX, or tracker responses cannot amplify in-memory allocations prior to bogon and reachability filtering).
//!   - `MAX_AGGREGATED_CANDIDATE_PEERS` (`1_280`, exact worst-case product of `MAX_CONFIGURED_DISCOVERY_SOURCES` and `MAX_CANDIDATES_PER_SOURCE_LIMIT` capping the deduplicated multi-source candidate union across all non-authoritative discovery adapters).
//!   - `DiscoveryPerSourceCandidateLimit` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `DiscoveryPerSourceCandidateLimitConstructorParams { pub limit: usize }`, `DiscoveryPerSourceCandidateLimitTryNewReturn`, `NonZeroU8PerSourceCandidateLimitParams { pub limit: NonZeroU8 }`): holds a private `usize` bounded to `1..=256` (`MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT`), exposing `MIN` (`1`), `MAX` (`256`), `const fn get(self) -> usize`, boundary `try_new` (refusing out-of-bounds limits with `CandidateLimitOutOfBounds`), and infallible `const fn from_non_zero_u8(NonZeroU8PerSourceCandidateLimitParams) -> Self`.
//!   - `DiscoveryAggregatedCandidateLimit` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `DiscoveryAggregatedCandidateLimitConstructorParams { pub limit: usize }`, `DiscoveryAggregatedCandidateLimitTryNewReturn`, `PerSourceAggregatedCandidateLimitParams { pub per_source_limit: DiscoveryPerSourceCandidateLimit }`, `NonZeroU8AggregatedCandidateLimitParams { pub limit: NonZeroU8 }`): holds a private `usize` bounded to `1..=1_280` (`1..=MAX_AGGREGATED_CANDIDATE_PEERS`), exposing `MIN` (`1`), `MAX` (`1_280`), `const fn get(self) -> usize`, boundary `try_new` (refusing out-of-bounds limits with `AggregatedCandidateLimitOutOfBounds`), and infallible `const fn from_per_source_limit(PerSourceAggregatedCandidateLimitParams) -> Self` and `const fn from_non_zero_u8(NonZeroU8AggregatedCandidateLimitParams) -> Self`.
//! - Closed domain, member, policy, slot, and posture identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized buffers never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<<Identifier>, DiscoveryDeclarationError>`):
//!   - `DiscoveryDeclarationDomain` (`DiscoveryDeclarationDomainAdmissionReturn`; `Domain`, `MemberIdentifier`, `AdmittedPeerPolicy`, `InputSlot`, `OutputSlot`, `EffectPosture`, `CrashRepetition`, spellings `"domain"`, `"member_identifier"`, `"admitted_peer_policy"`, `"input_slot"`, `"output_slot"`, `"effect_posture"`, `"crash_repetition"`, wire codes `1_u8..=7_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `DiscoveryIdentifier` (`DiscoveryIdentifierAdmissionReturn`; `Local`, `Dht`, `Pex`, `Tracker`, `SeederMap` over real declared members only with zero `Mock` variant, spellings `"local"`, `"dht"`, `"pex"`, `"tracker"`, `"seeder_map"`, wire codes `1_u8..=5_u8`), exposing total bijective `const fn source_id(self) -> DiscoverySourceId` and `const fn from_source_id(source_id: DiscoverySourceId) -> Self` mapping each `discovery-port` member identifier onto its shared-product `DiscoverySourceId` tag from [`protocol_products::swarm_locators`] (`SW-02@v2`, `BS16@v2`).
//!   - `DiscoveryAdmittedPeerPolicy` (`DiscoveryAdmittedPeerPolicyAdmissionReturn`; `LocalNetwork`, `GlobalUnicast`, spellings `"local_network_admitted"`, `"global_unicast_admitted"`, wire codes `1_u8`, `2_u8`), exposing `const fn to_candidate_peer_policy(self) -> CandidatePeerPolicy` projecting onto `CandidatePeerPolicy::LocalNetworkAdmitted` and `CandidatePeerPolicy::GlobalUnicastAdmitted` from [`protocol_products::swarm_locators`] while structurally excluding `CandidatePeerPolicy::ObservedUnfiltered` from stage-admitted candidate sets.
//!   - `DiscoveryInputSlot` (`DiscoveryInputSlotAdmissionReturn`; `LocatorQuery`, spelling `"locator_query"`, wire code `1_u8`), `DiscoveryOutputSlot` (`DiscoveryOutputSlotAdmissionReturn`; `CandidatePeerSet`, spelling `"candidate_peer_set"`, wire code `1_u8`), `DiscoveryEffectPosture` (`DiscoveryEffectPostureAdmissionReturn`; `ReadOnlyNonIrreversible`, spelling `"read_only_non_irreversible"`, wire code `1_u8`, declaring zero irreversible side effects and zero durable single-use custody), and `DiscoveryCrashRepetition` (`DiscoveryCrashRepetitionAdmissionReturn`; `SafeIdempotentRetry`, spelling `"safe_idempotent_retry"`, wire code `1_u8`, declaring safe bounded retry under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]).
//! - Closed bounded form descriptors and deployment-scoped form narrowing (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from plan parameters and declarations alone with zero runtime payload values and explicit input-slot inheritance:
//!   - `DeploymentScopedLocatorForm` (`DeploymentCiphertext { locator_kind, scheme_id, codec_kind, deployment_id_form }`, `DeploymentSidecar { locator_kind, scheme_id, codec_kind, deployment_id_form, parameter_set_digest_form }` over `SwarmLocatorKind`, `CommitmentSchemeId`, `SwarmCodecKind`, `DeploymentIdFormDescriptor`, and `ParameterSetDigestFormDescriptor`; `ALL` of `16` variants in strictly ascending `Ord` order) and closed consuming sum `SwarmLocatorFormNarrowing` (`RootOnly(SwarmLocatorForm)`, `DeploymentScoped(DeploymentScopedLocatorForm)`):
//!     - Exposes `const fn to_swarm_locator_form(self) -> SwarmLocatorForm`, `const fn to_discovery_query_form(self) -> DiscoveryLocatorQueryForm`, and total consuming narrowing `const fn narrow_swarm_locator_form(form: SwarmLocatorForm) -> SwarmLocatorFormNarrowing` partitioning `SwarmLocatorForm` in one exhaustive `match` with zero runtime re-checks so Layer-2 `seeder_map` (`BS16@v2`, `BS20@v2`) inner chain-locator specs exclude `RootOnly` forms by type.
//!   - `DiscoveryLocatorQueryForm` (`RootOnly { locator_kind, scheme_id, codec_kind }`, `DeploymentCiphertext { locator_kind, scheme_id, codec_kind, deployment_id_form }`, `DeploymentSidecar { locator_kind, scheme_id, codec_kind, deployment_id_form, parameter_set_digest_form }` over `SwarmLocatorKind` and `SwarmCodecKind` from [`protocol_products::swarm_locators`], `CommitmentSchemeId` from [`protocol_products::merkle_commitment`], and `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` from [`protocol_products::deployment_identity`]; `ALL` of `24` variants):
//!     - Exposes `const fn from_swarm_locator_form(locator_form: SwarmLocatorForm) -> Self`, `const fn swarm_locator_form(self) -> SwarmLocatorForm`, `const fn scope(self) -> SwarmLocatorScope`, `const fn locator_kind(self) -> SwarmLocatorKind`, `const fn scheme_id(self) -> CommitmentSchemeId`, `const fn codec_kind(self) -> SwarmCodecKind`, `const fn deployment_id_form(self) -> Option<DeploymentIdFormDescriptor>`, `const fn parameter_set_digest_form(self) -> Option<ParameterSetDigestFormDescriptor>`, and `const fn is_deployment_scoped(self) -> bool`.
//!     - Binding `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` directly onto the deployment-scoped variants makes mismatched scope-and-identity descriptor combinations unrepresentable while keeping `DiscoveryLocatorQueryForm` in total bijection with `SwarmLocatorForm` (whose `BS20@v2` magnet-sufficient and Merkle-stream encodings forbid embedded `x.pe=`, raw Layer-1 `ip:port` literals `BX09`, and static seeder snapshots `BX12`).
//!   - `DiscoveryMemberOutputForm` (`ObservedUnfiltered { source, scheme_id, codec_kind }`, `LocalNetwork { source, scheme_id, codec_kind }`, `GlobalUnicast { source, scheme_id, codec_kind }` over `DiscoveryIdentifier`, `CommitmentSchemeId` inherited from `DiscoveryInputSlot::LocatorQuery`, and `SwarmCodecKind`; `ALL` of `60` variants):
//!     - Exposes `const fn from_member_policy(source: DiscoveryIdentifier, policy: CandidatePeerPolicy, scheme_id: CommitmentSchemeId, codec_kind: SwarmCodecKind) -> Self`, `const fn source(self) -> DiscoveryIdentifier`, `const fn source_id(self) -> DiscoverySourceId`, `const fn policy(self) -> CandidatePeerPolicy`, `const fn scheme_id(self) -> CommitmentSchemeId`, `const fn codec_kind(self) -> SwarmCodecKind`, `const fn inherited_scheme_slot(self) -> DiscoveryInputSlot` (`DiscoveryInputSlot::LocatorQuery`), and `const fn candidate_peer_form(self) -> CandidatePeerForm`.
//!   - `DiscoveryCandidatePeerSetForm` (`LocalNetwork { scheme_id, codec_kind }`, `GlobalUnicast { scheme_id, codec_kind }` over `CommitmentSchemeId` inherited from `DiscoveryInputSlot::LocatorQuery` and `SwarmCodecKind`; `ALL` of `8` variants):
//!     - Exposes `const fn from_admitted_policy(admitted_policy: DiscoveryAdmittedPeerPolicy, scheme_id: CommitmentSchemeId, codec_kind: SwarmCodecKind) -> Self`, `const fn from_stage_and_query(admitted_policy: DiscoveryAdmittedPeerPolicy, query_form: DiscoveryLocatorQueryForm, output_codec_kind: SwarmCodecKind) -> Self`, `const fn admitted_policy(self) -> DiscoveryAdmittedPeerPolicy`, `const fn policy(self) -> CandidatePeerPolicy`, `const fn scheme_id(self) -> CommitmentSchemeId`, `const fn codec_kind(self) -> SwarmCodecKind`, `const fn inherited_scheme_slot(self) -> DiscoveryInputSlot` (`DiscoveryInputSlot::LocatorQuery`), and `const fn candidate_peer_form(self) -> CandidatePeerForm`.
//! - Service-varying Layer-2 `seeder_map` (`BS16@v2`, `BS20@v2`) inner form expectations, static member declarations, and stage plan parameters (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `SeederMapInnerChainReadExpectation` (`SeederMapInnerChainReadExpectationConstructorParams`, `SeederMapInnerChainReadExpectationTryNewReturn`, `SeederMapInnerChainReadExpectationSpecParams { pub deployment_id_form: DeploymentIdFormDescriptor, pub minimum_settlement_tier: SettlementTierIdentifier, pub primary_chain_locator_form: DeploymentScopedLocatorForm, pub additional_chain_locator_forms: BTreeSet<DeploymentScopedLocatorForm>, pub additional_endpoint_kinds: BTreeSet<CandidatePeerEndpointKind> }`):
//!     - Holds private `deployment_id_form: DeploymentIdFormDescriptor` and `minimum_settlement_tier: SettlementTierIdentifier` from [`protocol_products::deployment_identity`], non-empty deployment-scoped `expected_chain_locator_forms: BTreeSet<SwarmLocatorForm>` (`1..=MAX_ACCEPTED_LOCATOR_FORMS_PER_MEMBER`, refusing `SwarmLocatorScope::RootOnly` because on-chain `Deployment.locators` `Hash-Card` records bind to an authenticated `DeploymentId` `BS20@v2`), and non-empty `supported_endpoint_kinds: BTreeSet<CandidatePeerEndpointKind>` (`1..=3`, required to include `CandidatePeerEndpointKind::OverlayRelay` so Layer-2 `seeder_map` resolves `64`-byte `512`-bit `BS16@v2` `EndpointId` commitments off-chain with zero Layer-1 raw `ip:port` literals `BX09` or static seeder snapshots `BX12`).
//!     - Constructed at untrusted boundaries via `SeederMapInnerChainReadExpectation::try_new` or infallibly from typed state via `SeederMapInnerChainReadExpectation::from_spec(SeederMapInnerChainReadExpectationSpecParams) -> Self` (inserting `CandidatePeerEndpointKind::OverlayRelay` alongside `additional_endpoint_kinds` and widening `DeploymentScopedLocatorForm` entries via `to_swarm_locator_form`), and paired with closed `DiscoveryInnerServiceExpectation` (`None` for `Local`, `Dht`, `Pex`, and `Tracker`; `SeederMapChainLocators(SeederMapInnerChainReadExpectation)` for `SeederMap`) and closed `DiscoveryDeclaredMember` (`Local`, `Dht`, `Pex`, `Tracker`, `SeederMap(SeederMapInnerChainReadExpectation)`).
//!   - `DiscoveryDeclaration` (`DiscoveryDeclarationConstructorParams`, `DiscoveryDeclarationTryNewReturn`, `DiscoveryDeclarationSpecParams { pub member: DiscoveryDeclaredMember, pub primary_accepted_query_form: DiscoveryLocatorQueryForm, pub additional_accepted_query_forms: BTreeSet<DiscoveryLocatorQueryForm>, pub emission_policy: CandidatePeerPolicy, pub primary_output_codec: SwarmCodecKind, pub additional_output_codecs: BTreeSet<SwarmCodecKind>, pub max_candidates_per_query: DiscoveryPerSourceCandidateLimit, pub effect_posture: DiscoveryEffectPosture, pub crash_repetition: DiscoveryCrashRepetition }`, `ComputeMemberOutputFormParams`):
//!     - Slot, codec, and intake fields: holds private `identifier: DiscoveryIdentifier`, non-empty `accepted_query_forms: BTreeSet<DiscoveryLocatorQueryForm>` (`1..=MAX_ACCEPTED_LOCATOR_FORMS_PER_MEMBER`), `emission_policy: CandidatePeerPolicy`, non-empty `supported_output_codecs: BTreeSet<SwarmCodecKind>` (`1..=2`), and `max_candidates_per_query: usize` (`MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT`).
//!     - Inner-expectation, effect, and failure fields: holds private `inner_service_expectation: DiscoveryInnerServiceExpectation` (`None` required on `Local`/`Dht`/`Pex`/`Tracker`, `SeederMapChainLocators` required on `SeederMap`), `effect_posture: DiscoveryEffectPosture`, `crash_repetition: DiscoveryCrashRepetition`, and `can_raise_post_admission_failure: bool` (required `true` because every process-boundary discovery adapter can raise post-admission value refusals or transient pre-effect failures isolated non-authoritatively across concurrent sources).
//!     - Constructed at untrusted boundaries via `DiscoveryDeclaration::try_new` or infallibly via `DiscoveryDeclaration::from_spec(DiscoveryDeclarationSpecParams) -> Self`, exposing `&BTreeSet<...>` and scalar field accessors, `accepts_query_form(&self, query_form: DiscoveryLocatorQueryForm) -> bool`, `supports_output_codec(&self, codec_kind: SwarmCodecKind) -> bool`, and `compute_member_output_form(&self, params: ComputeMemberOutputFormParams) -> Option<DiscoveryMemberOutputForm>`.
//!   - `DiscoveryStagePlanParams` (`DiscoveryStagePlanParamsConstructorParams`, `DiscoveryStagePlanParamsTryNewReturn`, `DiscoveryStagePlanSpecParams { pub primary_source: DiscoveryIdentifier, pub additional_sources: BTreeSet<DiscoveryIdentifier>, pub admitted_peer_policy: DiscoveryAdmittedPeerPolicy, pub output_codec_kind: SwarmCodecKind, pub max_candidates_per_source: DiscoveryPerSourceCandidateLimit, pub max_aggregated_candidates: DiscoveryAggregatedCandidateLimit, pub minimum_seeder_map_settlement_tier: SettlementTierIdentifier }`, `SingleSourceDiscoveryStagePlanParams { pub base_plan: DiscoveryStagePlanParams, pub selected_source: DiscoveryIdentifier }`):
//!     - Holds private non-empty `configured_sources: BTreeSet<DiscoveryIdentifier>` (`MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES`), `admitted_peer_policy: DiscoveryAdmittedPeerPolicy`, `output_codec_kind: SwarmCodecKind`, `max_candidates_per_source: usize` (`MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT`), `max_aggregated_candidates: usize` (`1..=MAX_AGGREGATED_CANDIDATE_PEERS`), and `minimum_seeder_map_settlement_tier: SettlementTierIdentifier`.
//!     - Constructed at untrusted boundaries via `DiscoveryStagePlanParams::try_new` or infallibly via `DiscoveryStagePlanParams::from_spec(DiscoveryStagePlanSpecParams) -> Self` and `DiscoveryStagePlanParams::from_single_source_of_plan(SingleSourceDiscoveryStagePlanParams) -> Self`, exposing `&BTreeSet<DiscoveryIdentifier>` and scalar field accessors, `includes_source(&self, identifier: DiscoveryIdentifier) -> bool`, and `compute_stage_output_form(&self, query_form: DiscoveryLocatorQueryForm) -> DiscoveryCandidatePeerSetForm`.
//! - Boundary query, invocation, per-member batch, and aggregated candidate-set value types (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!   - `DiscoveryLocatorQuery` (`DiscoveryLocatorQueryConstructorParams`, `DiscoveryLocatorQueryTryNewReturn`, `SingleDiscoveryLocatorQueryParams { pub locator: SwarmLocatorProduct }`): holds private `query_form: DiscoveryLocatorQueryForm` and non-empty `locators: Vec<SwarmLocatorProduct>` (`MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY`, ordered sequence where `locators[0]` is the primary locator matching `query_form.swarm_locator_form()` and `locators[1..]` are secondary multi-homed runtime locator products sharing `query_form.scope()` and `query_form.scheme_id()`), constructed via `try_new` or infallibly via `DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams) -> Self`.
//!   - `DiscoveryInvocationEnvelope` (`Fresh(DiscoveryLocatorQuery)`, `ResumeByKey`) and `DiscoveryInvocationPayload { pub idempotency_key: StageIdempotencyKey, pub envelope: DiscoveryInvocationEnvelope }` carrying `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] for per-call span correlation and family-call dispatch.
//!   - `DiscoveryMemberCandidateBatch` (`DiscoveryMemberCandidateBatchConstructorParams`, `DiscoveryMemberCandidateBatchTryNewReturn`, `EmptyDiscoveryMemberCandidateBatchParams { pub output_form: DiscoveryMemberOutputForm }`, `SingleDiscoveryMemberCandidateBatchParams { pub source: DiscoveryIdentifier, pub candidate: CandidatePeerProduct }`): holds private `output_form: DiscoveryMemberOutputForm` and `candidates: Vec<CandidatePeerProduct>` (`0..=MAX_CANDIDATES_PER_SOURCE_LIMIT`, ordered by adapter observation order where runtime peer endpoints may repeat prior to `admit_peers` deduplication, each matching `output_form.candidate_peer_form()`), constructed via `try_new` or infallibly via `DiscoveryMemberCandidateBatch::empty(EmptyDiscoveryMemberCandidateBatchParams) -> Self` and `DiscoveryMemberCandidateBatch::from_single_candidate(SingleDiscoveryMemberCandidateBatchParams) -> Self`, exposing `source(&self) -> DiscoveryIdentifier`, `output_form`, and `candidates`.
//!   - `DiscoveryCandidatePeerSet` (`DiscoveryCandidatePeerSetConstructorParams`, `DiscoveryCandidatePeerSetTryNewReturn`, `EmptyDiscoveryCandidatePeerSetParams { pub output_form: DiscoveryCandidatePeerSetForm }`): holds private `output_form: DiscoveryCandidatePeerSetForm`, `contributing_sources: BTreeSet<DiscoveryIdentifier>` (`0..=MAX_CONFIGURED_DISCOVERY_SOURCES`), and first-arrival-ordered endpoint-deduplicated admitted `candidates: Vec<CandidatePeerProduct>` (`0..=MAX_AGGREGATED_CANDIDATE_PEERS`, ordered by first arrival with zero repeated socket/relay endpoints, each matching `output_form.candidate_peer_form()`), constructed via `try_new` or infallibly via `DiscoveryCandidatePeerSet::empty(EmptyDiscoveryCandidatePeerSetParams) -> Self`, exposing `output_form`, `contributing_sources`, and `candidates`.
//! - Uniquely owned thread-safe error `DiscoveryDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secrets, returning `None` from `std::error::Error::source`):
//!   - Boundary identifier refusals: `UnknownIdentifierName { domain: DiscoveryDeclarationDomain, unrecognized_name: String }` and `UnknownWireCode { domain: DiscoveryDeclarationDomain, wire_code: u8 }`.
//!   - `SeederMapInnerChainReadExpectation` refusals: `EmptyExpectedChainLocatorForms`, `RootOnlyLocatorInChainDeploymentExpectation { offending_form: SwarmLocatorForm }`, `EmptySupportedEndpointKinds`, and `MissingOverlayRelaySupportOnSeederMap`.
//!   - `DiscoveryDeclaration`, `DiscoveryStagePlanParams`, and candidate-limit refusals: `EmptyAcceptedQueryForms`, `EmptySupportedOutputCodecs`, `CandidateLimitOutOfBounds { actual_limit: usize, min_limit: usize, max_limit: usize }`, `UnexpectedInnerServiceOnNonSeederMap { member: DiscoveryIdentifier }`, `MissingSeederMapInnerChainExpectation`, `PostAdmissionFailureFlagDisabled { member: DiscoveryIdentifier }`, `EmptyConfiguredSources`, and `AggregatedCandidateLimitOutOfBounds { actual_limit: usize, min_limit: usize, max_limit: usize }`.
//!   - Boundary query refusals: `EmptyQueryLocators`, `TooManyQueryLocators { actual_count: usize, max_count: usize }`, `PrimaryQueryLocatorFormMismatch { expected_form: SwarmLocatorForm, actual_form: SwarmLocatorForm }`, and `SecondaryQueryLocatorScopeOrSchemeMismatch { expected_scope: SwarmLocatorScope, expected_scheme_id: CommitmentSchemeId, actual_form: SwarmLocatorForm }`.
//!   - Member-batch and candidate-set refusals: `MemberBatchExceedsSourceLimit { actual_count: usize, max_count: usize }`, `MemberCandidateFormMismatch { expected_form: CandidatePeerForm, actual_form: CandidatePeerForm }`, `AggregatedCandidateCountExceedsMaximum { actual_count: usize, max_count: usize }`, and `AggregatedCandidateFormMismatch { expected_form: CandidatePeerForm, actual_form: CandidatePeerForm }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every limit, expectation, declaration, and stage-plan struct (`DiscoveryPerSourceCandidateLimitConstructorParams`, `NonZeroU8PerSourceCandidateLimitParams`, `DiscoveryPerSourceCandidateLimit`, `DiscoveryAggregatedCandidateLimitConstructorParams`, `PerSourceAggregatedCandidateLimitParams`, `NonZeroU8AggregatedCandidateLimitParams`, `DiscoveryAggregatedCandidateLimit`, `SeederMapInnerChainReadExpectationConstructorParams`, `SeederMapInnerChainReadExpectationSpecParams`, `SeederMapInnerChainReadExpectation`, `ComputeMemberOutputFormParams`, `DiscoveryDeclarationConstructorParams`, `DiscoveryDeclarationSpecParams`, `DiscoveryDeclaration`, `DiscoveryStagePlanParamsConstructorParams`, `DiscoveryStagePlanSpecParams`, `SingleSourceDiscoveryStagePlanParams`, and `DiscoveryStagePlanParams`).
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every boundary query, invocation, member-batch, and candidate-set struct (`DiscoveryLocatorQueryConstructorParams`, `SingleDiscoveryLocatorQueryParams`, `DiscoveryLocatorQuery`, `DiscoveryInvocationPayload`, `DiscoveryMemberCandidateBatchConstructorParams`, `EmptyDiscoveryMemberCandidateBatchParams`, `SingleDiscoveryMemberCandidateBatchParams`, `DiscoveryMemberCandidateBatch`, `DiscoveryCandidatePeerSetConstructorParams`, `EmptyDiscoveryCandidatePeerSetParams`, and `DiscoveryCandidatePeerSet`).
//!   - Per-form multi-sample builders and deterministic seeded `proptest` strategies backed by persisted `FileFailurePersistence::SourceParallel("proptest-regressions")` conformance tests:
//!     - `build_discovery_locator_query_form_samples` and `arb_discovery_locator_query_for_form` across all `24` `DiscoveryLocatorQueryForm::ALL` variants (covering single-locator `MIN_DISCOVERY_LOCATORS_PER_QUERY` (`1`), multi-homed `MAX_DISCOVERY_LOCATORS_PER_QUERY` (`16`), and seeded interior locator counts over `build_swarm_locator_form_samples` and `arb_swarm_locator_product_for_form` from [`protocol_products::swarm_locators`]).
//!     - `build_discovery_member_candidate_batch_form_samples` and `arb_discovery_member_candidate_batch_for_form` across all `60` `DiscoveryMemberOutputForm::ALL` variants (covering empty `0`-candidate, single-candidate, `MAX_CANDIDATES_PER_SOURCE_LIMIT` (`256`), and seeded interior candidate counts over `build_candidate_peer_form_samples` and `arb_candidate_peer_product_for_form` from [`protocol_products::swarm_locators`]).
//!     - `build_discovery_candidate_peer_set_form_samples` and `arb_discovery_candidate_peer_set_for_form` across all `8` `DiscoveryCandidatePeerSetForm::ALL` variants (covering empty `0`-candidate / `0`-source, `MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES` contributing-source subsets, `MAX_AGGREGATED_CANDIDATE_PEERS` (`1_280`), and seeded interior endpoint-deduplicated candidate counts over [`protocol_products::swarm_locators`]).
//!
//! Branches (`name` on `DiscoveryDeclarationDomain`, `DiscoveryIdentifier`, `DiscoveryAdmittedPeerPolicy`, `DiscoveryInputSlot`, `DiscoveryOutputSlot`, `DiscoveryEffectPosture`, `DiscoveryCrashRepetition`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling (`"local"`, `"dht"`, `"pex"`, `"tracker"`, `"seeder_map"` on `DiscoveryIdentifier`, and the declared snake-case spellings on the domain, policy, slot, and posture enums).
//!   Dependency: none. Outcome: returns the variant's distinct canonical static `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on `DiscoveryDeclarationDomain`, `DiscoveryIdentifier`, `DiscoveryAdmittedPeerPolicy`, `DiscoveryInputSlot`, `DiscoveryOutputSlot`, `DiscoveryEffectPosture`, `DiscoveryCrashRepetition`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` equals the declared spelling of one variant in the target identifier's `ALL` slice. Decision: total spelling scan across `ALL` selects the unique variant whose `name()` matches `name`.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant in the target identifier's `ALL` slice. Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`. Outcome: returns `Err(DiscoveryDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` on `DiscoveryDeclarationDomain`, `DiscoveryIdentifier`, `DiscoveryAdmittedPeerPolicy`, `DiscoveryInputSlot`, `DiscoveryOutputSlot`, `DiscoveryEffectPosture`, `DiscoveryCrashRepetition`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`. Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code (`0_u8` reserved so zero-initialized buffers never alias a valid variant).
//!   Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of one variant in the target identifier's `ALL` slice. Decision: total wire-code scan across `ALL` selects the unique variant owning `wire_code`.
//!   Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: wire-code scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(DiscoveryDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`DiscoveryIdentifier::source_id`, `DiscoveryIdentifier::from_source_id`, `DiscoveryAdmittedPeerPolicy::to_candidate_peer_policy`):
//! - `BRANCH-DISCOVERY-SOURCE-ID-BIJECTION`: Condition: `DiscoveryIdentifier::source_id(self)` or `DiscoveryIdentifier::from_source_id(source_id)` converts between `DiscoveryIdentifier` and `DiscoverySourceId` from [`protocol_products::swarm_locators`]. Decision: exhaustive `match` maps `Local <-> DiscoverySourceId::Local`, `Dht <-> DiscoverySourceId::Dht`, `Pex <-> DiscoverySourceId::Pex`, `Tracker <-> DiscoverySourceId::Tracker`, and `SeederMap <-> DiscoverySourceId::SeederMap` with zero wildcard arm.
//!   Dependency: none. Outcome: returns the paired `DiscoverySourceId` or `DiscoveryIdentifier`.
//! - `BRANCH-ADMITTED-POLICY-PROJECTION`: Condition: `DiscoveryAdmittedPeerPolicy::to_candidate_peer_policy(self)` inspects `LocalNetwork` or `GlobalUnicast`. Decision: exhaustive `match` projects `LocalNetwork` onto `CandidatePeerPolicy::LocalNetworkAdmitted` and `GlobalUnicast` onto `CandidatePeerPolicy::GlobalUnicastAdmitted` from [`protocol_products::swarm_locators`].
//!   Dependency: none. Outcome: returns the corresponding admitted `CandidatePeerPolicy` (never `CandidatePeerPolicy::ObservedUnfiltered`).
//!
//! Branches (`DeploymentScopedLocatorForm` and `DiscoveryLocatorQueryForm` conversions, narrowing, and projections):
//! - `BRANCH-DEPLOYMENT-SCOPED-LOCATOR-FORM-BIJECTION-AND-NARROWING`: Condition: any of the `16` closed `DeploymentScopedLocatorForm::ALL` variants is widened via `to_swarm_locator_form(self)` or `to_discovery_query_form(self)`, or any of the `24` `SwarmLocatorForm::ALL` variants is narrowed via `DeploymentScopedLocatorForm::narrow_swarm_locator_form(form)`. Decision: exhaustive `match` maps `DeploymentCiphertext` and `DeploymentSidecar` onto their deployment-scoped `SwarmLocatorForm` and `DiscoveryLocatorQueryForm` counterparts with zero `RootOnly` output, and `narrow_swarm_locator_form` partitions `SwarmLocatorForm` via one exhaustive consuming `match` into `SwarmLocatorFormNarrowing::RootOnly(form)` for the `8` root-only variants and `SwarmLocatorFormNarrowing::DeploymentScoped(narrowed)` for the `16` deployment-scoped variants without re-checking fields.
//!   Dependency: none. Outcome: returns the paired `SwarmLocatorForm`, `DiscoveryLocatorQueryForm`, or `SwarmLocatorFormNarrowing`.
//! - `BRANCH-QUERY-FORM-SWARM-BIJECTION`: Condition: `DiscoveryLocatorQueryForm::from_swarm_locator_form(locator_form)` or `DiscoveryLocatorQueryForm::swarm_locator_form(self)` converts across the `24` closed variants. Decision: exhaustive `match` maps `RootOnly` variants onto `BitTorrentV1RootOnly` / `MerkleStreamRootOnly`, `DeploymentCiphertext` variants (binding `DeploymentIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`]) onto `BitTorrentV1DeploymentCiphertext` / `MerkleStreamDeploymentCiphertext`, and `DeploymentSidecar` variants (binding `DeploymentIdFormDescriptor::CanonicalBytes64` and `ParameterSetDigestFormDescriptor::CanonicalBytes64`) onto `BitTorrentV1DeploymentSidecar` / `MerkleStreamDeploymentSidecar`.
//!   Dependency: none. Outcome: returns the bijectively paired `DiscoveryLocatorQueryForm` or `SwarmLocatorForm`.
//! - `BRANCH-QUERY-FORM-ROOT-ONLY-PROJECTIONS`: Condition: `self` is `DiscoveryLocatorQueryForm::RootOnly { locator_kind, scheme_id, codec_kind }`. Decision: projects `scope` to `SwarmLocatorScope::RootOnly`, `is_deployment_scoped` to `false`, `deployment_id_form` to `None`, `parameter_set_digest_form` to `None`, and `(locator_kind, scheme_id, codec_kind)` to their closed fields.
//!   Dependency: none. Outcome: returns `(SwarmLocatorScope::RootOnly, false, None, None)` and the variant's `(locator_kind, scheme_id, codec_kind)`.
//! - `BRANCH-QUERY-FORM-DEPLOYMENT-SCOPED-PROJECTIONS`: Condition: `self` is `DeploymentCiphertext` or `DeploymentSidecar`. Decision: projects `scope` to `SwarmLocatorScope::DeploymentCiphertext` or `SwarmLocatorScope::DeploymentSidecar`, `is_deployment_scoped` to `true`, `deployment_id_form` to `Some(deployment_id_form)`, and `parameter_set_digest_form` to `None` on `DeploymentCiphertext` or `Some(parameter_set_digest_form)` on `DeploymentSidecar`.
//!   Dependency: none. Outcome: returns the deployment-scoped `SwarmLocatorScope`, `true`, and declared identity form descriptor options.
//!
//! Branches (`DiscoveryMemberOutputForm` and `DiscoveryCandidatePeerSetForm` constructors and projections):
//! - `BRANCH-MEMBER-OUTPUT-FORM-INHERITANCE-AND-PROJECTIONS`: Condition: `DiscoveryMemberOutputForm::from_member_policy(source, policy, scheme_id, codec_kind)` constructs a member output descriptor or an existing `DiscoveryMemberOutputForm` is queried for `source`, `source_id`, `policy`, `scheme_id`, `codec_kind`, `inherited_scheme_slot`, or `candidate_peer_form`. Decision: exhaustive `match` maps `CandidatePeerPolicy` (`ObservedUnfiltered`, `LocalNetworkAdmitted`, `GlobalUnicastAdmitted`) onto the matching `DiscoveryMemberOutputForm` variant, records `DiscoveryInputSlot::LocatorQuery` as `inherited_scheme_slot`, projects `source_id` via `DiscoveryIdentifier::source_id`, and projects `candidate_peer_form` onto `CandidatePeerForm` from [`protocol_products::swarm_locators`].
//!   Dependency: `DiscoveryIdentifier::source_id`. Outcome: returns the exact `DiscoveryMemberOutputForm` or projected `DiscoveryIdentifier`, `DiscoverySourceId`, `CandidatePeerPolicy`, `CommitmentSchemeId`, `SwarmCodecKind`, `DiscoveryInputSlot::LocatorQuery`, or `CandidatePeerForm`.
//! - `BRANCH-CANDIDATE-SET-FORM-INHERITANCE-AND-PROJECTIONS`: Condition: `DiscoveryCandidatePeerSetForm::from_admitted_policy` or `DiscoveryCandidatePeerSetForm::from_stage_and_query` constructs an aggregated stage output descriptor or an existing `DiscoveryCandidatePeerSetForm` is queried for `admitted_policy`, `policy`, `scheme_id`, `codec_kind`, `inherited_scheme_slot`, or `candidate_peer_form`. Decision: inherits `scheme_id` (`CommitmentSchemeId` from [`protocol_products::merkle_commitment`]) from `query_form.scheme_id()` on `DiscoveryInputSlot::LocatorQuery`, maps `DiscoveryAdmittedPeerPolicy` (`LocalNetwork`, `GlobalUnicast`) onto `CandidatePeerForm::LocalNetworkAdmitted` or `CandidatePeerForm::GlobalUnicastAdmitted`, and refuses `ObservedUnfiltered` by type construction.
//!   Dependency: `DiscoveryLocatorQueryForm::scheme_id`, `DiscoveryAdmittedPeerPolicy::to_candidate_peer_policy`. Outcome: returns the exact `DiscoveryCandidatePeerSetForm` or projected `DiscoveryAdmittedPeerPolicy`, `CandidatePeerPolicy`, `CommitmentSchemeId`, `SwarmCodecKind`, `DiscoveryInputSlot::LocatorQuery`, or `CandidatePeerForm`.
//!
//! Branches (`DiscoveryPerSourceCandidateLimit` and `DiscoveryAggregatedCandidateLimit` constructors and projections):
//! - `BRANCH-CANDIDATE-LIMIT-TRY-NEW-OUT-OF-BOUNDS`: Condition: `DiscoveryPerSourceCandidateLimit::try_new(params)` receives `params.limit == 0` or `params.limit > MAX_CANDIDATES_PER_SOURCE_LIMIT` (`256`), or `DiscoveryAggregatedCandidateLimit::try_new(params)` receives `params.limit == 0` or `params.limit > MAX_AGGREGATED_CANDIDATE_PEERS` (`1_280`). Decision: boundary range guard rejects out-of-bounds candidate ceilings fail-closed.
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds { actual_limit: params.limit, min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT, max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT })` or `Err(DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds { actual_limit: params.limit, min_limit: 1, max_limit: MAX_AGGREGATED_CANDIDATE_PEERS })`.
//! - `BRANCH-CANDIDATE-LIMIT-VALID-AND-INFALLIBLE`: Condition: `DiscoveryPerSourceCandidateLimit::try_new` receives `params.limit` in `1..=256`, `DiscoveryAggregatedCandidateLimit::try_new` receives `params.limit` in `1..=1_280`, or `MIN`, `MAX`, `DiscoveryPerSourceCandidateLimit::from_non_zero_u8(NonZeroU8PerSourceCandidateLimitParams)`, `DiscoveryAggregatedCandidateLimit::from_per_source_limit(PerSourceAggregatedCandidateLimitParams)`, or `DiscoveryAggregatedCandidateLimit::from_non_zero_u8(NonZeroU8AggregatedCandidateLimitParams)` constructs a limit and queries `get(self)`. Decision: `try_new` admits in-bounds `usize` values into private fields, while `MIN`/`MAX` and the `const fn` infallible constructors widen `NonZeroU8` (`1..=255`) or `DiscoveryPerSourceCandidateLimit` (`1..=256`) with zero runtime checks.
//!   Dependency: `NonZeroU8::get`, `DiscoveryPerSourceCandidateLimit::get`. Outcome: `try_new` returns `Ok(limit)` and `MIN`, `MAX`, and infallible constructors return `Self` whose `get()` equals the exact bounded `usize`.
//!
//! Branches (`SeederMapInnerChainReadExpectation::try_new` and `SeederMapInnerChainReadExpectation::from_spec`):
//! - `BRANCH-SEEDER-MAP-CHAIN-READ-EMPTY-LOCATORS`: Condition: `params.expected_chain_locator_forms.is_empty()`. Decision: rejects empty (`EmptyExpectedChainLocatorForms`) expected `Deployment.locators` `BTreeSet<SwarmLocatorForm>` ahead of element validation.
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::EmptyExpectedChainLocatorForms)`.
//! - `BRANCH-SEEDER-MAP-CHAIN-READ-ROOT-ONLY-LOCATOR`: Condition: `params.expected_chain_locator_forms` is non-empty and contains any form whose `scope()` is `SwarmLocatorScope::RootOnly`. Decision: refuses `RootOnly` forms (`RootOnlyLocatorInChainDeploymentExpectation`) in ascending `BTreeSet` iteration order because authenticated `Hash-Card` `Deployment.locators` records (`BS20@v2`) bind to a `DeploymentId`.
//!   Dependency: `SwarmLocatorForm::scope` from [`protocol_products::swarm_locators`]. Outcome: returns `Err(DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation { offending_form })`.
//! - `BRANCH-SEEDER-MAP-CHAIN-READ-INVALID-ENDPOINT-KINDS`: Condition: `params.expected_chain_locator_forms` validates, and `params.supported_endpoint_kinds` is empty or omits `CandidatePeerEndpointKind::OverlayRelay`. Decision: refuses empty endpoint-kind `BTreeSet`s (`EmptySupportedEndpointKinds`) and `seeder_map` expectations omitting `OverlayRelay` (`MissingOverlayRelaySupportOnSeederMap`, required for `BS16@v2` off-chain `64`-byte `EndpointId` Layer-2 seeder resolution with zero Layer-1 `ip:port` literals `BX09` or static seeder snapshots `BX12`).
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::EmptySupportedEndpointKinds)` or `Err(DiscoveryDeclarationError::MissingOverlayRelaySupportOnSeederMap)`.
//! - `BRANCH-SEEDER-MAP-CHAIN-READ-VALID`: Condition: `params.expected_chain_locator_forms` is non-empty and strictly deployment-scoped, and `params.supported_endpoint_kinds` is non-empty and contains `CandidatePeerEndpointKind::OverlayRelay`. Decision: admits `deployment_id_form`, `minimum_settlement_tier`, `expected_chain_locator_forms`, and `supported_endpoint_kinds` into private fields.
//!   Dependency: `SwarmLocatorForm::scope`. Outcome: returns `Ok(SeederMapInnerChainReadExpectation)`.
//! - `BRANCH-SEEDER-MAP-CHAIN-READ-FROM-SPEC`: Condition: `SeederMapInnerChainReadExpectation::from_spec(params: SeederMapInnerChainReadExpectationSpecParams)` constructs an expectation from typed `DeploymentScopedLocatorForm` and `CandidatePeerEndpointKind` inputs. Decision: maps `params.primary_chain_locator_form` and `params.additional_chain_locator_forms` via `DeploymentScopedLocatorForm::to_swarm_locator_form` into a non-empty deployment-scoped `BTreeSet<SwarmLocatorForm>` (`1..=16`) and seeds `supported_endpoint_kinds` with `CandidatePeerEndpointKind::OverlayRelay` plus `params.additional_endpoint_kinds` (`1..=3`) with zero runtime validation.
//!   Dependency: `DeploymentScopedLocatorForm::to_swarm_locator_form`. Outcome: returns `SeederMapInnerChainReadExpectation` holding the deployment-scoped locator forms and `OverlayRelay`-inclusive endpoint kinds.
//!
//! Branches (`DiscoveryDeclaration::try_new`, `DiscoveryDeclaration::from_spec`, `DiscoveryDeclaration::accepts_query_form`, `DiscoveryDeclaration::supports_output_codec`, `DiscoveryDeclaration::compute_member_output_form`):
//! - `BRANCH-DECLARATION-EMPTY-ACCEPTED-QUERY-FORMS`: Condition: `params.accepted_query_forms.is_empty()`. Decision: rejects empty (`EmptyAcceptedQueryForms`) `BTreeSet<DiscoveryLocatorQueryForm>` input-slot form sets.
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::EmptyAcceptedQueryForms)`.
//! - `BRANCH-DECLARATION-INVALID-OUTPUT-CODECS-OR-LIMIT`: Condition: `params.accepted_query_forms` is non-empty, and `params.supported_output_codecs` is empty or `params.max_candidates_per_query` lies outside `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT`. Decision: refuses empty (`EmptySupportedOutputCodecs`) codec `BTreeSet`s and out-of-bounds per-query candidate ceilings (`CandidateLimitOutOfBounds`).
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::EmptySupportedOutputCodecs)` or `Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds { actual_limit: params.max_candidates_per_query, min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT, max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT })`.
//! - `BRANCH-DECLARATION-INNER-SERVICE-OR-FAILURE-POSTURE-MISMATCH`: Condition: query forms, codecs, and candidate ceiling validate, and either `params.identifier != DiscoveryIdentifier::SeederMap` with `SeederMapChainLocators(_)`, `params.identifier == DiscoveryIdentifier::SeederMap` with `DiscoveryInnerServiceExpectation::None`, or `!params.can_raise_post_admission_failure`. Decision: enforces that only `SeederMap` declares inner `Deployment.locators` expectations (`UnexpectedInnerServiceOnNonSeederMap`), that `SeederMap` always declares its `BS16@v2`/`BS20@v2` inner expectation (`MissingSeederMapInnerChainExpectation`), and that every process-boundary discovery adapter declares post-admission failure capability (`PostAdmissionFailureFlagDisabled`).
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::UnexpectedInnerServiceOnNonSeederMap { member: params.identifier })`, `Err(DiscoveryDeclarationError::MissingSeederMapInnerChainExpectation)`, or `Err(DiscoveryDeclarationError::PostAdmissionFailureFlagDisabled { member: params.identifier })`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID`: Condition: `params` satisfies all accepted-form, output-codec, candidate-bound, inner-expectation, and post-admission failure invariants. Decision: stores the validated static member declaration fields privately.
//!   Dependency: none. Outcome: returns `Ok(DiscoveryDeclaration)`.
//! - `BRANCH-DECLARATION-FROM-SPEC`: Condition: `DiscoveryDeclaration::from_spec(params: DiscoveryDeclarationSpecParams)` constructs a member declaration from `DiscoveryDeclaredMember`, primary-plus-additional query forms and output codecs, and `DiscoveryPerSourceCandidateLimit`. Decision: exhaustive `match` on `params.member` pairs `Local`/`Dht`/`Pex`/`Tracker` with `DiscoveryInnerServiceExpectation::None` and `SeederMap(expectation)` with `DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation)`, builds non-empty `accepted_query_forms` (`1..=24`) and `supported_output_codecs` (`1..=2`), reads `params.max_candidates_per_query.get()`, and sets `can_raise_post_admission_failure: true` with zero runtime check.
//!   Dependency: `DiscoveryPerSourceCandidateLimit::get`. Outcome: returns `DiscoveryDeclaration` satisfying every member, slot, codec, bound, and failure-posture invariant by construction.
//! - `BRANCH-DECLARATION-COMPUTE-MEMBER-OUTPUT-UNSUPPORTED`: Condition: `!self.accepts_query_form(params.query_form)` or `!self.supports_output_codec(params.output_codec_kind)`. Decision: membership check against `self.accepted_query_forms` or `self.supported_output_codecs` rejects the unaccepted query form or output codec.
//!   Dependency: `DiscoveryDeclaration::accepts_query_form`, `DiscoveryDeclaration::supports_output_codec`. Outcome: returns `None`.
//! - `BRANCH-DECLARATION-COMPUTE-MEMBER-OUTPUT-ACCEPTED`: Condition: `self.accepts_query_form(params.query_form)` and `self.supports_output_codec(params.output_codec_kind)`. Decision: computes `DiscoveryMemberOutputForm` bound to `self.identifier`, `self.emission_policy`, `params.query_form.scheme_id()` inherited from `DiscoveryInputSlot::LocatorQuery`, and `params.output_codec_kind`.
//!   Dependency: `DiscoveryDeclaration::accepts_query_form`, `DiscoveryDeclaration::supports_output_codec`, `DiscoveryLocatorQueryForm::scheme_id`, `DiscoveryMemberOutputForm::from_member_policy`. Outcome: returns `Some(DiscoveryMemberOutputForm)`.
//!
//! Branches (`DiscoveryStagePlanParams::try_new`, `DiscoveryStagePlanParams::from_spec`, `DiscoveryStagePlanParams::from_single_source_of_plan`, `DiscoveryStagePlanParams::includes_source`, `DiscoveryStagePlanParams::compute_stage_output_form`):
//! - `BRANCH-STAGE-PLAN-EMPTY-CONFIGURED-SOURCES`: Condition: `params.configured_sources.is_empty()`. Decision: rejects empty (`EmptyConfiguredSources`) `BTreeSet<DiscoveryIdentifier>` non-authoritative discovery source sets (`SW-02@v2`).
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::EmptyConfiguredSources)`.
//! - `BRANCH-STAGE-PLAN-CANDIDATE-LIMITS-OUT-OF-BOUNDS`: Condition: `params.configured_sources` validates, and `params.max_candidates_per_source` lies outside `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT` or `params.max_aggregated_candidates` lies outside `1..=MAX_AGGREGATED_CANDIDATE_PEERS`. Decision: rejects out-of-bounds per-source (`CandidateLimitOutOfBounds`) or aggregated (`AggregatedCandidateLimitOutOfBounds`) candidate ceilings.
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds { actual_limit: params.max_candidates_per_source, min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT, max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT })` or `Err(DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds { actual_limit: params.max_aggregated_candidates, min_limit: 1, max_limit: MAX_AGGREGATED_CANDIDATE_PEERS })`.
//! - `BRANCH-STAGE-PLAN-VALID-AND-OUTPUT-FORM`: Condition: `params.configured_sources`, `params.max_candidates_per_source`, and `params.max_aggregated_candidates` satisfy all bounds. Decision: constructs `DiscoveryStagePlanParams` with private fields; `includes_source` checks membership in `self.configured_sources`, and `compute_stage_output_form(query_form)` delegates to `DiscoveryCandidatePeerSetForm::from_stage_and_query(self.admitted_peer_policy, query_form, self.output_codec_kind)`.
//!   Dependency: `DiscoveryCandidatePeerSetForm::from_stage_and_query`. Outcome: `try_new` returns `Ok(DiscoveryStagePlanParams)`, `includes_source` returns `bool`, and `compute_stage_output_form` returns `DiscoveryCandidatePeerSetForm`.
//! - `BRANCH-STAGE-PLAN-FROM-SPEC-AND-SINGLE-SOURCE`: Condition: `DiscoveryStagePlanParams::from_spec(params: DiscoveryStagePlanSpecParams)` constructs a stage plan from primary-plus-additional `DiscoveryIdentifier`s and typed candidate limits, or `DiscoveryStagePlanParams::from_single_source_of_plan(params: SingleSourceDiscoveryStagePlanParams)` narrows `params.base_plan` to `{params.selected_source}`. Decision: `from_spec` builds non-empty `configured_sources` (`1..=5`) and reads `params.max_candidates_per_source.get()` and `params.max_aggregated_candidates.get()`; `from_single_source_of_plan` replaces `configured_sources` with `BTreeSet::from([params.selected_source])` while preserving `params.base_plan`'s validated policy, output codec, candidate ceilings, and `minimum_seeder_map_settlement_tier` with zero runtime check.
//!   Dependency: `DiscoveryPerSourceCandidateLimit::get`, `DiscoveryAggregatedCandidateLimit::get`. Outcome: returns `DiscoveryStagePlanParams` with non-empty `configured_sources` and in-bounds candidate ceilings.
//!
//! Branches (`DiscoveryLocatorQuery`, `DiscoveryMemberCandidateBatch`, and `DiscoveryCandidatePeerSet` constructors):
//! - `BRANCH-LOCATOR-QUERY-COUNT-OUT-OF-BOUNDS`: Condition: `params.locators.is_empty()` or `params.locators.len() > MAX_DISCOVERY_LOCATORS_PER_QUERY`. Decision: rejects empty (`EmptyQueryLocators`) or over-ceiling (`TooManyQueryLocators`) locator lists.
//!   Dependency: none. Outcome: returns `Err(DiscoveryDeclarationError::EmptyQueryLocators)` or `Err(DiscoveryDeclarationError::TooManyQueryLocators { actual_count: params.locators.len(), max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY })`.
//! - `BRANCH-LOCATOR-QUERY-FORM-OR-MULTI-HOMED-MISMATCH`: Condition: `params.locators.len()` lies in `MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY`, and either `params.locators[0].form() != params.query_form.swarm_locator_form()` or an additional multi-homed `SwarmLocatorProduct` differs from `params.query_form.scope()` or `params.query_form.scheme_id()`. Decision: rejects primary locator form mismatch (`PrimaryQueryLocatorFormMismatch`) or cross-locator scope/scheme disagreement (`SecondaryQueryLocatorScopeOrSchemeMismatch`).
//!   Dependency: `SwarmLocatorProduct::form`, `SwarmLocatorForm::scope`, `SwarmLocatorForm::scheme_id` from [`protocol_products::swarm_locators`], `DiscoveryLocatorQueryForm::swarm_locator_form`. Outcome: returns `Err(DiscoveryDeclarationError::PrimaryQueryLocatorFormMismatch { expected_form, actual_form })` or `Err(DiscoveryDeclarationError::SecondaryQueryLocatorScopeOrSchemeMismatch { expected_scope, expected_scheme_id, actual_form })`.
//! - `BRANCH-LOCATOR-QUERY-VALID`: Condition: `params.locators.len()` lies in `MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY`, `params.locators[0].form() == params.query_form.swarm_locator_form()`, and every additional locator shares `params.query_form.scope()` and `params.query_form.scheme_id()`. Decision: admits the validated multi-homed locator query into private fields.
//!   Dependency: `SwarmLocatorProduct::form`, `SwarmLocatorForm::scope`, `SwarmLocatorForm::scheme_id`, `DiscoveryLocatorQueryForm::swarm_locator_form`. Outcome: returns `Ok(DiscoveryLocatorQuery)`.
//! - `BRANCH-MEMBER-BATCH-INVALID`: Condition: `params.candidates.len() > MAX_CANDIDATES_PER_SOURCE_LIMIT` or any `candidate` in `params.candidates` has `candidate.form() != params.output_form.candidate_peer_form()`. Decision: refuses oversized per-source batches (`MemberBatchExceedsSourceLimit`) and mismatched candidate product descriptors (`MemberCandidateFormMismatch`).
//!   Dependency: `CandidatePeerProduct::form` from [`protocol_products::swarm_locators`], `DiscoveryMemberOutputForm::candidate_peer_form`. Outcome: returns `Err(DiscoveryDeclarationError::MemberBatchExceedsSourceLimit { actual_count: params.candidates.len(), max_count: MAX_CANDIDATES_PER_SOURCE_LIMIT })` or `Err(DiscoveryDeclarationError::MemberCandidateFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-MEMBER-BATCH-VALID`: Condition: `params.candidates.len() <= MAX_CANDIDATES_PER_SOURCE_LIMIT` and every `candidate.form() == params.output_form.candidate_peer_form()`. Decision: constructs `DiscoveryMemberCandidateBatch` (`source()` projecting `self.output_form.source()`).
//!   Dependency: `CandidatePeerProduct::form`, `DiscoveryMemberOutputForm::candidate_peer_form`, `DiscoveryMemberOutputForm::source`. Outcome: returns `Ok(DiscoveryMemberCandidateBatch)`.
//! - `BRANCH-CANDIDATE-PEER-SET-INVALID`: Condition: `params.candidates.len() > MAX_AGGREGATED_CANDIDATE_PEERS` or any `candidate` in `params.candidates` has `candidate.form() != params.output_form.candidate_peer_form()`. Decision: refuses over-ceiling candidate sets (`AggregatedCandidateCountExceedsMaximum`) and candidate descriptors not matching the stage's admitted `DiscoveryCandidatePeerSetForm` (`AggregatedCandidateFormMismatch`); `contributing_sources: BTreeSet<DiscoveryIdentifier>` makes duplicate and over-`5` source entries unrepresentable by type.
//!   Dependency: `CandidatePeerProduct::form` from [`protocol_products::swarm_locators`], `DiscoveryCandidatePeerSetForm::candidate_peer_form`. Outcome: returns `Err(DiscoveryDeclarationError::AggregatedCandidateCountExceedsMaximum { actual_count, max_count: MAX_AGGREGATED_CANDIDATE_PEERS })` or `Err(DiscoveryDeclarationError::AggregatedCandidateFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-CANDIDATE-PEER-SET-VALID`: Condition: `params.candidates` has length within `0..=MAX_AGGREGATED_CANDIDATE_PEERS` with every `candidate.form() == params.output_form.candidate_peer_form()`. Decision: constructs the validated `DiscoveryCandidatePeerSet`.
//!   Dependency: `CandidatePeerProduct::form`, `DiscoveryCandidatePeerSetForm::candidate_peer_form`. Outcome: returns `Ok(DiscoveryCandidatePeerSet)`.
//! - `BRANCH-BOUNDARY-VALUES-INFALLIBLE-CONSTRUCTORS`: Condition: `DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams { locator })`, `DiscoveryMemberCandidateBatch::empty(EmptyDiscoveryMemberCandidateBatchParams { output_form })`, `DiscoveryMemberCandidateBatch::from_single_candidate(SingleDiscoveryMemberCandidateBatchParams { source, candidate })`, or `DiscoveryCandidatePeerSet::empty(EmptyDiscoveryCandidatePeerSetParams { output_form })` constructs a boundary value from validated inputs.
//!   Decision: `from_single_locator` derives `query_form` via `DiscoveryLocatorQueryForm::from_swarm_locator_form(locator.form())` over `vec![locator]`; `DiscoveryMemberCandidateBatch::empty` pairs `output_form` with `Vec::new()`; `from_single_candidate` derives `output_form` via `DiscoveryMemberOutputForm::from_member_policy(source, candidate.form().policy(), candidate.form().scheme_id(), candidate.form().codec_kind())` over `vec![candidate]`; and `DiscoveryCandidatePeerSet::empty` pairs `output_form` with empty `BTreeSet::new()` and `Vec::new()`, all with zero runtime check.
//!   Dependency: `SwarmLocatorProduct::form`, `CandidatePeerProduct::form`, `CandidatePeerForm::policy`, `CandidatePeerForm::scheme_id`, `CandidatePeerForm::codec_kind` from [`protocol_products::swarm_locators`], `DiscoveryLocatorQueryForm::from_swarm_locator_form`, `DiscoveryMemberOutputForm::from_member_policy`. Outcome: returns valid `DiscoveryLocatorQuery`, `DiscoveryMemberCandidateBatch`, or `DiscoveryCandidatePeerSet`.
//!
//! Branches (canonical closed-set ordering across `DiscoveryDeclarationDomain`, `DiscoveryIdentifier`, `DiscoveryAdmittedPeerPolicy`, `DiscoveryInputSlot`, `DiscoveryOutputSlot`, `DiscoveryEffectPosture`, `DiscoveryCrashRepetition`, `DeploymentScopedLocatorForm`, `SwarmLocatorFormNarrowing`, `DiscoveryLocatorQueryForm`, `DiscoveryMemberOutputForm`, `DiscoveryCandidatePeerSetForm`, `DiscoveryPerSourceCandidateLimit`, `DiscoveryAggregatedCandidateLimit`, and `DiscoveryDeclaredMember`):
//! - `BRANCH-CLOSED-SET-ORDER@v2`: Condition: closed-set members, parameterized sums, and bounded candidate-limit values in `declaration` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every unit and descriptor closed set strictly in ascending declaration and `wire_code` order matching its `ALL` slice, orders parameterized `SwarmLocatorFormNarrowing` and `DiscoveryDeclaredMember` values by variant then declared fields, and orders `DiscoveryPerSourceCandidateLimit` and `DiscoveryAggregatedCandidateLimit` strictly by bounded `usize` magnitude.
//!   Dependency: none. Outcome: every `ALL` slice is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and parameterized sums and bounded candidate limits order deterministically under `Ord`.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorScope,
};

mod boundary_values;
mod error;
mod forms;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod output_forms;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_boundary_values;
#[cfg(test)]
mod test_forms;
#[cfg(test)]
mod test_forms_and_declarations;

pub use self::interface::{
    ComputeMemberOutputFormParams, DiscoveryAdmittedPeerPolicy,
    DiscoveryAdmittedPeerPolicyAdmissionReturn, DiscoveryCandidatePeerSet,
    DiscoveryCandidatePeerSetConstructorParams, DiscoveryCandidatePeerSetForm,
    DiscoveryCandidatePeerSetTryNewReturn, DiscoveryCrashRepetition,
    DiscoveryCrashRepetitionAdmissionReturn, DiscoveryDeclaration,
    DiscoveryDeclarationConstructorParams, DiscoveryDeclarationDomain,
    DiscoveryDeclarationDomainAdmissionReturn, DiscoveryDeclarationError,
    DiscoveryDeclarationTryNewReturn, DiscoveryEffectPosture,
    DiscoveryEffectPostureAdmissionReturn, DiscoveryIdentifier, DiscoveryIdentifierAdmissionReturn,
    DiscoveryInnerServiceExpectation, DiscoveryInputSlot, DiscoveryInputSlotAdmissionReturn,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryTryNewReturn, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParams, DiscoveryMemberCandidateBatchTryNewReturn,
    DiscoveryMemberOutputForm, DiscoveryOutputSlot, DiscoveryOutputSlotAdmissionReturn,
    DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
    DiscoveryStagePlanParamsTryNewReturn, MAX_ACCEPTED_LOCATOR_FORMS_PER_MEMBER,
    MAX_AGGREGATED_CANDIDATE_PEERS, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MAX_CONFIGURED_DISCOVERY_SOURCES, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, MIN_CONFIGURED_DISCOVERY_SOURCES,
    MIN_DISCOVERY_LOCATORS_PER_QUERY, SeederMapInnerChainReadExpectation,
    SeederMapInnerChainReadExpectationConstructorParams,
    SeederMapInnerChainReadExpectationTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ComputeMemberOutputFormParamsOverrides, DiscoveryCandidatePeerSetConstructorParamsOverrides,
    DiscoveryCandidatePeerSetOverrides, DiscoveryDeclarationConstructorParamsOverrides,
    DiscoveryDeclarationOverrides, DiscoveryInvocationPayloadOverrides,
    DiscoveryLocatorQueryConstructorParamsOverrides, DiscoveryLocatorQueryOverrides,
    DiscoveryMemberCandidateBatchConstructorParamsOverrides,
    DiscoveryMemberCandidateBatchOverrides, DiscoveryStagePlanParamsConstructorParamsOverrides,
    DiscoveryStagePlanParamsOverrides,
    SeederMapInnerChainReadExpectationConstructorParamsOverrides,
    SeederMapInnerChainReadExpectationOverrides, build_compute_member_output_form_params,
    build_discovery_candidate_peer_set, build_discovery_candidate_peer_set_constructor_params,
    build_discovery_declaration, build_discovery_declaration_constructor_params,
    build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_locator_query_constructor_params, build_discovery_member_candidate_batch,
    build_discovery_member_candidate_batch_constructor_params, build_discovery_stage_plan_params,
    build_discovery_stage_plan_params_constructor_params,
    build_seeder_map_inner_chain_read_expectation,
    build_seeder_map_inner_chain_read_expectation_constructor_params,
};

impl SeederMapInnerChainReadExpectation {
    /// Validates and constructs a Layer-2 `seeder_map` (`BS16`, `BS20`) `Deployment.locators` inner read expectation.
    pub fn try_new(
        params: SeederMapInnerChainReadExpectationConstructorParams,
    ) -> SeederMapInnerChainReadExpectationTryNewReturn {
        if params.expected_chain_locator_forms.is_empty() {
            return Err(DiscoveryDeclarationError::EmptyExpectedChainLocatorForms);
        }
        for &form in &params.expected_chain_locator_forms {
            if form.scope() == SwarmLocatorScope::RootOnly {
                return Err(
                    DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
                        offending_form: form,
                    },
                );
            }
        }
        if params.supported_endpoint_kinds.is_empty() {
            return Err(DiscoveryDeclarationError::EmptySupportedEndpointKinds);
        }
        if !params
            .supported_endpoint_kinds
            .contains(&CandidatePeerEndpointKind::OverlayRelay)
        {
            return Err(DiscoveryDeclarationError::MissingOverlayRelaySupportOnSeederMap);
        }
        Ok(Self {
            deployment_id_form: params.deployment_id_form,
            minimum_settlement_tier: params.minimum_settlement_tier,
            expected_chain_locator_forms: params.expected_chain_locator_forms,
            supported_endpoint_kinds: params.supported_endpoint_kinds,
        })
    }

    /// Returns the expected [`DeploymentIdFormDescriptor`].
    #[must_use]
    pub const fn deployment_id_form(&self) -> DeploymentIdFormDescriptor {
        self.deployment_id_form
    }

    /// Returns the minimum required [`SettlementTierIdentifier`] for on-chain locator reads.
    #[must_use]
    pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        self.minimum_settlement_tier
    }

    /// Borrows the non-empty deployment-scoped [`SwarmLocatorForm`] set expected from `Deployment.locators`.
    #[must_use]
    pub const fn expected_chain_locator_forms(&self) -> &BTreeSet<SwarmLocatorForm> {
        &self.expected_chain_locator_forms
    }

    /// Borrows the non-empty [`CandidatePeerEndpointKind`] set supported by `seeder_map` (guaranteed to include `OverlayRelay`).
    #[must_use]
    pub const fn supported_endpoint_kinds(&self) -> &BTreeSet<CandidatePeerEndpointKind> {
        &self.supported_endpoint_kinds
    }
}

impl DiscoveryDeclaration {
    /// Validates and constructs a static `discovery-port` member declaration.
    pub fn try_new(
        params: DiscoveryDeclarationConstructorParams,
    ) -> DiscoveryDeclarationTryNewReturn {
        if params.accepted_query_forms.is_empty() {
            return Err(DiscoveryDeclarationError::EmptyAcceptedQueryForms);
        }
        if params.supported_output_codecs.is_empty() {
            return Err(DiscoveryDeclarationError::EmptySupportedOutputCodecs);
        }
        if params.max_candidates_per_query < MIN_CANDIDATES_PER_SOURCE_LIMIT
            || params.max_candidates_per_query > MAX_CANDIDATES_PER_SOURCE_LIMIT
        {
            return Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
                actual_limit: params.max_candidates_per_query,
                min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            });
        }
        match (params.identifier, &params.inner_service_expectation) {
            (
                DiscoveryIdentifier::Local
                | DiscoveryIdentifier::Dht
                | DiscoveryIdentifier::Pex
                | DiscoveryIdentifier::Tracker,
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(_),
            ) => {
                return Err(
                    DiscoveryDeclarationError::UnexpectedInnerServiceOnNonSeederMap {
                        member: params.identifier,
                    },
                );
            }
            (DiscoveryIdentifier::SeederMap, DiscoveryInnerServiceExpectation::None) => {
                return Err(DiscoveryDeclarationError::MissingSeederMapInnerChainExpectation);
            }
            (
                DiscoveryIdentifier::Local
                | DiscoveryIdentifier::Dht
                | DiscoveryIdentifier::Pex
                | DiscoveryIdentifier::Tracker,
                DiscoveryInnerServiceExpectation::None,
            )
            | (
                DiscoveryIdentifier::SeederMap,
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(_),
            ) => {}
        }
        if !params.can_raise_post_admission_failure {
            return Err(
                DiscoveryDeclarationError::PostAdmissionFailureFlagDisabled {
                    member: params.identifier,
                },
            );
        }
        Ok(Self {
            identifier: params.identifier,
            accepted_query_forms: params.accepted_query_forms,
            emission_policy: params.emission_policy,
            supported_output_codecs: params.supported_output_codecs,
            max_candidates_per_query: params.max_candidates_per_query,
            inner_service_expectation: params.inner_service_expectation,
            effect_posture: params.effect_posture,
            crash_repetition: params.crash_repetition,
            can_raise_post_admission_failure: params.can_raise_post_admission_failure,
        })
    }

    /// Returns this declaration's [`DiscoveryIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> DiscoveryIdentifier {
        self.identifier
    }

    /// Borrows the non-empty accepted [`DiscoveryLocatorQueryForm`] set.
    #[must_use]
    pub const fn accepted_query_forms(&self) -> &BTreeSet<DiscoveryLocatorQueryForm> {
        &self.accepted_query_forms
    }

    /// Returns this member's candidate emission [`CandidatePeerPolicy`].
    #[must_use]
    pub const fn emission_policy(&self) -> CandidatePeerPolicy {
        self.emission_policy
    }

    /// Borrows the non-empty supported output [`SwarmCodecKind`] set.
    #[must_use]
    pub const fn supported_output_codecs(&self) -> &BTreeSet<SwarmCodecKind> {
        &self.supported_output_codecs
    }

    /// Returns this member's per-query candidate ceiling (`1..=MAX_CANDIDATES_PER_SOURCE_LIMIT`).
    #[must_use]
    pub const fn max_candidates_per_query(&self) -> usize {
        self.max_candidates_per_query
    }

    /// Borrows this member's [`DiscoveryInnerServiceExpectation`].
    #[must_use]
    pub const fn inner_service_expectation(&self) -> &DiscoveryInnerServiceExpectation {
        &self.inner_service_expectation
    }

    /// Returns this member's [`DiscoveryEffectPosture`].
    #[must_use]
    pub const fn effect_posture(&self) -> DiscoveryEffectPosture {
        self.effect_posture
    }

    /// Returns this member's [`DiscoveryCrashRepetition`] posture.
    #[must_use]
    pub const fn crash_repetition(&self) -> DiscoveryCrashRepetition {
        self.crash_repetition
    }

    /// Returns `true` when this member can raise post-admission value refusals or pre-effect failures.
    #[must_use]
    pub const fn can_raise_post_admission_failure(&self) -> bool {
        self.can_raise_post_admission_failure
    }

    /// Returns `true` when `query_form` belongs to `self.accepted_query_forms`.
    #[must_use]
    pub fn accepts_query_form(&self, query_form: DiscoveryLocatorQueryForm) -> bool {
        self.accepted_query_forms.contains(&query_form)
    }

    /// Returns `true` when `codec_kind` belongs to `self.supported_output_codecs`.
    #[must_use]
    pub fn supports_output_codec(&self, codec_kind: SwarmCodecKind) -> bool {
        self.supported_output_codecs.contains(&codec_kind)
    }

    /// Computes [`DiscoveryMemberOutputForm`] inheriting `query_form.scheme_id()` when `query_form` and `output_codec_kind` are accepted.
    #[must_use]
    pub fn compute_member_output_form(
        &self,
        params: ComputeMemberOutputFormParams,
    ) -> Option<DiscoveryMemberOutputForm> {
        if !self.accepts_query_form(params.query_form)
            || !self.supports_output_codec(params.output_codec_kind)
        {
            return None;
        }
        Some(DiscoveryMemberOutputForm::from_member_policy(
            self.identifier,
            self.emission_policy,
            params.query_form.scheme_id(),
            params.output_codec_kind,
        ))
    }
}

impl DiscoveryStagePlanParams {
    /// Validates and constructs stage plan parameters for non-authoritative multi-source peer discovery.
    pub fn try_new(
        params: DiscoveryStagePlanParamsConstructorParams,
    ) -> DiscoveryStagePlanParamsTryNewReturn {
        if params.configured_sources.is_empty() {
            return Err(DiscoveryDeclarationError::EmptyConfiguredSources);
        }
        if params.max_candidates_per_source < MIN_CANDIDATES_PER_SOURCE_LIMIT
            || params.max_candidates_per_source > MAX_CANDIDATES_PER_SOURCE_LIMIT
        {
            return Err(DiscoveryDeclarationError::CandidateLimitOutOfBounds {
                actual_limit: params.max_candidates_per_source,
                min_limit: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            });
        }
        if params.max_aggregated_candidates < 1
            || params.max_aggregated_candidates > MAX_AGGREGATED_CANDIDATE_PEERS
        {
            return Err(
                DiscoveryDeclarationError::AggregatedCandidateLimitOutOfBounds {
                    actual_limit: params.max_aggregated_candidates,
                    min_limit: 1,
                    max_limit: MAX_AGGREGATED_CANDIDATE_PEERS,
                },
            );
        }
        Ok(Self {
            configured_sources: params.configured_sources,
            admitted_peer_policy: params.admitted_peer_policy,
            output_codec_kind: params.output_codec_kind,
            max_candidates_per_source: params.max_candidates_per_source,
            max_aggregated_candidates: params.max_aggregated_candidates,
            minimum_seeder_map_settlement_tier: params.minimum_seeder_map_settlement_tier,
        })
    }

    /// Borrows the non-empty configured [`DiscoveryIdentifier`] set.
    #[must_use]
    pub const fn configured_sources(&self) -> &BTreeSet<DiscoveryIdentifier> {
        &self.configured_sources
    }

    /// Returns the stage-admitted [`DiscoveryAdmittedPeerPolicy`].
    #[must_use]
    pub const fn admitted_peer_policy(&self) -> DiscoveryAdmittedPeerPolicy {
        self.admitted_peer_policy
    }

    /// Returns the stage output [`SwarmCodecKind`].
    #[must_use]
    pub const fn output_codec_kind(&self) -> SwarmCodecKind {
        self.output_codec_kind
    }

    /// Returns the per-source candidate ceiling (`1..=MAX_CANDIDATES_PER_SOURCE_LIMIT`).
    #[must_use]
    pub const fn max_candidates_per_source(&self) -> usize {
        self.max_candidates_per_source
    }

    /// Returns the aggregated multi-source candidate ceiling (`1..=MAX_AGGREGATED_CANDIDATE_PEERS`).
    #[must_use]
    pub const fn max_aggregated_candidates(&self) -> usize {
        self.max_aggregated_candidates
    }

    /// Returns the minimum required [`SettlementTierIdentifier`] when `SeederMap` is configured.
    #[must_use]
    pub const fn minimum_seeder_map_settlement_tier(&self) -> SettlementTierIdentifier {
        self.minimum_seeder_map_settlement_tier
    }

    /// Returns `true` when `identifier` belongs to `self.configured_sources`.
    #[must_use]
    pub fn includes_source(&self, identifier: DiscoveryIdentifier) -> bool {
        self.configured_sources.contains(&identifier)
    }

    /// Computes [`DiscoveryCandidatePeerSetForm`] inheriting `query_form.scheme_id()` from [`DiscoveryInputSlot::LocatorQuery`].
    #[must_use]
    pub const fn compute_stage_output_form(
        &self,
        query_form: DiscoveryLocatorQueryForm,
    ) -> DiscoveryCandidatePeerSetForm {
        DiscoveryCandidatePeerSetForm::from_stage_and_query(
            self.admitted_peer_policy,
            query_form,
            self.output_codec_kind,
        )
    }
}
