//! Peer-discovery locator-query and candidate-peer form acceptance function for pre-run DAG fold admission and pre-decode adapter receipt checks over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This folder owns the single pure, deterministic family acceptance entrypoint `accept_discovery` for `discovery-port`, sitting directly above [`crate::declaration`] with zero process-boundary, concrete, adapter, or family-error dependencies.
//! Separating `DiscoveryCompositionRefusal` from runtime family errors keeps pre-run DAG fold composition refusals distinct from post-admission `ValueRefusal` and `PreEffectFailure` outcomes, while letting `aggregate`, `call`, `port_substitute`, and individual discovery adapters invoke the identical acceptance check on receipt before decoding any `SwarmLocatorProduct` or `CandidatePeerProduct` and map any receipt form mismatch into the family's `ReceiptFormRefusal`.
//! Supporting both `SingleMember` and `ConfiguredStage` declaration scopes in one acceptance contract lets an individual `IDiscoveryPort` adapter validate receipt forms using only its own `DiscoveryDeclaration` while letting `plan-orchestrator` fold admission, `aggregate`, and `call` prove compatibility across every member in `DiscoveryStagePlanParams::configured_sources` before any network, chain, or swarm side effect occurs.
//! Preserving member-level `CandidatePeerPolicy` (`ObservedUnfiltered`, `LocalNetworkAdmitted`, `GlobalUnicastAdmitted`) on each member's computed `DiscoveryMemberOutputForm` while projecting `DiscoveryAdmittedPeerPolicy` (`LocalNetwork` or `GlobalUnicast`) onto the stage's `DiscoveryCandidatePeerSetForm` allows untrusted DHT, PEX, and tracker wire batches to pass pre-decode receipt checks on their way to bogon filtering without ever admitting unfiltered endpoints as a stage output form.
//!
//! Requirements:
//! - `IC-05`
//! - `SW-02`
//! - `BS16`
//! - `BS20`
//!
//! Architectural surface and owned types:
//! - Primary acceptance signature and fieldless dependency slot:
//!   - `AcceptDiscoveryDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), a fieldless struct (`pub struct AcceptDiscoveryDeps;`) occupying the standalone `deps` slot with zero unused handles because acceptance is pure and deterministic over declarations, plan parameters, and closed form descriptors.
//!   - `AcceptDiscoveryReturn` (`Result<DiscoveryAcceptedForms, DiscoveryCompositionRefusal>`), returning the computed output-form record or typed composition refusal directly with zero per-function return wrapper.
//!   - `AcceptDiscoveryFn` (`fn(&AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload) -> AcceptDiscoveryReturn`) and `pub fn accept_discovery(deps: &AcceptDiscoveryDeps, params: AcceptDiscoveryParams, payload: AcceptDiscoveryPayload) -> AcceptDiscoveryReturn`.
//! - Declaration scope, pre-fold Layer-2 `seeder_map` (`BS16`, `BS20`) chain-service descriptor, and `AcceptDiscoveryParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `DiscoveryAcceptanceDeclarations` (closed two-variant scope enum omitting `Copy` only because `DiscoveryDeclaration` owns `BTreeSet` collections):
//!     - `SingleMember(DiscoveryDeclaration)` evaluates one member's `DiscoveryDeclaration` from [`crate::declaration`] against `DiscoveryStagePlanParams`, enabling an individual `IDiscoveryPort` adapter or `port_substitute` to run pre-decode receipt acceptance using its own declaration alone.
//!     - `ConfiguredStage(BTreeMap<DiscoveryIdentifier, DiscoveryDeclaration>)` evaluates the stage's complete member-declaration map in ascending `DiscoveryIdentifier` order, enforcing exact bijection with `stage_plan_params.configured_sources()` so pre-run DAG fold admission (`IC-05`), `aggregate`, and `call` refuse any missing, key-mismatched, unconfigured, or incompatible source prior to execution (`SW-02`).
//!   - `SeederMapChainServiceForms { pub deployment_id_form: DeploymentIdFormDescriptor, pub available_settlement_tiers: BTreeSet<SettlementTierIdentifier>, pub emitted_chain_locator_forms: BTreeSet<SwarmLocatorForm> }`:
//!     - Summarizes pre-fold service-read `Deployment.locators` forms from the selected chain service over [`protocol_products::deployment_identity`] and [`protocol_products::swarm_locators`] when an evaluated declaration carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)` (`BS16`, `BS20`), required as `Some(_)` in `DiscoveryAcceptanceMode::PreRunFold` and refused when supplied without an evaluated `SeederMapChainLocators(_)` declaration.
//!     - Validated inside `accept_discovery` to require non-empty `available_settlement_tiers` containing `stage_plan_params.minimum_seeder_map_settlement_tier()`, non-empty deployment-scoped `emitted_chain_locator_forms` (refusing `SwarmLocatorScope::RootOnly` because authenticated `Hash-Card` `Deployment.locators` records bind to a `DeploymentId` `BS20` with zero Layer-1 `ip:port` literals `BX09` or static seeder snapshots `BX12`), subset inclusion in `SeederMapInnerChainReadExpectation::expected_chain_locator_forms`, and at least one locator form matching the query's `(SwarmLocatorScope, CommitmentSchemeId)`.
//!   - `AcceptDiscoveryParams { pub declarations: DiscoveryAcceptanceDeclarations, pub stage_plan_params: DiscoveryStagePlanParams, pub seeder_map_chain_service: Option<SeederMapChainServiceForms> }`.
//! - Evaluation modes, pre-decode receipt descriptor records, and `AcceptDiscoveryPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `DiscoveryReceivedEnvelopeForms`:
//!     - `Fresh { declared_query_form: DiscoveryLocatorQueryForm, received_locator_forms: Vec<SwarmLocatorForm> }`, where `received_locator_forms` is an ordered sequence (`MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY`, `1..=16`) whose primary element `received_locator_forms[0]` equals `query_form.swarm_locator_form()` and whose secondary elements `received_locator_forms[1..]` follow multi-homed query priority order and may repeat across distinct URIs for the same swarm object while sharing `query_form.scope()` and `query_form.scheme_id()`.
//!     - `ResumeByKey`, representing a key-only resume envelope, always refused on `discovery-port` because `DiscoveryEffectPosture::ReadOnlyNonIrreversible` performs zero irreversible side effects and holds zero single-use inputs in durable store custody.
//!   - `DiscoveryQueryReceiptDescriptors { pub idempotency_scope: IdempotencyScopeKind, pub envelope_forms: DiscoveryReceivedEnvelopeForms }` over `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] (admitting `StageExecution` and `InnerFamilyCall` while refusing `SagaRun`, `SagaCompensation`, and `SagaFinalizer` prior to decoding).
//!   - `DiscoveryMemberBatchReceiptDescriptors { pub member: DiscoveryIdentifier, pub received_output_form: DiscoveryMemberOutputForm, pub received_candidate_forms: Vec<CandidatePeerForm> }`, carrying pre-decode descriptors of a returned `DiscoveryMemberCandidateBatch` where `received_candidate_forms` preserves adapter observation order (`0..=effective_member_candidate_limit`) and may repeat the expected `CandidatePeerForm` across distinct candidate peers prior to `CandidatePeerProduct::decode_receipt`.
//!   - `DiscoveryAcceptanceMode` (`PreRunFold`, `QueryReceipt(DiscoveryQueryReceiptDescriptors)`, `MemberBatchReceipt(DiscoveryMemberBatchReceiptDescriptors)`) and `AcceptDiscoveryPayload { pub query_form: DiscoveryLocatorQueryForm, pub mode: DiscoveryAcceptanceMode }`.
//! - Computed output-form record `DiscoveryAcceptedForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Input and inherited identity projections: `pub input_slot: DiscoveryInputSlot` (`DiscoveryInputSlot::LocatorQuery`), `pub admitted_query_form: DiscoveryLocatorQueryForm`, `pub inherited_scheme_id: CommitmentSchemeId` (`admitted_query_form.scheme_id()` from [`protocol_products::merkle_commitment`]), `pub deployment_id_form: Option<DeploymentIdFormDescriptor>`, and `pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>` (from [`protocol_products::deployment_identity`]).
//!   - Per-member and stage output descriptors and bounds: `pub member_output_forms: BTreeMap<DiscoveryIdentifier, DiscoveryMemberOutputForm>`, `pub effective_member_candidate_limits: BTreeMap<DiscoveryIdentifier, usize>` (computing `declaration.max_candidates_per_query().min(stage_plan_params.max_candidates_per_source())` per evaluated member so a wider stage per-source ceiling coexists with a narrower adapter ceiling without truncating wider siblings), `pub output_slot: DiscoveryOutputSlot` (`DiscoveryOutputSlot::CandidatePeerSet`), `pub stage_output_form: DiscoveryCandidatePeerSetForm` (structurally excluding `CandidatePeerPolicy::ObservedUnfiltered`), and `pub effective_aggregated_candidate_limit: usize` (`stage_plan_params.max_aggregated_candidates()`).
//! - Uniquely owned thread-safe refusal `DiscoveryCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secrets, returning `None` from `std::error::Error::source`):
//!   - Declaration-scope and chain-service structural refusals: `UnconfiguredMemberDeclaration { member: DiscoveryIdentifier }`, `DeclarationKeyIdentifierMismatch { map_key: DiscoveryIdentifier, declared_identifier: DiscoveryIdentifier }`, `MissingConfiguredMemberDeclaration { member: DiscoveryIdentifier }`, `UnexpectedSeederMapChainServiceWithoutSeederMapSource`, `MissingSeederMapChainServiceForms`, `EmptyChainServiceSettlementTiers`, `EmptyChainServiceLocatorForms`, and `RootOnlyLocatorInChainServiceForms { offending_form: SwarmLocatorForm }`.
//!   - Member slot, codec, and Layer-2 `seeder_map` (`BS16`, `BS20`) refusals: `UnacceptedLocatorQueryForm { member: DiscoveryIdentifier, slot: DiscoveryInputSlot, rejected_form: DiscoveryLocatorQueryForm }`, `UnsupportedMemberOutputCodec { member: DiscoveryIdentifier, slot: DiscoveryOutputSlot, requested_codec: SwarmCodecKind }`, `SeederMapRequiresDeploymentScopedQuery { query_form: DiscoveryLocatorQueryForm }`, `SeederMapSettlementTierBelowMemberMinimum { stage_minimum_tier: SettlementTierIdentifier, member_minimum_tier: SettlementTierIdentifier }`, `SeederMapExpectationIncompatibleWithQuery { query_form: DiscoveryLocatorQueryForm }`, `SeederMapSettlementTierUnsupportedByChainService { requested_tier: SettlementTierIdentifier }`, `SeederMapChainLocatorFormUnaccepted { offending_service_form: SwarmLocatorForm }`, and `SeederMapChainServiceLacksMatchingQueryLocatorForm { query_form: DiscoveryLocatorQueryForm }`.
//!   - Pre-decode query-receipt refusals: `InvalidReceiptIdempotencyScope { actual_scope: IdempotencyScopeKind }`, `UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture: DiscoveryEffectPosture }`, `ReceiptQueryFormMismatch { expected_query_form: DiscoveryLocatorQueryForm, received_query_form: DiscoveryLocatorQueryForm }`, `ReceiptLocatorCountOutOfBounds { actual_count: usize, min_count: usize, max_count: usize }`, `ReceiptPrimaryLocatorFormMismatch { expected_locator_form: SwarmLocatorForm, actual_locator_form: SwarmLocatorForm }`, and `ReceiptSecondaryLocatorScopeOrSchemeMismatch { expected_scope: SwarmLocatorScope, expected_scheme_id: CommitmentSchemeId, offending_locator_form: SwarmLocatorForm }`.
//!   - Pre-decode member-batch-receipt refusals: `UnexpectedBatchSourceMember { received_member: DiscoveryIdentifier }`, `MemberBatchOutputFormMismatch { member: DiscoveryIdentifier, expected_output_form: DiscoveryMemberOutputForm, received_output_form: DiscoveryMemberOutputForm }`, `MemberBatchExceedsEffectiveLimit { member: DiscoveryIdentifier, actual_count: usize, effective_limit: usize }`, and `MemberBatchCandidateFormMismatch { member: DiscoveryIdentifier, expected_candidate_form: CandidatePeerForm, offending_candidate_form: CandidatePeerForm }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (`AcceptDiscoveryDeps`, `SeederMapChainServiceForms`, `AcceptDiscoveryParams`, `DiscoveryQueryReceiptDescriptors`, `DiscoveryMemberBatchReceiptDescriptors`, `AcceptDiscoveryPayload`, and `DiscoveryAcceptedForms`).
//!
//! Branches (`accept_discovery`):
//! - `BRANCH-SINGLE-MEMBER-UNCONFIGURED`: Condition: `params.declarations` is `DiscoveryAcceptanceDeclarations::SingleMember(declaration)` and `!params.stage_plan_params.includes_source(declaration.identifier())`.
//!   Decision: membership check against `params.stage_plan_params.configured_sources()` refuses evaluating a member declaration absent from the stage plan's configured discovery sources.
//!   Dependency: `DiscoveryDeclaration::identifier` and `DiscoveryStagePlanParams::includes_source` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member: declaration.identifier() })`.
//! - `BRANCH-STAGE-DECLARATION-KEY-MISMATCH`: Condition: `params.declarations` is `DiscoveryAcceptanceDeclarations::ConfiguredStage(declarations)` and in ascending `BTreeMap` key order an entry `(map_key, declaration)` has `*map_key != declaration.identifier()`.
//!   Decision: key-to-declaration identity check fails closed on the lowest-ordered mismatched `BTreeMap` entry so a map slot never aliases another member's `DiscoveryIdentifier`.
//!   Dependency: `DiscoveryDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::DeclarationKeyIdentifierMismatch { map_key: *map_key, declared_identifier: declaration.identifier() })`.
//! - `BRANCH-STAGE-UNCONFIGURED-DECLARATION-ENTRY`: Condition: `params.declarations` is `DiscoveryAcceptanceDeclarations::ConfiguredStage(declarations)` with every `*map_key == declaration.identifier()`, and in ascending `BTreeMap` key order a `map_key` satisfies `!params.stage_plan_params.includes_source(*map_key)`.
//!   Decision: membership check rejects extraneous member declarations outside `params.stage_plan_params.configured_sources()`.
//!   Dependency: `DiscoveryStagePlanParams::includes_source` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member: *map_key })`.
//! - `BRANCH-STAGE-MISSING-CONFIGURED-DECLARATION`: Condition: `params.declarations` is `DiscoveryAcceptanceDeclarations::ConfiguredStage(declarations)` with every entry matching its key and belonging to `configured_sources`, and in ascending `BTreeSet` order over `params.stage_plan_params.configured_sources()` a configured `member` has no entry in `declarations`.
//!   Decision: completeness scan across `params.stage_plan_params.configured_sources()` fails closed on the lowest-ordered missing `DiscoveryIdentifier` so every configured source is proven compatible prior to activation.
//!   Dependency: `DiscoveryStagePlanParams::configured_sources` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration { member })`.
//! - `BRANCH-UNEXPECTED-SEEDER-MAP-CHAIN-SERVICE`: Condition: declaration-scope checks succeed, no evaluated `declaration` in `params.declarations` carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`, and `params.seeder_map_chain_service.is_some()`.
//!   Decision: rejects supplying `SeederMapChainServiceForms` when no evaluated declaration carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`, preventing unvalidated chain-service descriptors on non-`SeederMap` `SingleMember` or `ConfiguredStage` evaluations and keeping acceptance keyed on `DiscoveryInnerServiceExpectation` rather than member-name special cases.
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource)`.
//! - `BRANCH-SEEDER-MAP-MISSING-CHAIN-SERVICE-IN-FOLD`: Condition: declaration-scope checks succeed, an evaluated `declaration` in `params.declarations` carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`, `payload.mode` is `DiscoveryAcceptanceMode::PreRunFold`, and `params.seeder_map_chain_service.is_none()`.
//!   Decision: fails closed during pre-run DAG fold admission (`IC-05`) when `SeederMap`'s service-varying `Deployment.locators` expectation (`BS16`, `BS20`) has no pre-fold `SeederMapChainServiceForms` to verify against, while allowing `None` on runtime `QueryReceipt` and `MemberBatchReceipt` checks that carry no `chain-port` service declaration.
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms)`.
//! - `BRANCH-CHAIN-SERVICE-EMPTY-SETTLEMENT-TIERS`: Condition: declaration-scope checks succeed, an evaluated `declaration` in `params.declarations` carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`, `params.seeder_map_chain_service` is `Some(chain_service)`, and `chain_service.available_settlement_tiers.is_empty()`.
//!   Decision: rejects an empty `BTreeSet<SettlementTierIdentifier>` on `SeederMapChainServiceForms` ahead of member evaluation.
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers)`.
//! - `BRANCH-CHAIN-SERVICE-EMPTY-LOCATOR-FORMS`: Condition: declaration-scope checks succeed, an evaluated `declaration` in `params.declarations` carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`, `params.seeder_map_chain_service` is `Some(chain_service)` with non-empty `available_settlement_tiers`, and `chain_service.emitted_chain_locator_forms.is_empty()`.
//!   Decision: rejects an empty `BTreeSet<SwarmLocatorForm>` on `SeederMapChainServiceForms` ahead of member evaluation.
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms)`.
//! - `BRANCH-CHAIN-SERVICE-ROOT-ONLY-LOCATOR`: Condition: declaration-scope checks succeed, an evaluated `declaration` in `params.declarations` carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`, `params.seeder_map_chain_service` is `Some(chain_service)` with non-empty `available_settlement_tiers` and `emitted_chain_locator_forms`, and in ascending `BTreeSet` order an `offending_form` in `chain_service.emitted_chain_locator_forms` has `offending_form.scope() == SwarmLocatorScope::RootOnly`.
//!   Decision: refuses content-root-only `SwarmLocatorForm` descriptors in chain-service `Deployment.locators` declarations because authenticated `Hash-Card` `Deployment.locators` records (`BS20`) bind to a `DeploymentId` with zero Layer-1 `ip:port` literals (`BX09`) or static seeder snapshots (`BX12`).
//!   Dependency: `SwarmLocatorForm::scope` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::RootOnlyLocatorInChainServiceForms { offending_form })`.
//! - `BRANCH-MEMBER-UNACCEPTED-QUERY-FORM`: Condition: declaration-scope and chain-service structural checks succeed, and for the lowest-ordered evaluated `declaration` (after exhaustively matching `DiscoveryEffectPosture::ReadOnlyNonIrreversible` and `DiscoveryCrashRepetition::SafeIdempotentRetry`), `!declaration.accepts_query_form(payload.query_form)`.
//!   Decision: `declaration.accepts_query_form(payload.query_form)` refuses the `DiscoveryInputSlot::LocatorQuery` form descriptor outside `declaration.accepted_query_forms()`.
//!   Dependency: `DiscoveryDeclaration::effect_posture`, `DiscoveryDeclaration::crash_repetition`, `DiscoveryDeclaration::accepts_query_form`, and `DiscoveryDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::UnacceptedLocatorQueryForm { member: declaration.identifier(), slot: DiscoveryInputSlot::LocatorQuery, rejected_form: payload.query_form })`.
//! - `BRANCH-MEMBER-UNSUPPORTED-OUTPUT-CODEC`: Condition: the evaluated `declaration` accepts `payload.query_form`, and `!declaration.supports_output_codec(params.stage_plan_params.output_codec_kind())`.
//!   Decision: `declaration.supports_output_codec` refuses the stage plan's `SwarmCodecKind` outside `declaration.supported_output_codecs()`.
//!   Dependency: `DiscoveryDeclaration::supports_output_codec`, `DiscoveryDeclaration::identifier`, and `DiscoveryStagePlanParams::output_codec_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::UnsupportedMemberOutputCodec { member: declaration.identifier(), slot: DiscoveryOutputSlot::CandidatePeerSet, requested_codec: params.stage_plan_params.output_codec_kind() })`.
//! - `BRANCH-SEEDER-MAP-REQUIRES-DEPLOYMENT-SCOPE`: Condition: the evaluated `declaration` accepts `payload.query_form` and `output_codec_kind()`, `declaration.inner_service_expectation()` is `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`, and `payload.query_form` is `DiscoveryLocatorQueryForm::RootOnly { .. }`.
//!   Decision: exhaustive `match` over `payload.query_form` refuses content-root-only queries on `DiscoveryIdentifier::SeederMap` because Layer-2 `seeder_map` (`BS16`) resolves off-chain `64`-byte `EndpointId` commitments via `DeploymentId`-bound `Deployment.locators` (`BS20`).
//!   Dependency: `DiscoveryDeclaration::inner_service_expectation` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery { query_form: payload.query_form })`.
//! - `BRANCH-SEEDER-MAP-SETTLEMENT-TIER-BELOW-MEMBER-FLOOR`: Condition: the evaluated `declaration` carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation)`, `payload.query_form` is `DeploymentCiphertext` or `DeploymentSidecar` (exhaustively matching `DeploymentIdFormDescriptor::CanonicalBytes64`), and `!params.stage_plan_params.minimum_seeder_map_settlement_tier().satisfies_minimum(expectation.minimum_settlement_tier())`.
//!   Decision: `SettlementTierIdentifier::satisfies_minimum` refuses a stage `minimum_seeder_map_settlement_tier` weaker than `SeederMap`'s declared `minimum_settlement_tier` floor.
//!   Dependency: `DiscoveryStagePlanParams::minimum_seeder_map_settlement_tier`, `SeederMapInnerChainReadExpectation::minimum_settlement_tier`, and `SeederMapInnerChainReadExpectation::deployment_id_form` from [`crate::declaration`], plus `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::SeederMapSettlementTierBelowMemberMinimum { stage_minimum_tier: params.stage_plan_params.minimum_seeder_map_settlement_tier(), member_minimum_tier: expectation.minimum_settlement_tier() })`.
//! - `BRANCH-SEEDER-MAP-EXPECTATION-INCOMPATIBLE-WITH-QUERY`: Condition: the evaluated `declaration` carries `DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation)` with deployment-scoped `payload.query_form` and satisfied member settlement-tier floor, and no `form` in `expectation.expected_chain_locator_forms()` matches both `payload.query_form.scope()` and `payload.query_form.scheme_id()`.
//!   Decision: scan across `expectation.expected_chain_locator_forms()` refuses when `SeederMap`'s declared `Deployment.locators` expectation holds zero locator forms matching the query's `SwarmLocatorScope` and `CommitmentSchemeId`.
//!   Dependency: `SeederMapInnerChainReadExpectation::expected_chain_locator_forms`, `DiscoveryLocatorQueryForm::scope`, and `DiscoveryLocatorQueryForm::scheme_id` from [`crate::declaration`], plus `SwarmLocatorForm::scope` and `SwarmLocatorForm::scheme_id` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::SeederMapExpectationIncompatibleWithQuery { query_form: payload.query_form })`.
//! - `BRANCH-SEEDER-MAP-CHAIN-SERVICE-UNSUPPORTED-TIER`: Condition: `SeederMap` declaration checks succeed, `params.seeder_map_chain_service` is `Some(chain_service)` (exhaustively matching `DeploymentIdFormDescriptor::CanonicalBytes64`), and `!chain_service.available_settlement_tiers.contains(&params.stage_plan_params.minimum_seeder_map_settlement_tier())`.
//!   Decision: membership check on `chain_service.available_settlement_tiers` refuses when the pre-fold chain service declaration does not support the stage's required `SettlementTierIdentifier`.
//!   Dependency: `DiscoveryStagePlanParams::minimum_seeder_map_settlement_tier` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::SeederMapSettlementTierUnsupportedByChainService { requested_tier: params.stage_plan_params.minimum_seeder_map_settlement_tier() })`.
//! - `BRANCH-SEEDER-MAP-CHAIN-SERVICE-UNACCEPTED-LOCATOR-FORM`: Condition: `SeederMap` declaration and chain-service settlement-tier checks succeed, `params.seeder_map_chain_service` is `Some(chain_service)`, and in ascending `BTreeSet` order an `offending_service_form` in `chain_service.emitted_chain_locator_forms` is absent from `expectation.expected_chain_locator_forms()`.
//!   Decision: subset check fails closed on the lowest-ordered `SwarmLocatorForm` emitted by the chain service that `SeederMap` does not accept.
//!   Dependency: `SeederMapInnerChainReadExpectation::expected_chain_locator_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::SeederMapChainLocatorFormUnaccepted { offending_service_form })`.
//! - `BRANCH-SEEDER-MAP-CHAIN-SERVICE-LACKS-QUERY-SCOPE-OR-SCHEME`: Condition: `SeederMap` declaration checks succeed and every form in `chain_service.emitted_chain_locator_forms` lies inside `expectation.expected_chain_locator_forms()`, and no `service_form` in `chain_service.emitted_chain_locator_forms` matches both `payload.query_form.scope()` and `payload.query_form.scheme_id()`.
//!   Decision: scope-and-scheme check refuses when the chain service emits zero `Deployment.locators` forms compatible with the query's `SwarmLocatorScope` and `CommitmentSchemeId`.
//!   Dependency: `DiscoveryLocatorQueryForm::scope` and `DiscoveryLocatorQueryForm::scheme_id` from [`crate::declaration`], plus `SwarmLocatorForm::scope` and `SwarmLocatorForm::scheme_id` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::SeederMapChainServiceLacksMatchingQueryLocatorForm { query_form: payload.query_form })`.
//! - `BRANCH-ACCEPT-PRE-RUN-FOLD`: Condition: all declaration-scope, chain-service, per-member form and codec, and `SeederMap` (`BS16`, `BS20`) checks succeed, and `payload.mode` is `DiscoveryAcceptanceMode::PreRunFold`.
//!   Decision: computes each evaluated member's `DiscoveryMemberOutputForm` (via `DiscoveryMemberOutputForm::from_member_policy` inheriting `payload.query_form.scheme_id()` from `DiscoveryInputSlot::LocatorQuery`) and effective per-source candidate ceiling (`declaration.max_candidates_per_query().min(params.stage_plan_params.max_candidates_per_source())`), plus `stage_output_form` (`params.stage_plan_params.compute_stage_output_form(payload.query_form)`) on `DiscoveryOutputSlot::CandidatePeerSet` and `effective_aggregated_candidate_limit` (`params.stage_plan_params.max_aggregated_candidates()`).
//!   Dependency: `DiscoveryMemberOutputForm::from_member_policy`, `DiscoveryStagePlanParams::compute_stage_output_form`, `DiscoveryStagePlanParams::max_candidates_per_source`, `DiscoveryStagePlanParams::max_aggregated_candidates`, `DiscoveryDeclaration::max_candidates_per_query`, `DiscoveryDeclaration::emission_policy`, `DiscoveryLocatorQueryForm::scheme_id`, `DiscoveryLocatorQueryForm::deployment_id_form`, and `DiscoveryLocatorQueryForm::parameter_set_digest_form` from [`crate::declaration`].
//!   Outcome: returns `Ok(DiscoveryAcceptedForms)` populated with the admitted input, per-member, and stage output descriptors and effective candidate ceilings.
//! - `BRANCH-QUERY-RECEIPT-INVALID-IDEMPOTENCY-SCOPE`: Condition: all declaration and stage checks succeed, `payload.mode` is `DiscoveryAcceptanceMode::QueryReceipt(query_receipt)`, and `query_receipt.idempotency_scope` is `IdempotencyScopeKind::SagaRun`, `IdempotencyScopeKind::SagaCompensation`, or `IdempotencyScopeKind::SagaFinalizer`.
//!   Decision: exhaustive `match` over `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] admits `StageExecution` and `InnerFamilyCall` and refuses run-level, compensation, and finalizer scopes on a `DiscoveryEffectPosture::ReadOnlyNonIrreversible` discovery call prior to decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::InvalidReceiptIdempotencyScope { actual_scope: query_receipt.idempotency_scope })`.
//! - `BRANCH-QUERY-RECEIPT-UNSUPPORTED-RESUME-BY-KEY`: Condition: all declaration and stage checks succeed, `payload.mode` is `DiscoveryAcceptanceMode::QueryReceipt(query_receipt)` with `StageExecution` or `InnerFamilyCall` scope, and `query_receipt.envelope_forms` is `DiscoveryReceivedEnvelopeForms::ResumeByKey`.
//!   Decision: exhaustive `match` over `DiscoveryReceivedEnvelopeForms` refuses key-only resumption because `discovery-port` declares `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero durable single-use custody (`DiscoveryCrashRepetition::SafeIdempotentRetry` re-supplies `Fresh` locator queries).
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible })`.
//! - `BRANCH-QUERY-RECEIPT-DECLARED-FORM-MISMATCH`: Condition: `query_receipt.idempotency_scope` is admitted, `query_receipt.envelope_forms` is `DiscoveryReceivedEnvelopeForms::Fresh { declared_query_form, .. }`, and `declared_query_form != payload.query_form`.
//!   Decision: pre-decode descriptor check refuses a received query envelope whose `declared_query_form` disagrees with `payload.query_form`.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::ReceiptQueryFormMismatch { expected_query_form: payload.query_form, received_query_form: declared_query_form })`.
//! - `BRANCH-QUERY-RECEIPT-LOCATOR-COUNT-OUT-OF-BOUNDS`: Condition: `declared_query_form == payload.query_form`, and `received_locator_forms.is_empty()` or `received_locator_forms.len() > MAX_DISCOVERY_LOCATORS_PER_QUERY` (`16`).
//!   Decision: pre-decode cardinality check enforces `MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY` (`1..=16`) before any `SwarmLocatorProduct` decode runs.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::ReceiptLocatorCountOutOfBounds { actual_count: received_locator_forms.len(), min_count: MIN_DISCOVERY_LOCATORS_PER_QUERY, max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY })`.
//! - `BRANCH-QUERY-RECEIPT-PRIMARY-LOCATOR-MISMATCH`: Condition: `received_locator_forms.len()` lies in `MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY`, and `received_locator_forms[0] != payload.query_form.swarm_locator_form()`.
//!   Decision: compares the primary locator descriptor against `payload.query_form.swarm_locator_form()` and refuses mismatches prior to decode.
//!   Dependency: `DiscoveryLocatorQueryForm::swarm_locator_form` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::ReceiptPrimaryLocatorFormMismatch { expected_locator_form: payload.query_form.swarm_locator_form(), actual_locator_form: received_locator_forms[0] })`.
//! - `BRANCH-QUERY-RECEIPT-SECONDARY-SCOPE-OR-SCHEME-MISMATCH`: Condition: `received_locator_forms.len()` lies in `MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY`, `received_locator_forms[0] == payload.query_form.swarm_locator_form()`, and in priority order an `offending_locator_form` in `received_locator_forms[1..]` differs from `payload.query_form.scope()` or `payload.query_form.scheme_id()`.
//!   Decision: sequential scan across secondary multi-homed descriptors refuses the initial descriptor disagreeing in `SwarmLocatorScope` or `CommitmentSchemeId` prior to decode.
//!   Dependency: `DiscoveryLocatorQueryForm::scope` and `DiscoveryLocatorQueryForm::scheme_id` from [`crate::declaration`], plus `SwarmLocatorForm::scope` and `SwarmLocatorForm::scheme_id` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::ReceiptSecondaryLocatorScopeOrSchemeMismatch { expected_scope: payload.query_form.scope(), expected_scheme_id: payload.query_form.scheme_id(), offending_locator_form })`.
//! - `BRANCH-ACCEPT-QUERY-RECEIPT`: Condition: all declaration and stage checks succeed, `query_receipt.idempotency_scope` is `StageExecution` or `InnerFamilyCall`, and `query_receipt.envelope_forms` is `Fresh` with `declared_query_form == payload.query_form`, `1..=MAX_DISCOVERY_LOCATORS_PER_QUERY` locators, matching primary `SwarmLocatorForm`, and scope- and scheme-consistent secondary locators.
//!   Decision: admits the pre-decode query receipt descriptors and computes per-member and stage output forms and effective candidate ceilings.
//!   Dependency: `DiscoveryLocatorQueryForm::swarm_locator_form`, `DiscoveryLocatorQueryForm::scope`, `DiscoveryLocatorQueryForm::scheme_id`, `DiscoveryMemberOutputForm::from_member_policy`, and `DiscoveryStagePlanParams::compute_stage_output_form` from [`crate::declaration`], plus `SwarmLocatorForm::scope` and `SwarmLocatorForm::scheme_id` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Ok(DiscoveryAcceptedForms)`.
//! - `BRANCH-BATCH-RECEIPT-UNEXPECTED-SOURCE-MEMBER`: Condition: all declaration and stage checks succeed, `payload.mode` is `DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt)`, and `batch_receipt.member` is absent from the evaluated `member_output_forms` map.
//!   Decision: lookup in `member_output_forms` refuses a candidate batch attributed to a `DiscoveryIdentifier` outside the evaluated declaration scope prior to decoding any `CandidatePeerProduct`.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::UnexpectedBatchSourceMember { received_member: batch_receipt.member })`.
//! - `BRANCH-BATCH-RECEIPT-OUTPUT-FORM-MISMATCH`: Condition: `batch_receipt.member` maps to `expected_output_form` in `member_output_forms`, and `batch_receipt.received_output_form != expected_output_form`.
//!   Decision: refuses a batch whose `DiscoveryMemberOutputForm` disagrees in `DiscoveryIdentifier`, member `CandidatePeerPolicy`, inherited `CommitmentSchemeId` from `DiscoveryInputSlot::LocatorQuery`, or stage `SwarmCodecKind` prior to decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::MemberBatchOutputFormMismatch { member: batch_receipt.member, expected_output_form, received_output_form: batch_receipt.received_output_form })`.
//! - `BRANCH-BATCH-RECEIPT-EXCEEDS-EFFECTIVE-LIMIT`: Condition: `batch_receipt.received_output_form == expected_output_form`, and `batch_receipt.received_candidate_forms.len() > effective_limit` (where `effective_limit` is `effective_member_candidate_limits[&batch_receipt.member]`).
//!   Decision: pre-decode cardinality check refuses outside-fed candidate peer batches exceeding `declaration.max_candidates_per_query().min(params.stage_plan_params.max_candidates_per_source())` prior to decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::MemberBatchExceedsEffectiveLimit { member: batch_receipt.member, actual_count: batch_receipt.received_candidate_forms.len(), effective_limit })`.
//! - `BRANCH-BATCH-RECEIPT-CANDIDATE-FORM-MISMATCH`: Condition: `batch_receipt.received_output_form == expected_output_form`, `batch_receipt.received_candidate_forms.len() <= effective_limit`, and in observation order an `offending_candidate_form` in `batch_receipt.received_candidate_forms` differs from `expected_output_form.candidate_peer_form()`.
//!   Decision: sequential descriptor scan refuses the initial `CandidatePeerForm` disagreeing with `expected_output_form.candidate_peer_form()` prior to `CandidatePeerProduct::decode_receipt`.
//!   Dependency: `DiscoveryMemberOutputForm::candidate_peer_form` from [`crate::declaration`].
//!   Outcome: returns `Err(DiscoveryCompositionRefusal::MemberBatchCandidateFormMismatch { member: batch_receipt.member, expected_candidate_form: expected_output_form.candidate_peer_form(), offending_candidate_form })`.
//! - `BRANCH-ACCEPT-MEMBER-BATCH-RECEIPT`: Condition: all declaration and stage checks succeed, `batch_receipt.member` maps to `expected_output_form`, `batch_receipt.received_output_form == expected_output_form`, `batch_receipt.received_candidate_forms.len() <= effective_limit`, and every element of `batch_receipt.received_candidate_forms` equals `expected_output_form.candidate_peer_form()`.
//!   Decision: admits the pre-decode member candidate batch descriptors and returns the computed per-member and stage output forms and effective candidate ceilings.
//!   Dependency: `DiscoveryMemberOutputForm::candidate_peer_form`, `DiscoveryMemberOutputForm::from_member_policy`, and `DiscoveryStagePlanParams::compute_stage_output_form` from [`crate::declaration`].
//!   Outcome: returns `Ok(DiscoveryAcceptedForms)`.
//!
//! Branches (canonical closed-set ordering across `DiscoveryAcceptanceDeclarations`, `DiscoveryReceivedEnvelopeForms`, and `DiscoveryAcceptanceMode`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values of `DiscoveryAcceptanceDeclarations`, `DiscoveryReceivedEnvelopeForms`, and `DiscoveryAcceptanceMode` are compared via `PartialOrd` and `Ord` across declared variant order and single-field variations.
//!   Decision: derived `Ord` orders every closed-set enum strictly by declared variant order and then lexicographically by declared fields.
//!   Dependency: `Ord::cmp`.
//!   Outcome: one sample of each variant in declared order is strictly ascending under `Ord`, and two values of the same variant differing in a single field order by that field.

use std::collections::BTreeMap;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::swarm_locators::SwarmLocatorScope;

use crate::declaration::{
    DiscoveryCrashRepetition, DiscoveryEffectPosture, DiscoveryInnerServiceExpectation,
    DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryOutputSlot,
    DiscoveryStagePlanParams, SeederMapInnerChainReadExpectation,
};

mod error;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod receipts;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_batch_receipts;
#[cfg(test)]
mod test_order_and_error;
#[cfg(test)]
mod test_receipts;
#[cfg(test)]
mod test_seeder_map;

pub use self::interface::{
    AcceptDiscoveryDeps, AcceptDiscoveryFn, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    AcceptDiscoveryReturn, DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode,
    DiscoveryAcceptedForms, DiscoveryCompositionRefusal, DiscoveryMemberBatchReceiptDescriptors,
    DiscoveryQueryReceiptDescriptors, DiscoveryReceivedEnvelopeForms, SeederMapChainServiceForms,
};
use self::interface::{AcceptanceCheckReturn, EvaluatedDeclarationsMap, ResolveDeclarationsReturn};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AcceptDiscoveryDepsOverrides, AcceptDiscoveryParamsOverrides, AcceptDiscoveryPayloadOverrides,
    DiscoveryAcceptedFormsOverrides, DiscoveryMemberBatchReceiptDescriptorsOverrides,
    DiscoveryQueryReceiptDescriptorsOverrides, SeederMapChainServiceFormsOverrides,
    build_accept_discovery_deps, build_accept_discovery_params, build_accept_discovery_payload,
    build_discovery_accepted_forms, build_discovery_member_batch_receipt_descriptors,
    build_discovery_query_receipt_descriptors, build_seeder_map_chain_service_forms,
    mock_accept_discovery,
};
use self::receipts::{validate_member_batch_receipt, validate_query_receipt};

fn resolve_evaluated_declarations(
    declarations: &DiscoveryAcceptanceDeclarations,
    stage_plan_params: &DiscoveryStagePlanParams,
) -> ResolveDeclarationsReturn {
    match declarations {
        DiscoveryAcceptanceDeclarations::SingleMember(declaration) => {
            let member = declaration.identifier();
            if !stage_plan_params.includes_source(member) {
                return Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration { member });
            }
            Ok(BTreeMap::from([(member, declaration.clone())]))
        }
        DiscoveryAcceptanceDeclarations::ConfiguredStage(declarations) => {
            for (map_key, declaration) in declarations {
                if *map_key != declaration.identifier() {
                    return Err(
                        DiscoveryCompositionRefusal::DeclarationKeyIdentifierMismatch {
                            map_key: *map_key,
                            declared_identifier: declaration.identifier(),
                        },
                    );
                }
            }
            for map_key in declarations.keys() {
                if !stage_plan_params.includes_source(*map_key) {
                    return Err(DiscoveryCompositionRefusal::UnconfiguredMemberDeclaration {
                        member: *map_key,
                    });
                }
            }
            for &member in stage_plan_params.configured_sources() {
                if !declarations.contains_key(&member) {
                    return Err(
                        DiscoveryCompositionRefusal::MissingConfiguredMemberDeclaration { member },
                    );
                }
            }
            Ok(declarations.clone())
        }
    }
}

fn validate_chain_service_presence_and_structure(
    evaluated_declarations: &EvaluatedDeclarationsMap,
    params: &AcceptDiscoveryParams,
    mode: &DiscoveryAcceptanceMode,
) -> AcceptanceCheckReturn {
    let has_seeder_map_expectation = evaluated_declarations.values().any(|declaration| {
        match declaration.inner_service_expectation() {
            DiscoveryInnerServiceExpectation::None => false,
            DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => true,
        }
    });
    if !has_seeder_map_expectation {
        if params.seeder_map_chain_service.is_some() {
            return Err(
                DiscoveryCompositionRefusal::UnexpectedSeederMapChainServiceWithoutSeederMapSource,
            );
        }
        return Ok(());
    }
    let is_pre_run_fold = match mode {
        DiscoveryAcceptanceMode::PreRunFold => true,
        DiscoveryAcceptanceMode::QueryReceipt(_)
        | DiscoveryAcceptanceMode::MemberBatchReceipt(_) => false,
    };
    if is_pre_run_fold && params.seeder_map_chain_service.is_none() {
        return Err(DiscoveryCompositionRefusal::MissingSeederMapChainServiceForms);
    }
    if let Some(chain_service) = &params.seeder_map_chain_service {
        if chain_service.available_settlement_tiers.is_empty() {
            return Err(DiscoveryCompositionRefusal::EmptyChainServiceSettlementTiers);
        }
        if chain_service.emitted_chain_locator_forms.is_empty() {
            return Err(DiscoveryCompositionRefusal::EmptyChainServiceLocatorForms);
        }
        for &offending_form in &chain_service.emitted_chain_locator_forms {
            match offending_form.scope() {
                SwarmLocatorScope::RootOnly => {
                    return Err(
                        DiscoveryCompositionRefusal::RootOnlyLocatorInChainServiceForms {
                            offending_form,
                        },
                    );
                }
                SwarmLocatorScope::DeploymentCiphertext | SwarmLocatorScope::DeploymentSidecar => {}
            }
        }
    }
    Ok(())
}

fn validate_seeder_map_member(
    expectation: &SeederMapInnerChainReadExpectation,
    params: &AcceptDiscoveryParams,
    query_form: DiscoveryLocatorQueryForm,
) -> AcceptanceCheckReturn {
    let query_deployment_id_form = match query_form {
        DiscoveryLocatorQueryForm::RootOnly { .. } => {
            return Err(
                DiscoveryCompositionRefusal::SeederMapRequiresDeploymentScopedQuery { query_form },
            );
        }
        DiscoveryLocatorQueryForm::DeploymentCiphertext {
            deployment_id_form, ..
        }
        | DiscoveryLocatorQueryForm::DeploymentSidecar {
            deployment_id_form, ..
        } => deployment_id_form,
    };
    match (query_deployment_id_form, expectation.deployment_id_form()) {
        (
            DeploymentIdFormDescriptor::CanonicalBytes64,
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ) => {}
    }
    let stage_minimum_tier = params
        .stage_plan_params
        .minimum_seeder_map_settlement_tier();
    let member_minimum_tier = expectation.minimum_settlement_tier();
    if !stage_minimum_tier.satisfies_minimum(member_minimum_tier) {
        return Err(
            DiscoveryCompositionRefusal::SeederMapSettlementTierBelowMemberMinimum {
                stage_minimum_tier,
                member_minimum_tier,
            },
        );
    }
    let query_scope = query_form.scope();
    let query_scheme_id = query_form.scheme_id();
    let expectation_matches_query = expectation
        .expected_chain_locator_forms()
        .iter()
        .any(|form| form.scope() == query_scope && form.scheme_id() == query_scheme_id);
    if !expectation_matches_query {
        return Err(
            DiscoveryCompositionRefusal::SeederMapExpectationIncompatibleWithQuery { query_form },
        );
    }
    if let Some(chain_service) = &params.seeder_map_chain_service {
        match chain_service.deployment_id_form {
            DeploymentIdFormDescriptor::CanonicalBytes64 => {}
        }
        if !chain_service
            .available_settlement_tiers
            .contains(&stage_minimum_tier)
        {
            return Err(
                DiscoveryCompositionRefusal::SeederMapSettlementTierUnsupportedByChainService {
                    requested_tier: stage_minimum_tier,
                },
            );
        }
        for &offending_service_form in &chain_service.emitted_chain_locator_forms {
            if !expectation
                .expected_chain_locator_forms()
                .contains(&offending_service_form)
            {
                return Err(
                    DiscoveryCompositionRefusal::SeederMapChainLocatorFormUnaccepted {
                        offending_service_form,
                    },
                );
            }
        }
        let service_matches_query =
            chain_service
                .emitted_chain_locator_forms
                .iter()
                .any(|service_form| {
                    service_form.scope() == query_scope
                        && service_form.scheme_id() == query_scheme_id
                });
        if !service_matches_query {
            return Err(
                DiscoveryCompositionRefusal::SeederMapChainServiceLacksMatchingQueryLocatorForm {
                    query_form,
                },
            );
        }
    }
    Ok(())
}

/// Validates `discovery-port` member declarations, stage plan parameters, optional pre-fold `seeder_map` chain-service forms, and pre-decode query or candidate-batch receipt descriptors, returning computed [`DiscoveryAcceptedForms`] or [`DiscoveryCompositionRefusal`].
pub fn accept_discovery(
    deps: &AcceptDiscoveryDeps,
    params: AcceptDiscoveryParams,
    payload: AcceptDiscoveryPayload,
) -> AcceptDiscoveryReturn {
    let AcceptDiscoveryDeps = deps;
    let evaluated_declarations =
        resolve_evaluated_declarations(&params.declarations, &params.stage_plan_params)?;
    validate_chain_service_presence_and_structure(&evaluated_declarations, &params, &payload.mode)?;

    let requested_codec = params.stage_plan_params.output_codec_kind();
    let max_per_source = params.stage_plan_params.max_candidates_per_source();
    let inherited_scheme_id = payload.query_form.scheme_id();
    let mut member_output_forms = BTreeMap::new();
    let mut effective_member_candidate_limits = BTreeMap::new();

    for declaration in evaluated_declarations.values() {
        match declaration.effect_posture() {
            DiscoveryEffectPosture::ReadOnlyNonIrreversible => {}
        }
        match declaration.crash_repetition() {
            DiscoveryCrashRepetition::SafeIdempotentRetry => {}
        }
        let member = declaration.identifier();
        if !declaration.accepts_query_form(payload.query_form) {
            return Err(DiscoveryCompositionRefusal::UnacceptedLocatorQueryForm {
                member,
                slot: DiscoveryInputSlot::LocatorQuery,
                rejected_form: payload.query_form,
            });
        }
        if !declaration.supports_output_codec(requested_codec) {
            return Err(DiscoveryCompositionRefusal::UnsupportedMemberOutputCodec {
                member,
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                requested_codec,
            });
        }
        match declaration.inner_service_expectation() {
            DiscoveryInnerServiceExpectation::None => {}
            DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) => {
                validate_seeder_map_member(expectation, &params, payload.query_form)?;
            }
        }
        member_output_forms.insert(
            member,
            DiscoveryMemberOutputForm::from_member_policy(
                member,
                declaration.emission_policy(),
                inherited_scheme_id,
                requested_codec,
            ),
        );
        effective_member_candidate_limits.insert(
            member,
            declaration.max_candidates_per_query().min(max_per_source),
        );
    }

    let accepted_forms = DiscoveryAcceptedForms {
        input_slot: DiscoveryInputSlot::LocatorQuery,
        admitted_query_form: payload.query_form,
        inherited_scheme_id,
        deployment_id_form: payload.query_form.deployment_id_form(),
        parameter_set_digest_form: payload.query_form.parameter_set_digest_form(),
        member_output_forms,
        effective_member_candidate_limits,
        output_slot: DiscoveryOutputSlot::CandidatePeerSet,
        stage_output_form: params
            .stage_plan_params
            .compute_stage_output_form(payload.query_form),
        effective_aggregated_candidate_limit: params.stage_plan_params.max_aggregated_candidates(),
    };

    match payload.mode {
        DiscoveryAcceptanceMode::PreRunFold => Ok(accepted_forms),
        DiscoveryAcceptanceMode::QueryReceipt(query_receipt) => {
            validate_query_receipt(query_receipt, payload.query_form, accepted_forms)
        }
        DiscoveryAcceptanceMode::MemberBatchReceipt(batch_receipt) => {
            validate_member_batch_receipt(batch_receipt, accepted_forms)
        }
    }
}
