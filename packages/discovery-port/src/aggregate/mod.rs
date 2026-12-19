//! Lock-free-across-`await` concurrent peer-discovery union across configured non-authoritative discovery members where no single source is authoritative over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::admit_peers`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This folder sits above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`crate::admit_peers`] inside `discovery-port` with zero concrete, adapter, or transport-engine dependencies and owns the single lock-free-across-`await` multi-source peer-aggregation entrypoint `aggregate_discovery`.
//! Polling every configured `IDiscoveryPort::invoke` future concurrently inside a single future-owned `DiscoveryIdentifier`-ordered map via `std::future::poll_fn` holds zero lock guards, zero borrowed cells, and zero `!Send` span guards across `.await`, executes zero thread-blocking operations, drops remaining in-flight member futures cleanly on cancellation or immediate stage abort, and breaks same-poll completion ties deterministically in ascending `DiscoveryIdentifier` order (`local`, `dht`, `pex`, `tracker`, `seeder_map`).
//! Validating each resolved member batch individually through pre-decode `accept_discovery` (`MemberBatchReceipt`) and per-source `admit_peers` before performing one arrival-ordered cross-source `admit_peers` union isolates unavailable, oversized, malformed, spoofed-source, wrong-root, or bogon-emitting non-authoritative adapters (`ValueRefusal` and `PreEffectFailure`) into `Option<NonEmptyDiscoverySourceFailures>` with opaque member-source downcasting preserved while honest sibling sources succeed (`SW-02`), and keeps Layer-2 `seeder_map` (`BS16`) and magnet-sufficient `Deployment.locators` (`BS20`) pure data transforms with zero shared transport engine handle and zero Layer-1 `ip:port` literals (`BX09`) or static seeder snapshots (`BX12`).
//!
//! Requirements:
//! - `SW-02`
//!
//! Architectural surface and owned types:
//! - Named map, two-arm outcome, sendable future, and function-pointer type aliases (with zero inline nested generics):
//!   - `DiscoveryMemberDeclarationMap` (`BTreeMap<DiscoveryIdentifier, DiscoveryDeclaration>` over [`crate::declaration`], deterministically ordered by `DiscoveryIdentifier` with zero `HashMap` iteration variance).
//!   - `DiscoveryMemberPortMap` (`BTreeMap<DiscoveryIdentifier, Arc<dyn IDiscoveryPort>>` over `std::sync::Arc`, [`crate::declaration`], and [`crate::port`], holding dynamically dispatchable `Send + Sync` port collaborators with zero leaked concrete or adapter types).
//!   - `AggregateDiscoveryReturn` (`Result<AggregateDiscoverySuccessReturn, DiscoveryError>` over [`crate::error`]).
//!   - `AggregateDiscoveryFuture<'a>` (`Pin<Box<dyn Future<Output = AggregateDiscoveryReturn> + Send + 'a>>` over `std::pin::Pin` and `std::future::Future`, tying `'a` strictly to `&'a AggregateDiscoveryDeps` while taking `params` and `payload` by value so zero caller borrows outside `&'a AggregateDiscoveryDeps` span `.await` and proving lock-free `Send` safety across `.await` at compile time).
//!   - `AggregateDiscoveryFn` (`for<'a> fn(&'a AggregateDiscoveryDeps, AggregateDiscoveryParams, AggregateDiscoveryPayload) -> AggregateDiscoveryFuture<'a>`).
//! - Standalone signature structs, outcome record, and primary entrypoint:
//!   - `AggregateDiscoveryDeps` (`Clone`; custom `std::fmt::Debug` formatting sorted `members.keys()` via `DiscoveryIdentifier::name` because `dyn IDiscoveryPort` requires zero `Debug` supertrait):
//!     - `pub members: DiscoveryMemberPortMap` — injected `IDiscoveryPort` collaborators keyed by `DiscoveryIdentifier` (`accept_discovery` from [`crate::acceptance`] and `admit_peers` from [`crate::admit_peers`] take fieldless unit `AcceptDiscoveryDeps` and `AdmitPeersDeps`, so `deps` carries zero unused handles, zero clocks, and zero locks).
//!   - `AggregateDiscoveryParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `pub declarations: DiscoveryMemberDeclarationMap` — static `DiscoveryDeclaration` map (`MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES` from [`crate::declaration`]) verified for exact key-and-identifier bijection with `stage_plan.configured_sources()` through `DiscoveryAcceptanceDeclarations::ConfiguredStage` in [`crate::acceptance`].
//!     - `pub stage_plan: DiscoveryStagePlanParams` — validated stage plan parameters from [`crate::declaration`] fixing `configured_sources`, `admitted_peer_policy` (`LocalNetwork` or `GlobalUnicast`), `output_codec_kind` (`SwarmCodecKind` from [`protocol_products::swarm_locators`]), `max_candidates_per_source`, `max_aggregated_candidates`, and `minimum_seeder_map_settlement_tier` (`SettlementTierIdentifier` from [`protocol_products::deployment_identity`]).
//!     - `pub seeder_map_chain_service: Option<SeederMapChainServiceForms>` — optional pre-fold `Deployment.locators` service-form summary from [`crate::acceptance`] over [`protocol_products::deployment_identity`] and [`protocol_products::swarm_locators`] when `DiscoveryIdentifier::SeederMap` (`BS16`, `BS20`) is configured and chain-service form alignment is evaluated alongside stage declarations (`None` during runtime receipt checks without chain-service declarations).
//!   - `AggregateDiscoveryPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `pub invocation: DiscoveryInvocationPayload` — per-call invocation payload from [`crate::declaration`] carrying `idempotency_key: StageIdempotencyKey` (`IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`]) and `envelope: DiscoveryInvocationEnvelope` (`Fresh(DiscoveryLocatorQuery)` or `ResumeByKey`).
//!     - `pub existing_peer_set: Option<DiscoveryCandidatePeerSet>` — optional previously admitted stage `DiscoveryCandidatePeerSet` from [`crate::declaration`], validated ahead of port dispatch and forwarded to [`crate::admit_peers`] to preserve first-arrival `(object_root, endpoint)` deduplication precedence and prior `contributing_sources` across incremental discovery waves.
//!   - `AggregateDiscoverySuccessReturn` (`Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, `!Clone` because `NonEmptyDiscoverySourceFailures` uniquely owns `OpaqueDiscoveryMemberSource` errors with zero `Arc` or `Rc` sharing):
//!     - `pub accepted_forms: DiscoveryAcceptedForms` — admitted input, per-member, and stage output descriptors and effective candidate ceilings computed by `accept_discovery` ([`crate::acceptance`]), carrying `inherited_scheme_id: CommitmentSchemeId` ([`protocol_products::merkle_commitment`]), `deployment_id_form: Option<DeploymentIdFormDescriptor>`, and `parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>` ([`protocol_products::deployment_identity`]).
//!     - `pub candidate_peer_set: DiscoveryCandidatePeerSet` — validated stage-admitted `DiscoveryCandidatePeerSet` ([`crate::declaration`]) carrying `accepted_forms.stage_output_form` (structurally excluding `CandidatePeerPolicy::ObservedUnfiltered`), unioned `contributing_sources`, and first-arrival-ordered endpoint-deduplicated `CandidatePeerProduct`s (`0..=MAX_AGGREGATED_CANDIDATE_PEERS`) from [`protocol_products::swarm_locators`].
//!     - `pub expected_object_root: MerkleRoot` — authenticated `64`-byte swarm-object `MerkleRoot` ([`protocol_products::merkle_commitment`]) receipt-decoded and verified across all locators in `DiscoveryLocatorQuery`.
//!     - `pub succeeded_sources: BTreeSet<DiscoveryIdentifier>` — non-empty (`MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES`) ordered set of configured `DiscoveryIdentifier`s whose port call, pre-decode `MemberBatchReceipt` acceptance check, and per-source `admit_peers` validation succeeded (including honest sources emitting `0`-candidate empty batches).
//!     - `pub isolated_source_failures: Option<NonEmptyDiscoverySourceFailures>` — `None` when every configured source succeeded, or `Some(NonEmptyDiscoverySourceFailures)` ([`crate::error`]) when `1..MAX_CONFIGURED_DISCOVERY_SOURCES` non-authoritative configured sources failed under `DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource` while at least one sibling configured source succeeded, exposing `pub fn downcast_isolated_member_source<E: std::error::Error + 'static>(&self, member: DiscoveryIdentifier) -> Option<&E>`.
//!     - `pub newly_admitted_count: usize`, `pub duplicate_count: usize`, and `pub capacity_dropped_count: usize` — peer-admission counts returned by the arrival-ordered cross-source `admit_peers` union conserving total candidates across all succeeded batches as `newly_admitted_count + duplicate_count + capacity_dropped_count`.
//!   - `pub fn aggregate_discovery<'a>(deps: &'a AggregateDiscoveryDeps, params: AggregateDiscoveryParams, payload: AggregateDiscoveryPayload) -> AggregateDiscoveryFuture<'a>`:
//!     - Constructs a `tracing` stage span carrying lowercase-hex `run_correlation_id` (`idempotency_key.correlation_id()`), lowercase-hex `stage_identity_digest` (`idempotency_key.stage_identity_digest()`), `idempotency_key.scope_kind().name()`, `idempotency_key.issued_at_unix_millis()`, configured member `DiscoveryIdentifier::name` spellings from `params.stage_plan.configured_sources()`, and `configured_source_count`.
//!       Enters that span synchronously via `Span::in_scope` around pre-dispatch checks, each `std::future::poll_fn` poll pass, and outcome events (recording canonical `.name()` disposition, policy, cause, and member spellings alongside `DiscoveryRefusalDetail` identifier and form-descriptor `Display` text on errors) so zero `!Send` `Entered` guard spans `.await`, zero uninjected OS clock is read, and zero `Debug` output or raw untrusted bytes reach instrumentation.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `AggregateDiscoveryDepsOverrides` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq` fieldless unit struct) and `build_aggregate_discovery_deps(members: DiscoveryMemberPortMap, overrides: AggregateDiscoveryDepsOverrides) -> AggregateDiscoveryDeps` taking `members` as a handed leading parameter ahead of `overrides` without introducing a duplicate port substitute ahead of `port_substitute`.
//!   - `AggregateDiscoveryParamsOverrides` (`Clone`, `Debug`, `Default`, `PartialEq`, `Eq`) and `build_aggregate_discovery_params(overrides: AggregateDiscoveryParamsOverrides) -> AggregateDiscoveryParams` defaulting `stage_plan` via `build_discovery_stage_plan_params(Default::default())` ([`crate::declaration`]), defaulting `declarations` in bijection with the resolved `stage_plan.configured_sources()` via `build_discovery_declaration` (using `DiscoveryInnerServiceExpectation::SeederMapChainLocators` on `DiscoveryIdentifier::SeederMap` and `DiscoveryInnerServiceExpectation::None` on `Local`, `Dht`, `Pex`, and `Tracker`), and defaulting `seeder_map_chain_service` to `None`.
//!   - `AggregateDiscoveryPayloadOverrides` (`Clone`, `Debug`, `Default`, `PartialEq`, `Eq`) and `build_aggregate_discovery_payload(overrides: AggregateDiscoveryPayloadOverrides) -> AggregateDiscoveryPayload` defaulting `invocation` via `build_discovery_invocation_payload(Default::default())` ([`crate::declaration`]) and `existing_peer_set` to `None`.
//!   - `AggregateDiscoverySuccessReturnOverrides` (`Debug`, `Default`, `PartialEq`, `Eq`) and `build_aggregate_discovery_success_return(overrides: AggregateDiscoverySuccessReturnOverrides) -> AggregateDiscoverySuccessReturn` composing defaults from `build_discovery_accepted_forms` ([`crate::acceptance`]) and `build_discovery_candidate_peer_set` ([`crate::declaration`]) with `isolated_source_failures: None`, plus production-signature function mock `mock_aggregate_discovery` (`AggregateDiscoveryFn`).
//!
//! Branches (`aggregate_discovery`):
//! - `BRANCH-UNSUPPORTED-RESUME-ENVELOPE`: Condition: `payload.invocation.envelope` is `DiscoveryInvocationEnvelope::ResumeByKey`.
//!   Decision: exhaustive `match` on `payload.invocation.envelope` refuses key-only resumption ahead of declaration acceptance or port dispatch because `discovery-port` declares `DiscoveryEffectPosture::ReadOnlyNonIrreversible` with zero irreversible side effects and zero single-use custody (`DiscoveryCrashRepetition::SafeIdempotentRetry` re-supplies `Fresh` locator queries).
//!   Dependency: `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event inside the stage span and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal`, `member: None`, and `DiscoveryRefusalDetail::UnsupportedResumeEnvelope { idempotency_key: payload.invocation.idempotency_key, effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible }`.
//! - `BRANCH-STAGE-ACCEPTANCE-OR-QUERY-RECEIPT-REFUSAL`: Condition: `payload.invocation.envelope` is `DiscoveryInvocationEnvelope::Fresh(query)`, and pre-decode `accept_discovery` over `AcceptDiscoveryParams { declarations: DiscoveryAcceptanceDeclarations::ConfiguredStage(params.declarations.clone()), stage_plan_params: params.stage_plan.clone(), seeder_map_chain_service: params.seeder_map_chain_service.clone() }` and `AcceptDiscoveryPayload { query_form: query.query_form(), mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors { idempotency_scope: payload.invocation.idempotency_key.scope_kind(), envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh { declared_query_form: query.query_form(), received_locator_forms } }) }` returns `Err(composition_refusal)`.
//!   Decision: maps all twenty-six closed `DiscoveryCompositionRefusal` variants exhaustively (with zero wildcard arm) into a `DiscoveryDisposition::ValueRefusal` `DiscoveryError` ahead of locator byte decoding or port dispatch:
//!   declaration-membership mismatches (`UnconfiguredMemberDeclaration { member }`, `MissingConfiguredMemberDeclaration { member }`) map to `(Some(member), DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member })`, `DeclarationKeyIdentifierMismatch { map_key, declared_identifier }` maps to `(Some(map_key), DiscoveryRefusalDetail::UnselectedIdentifier { identifier: declared_identifier })`, and `UnexpectedSeederMapChainServiceWithoutSeederMapSource` maps to `(None, DiscoveryRefusalDetail::UnselectedIdentifier { identifier: DiscoveryIdentifier::SeederMap })`;
//!   `RootOnlyLocatorInChainServiceForms { offending_form }` maps to `(Some(DiscoveryIdentifier::SeederMap), DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation { offending_form }))`, while remaining `SeederMap` (`BS16`, `BS20`) chain-service and expectation mismatches and `UnsupportedMemberOutputCodec { member, .. }` map to `DiscoveryRefusalDetail::ReceiptFormRefusal` (`DiscoveryReceiptSlotFormMismatch::InputLocatorQuery { slot: DiscoveryInputSlot::LocatorQuery, received_form: query.query_form() }` attributed to `Some(DiscoveryIdentifier::SeederMap)` or `Some(member)`), and `UnacceptedLocatorQueryForm { member, slot, rejected_form }` carries `(Some(member), InputLocatorQuery { slot, received_form: rejected_form })`;
//!   query-receipt mismatches map `InvalidReceiptIdempotencyScope` (`received_form: query.query_form()`) and `ReceiptQueryFormMismatch { received_query_form, .. }` (`received_form: received_query_form`) to `(None, ReceiptFormRefusal { mismatch: InputLocatorQuery { slot: DiscoveryInputSlot::LocatorQuery, received_form } })`, `UnsupportedResumeByKeyOnReadOnlyFamily { effect_posture }` to `(None, UnsupportedResumeEnvelope { idempotency_key: payload.invocation.idempotency_key, effect_posture })`,
//!   and `ReceiptLocatorCountOutOfBounds` (`EmptyQueryLocators` when `actual_count == 0`, `TooManyQueryLocators` otherwise), `ReceiptPrimaryLocatorFormMismatch` (`PrimaryQueryLocatorFormMismatch`), and `ReceiptSecondaryLocatorScopeOrSchemeMismatch` (`SecondaryQueryLocatorScopeOrSchemeMismatch`) to `(None, DiscoveryRefusalDetail::Declaration(...))` (while batch-receipt variants map `UnexpectedBatchSourceMember { received_member }` to `UnselectedIdentifier { identifier: received_member }`, `MemberBatchOutputFormMismatch` to `ReceiptFormRefusal` (`MemberCandidateBatch`), `MemberBatchExceedsEffectiveLimit` to `Declaration(MemberBatchExceedsSourceLimit)`, and `MemberBatchCandidateFormMismatch` to `Declaration(MemberCandidateFormMismatch)`, each attributed to `Some(invoked_member)` on per-source batch receipt checks).
//!   Dependency: `DiscoveryLocatorQuery::query_form`, `DiscoveryLocatorQuery::locators` from [`crate::declaration`], `StageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `SwarmLocatorProduct::form` from [`protocol_products::swarm_locators`], `accept_discovery` from [`crate::acceptance`], `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::ValueRefusal` and zero `IDiscoveryPort::invoke` calls made.
//! - `BRANCH-MISSING-CONFIGURED-MEMBER-PORT`: Condition: `accept_discovery` (`QueryReceipt`) succeeds yielding `accepted_forms: DiscoveryAcceptedForms`, and in ascending `BTreeSet` order over `params.stage_plan.configured_sources()` a configured `member` has no `Arc<dyn IDiscoveryPort>` entry in `deps.members`.
//!   Decision: verifies port-collaborator completeness for every configured source before decoding payloads or creating any `IDiscoveryPort::invoke` future so a miswired `deps.members` map never fires partial network calls, while ignoring unconfigured adapters present in `deps.members`.
//!   Dependency: `DiscoveryStagePlanParams::configured_sources` from [`crate::declaration`], `BTreeMap::get`, `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with `DiscoveryDisposition::PreEffectFailure`, `member: Some(member)`, and `DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member }`.
//! - `BRANCH-PRE-DISPATCH-QUERY-OR-EXISTING-SET-REFUSAL`: Condition: `accept_discovery` (`QueryReceipt`) and configured port completeness checks succeed, and upfront `admit_peers` validation over `AdmitPeersParams { stage_plan: params.stage_plan.clone(), expected_member_forms: accepted_forms.member_output_forms.clone() }` and `AdmitPeersPayload { query: query.clone(), existing_peer_set: payload.existing_peer_set.clone(), batches: Vec::new() }` returns `Err(preflight_err)`.
//!   Decision: receipt-decodes `query.locators()` to establish the single authenticated `expected_object_root: MerkleRoot` (refusing malformed locator frames and multi-homed `QueryObjectRootMismatch`) and validates any `payload.existing_peer_set` (refusing mismatched `DiscoveryCandidatePeerSetForm`, unconfigured contributing or candidate sources, exceeded `max_aggregated_candidates`, malformed candidate encodings, or mismatched `MerkleRoot`) ahead of spawning any concurrent port call.
//!   Dependency: `admit_peers` from [`crate::admit_peers`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(preflight_err)` unchanged with zero `IDiscoveryPort::invoke` calls made.
//! - `BRANCH-CONCURRENT-MEMBER-IMMEDIATE-STAGE-ABORT`: Condition: pre-dispatch checks succeed, all configured sources (`MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES`) are invoked concurrently via `IDiscoveryPort::invoke` with `DiscoveryPortParams { plan_params: params.stage_plan.clone() }` and `DiscoveryInvocationPayload { idempotency_key: payload.invocation.idempotency_key, envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()) }` and polled lock-free inside `std::future::poll_fn` in ascending `DiscoveryIdentifier` order per poll pass, and a polled `invoked_member` resolves `Err(member_err)` whose `member_err.disposition().aggregation_policy()` is `DiscoveryAggregationFailurePolicy::AbortStageImmediately` (`DiscoveryDisposition::SettledPostEffectFailure` or `DiscoveryDisposition::AmbiguousInFlightFailure`).
//!   Decision: exhaustive `match` on `DiscoveryAggregationFailurePolicy` clears and drops all remaining in-flight `DiscoveryPortCallFuture`s immediately (cancelling sibling adapter calls cleanly before returning) so settled post-effect or ambiguous in-flight failures are never masked as non-authoritative source isolation; returns `member_err` unchanged whenever `member_err` carries `OpaqueMemberSource`, `ExhaustedNonAuthoritativeSources`, or `member().is_some()`, and attributes `member: Some(invoked_member)` only when `member_err` is an unattributed `FamilyRefusalDetail` (`member().is_none()`).
//!   Dependency: `IDiscoveryPort::invoke` from [`crate::port`], `DiscoveryDisposition::aggregation_policy`, `DiscoveryError::cause_kind`, `DiscoveryError::member`, `DiscoveryError::refusal_detail`, `DiscoveryError::from_refusal_detail` from [`crate::error`].
//!   Outcome: drops all remaining in-flight member futures, emits a structured `tracing` abort event, and returns `Err(DiscoveryError)` preserving the aborting `SettledPostEffectFailure` or `AmbiguousInFlightFailure` disposition and opaque member-source downcasting intact.
//! - `BRANCH-PARTIAL-SOURCE-ISOLATION-WITH-SIBLING-SUCCESS`: Condition: all configured concurrent `IDiscoveryPort::invoke` futures complete with zero `AbortStageImmediately` failure, and one or more configured sources fail either in `IDiscoveryPort::invoke` under `DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource` (`DiscoveryDisposition::ValueRefusal` or `DiscoveryDisposition::PreEffectFailure`),
//!   in pre-decode `accept_discovery` (`DiscoveryAcceptanceMode::MemberBatchReceipt` over `DiscoveryMemberBatchReceiptDescriptors { member: batch.source(), received_output_form: batch.output_form(), received_candidate_forms }` against `DiscoveryAcceptanceDeclarations::SingleMember(member_declaration.clone())` resolved via `BTreeMap::get` with `seeder_map_chain_service` retained iff `member_declaration.inner_service_expectation()` matches `DiscoveryInnerServiceExpectation::SeederMapChainLocators(_)`), or in per-source `admit_peers` (`existing_peer_set: None`, `batches: vec![batch.clone()]`), while `NonEmptyDiscoverySourceFailures::try_new` over the collected `DiscoveryCandidateSourceFailureMap` returns `Ok(isolated_failures)` and at least one sibling configured source succeeds (`!succeeded_sources.is_empty()`).
//!   Decision: validates each resolved `Ok(batch)` for `invoked_member` through pre-decode `MemberBatchReceipt` acceptance (verifying `batch.source() == invoked_member`, matching `DiscoveryMemberOutputForm` and `effective_limit` resolved via `BTreeMap::get` on `accepted_forms.member_output_forms` and `accepted_forms.effective_member_candidate_limits` with zero panicking map indexing, and matching `CandidatePeerForm` descriptors, attributing any `MemberBatchReceipt` refusal to `Some(invoked_member)` and emitting a structured `tracing` event naming `"max_candidates_per_source"` and `invoked_member.name()` on `MemberBatchExceedsEffectiveLimit`)
//!   and per-source `admit_peers` (enforcing canonical `CandidatePeerProduct` receipt decoding, `DiscoverySourceId` attribution, `expected_object_root` `MerkleRoot` binding, and stage `DiscoveryAdmittedPeerPolicy` bogon/reachability/port-`0`/non-zero-`BS16`-`OverlayRelay` invariants);
//!   isolates every failing or poisoned non-authoritative source into `isolated_source_failures: Some(isolated_failures)` with a structured `tracing` isolation event per failed source while appending only clean batches to `arrival_ordered_valid_batches` in arrival order (breaking same-poll ties in ascending `DiscoveryIdentifier` order), then executes one cross-source `admit_peers` union over `(payload.existing_peer_set, arrival_ordered_valid_batches)`.
//!   Rationale: validating each member batch individually ahead of the arrival-ordered cross-source union prevents a poisoned, oversized, or unavailable non-authoritative adapter from aborting or contaminating honest sibling sources (`SW-02`) while conserving `newly_admitted_count + duplicate_count + capacity_dropped_count` across all succeeded batches.
//!   Dependency: `IDiscoveryPort::invoke` from [`crate::port`], `accept_discovery` from [`crate::acceptance`], `admit_peers` from [`crate::admit_peers`], `NonEmptyDiscoverySourceFailures::try_new` from [`crate::error`].
//!   Outcome: emits a structured `tracing` completion event and returns `Ok(AggregateDiscoverySuccessReturn)` with non-empty `succeeded_sources`, `isolated_source_failures: Some(isolated_failures)` supporting `downcast_isolated_member_source::<E>(member)`, and `candidate_peer_set` holding the deduplicated stage-admitted peers from `payload.existing_peer_set` and `succeeded_sources`.
//! - `BRANCH-SOURCE-FAILURE-ATTRIBUTION-CONFLICT`: Condition: all configured concurrent `IDiscoveryPort::invoke` futures complete with zero `AbortStageImmediately` failure, `!candidate_failures.is_empty()`, and `NonEmptyDiscoverySourceFailures::try_new(NonEmptyDiscoverySourceFailuresConstructorParams { failures: candidate_failures })` returns `Err(aggregation_err)` because a protocol-violating `IDiscoveryPort` implementation invoked under `expected_member` returned an `IsolateNonAuthoritativeSource` `DiscoveryError` carrying `DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources` (`NestedExhaustedSources { member }`) or `Some(actual_member)` with `actual_member != expected_member` (`MemberKeyMismatch { expected_member, actual_member }`).
//!   Decision: refuses nested or misattributed single-member failure records fail-closed rather than silently altering or discarding the defective adapter's error, synthesizing `disposition` via `Ord::max` across the collected failure dispositions and matching `DiscoverySourceAggregationError` exhaustively with zero wildcard arm (`EmptySourceFailures => None`, `NestedExhaustedSources { member } => Some(member)`, `MemberKeyMismatch { expected_member, .. } => Some(expected_member)`).
//!   Dependency: `NonEmptyDiscoverySourceFailures::try_new`, `DiscoveryError::from_refusal_detail`, `Ord::max` on `DiscoveryDisposition` from [`crate::error`].
//!   Outcome: emits a structured `tracing` refusal event and returns `Err(DiscoveryError)` with the synthesized `Ord::max` `DiscoveryDisposition`, offending `member`, and `DiscoveryRefusalDetail::SourceAggregation(aggregation_err)`.
//! - `BRANCH-ALL-CONFIGURED-SOURCES-EXHAUSTED`: Condition: all configured concurrent `IDiscoveryPort::invoke` futures complete with zero `AbortStageImmediately` failure, every configured non-authoritative source fails (`succeeded_sources.is_empty()`), and `NonEmptyDiscoverySourceFailures::try_new` succeeds yielding `exhausted: NonEmptyDiscoverySourceFailures`.
//!   Decision: wraps `exhausted` via `DiscoveryError::from_exhausted_sources(DiscoveryExhaustedSourcesErrorParams { exhausted })`, synthesizing the stage `DiscoveryDisposition` via `Ord::max` across all failing configured sources (`PreEffectFailure` when any configured source raised `PreEffectFailure` alongside `ValueRefusal` siblings; `ValueRefusal` when all configured sources raised `ValueRefusal`) while preserving every configured source's opaque member error or refusal detail under its `DiscoveryIdentifier` key.
//!   Dependency: `NonEmptyDiscoverySourceFailures::try_new`, `DiscoveryError::from_exhausted_sources` from [`crate::error`].
//!   Outcome: emits a structured `tracing` exhausted-sources event and returns `Err(DiscoveryError)` with `DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources`, `member() == None`, `exhausted_sources() == Some(&exhausted)`, and per-member reference downcasting via `DiscoveryError::downcast_source_member_error::<E>(member)`.
//! - `BRANCH-ALL-CONFIGURED-SOURCES-CLEAN-UNION`: Condition: pre-dispatch checks succeed, and every configured `IDiscoveryPort::invoke` future (`MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES`, spanning any configured subset of `Local`, `Dht`, `Pex`, `Tracker`, and Layer-2 `SeederMap` `BS16`/`BS20`, including `0`-candidate empty batches, overlapping multi-source observations, and unions reaching `params.stage_plan.max_aggregated_candidates()`) resolves `Ok(batch)` and passes pre-decode `MemberBatchReceipt` acceptance and per-source `admit_peers` validation (`candidate_failures.is_empty()`).
//!   Decision: unions `arrival_ordered_valid_batches` with `payload.existing_peer_set` in first-arrival completion order (breaking same-poll ties in ascending `DiscoveryIdentifier` order) through `admit_peers`, deduplicating repeated `(object_root, endpoint)` observations in favor of the earliest-arriving source, bounding retained unique candidates to `params.stage_plan.max_aggregated_candidates()` (with `admit_peers` emitting `"max_aggregated_candidates"` when reached), and setting `isolated_source_failures: None`.
//!   Dependency: `IDiscoveryPort::invoke` from [`crate::port`], `accept_discovery` from [`crate::acceptance`], `admit_peers` from [`crate::admit_peers`].
//!   Outcome: emits a structured `tracing` completion event and returns `Ok(AggregateDiscoverySuccessReturn)` with `succeeded_sources == params.stage_plan.configured_sources().clone()`, `isolated_source_failures: None`, `expected_object_root`, `accepted_forms`, first-arrival-deduplicated stage-admitted `candidate_peer_set`, and conserved `(newly_admitted_count, duplicate_count, capacity_dropped_count)`.
//!
//! Branches (`AggregateDiscoverySuccessReturn::downcast_isolated_member_source`):
//! - `BRANCH-ISOLATED-SOURCE-DOWNCAST-HIT`: Condition: `self.isolated_source_failures` is `Some(isolated)` and `isolated` holds an `OpaqueMemberSource` entry under `member` whose concrete runtime error type is `E: std::error::Error + 'static`.
//!   Decision: delegates to `isolated.downcast_member_source::<E>(member)` to recover `&E` by shared reference without cloning or altering the isolated failure record.
//!   Dependency: `NonEmptyDiscoverySourceFailures::downcast_member_source` from [`crate::error`].
//!   Outcome: returns `Some(&E)`.
//! - `BRANCH-ISOLATED-SOURCE-DOWNCAST-MISS`: Condition: `self.isolated_source_failures` is `None`, `member` is absent from `Some(isolated)`, `member`'s isolated failure is a `FamilyRefusalDetail`, or its boxed opaque member error is not of concrete type `E`.
//!   Decision: `Option::and_then` over `NonEmptyDiscoverySourceFailures::downcast_member_source::<E>(member)` returns `None`.
//!   Dependency: `NonEmptyDiscoverySourceFailures::downcast_member_source` from [`crate::error`].
//!   Outcome: returns `None`.

mod execution;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_clean_union;
#[cfg(test)]
mod test_exhaustion_and_conflicts;
#[cfg(test)]
mod test_isolation_and_exhaustion;
#[cfg(test)]
mod test_preflight_and_abort;
#[cfg(test)]
mod test_stage_acceptance_refusals;
mod validation;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::admit_peers::{AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload, admit_peers};
use crate::declaration::{DiscoveryIdentifier, DiscoveryMemberCandidateBatch};
use crate::error::{
    DiscoveryCandidateSourceFailureMap, DiscoveryDisposition, DiscoveryError,
    DiscoveryExhaustedSourcesErrorParams, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams, DiscoverySourceAggregationError,
    NonEmptyDiscoverySourceFailures, NonEmptyDiscoverySourceFailuresConstructorParams,
};

use self::execution::{poll_configured_member_futures, prepare_concurrent_dispatch};
pub use self::interface::{
    AggregateDiscoveryDeps, AggregateDiscoveryFn, AggregateDiscoveryFuture,
    AggregateDiscoveryParams, AggregateDiscoveryPayload, AggregateDiscoveryReturn,
    AggregateDiscoverySuccessReturn, DiscoveryMemberDeclarationMap, DiscoveryMemberPortMap,
};
use self::interface::{
    ConcurrentPollCompletion, MemberBatchValidationContext, PreparedConcurrentDispatch,
    ResolvedMemberOutcome,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AggregateDiscoveryDepsOverrides, AggregateDiscoveryParamsOverrides,
    AggregateDiscoveryPayloadOverrides, AggregateDiscoverySuccessReturnOverrides,
    build_aggregate_discovery_deps, build_aggregate_discovery_params,
    build_aggregate_discovery_payload, build_aggregate_discovery_success_return,
    mock_aggregate_discovery,
};
use self::telemetry::{
    build_stage_span, emit_isolated_source_event, emit_stage_completion_event,
    emit_stage_error_event,
};
use self::validation::validate_resolved_member_batch;

impl AggregateDiscoverySuccessReturn {
    /// Downcasts `member`'s isolated non-authoritative opaque member source error to `&E` when `self.isolated_source_failures` holds runtime type `E` under `member` (`SW-02`).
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

/// Polls every configured [`crate::port::IDiscoveryPort::invoke`] future concurrently without holding any lock guard, borrowed cell, or `!Send` span guard across `.await`, isolating failing non-authoritative sources while unioning honest sibling candidates in arrival order (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02, BRANCH-PARTIAL-SOURCE-ISOLATION-WITH-SIBLING-SUCCESS, BRANCH-ISOLATED-SOURCE-DOWNCAST-HIT, BRANCH-ISOLATED-SOURCE-DOWNCAST-MISS
/// // Contract: aggregate_discovery polls configured discovery ports concurrently lock-free across .await, isolates a failing PreEffectFailure sibling with opaque member-source downcasting preserved, and admits the honest sibling's candidate peers.
/// // Arrange: a GlobalUnicast stage plan configuring Dht and Tracker over a BitTorrentV1RootOnly query where Dht fails with a PreEffectFailure DiscoveryDeclarationError::EmptyQueryLocators opaque member source and Tracker emits 1.1.1.1:6881.
/// // Act: invoke aggregate_discovery and poll the returned Send AggregateDiscoveryFuture to completion.
/// // Assert: succeeded_sources is {Tracker}, candidate_peer_set holds 1 admitted peer, downcast_isolated_member_source recovers Dht's DiscoveryDeclarationError, and downcast_isolated_member_source returns None on Tracker.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use discovery_port::aggregate::{
///     AggregateDiscoveryDeps, AggregateDiscoveryParams, AggregateDiscoveryPayload,
///     DiscoveryMemberDeclarationMap, DiscoveryMemberPortMap, aggregate_discovery,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryCrashRepetition, DiscoveryDeclaration,
///     DiscoveryDeclarationConstructorParams, DiscoveryDeclarationError, DiscoveryEffectPosture,
///     DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInvocationEnvelope,
///     DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryMemberCandidateBatch,
///     DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
///     SingleDiscoveryLocatorQueryParams, SingleDiscoveryMemberCandidateBatchParams,
/// };
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
/// };
/// use discovery_port::port::{DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort};
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, CandidatePeerEndpoint, CandidatePeerForm,
///     CandidatePeerPolicy, CandidatePeerProduct, CandidatePeerProductConstructorParams,
///     CandidatePeerView, DiscoverySourceId, Ipv4PeerEndpoint, SwarmCodecKind, SwarmLocatorForm,
///     SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParams,
///     SwarmLocatorTargetView, SwarmLocatorView,
/// };
///
/// struct FailingDhtPort;
///
/// impl IDiscoveryPort for FailingDhtPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: DiscoveryPortParams,
///         _payload: DiscoveryInvocationPayload,
///     ) -> DiscoveryPortCallFuture<'a> {
///         Box::pin(std::future::ready(Err(DiscoveryError::from_member_source(
///             DiscoveryMemberSourceErrorParams {
///                 disposition: DiscoveryDisposition::PreEffectFailure,
///                 member: DiscoveryIdentifier::Dht,
///                 source: Box::new(DiscoveryDeclarationError::EmptyQueryLocators),
///             },
///         ))))
///     }
/// }
///
/// struct HonestTrackerPort {
///     batch: DiscoveryMemberCandidateBatch,
/// }
///
/// impl IDiscoveryPort for HonestTrackerPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: DiscoveryPortParams,
///         _payload: DiscoveryInvocationPayload,
///     ) -> DiscoveryPortCallFuture<'a> {
///         let batch = self.batch.clone();
///         Box::pin(std::future::ready(Ok(batch)))
///     }
/// }
///
/// // Arrange
/// let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x7B_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: SwarmLocatorForm::BitTorrentV1RootOnly {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     },
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::RootOnly { object_root },
///         addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
///             btih: [0x4C_u8; BTIH_V1_BYTE_LENGTH],
///             magnet_uri: format!("magnet:?xt=urn:btih:{}", "4c".repeat(BTIH_V1_BYTE_LENGTH)),
///         }),
///     },
/// })?;
/// let query = DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams {
///     locator,
/// });
/// let query_form = query.query_form();
/// let tracker_candidate = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form: CandidatePeerForm::GlobalUnicastAdmitted {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     },
///     view: CandidatePeerView {
///         source_id: DiscoverySourceId::Tracker,
///         object_root,
///         endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///             octets: [1, 1, 1, 1],
///             port: 6_881,
///         }),
///     },
/// })?;
/// let tracker_batch = DiscoveryMemberCandidateBatch::from_single_candidate(
///     SingleDiscoveryMemberCandidateBatchParams {
///         source: DiscoveryIdentifier::Tracker,
///         candidate: tracker_candidate,
///     },
/// );
/// let dht_declaration = DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
///     identifier: DiscoveryIdentifier::Dht,
///     accepted_query_forms: BTreeSet::from([query_form]),
///     emission_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
///     supported_output_codecs: BTreeSet::from([SwarmCodecKind::FieldFrame]),
///     max_candidates_per_query: 16,
///     inner_service_expectation: DiscoveryInnerServiceExpectation::None,
///     effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///     crash_repetition: DiscoveryCrashRepetition::SafeIdempotentRetry,
///     can_raise_post_admission_failure: true,
/// })?;
/// let tracker_declaration = DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
///     identifier: DiscoveryIdentifier::Tracker,
///     accepted_query_forms: BTreeSet::from([query_form]),
///     emission_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
///     supported_output_codecs: BTreeSet::from([SwarmCodecKind::FieldFrame]),
///     max_candidates_per_query: 16,
///     inner_service_expectation: DiscoveryInnerServiceExpectation::None,
///     effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///     crash_repetition: DiscoveryCrashRepetition::SafeIdempotentRetry,
///     can_raise_post_admission_failure: true,
/// })?;
/// let declarations = DiscoveryMemberDeclarationMap::from([
///     (DiscoveryIdentifier::Dht, dht_declaration),
///     (DiscoveryIdentifier::Tracker, tracker_declaration),
/// ]);
/// let stage_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([
///             DiscoveryIdentifier::Dht,
///             DiscoveryIdentifier::Tracker,
///         ]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::FieldFrame,
///         max_candidates_per_source: 16,
///         max_aggregated_candidates: 32,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let dht_port: Arc<dyn IDiscoveryPort> = Arc::new(FailingDhtPort);
/// let tracker_port: Arc<dyn IDiscoveryPort> =
///     Arc::new(HonestTrackerPort { batch: tracker_batch });
/// let deps = AggregateDiscoveryDeps {
///     members: DiscoveryMemberPortMap::from([
///         (DiscoveryIdentifier::Dht, dht_port),
///         (DiscoveryIdentifier::Tracker, tracker_port),
///     ]),
/// };
///
/// // Act
/// let mut fut = aggregate_discovery(
///     &deps,
///     AggregateDiscoveryParams {
///         declarations,
///         stage_plan,
///         seeder_map_chain_service: None,
///     },
///     AggregateDiscoveryPayload {
///         invocation: DiscoveryInvocationPayload {
///             idempotency_key: key,
///             envelope: DiscoveryInvocationEnvelope::Fresh(query),
///         },
///         existing_peer_set: None,
///     },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(Ok(outcome)) = fut.as_mut().poll(&mut cx) else {
///     return Err("expected Ready(Ok(_))".into());
/// };
///
/// // Assert
/// assert_eq!(outcome.succeeded_sources, BTreeSet::from([DiscoveryIdentifier::Tracker]));
/// assert_eq!(outcome.candidate_peer_set.candidates().len(), 1);
/// assert_eq!(
///     outcome.downcast_isolated_member_source::<DiscoveryDeclarationError>(
///         DiscoveryIdentifier::Dht
///     ),
///     Some(&DiscoveryDeclarationError::EmptyQueryLocators)
/// );
/// assert_eq!(
///     outcome.downcast_isolated_member_source::<DiscoveryDeclarationError>(
///         DiscoveryIdentifier::Tracker
///     ),
///     None
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn aggregate_discovery<'a>(
    deps: &'a AggregateDiscoveryDeps,
    params: AggregateDiscoveryParams,
    payload: AggregateDiscoveryPayload,
) -> AggregateDiscoveryFuture<'a> {
    let span = build_stage_span(&params.stage_plan, &payload.invocation.idempotency_key);
    Box::pin(async move {
        let idempotency_key = payload.invocation.idempotency_key;
        let prepared = span.in_scope(|| prepare_concurrent_dispatch(deps, &params, &payload))?;
        let PreparedConcurrentDispatch {
            query,
            accepted_forms,
            in_flight,
        } = prepared;

        let completion = poll_configured_member_futures(in_flight, &span).await?;
        let ConcurrentPollCompletion {
            resolved_outcomes,
            poll_pass_count,
        } = completion;

        span.in_scope(|| {
            let validation_ctx = MemberBatchValidationContext {
                params: &params,
                accepted_forms: &accepted_forms,
                query: &query,
                idempotency_key,
            };
            let mut succeeded_sources = BTreeSet::new();
            let mut arrival_ordered_valid_batches: Vec<DiscoveryMemberCandidateBatch> =
                Vec::with_capacity(resolved_outcomes.len());
            let mut candidate_failures: DiscoveryCandidateSourceFailureMap = BTreeMap::new();

            for resolved in resolved_outcomes {
                match resolved {
                    ResolvedMemberOutcome::PortFailure {
                        invoked_member,
                        error,
                    } => {
                        emit_isolated_source_event(invoked_member, &error, poll_pass_count);
                        candidate_failures.insert(invoked_member, error);
                    }
                    ResolvedMemberOutcome::Batch {
                        invoked_member,
                        batch,
                    } => match validate_resolved_member_batch(
                        &validation_ctx,
                        invoked_member,
                        &batch,
                    ) {
                        Ok(()) => {
                            succeeded_sources.insert(invoked_member);
                            arrival_ordered_valid_batches.push(batch);
                        }
                        Err(batch_err) => {
                            emit_isolated_source_event(invoked_member, &batch_err, poll_pass_count);
                            candidate_failures.insert(invoked_member, batch_err);
                        }
                    },
                }
            }

            let isolated_source_failures = if candidate_failures.is_empty() {
                None
            } else {
                let synthesized_disposition = candidate_failures
                    .values()
                    .map(DiscoveryError::disposition)
                    .max()
                    .unwrap_or(DiscoveryDisposition::ValueRefusal);
                match NonEmptyDiscoverySourceFailures::try_new(
                    NonEmptyDiscoverySourceFailuresConstructorParams {
                        failures: candidate_failures,
                    },
                ) {
                    Ok(validated_failures) => {
                        if succeeded_sources.is_empty() {
                            let exhausted_err = DiscoveryError::from_exhausted_sources(
                                DiscoveryExhaustedSourcesErrorParams {
                                    exhausted: validated_failures,
                                },
                            );
                            emit_stage_error_event(
                                &exhausted_err,
                                "all_configured_sources_exhausted",
                                poll_pass_count,
                            );
                            return Err(exhausted_err);
                        }
                        Some(validated_failures)
                    }
                    Err(aggregation_err) => {
                        let offending_member = match aggregation_err {
                            DiscoverySourceAggregationError::EmptySourceFailures => None,
                            DiscoverySourceAggregationError::NestedExhaustedSources { member } => {
                                Some(member)
                            }
                            DiscoverySourceAggregationError::MemberKeyMismatch {
                                expected_member,
                                ..
                            } => Some(expected_member),
                        };
                        let err = DiscoveryError::from_refusal_detail(
                            DiscoveryRefusalDetailErrorParams {
                                disposition: synthesized_disposition,
                                member: offending_member,
                                detail: DiscoveryRefusalDetail::SourceAggregation(aggregation_err),
                            },
                        );
                        emit_stage_error_event(
                            &err,
                            "source_failure_attribution_conflict",
                            poll_pass_count,
                        );
                        return Err(err);
                    }
                }
            };

            let union_outcome = admit_peers(
                &AdmitPeersDeps,
                AdmitPeersParams {
                    stage_plan: params.stage_plan.clone(),
                    expected_member_forms: accepted_forms.member_output_forms.clone(),
                },
                AdmitPeersPayload {
                    query,
                    existing_peer_set: payload.existing_peer_set,
                    batches: arrival_ordered_valid_batches,
                },
            )?;

            let success_return = AggregateDiscoverySuccessReturn {
                accepted_forms,
                candidate_peer_set: union_outcome.candidate_peer_set,
                expected_object_root: union_outcome.expected_object_root,
                succeeded_sources,
                isolated_source_failures,
                newly_admitted_count: union_outcome.newly_admitted_count,
                duplicate_count: union_outcome.duplicate_count,
                capacity_dropped_count: union_outcome.capacity_dropped_count,
            };
            emit_stage_completion_event(&success_return, poll_pass_count);
            Ok(success_return)
        })
    })
}
