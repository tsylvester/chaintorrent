//! Static member declaration and pre-fold chain service-read declaration collection envelope with pre-fold declaration-graph inner-selection cycle checking.
//!
//! Dependencies:
//! - [`crate::error`]
//! - [`crate::plan_intake`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::piece_geometry`]
//! - [`protocol_products::merkle_commitment`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::swarm_locators`]
//! - [`protocol_products::credential_forms`]
//! - [`protocol_products::capsule_and_key_forms`]
//! - [`protocol_products::envelope_and_pop_forms`]
//! - [`protocol_products::delivery_statements`]
//! - [`protocol_products::intent_and_voucher_forms`]
//! - [`protocol_products::compatibility_suite`]
//! - [`artifact_verifier_port::declaration`]
//! - [`at_rest_cipher_port::declaration`]
//! - [`cas_port::declaration`]
//! - [`chain_forms_port::declaration`]
//! - [`chain_port::ledger_views`]
//! - [`chain_port::declaration`]
//! - [`chain_port::error`]
//! - [`chain_port::port`]
//! - [`cipher_port::declaration`]
//! - [`claim_stage_port::declaration`]
//! - [`claim_verifier_port::declaration`]
//! - [`clock_port::declaration`]
//! - [`consumption_stage_port::declaration`]
//! - [`credential_store_port::declaration`]
//! - [`custody_port::declaration`]
//! - [`delivery_stage_port::declaration`]
//! - [`discovery_port::declaration`]
//! - [`entropy_port::declaration`]
//! - [`envelope_port::declaration`]
//! - [`filesystem_port::declaration`]
//! - [`firewall_port::declaration`]
//! - [`first_finder_stage_port::declaration`]
//! - [`hashing_port::declaration`]
//! - [`idempotency_store_port::declaration`]
//! - [`identity_port::declaration`]
//! - [`identity_stage_port::declaration`]
//! - [`ingest_port::declaration`]
//! - [`install_stage_port::declaration`]
//! - [`ipc_port::declaration`]
//! - [`kdf_port::declaration`]
//! - [`kem_port::declaration`]
//! - [`lifecycle_port::declaration`]
//! - [`operator_escalation_port::declaration`]
//! - [`package_host_port::declaration`]
//! - [`pairing_stage_port::declaration`]
//! - [`payment_port::declaration`]
//! - [`platform_paths_port::declaration`]
//! - [`proof_port::declaration`]
//! - [`publish_stage_port::declaration`]
//! - [`publisher_proof_port::declaration`]
//! - [`redirect_port::declaration`]
//! - [`resolution_stage_port::declaration`]
//! - [`seed_host_port::declaration`]
//! - [`sidecar_stage_port::derivation_context`]
//! - [`sidecar_stage_port::declaration`]
//! - [`signature_port::declaration`]
//! - [`storage_port::declaration`]
//! - [`submission_port::declaration`]
//! - [`transport_port::declaration`]
//! - [`wallet_port::declaration`]
//!
//! This orchestrator folder sits directly above [`crate::error`] and [`crate::plan_intake`] with zero `canonical-codec`, concrete-only algebraic-capability, concrete, or adapter dependencies, and owns the pre-fold declaration-graph inner-selection cycle check and the closed static plus pre-fold `chain-port` service-read declaration collection envelope consumed by `plan-orchestrator/fold` and composition roots.
//! Separating the pure synchronous cycle check over `AdmittedPlanDocument` and `DeclaredInnerSelections` from pre-fold `chain-port` service-declaration collection (`CollectedChainServiceDeclaration`, `CollectedChainServiceDeclarations`) and envelope assembly (`DeclarationCollectionEnvelope`) guarantees that any declaration-graph cycle is refused with `CompositionRefusal` before any adapter session opens, and that no static declaration can impersonate a pre-fold service-read `ChainMemberDeclaration`.
//! Every `CompositionRefusal` produced by this folder is constructed infallibly through `CompositionRefusal::from_fold_violation` over `ValidatedFoldCompositionRefusalDetail` (using `BoundedFamilyCyclePath::from_simple_cycle` for simple family cycles over the closed `46`-family set), and every `chain-port` read refusal is lifted intact into `crate::error::ServiceDeclarationRefusal` preserving the uniquely owned opaque `chain_port::error::ServiceDeclarationRefusal` source for typed reference downcasting without panics, `unwrap`, `expect`, or synthetic fallback errors.
//!
//! Architectural surface and owned types (with zero production `Default` implementations, checked integer arithmetic on every production count, and `BTreeSet`/`BTreeMap` for all unordered closed-set collections):
//! - Declared graph and collection bounds (preventing quadratic inner-selection fan-out and unbounded envelope allocation):
//!   - `MAX_DECLARED_GRAPH_MEMBERS: usize = 256` (exceeds all concrete and adapter member selections across all `46` upstream family ports while bounding reachable member sets and DFS traversal state).
//!   - `MAX_INNER_SELECTIONS_PER_MEMBER: usize = 64` (exceeds all `46` upstream families plus multi-member families such as `signature-port` and `discovery-port` while bounding per-member out-degree).
//!   - `MAX_COLLECTED_CHAIN_DECLARATIONS: usize = 2` (matches `ChainIdentifier::ALL.len()` across `Base` and `ChainPq` in [`chain_port::ledger_views`], bounding pre-fold service-read chain declarations in one envelope).
//! - Closed-set identifier `DeclarationOriginKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`):
//!   - Variants in strictly ascending `Ord` order (`ALL: [Self; 2] = [Self::StaticPackage, Self::PreFoldServiceRead]`): `StaticPackage` (`"static_package"`) and `PreFoldServiceRead` (`"pre_fold_service_read"`).
//!   - Exposes total canonical lowercase snake-case `const fn name(self) -> &'static str` and total family projection `const fn for_family(family: OrchestratorFamilyIdentifier) -> Self` mapping `OrchestratorFamilyIdentifier::Chain` to `PreFoldServiceRead` and all `45` other `OrchestratorFamilyIdentifier` variants to `StaticPackage`.
//! - Secret-free uniquely owned primitive validation error `DeclarationGraphPrimitiveError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, omitting `Default`):
//!   - Bounds and duplicate variants: `InnerSelectionsExceedMaximum { member_family: OrchestratorFamilyIdentifier, actual_count: usize, max_count: usize }` and `DuplicateStaticDeclaration { family: OrchestratorFamilyIdentifier }`.
//!   - Upstream static-declaration validation variants (each surfaced unchanged via `std::error::Error::source`): `ChainFormsDeclaration(ChainFormsDeclarationError)` (from [`chain_forms_port::declaration`]) and `PaymentDeclaration(PaymentDeclarationError)` (from [`payment_port::declaration`]).
//! - Named collection aliases (eliminating nested generics in public signatures):
//!   - `MemberInnerSelectionSet = BTreeSet<AdmittedMemberSelection>`, `MemberInnerSelectionMap = BTreeMap<AdmittedMemberSelection, MemberInnerSelectionSet>`, `StageMemberSelectionMap = BTreeMap<StageId, AdmittedMemberSelection>`, `MemberStageAttributionMap = BTreeMap<AdmittedMemberSelection, StageId>`, `StaticMemberDeclarationMap = BTreeMap<AdmittedMemberSelection, StaticMemberDeclaration>`, and `ChainServiceDeclarationMap = BTreeMap<ChainIdentifier, CollectedChainServiceDeclaration>`.
//! - Pre-fold inner-selection descriptor table `DeclaredInnerSelections` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`):
//!   - Holds private `edges: MemberInnerSelectionMap` where every member's target set has cardinality `<= MAX_INNER_SELECTIONS_PER_MEMBER` (`64`).
//!   - Constructed at boundaries via `DeclaredInnerSelections::try_new(params: DeclaredInnerSelectionsConstructorParams) -> DeclaredInnerSelectionsReturn` (`DeclaredInnerSelectionsConstructorParams { pub edges: MemberInnerSelectionMap }`, `DeclaredInnerSelectionsReturn = Result<DeclaredInnerSelections, DeclarationGraphPrimitiveError>`) or infallibly for an empty graph via `DeclaredInnerSelections::empty(params: EmptyDeclaredInnerSelectionsParams) -> Self` (`EmptyDeclaredInnerSelectionsParams {}`, zero runtime checks).
//!   - Exposes `edges(&self) -> &MemberInnerSelectionMap` and `inner_selections_for(&self, member: AdmittedMemberSelection) -> Option<&MemberInnerSelectionSet>`.
//! - Primary standalone four-slot entrypoint `check_declaration_graph_cycles` (`CheckDeclarationGraphCyclesFn = fn(&CheckDeclarationGraphCyclesDeps, CheckDeclarationGraphCyclesParams, CheckDeclarationGraphCyclesPayload<'_>) -> CheckDeclarationGraphCyclesReturn`, `CheckDeclarationGraphCyclesReturn = Result<AcyclicDeclarationGraph, CompositionRefusal>`):
//!   - `CheckDeclarationGraphCyclesDeps {}` (fieldless struct supplying the `deps` slot with zero process-boundary collaborators because cycle checking executes purely over admitted plan selections and declared inner selections before any service session opens).
//!   - `CheckDeclarationGraphCyclesParams { pub inner_selections: DeclaredInnerSelections }` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`).
//!   - `CheckDeclarationGraphCyclesPayload<'a> { pub admitted_plan: &'a AdmittedPlanDocument }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, omitting `Default`) borrowing the admitted plan from [`crate::plan_intake`].
//!   - Walks every stage's `AdmittedMemberSelection` in ascending `StageId` order transitively through `params.inner_selections` in ascending `AdmittedMemberSelection` order, tracking both active ancestor members and active ancestor families plus per-member transitive reachable family sets so both direct/multi-hop member cycles and cross-member same-family cycles (`F(m1) -> ... -> F(m2)`) are detected soundly and deterministically.
//!   - Refuses the first detected cycle infallibly via `BoundedFamilyCyclePath::from_simple_cycle` and `CompositionRefusal::from_fold_violation` (`ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle { family_cycle }`) from [`crate::error`], and emits secret-free `tracing` spans and structured outcome events recording plan name, stage count, reachable member count, or detected family cycle length and recovery action without ever logging raw parameter values or secrets.
//! - Validated cycle-free declaration graph `AcyclicDeclarationGraph` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`):
//!   - Produced exclusively by `check_declaration_graph_cycles` (making an unverified declaration graph unrepresentable downstream).
//!   - Holds private `selected_stage_members: StageMemberSelectionMap`, `reachable_members: MemberInnerSelectionSet`, `inner_selections_by_member: MemberInnerSelectionMap` (scoped strictly to `reachable_members`), `attributing_stages: MemberStageAttributionMap` (mapping each reachable member to the lowest ascending `StageId` whose selected member reaches it), and `deepest_first_construction_order: Vec<AdmittedMemberSelection>` (post-order topological sequence listing deepest inner selections before their callers, each reachable member appearing once, where `Vec` preserves post-order construction and reverse-order teardown sequence).
//!   - Exposes `selected_stage_members(&self) -> &StageMemberSelectionMap`, `reachable_members(&self) -> &MemberInnerSelectionSet`, `inner_selections_by_member(&self) -> &MemberInnerSelectionMap`, `deepest_first_construction_order(&self) -> &[AdmittedMemberSelection]`, `attributing_stage_for_member(&self, member: AdmittedMemberSelection) -> Option<&StageId>`, `required_static_members(&self) -> MemberInnerSelectionSet` (members whose `DeclarationOriginKind::for_family` is `StaticPackage`), and `required_chain_service_members(&self) -> BTreeSet<ChainIdentifier>` (every reachable `AdmittedMemberSelection::Chain(chain_id)`).
//! - Closed `45`-family static member declaration union `StaticMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`, variants declared in strictly ascending `OrchestratorFamilyIdentifier::ALL` order while structurally excluding `OrchestratorFamilyIdentifier::Chain` so a static declaration can never impersonate a pre-fold service-read `ChainMemberDeclaration`):
//!   - Carries each owning upstream family port's boxed declaration value (`Box<...>` bounding enum stack footprint):
//!     - `ArtifactVerifier(Box<ArtifactVerifierDeclaration>)`, `AtRestCipher(Box<AtRestCipherDeclaration>)`, `Cas(Box<CasMemberDeclaration>)`, `ChainForms(Box<ChainFormsDeclaration>)`, `Cipher(Box<CipherMemberDeclaration>)`, `ClaimStage(Box<ClaimStageMemberDeclaration>)`, `ClaimVerifier(Box<ClaimVerifierMemberDeclaration>)`, `Clock(Box<ClockDeclaration>)`, `ConsumptionStage(Box<ConsumptionStageMemberDeclaration>)`, `CredentialStore(Box<CredentialStoreDeclaration>)`, `Custody(Box<CustodyMemberDeclaration>)`, `DeliveryStage(Box<DeliveryStageMemberDeclaration>)`, `Discovery(Box<DiscoveryDeclaration>)`, `Entropy(Box<EntropyDeclaration>)`, `Envelope(Box<EnvelopeMemberDeclaration>)`.
//!     - `Filesystem(Box<FilesystemDeclaration>)`, `Firewall(Box<FirewallMemberDeclaration>)`, `FirstFinderStage(Box<FirstFinderStageMemberDeclaration>)`, `Hashing(Box<HashingMemberDeclaration>)`, `IdempotencyStore(Box<IdempotencyStoreDeclaration>)`, `Identity(Box<IdentityMemberDeclaration>)`, `IdentityStage(Box<IdentityStageMemberDeclaration>)`, `Ingest(Box<IngestMemberDeclaration>)`, `InstallStage(Box<InstallStageMemberDeclaration>)`, `Ipc(Box<IpcMemberDeclaration>)`, `Kdf(Box<KdfMemberDeclaration>)`, `Kem(Box<KemMemberDeclaration>)`, `Lifecycle(Box<LifecycleMemberDeclaration>)`, `OperatorEscalation(Box<OperatorEscalationMemberDeclaration>)`, `PackageHost(Box<PackageHostMemberDeclaration>)`.
//!     - `PairingStage(Box<PairingStageDeclaration>)`, `Payment(Box<PaymentMemberDeclaration>)`, `PlatformPaths(Box<PlatformPathsMemberDeclaration>)`, `Proof(Box<DeliveryProofMemberDeclaration>)`, `PublishStage(Box<PublishStageMemberDeclaration>)`, `PublisherProof(Box<PublisherProofMemberDeclaration>)`, `Redirect(Box<RedirectMemberDeclaration>)`, `ResolutionStage(Box<ResolutionStageMemberDeclaration>)`, `SeedHost(Box<SeedHostDeclaration>)`, `SidecarStage(Box<SidecarStageMemberDeclaration>)`, `Signature(Box<SignatureMemberDeclaration>)`, `Storage(Box<StorageDeclaration>)`, `Submission(Box<SubmissionMemberDeclaration>)`, `Transport(Box<TransportDeclaration>)`, and `Wallet(Box<WalletMemberDeclaration>)`.
//!   - Exposes `const fn family(&self) -> OrchestratorFamilyIdentifier`, `fn selection(&self) -> AdmittedMemberSelection` (projecting each variant's upstream member identifier into [`crate::plan_intake`]'s `AdmittedMemberSelection`), and `fn intrinsic_inner_families(&self) -> BTreeSet<OrchestratorFamilyIdentifier>`:
//!     - Maps every family that declares inner family dependencies in its upstream declaration (`AtRestCipher`, `ClaimStage`, `ConsumptionStage`, `DeliveryStage`, `Discovery` on `SeederMapChainLocators`, `FirstFinderStage`, `IdentityStage`, `Ingest`, `InstallStage`, `OperatorEscalation`, `PackageHost`, `PairingStage`, `PublishStage`, `ResolutionStage`, `SeedHost`, `SidecarStage`, `Signature` on `SignatureCollaboratorSet::RandomSource`, `Storage` on `StorageInnerBackingKind::ScopedFilesystem`, and `Wallet`) exhaustively to the exact owning `OrchestratorFamilyIdentifier` set, and returns an empty `BTreeSet` on the remaining `26` leaf or non-inner-selecting static families.
//! - Validated deduplicated static-declaration collection `StaticMemberDeclarationSet` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`):
//!   - Holds private `declarations: StaticMemberDeclarationMap` indexed by each entry's `StaticMemberDeclaration::selection` (making key/declaration mismatch and duplicates unrepresentable).
//!   - Constructed via `StaticMemberDeclarationSet::try_new(params: StaticMemberDeclarationSetConstructorParams) -> StaticMemberDeclarationSetReturn` (`StaticMemberDeclarationSetConstructorParams { pub declarations: Vec<StaticMemberDeclaration> }`, `Result<StaticMemberDeclarationSet, DeclarationGraphPrimitiveError>`), validating `ChainFormsDeclaration::validate` and `PaymentMemberDeclaration::validate` on `ChainForms` and `Payment` entries and refusing duplicate `AdmittedMemberSelection` entries; also constructed infallibly for an empty set via `StaticMemberDeclarationSet::empty(params: EmptyStaticMemberDeclarationSetParams) -> Self` (`EmptyStaticMemberDeclarationSetParams {}`, zero runtime checks).
//!   - Exposes `declarations(&self) -> &StaticMemberDeclarationMap` and `get(&self, selection: AdmittedMemberSelection) -> Option<&StaticMemberDeclaration>`.
//! - Pre-fold read-only `chain-port` service-read declaration wrapper `CollectedChainServiceDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`) and collection `CollectedChainServiceDeclarations` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`):
//!   - `CollectedChainServiceDeclaration` holds private validated `member_declaration: ChainMemberDeclaration` (from [`chain_port::declaration`]) and `observed_head_reference: SettlementReference` (from [`chain_port::ledger_views`]) maintaining `member_declaration.identifier() == observed_head_reference.chain_identifier()`.
//!   - Constructed via `CollectedChainServiceDeclaration::try_new(params: CollectedChainServiceDeclarationConstructorParams) -> CollectedChainServiceDeclarationReturn` (`CollectedChainServiceDeclarationConstructorParams { pub stage_id: Option<StageId>, pub expected_chain: ChainIdentifier, pub output: ReadServiceDeclarationOutput }` over [`chain_port::port`], returning `Result<CollectedChainServiceDeclaration, ServiceDeclarationRefusal>`) and `CollectedChainServiceDeclaration::from_read_result(params: ChainServiceReadResultParams) -> CollectedChainServiceDeclarationReturn` (`ChainServiceReadResultParams { pub stage_id: Option<StageId>, pub expected_chain: ChainIdentifier, pub read_result: ReadServiceDeclarationReturn }`).
//!     Also exposes infallible refusal lifter `CollectedChainServiceDeclaration::lift_chain_refusal(params: LiftChainServiceRefusalParams) -> ServiceDeclarationRefusal` (`LiftChainServiceRefusalParams { pub stage_id: Option<StageId>, pub chain_refusal: chain_port::error::ServiceDeclarationRefusal }` over [`chain_port::error`], mapping `ServiceDeclarationFailureKind` exhaustively to `ServiceDeclarationRefusalKind` and boxing `chain_refusal` unchanged as `source`).
//!   - Exposes `const fn chain_identifier(&self) -> ChainIdentifier`, `const fn selection(&self) -> AdmittedMemberSelection`, `const fn member_declaration(&self) -> &ChainMemberDeclaration`, `const fn service_capabilities(&self) -> &ChainServiceCapabilities`, and `const fn observed_head_reference(&self) -> &SettlementReference`.
//!   - `CollectedChainServiceDeclarations` holds private `declarations: ChainServiceDeclarationMap` (bounded to `MAX_COLLECTED_CHAIN_DECLARATIONS`), exposing `declarations(&self) -> &ChainServiceDeclarationMap` and `get(&self, chain_id: ChainIdentifier) -> Option<&CollectedChainServiceDeclaration>`:
//!     Constructed via `CollectedChainServiceDeclarations::try_new(params: CollectedChainServiceDeclarationsConstructorParams<'_>) -> CollectedChainServiceDeclarationsReturn` (`CollectedChainServiceDeclarationsConstructorParams<'a> { pub acyclic_graph: &'a AcyclicDeclarationGraph, pub declarations: Vec<CollectedChainServiceDeclaration> }`, returning `Result<CollectedChainServiceDeclarations, ServiceDeclarationRefusal>` enforcing exact bijection with `acyclic_graph.required_chain_service_members()` so zero extraneous service sessions are admitted and every required chain read is present), or infallibly via `CollectedChainServiceDeclarations::empty(params: EmptyCollectedChainServiceDeclarationsParams) -> Self` (`EmptyCollectedChainServiceDeclarationsParams {}`).
//! - Unified borrowed declaration view `MemberDeclarationRef<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, omitting `Default`) and sealed pre-fold envelope `DeclarationCollectionEnvelope` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`):
//!   - `MemberDeclarationRef<'a>` (`Static(&'a StaticMemberDeclaration)`, `ChainServiceRead(&'a CollectedChainServiceDeclaration)`) exposes `selection(&self) -> AdmittedMemberSelection`, `const fn family(&self) -> OrchestratorFamilyIdentifier`, `intrinsic_inner_families(&self) -> BTreeSet<OrchestratorFamilyIdentifier>`, `const fn as_static(&self) -> Option<&'a StaticMemberDeclaration>`, and `const fn as_chain_service(&self) -> Option<&'a CollectedChainServiceDeclaration>`.
//!   - `DeclarationCollectionEnvelope` holds private `acyclic_graph: AcyclicDeclarationGraph`, `static_declarations: StaticMemberDeclarationMap` (scoped strictly to `acyclic_graph.required_static_members()`), and `chain_service_declarations: ChainServiceDeclarationMap` (matching `acyclic_graph.required_chain_service_members()`), constructed exclusively via `DeclarationCollectionEnvelope::try_new(params: DeclarationCollectionEnvelopeConstructorParams) -> DeclarationCollectionEnvelopeReturn` (`DeclarationCollectionEnvelopeConstructorParams { pub acyclic_graph: AcyclicDeclarationGraph, pub static_declarations: StaticMemberDeclarationSet, pub chain_service_declarations: CollectedChainServiceDeclarations }`, returning `Result<DeclarationCollectionEnvelope, CompositionRefusal>`).
//!   - `DeclarationCollectionEnvelope::try_new` verifies complete static and chain coverage across every reachable member in `acyclic_graph` and verifies that every collected declaration's `intrinsic_inner_families()` is covered by `acyclic_graph.inner_selections_by_member()` for that member (refusing an uncovered intrinsic inner family that closes a cycle with `DeclarationGraphCycle` or otherwise with `MissingMemberDeclaration`), emitting a secret-free `tracing` summary or refusal event.
//!   - Exposes `acyclic_graph(&self) -> &AcyclicDeclarationGraph`, `static_declarations(&self) -> &StaticMemberDeclarationMap`, `chain_service_declarations(&self) -> &ChainServiceDeclarationMap`, `declaration_for_member(&self, selection: AdmittedMemberSelection) -> Option<MemberDeclarationRef<'_>>`, `declaration_for_stage(&self, stage_id: &StageId) -> Option<MemberDeclarationRef<'_>>`, `chain_service_declaration(&self, chain_id: ChainIdentifier) -> Option<&CollectedChainServiceDeclaration>`, and `deepest_first_construction_order(&self) -> &[AdmittedMemberSelection]`.
//! - Direct workspace instrumentation and `#[cfg(any(test, feature = "test-support"))]` builders and function mock:
//!   - `check_declaration_graph_cycles`, `CollectedChainServiceDeclarations::try_new`, and `DeclarationCollectionEnvelope::try_new` emit secret-free `tracing` spans and structured events directly without logging raw plan parameters, raw RPC payloads, or secrets; `#[cfg(test)]` instrumentation assertions capture and verify spans and events exclusively through `telemetry_capture::capture` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or local capture harness).
//!   - `#[cfg(any(test, feature = "test-support"))]` exports `Option`-override builders (`<Type>Overrides` + `build_<type>`) for every owned struct and parameter struct:
//!     - Graph and cycle-check builders: `DeclaredInnerSelectionsConstructorParams`, `EmptyDeclaredInnerSelectionsParams`, `DeclaredInnerSelections`, `CheckDeclarationGraphCyclesDeps`, `CheckDeclarationGraphCyclesParams`, `CheckDeclarationGraphCyclesPayload` (taking handed `&'a AdmittedPlanDocument`), and `AcyclicDeclarationGraph`.
//!     - Static, chain-service, and envelope builders: `StaticMemberDeclarationSetConstructorParams`, `EmptyStaticMemberDeclarationSetParams`, `StaticMemberDeclarationSet`, `CollectedChainServiceDeclarationConstructorParams`, `LiftChainServiceRefusalParams`, `ChainServiceReadResultParams`, `CollectedChainServiceDeclaration`, `CollectedChainServiceDeclarationsConstructorParams` (taking handed `&'a AcyclicDeclarationGraph`), `EmptyCollectedChainServiceDeclarationsParams`, `CollectedChainServiceDeclarations`, `DeclarationCollectionEnvelopeConstructorParams`, and `DeclarationCollectionEnvelope`.
//!     - Standalone function mock `mock_check_declaration_graph_cycles` matching `CheckDeclarationGraphCyclesFn` with zero extra parameters, plus deterministic `build_static_member_declaration_for_selection` and `build_collected_chain_service_declaration_for_chain` fixture helpers covering all `46` upstream families.
//!
//! Requirements:
//! - `IC-05`
//! - `SI-10`
//!
//! Branches (`DeclarationOriginKind` canonical `Ord` and `ALL` ordering, `name`, and `for_family`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `DeclarationOriginKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion. Decision: derived `Ord` ranks `StaticPackage` ahead of `PreFoldServiceRead` matching `DeclarationOriginKind::ALL`. Dependency: `Ord::cmp`. Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-DECLARATION-ORIGIN-SPELLING`: Condition: `self` is `DeclarationOriginKind::StaticPackage` or `DeclarationOriginKind::PreFoldServiceRead`. Decision: exhaustive `match` maps `StaticPackage` to `"static_package"` and `PreFoldServiceRead` to `"pre_fold_service_read"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-DECLARATION-ORIGIN-FOR-CHAIN`: Condition: `family == OrchestratorFamilyIdentifier::Chain`. Decision: exhaustive `46`-arm `match` classifies `Chain` as requiring pre-fold read-only service-capability collection ahead of the fold. Dependency: none. Outcome: returns `DeclarationOriginKind::PreFoldServiceRead`.
//! - `BRANCH-DECLARATION-ORIGIN-FOR-STATIC`: Condition: `family` is any of the `45` non-`Chain` `OrchestratorFamilyIdentifier` variants. Decision: exhaustive `46`-arm `match` classifies each non-`Chain` family as statically declared by its owning package. Dependency: none. Outcome: returns `DeclarationOriginKind::StaticPackage`.
//!
//! Branches (`DeclarationGraphPrimitiveError::fmt` for `std::fmt::Display` and `DeclarationGraphPrimitiveError::source` for `std::error::Error`):
//! - `BRANCH-PRIMITIVE-ERROR-DISPLAY`: Condition: any `DeclarationGraphPrimitiveError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` formats non-secret family spellings (`OrchestratorFamilyIdentifier::name`), numeric bounds, or delegated secret-free upstream `ChainFormsDeclarationError` / `PaymentDeclarationError` diagnostics. Dependency: `OrchestratorFamilyIdentifier::name`, `ChainFormsDeclarationError::fmt`, `PaymentDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-PRIMITIVE-ERROR-SOURCE-DELEGATE`: Condition: `self` is `ChainFormsDeclaration(inner)` or `PaymentDeclaration(inner)` queried via `std::error::Error::source`. Decision: exhaustive `match` exposes the carried upstream declaration error reference unchanged. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-PRIMITIVE-ERROR-SOURCE-LOCAL`: Condition: `self` is `InnerSelectionsExceedMaximum` or `DuplicateStaticDeclaration` queried via `std::error::Error::source`. Decision: exhaustive `match` reports zero underlying error source. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`DeclaredInnerSelections::try_new`, `empty`, `edges`, and `inner_selections_for`):
//! - `BRANCH-INNER-SELECTIONS-EXCEEDS-MAX`: Condition: at least one `(member, targets)` entry in `params.edges` (inspected in ascending `BTreeMap` order) satisfies `targets.len() > MAX_INNER_SELECTIONS_PER_MEMBER` (`64`). Decision: rejects oversized inner-selection fan-out fail-closed before graph traversal. Dependency: none. Outcome: returns `Err(DeclarationGraphPrimitiveError::InnerSelectionsExceedMaximum { member_family: member.family(), actual_count: targets.len(), max_count: MAX_INNER_SELECTIONS_PER_MEMBER })`.
//! - `BRANCH-INNER-SELECTIONS-VALID-AND-ACCESSORS`: Condition: every `(member, targets)` entry in `params.edges` satisfies `targets.len() <= MAX_INNER_SELECTIONS_PER_MEMBER`, or `DeclaredInnerSelections::empty` is called, or an admitted `DeclaredInnerSelections` is inspected via `edges` or `inner_selections_for`. Decision: stores validated edges privately (empty `BTreeMap` in `empty` with zero runtime checks) and returns shared references via `edges` and `BTreeMap::get`. Dependency: `BTreeMap::get`. Outcome: returns `Ok(DeclaredInnerSelections)`, `DeclaredInnerSelections`, `&MemberInnerSelectionMap`, or `Option<&MemberInnerSelectionSet>`.
//!
//! Branches (`check_declaration_graph_cycles`):
//! - `BRANCH-CYCLE-CHECK-SELF-LOOP`: Condition: a reachable member `M` (reached from a stage selection in `payload.admitted_plan.stages()`) declares an inner selection target `T` in `params.inner_selections` with `T.family() == M.family()` (either `T == M` or a distinct member of the same family). Decision: detects immediate self-family cycle on the active family recursion stack ahead of visiting `T`, builds the two-element cycle `[M.family(), M.family()]` infallibly via `BoundedFamilyCyclePath::from_simple_cycle` and `CompositionRefusal::from_fold_violation`, and emits a secret-free `tracing` refusal event. Dependency: `AdmittedPlanDocument::stages`, `BoundedFamilyCyclePath::from_simple_cycle`, `CompositionRefusal::from_fold_violation`, and `tracing`. Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle { family_cycle }` equal to `[M.family(), M.family()]`.
//! - `BRANCH-CYCLE-CHECK-MULTI-HOP-OR-CROSS-MEMBER-FAMILY-CYCLE`:
//!   Condition: DFS from `payload.admitted_plan.stages()` in ascending `StageId` and ascending `AdmittedMemberSelection` order reaches an edge `U -> V` where `V.family()` already lies on the active family ancestor stack (direct multi-hop cycle `A -> B -> ... -> A`) or where an already-completed member `V` reaches a family `F` on the active family ancestor stack via `V`'s cached transitive reachable family set (cross-member same-family cycle `F(m1) -> ... -> V -> ... -> F(m2)`).
//!   Decision: extracts the simple closing family cycle `[F, ..., F]` in deterministic traversal order, wraps it infallibly via `BoundedFamilyCyclePath::from_simple_cycle` and `CompositionRefusal::from_fold_violation`, and emits a secret-free `tracing` refusal event.
//!   Dependency: `AdmittedPlanDocument::stages`, `BoundedFamilyCyclePath::from_simple_cycle`, `CompositionRefusal::from_fold_violation`, and `tracing`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle { family_cycle }`.
//! - `BRANCH-CYCLE-CHECK-ACYCLIC-ADMITTED`: Condition: every transitive walk from every stage's `AdmittedMemberSelection` in `payload.admitted_plan.stages()` through `params.inner_selections` terminates with zero member-level or family-level cycles (including plans with zero inner selections and plans where one member selects multiple distinct members of one acyclic inner family such as two `SignatureIdentifier` schemes). Decision: records `selected_stage_members`, `reachable_members`, scoped `inner_selections_by_member`, deterministic lowest-`StageId` `attributing_stages`, and post-order `deepest_first_construction_order` (deepest inner selections preceding their callers, each reachable member appearing once) inside `AcyclicDeclarationGraph`, and emits a secret-free `tracing` admission summary event. Dependency: `AdmittedPlanDocument::stages`, `AdmittedMemberSelection::family`, and `tracing`. Outcome: returns `Ok(AcyclicDeclarationGraph)`.
//!
//! Branches (`AcyclicDeclarationGraph` accessors):
//! - `BRANCH-ACYCLIC-GRAPH-ACCESSORS`: Condition: `AcyclicDeclarationGraph` is queried via `selected_stage_members`, `reachable_members`, `inner_selections_by_member`, `deepest_first_construction_order`, `attributing_stage_for_member`, `required_static_members`, or `required_chain_service_members`. Decision: borrows private validated collections (`BTreeMap::get` for `attributing_stage_for_member`) and partitions `reachable_members` deterministically through `DeclarationOriginKind::for_family(member.family())` into static members (`StaticPackage`) and `ChainIdentifier` members (`PreFoldServiceRead`). Dependency: `DeclarationOriginKind::for_family` and `BTreeMap::get`. Outcome: returns `&StageMemberSelectionMap`, `&MemberInnerSelectionSet`, `&MemberInnerSelectionMap`, `&[AdmittedMemberSelection]`, `Option<&StageId>`, `MemberInnerSelectionSet`, or `BTreeSet<ChainIdentifier>`.
//!
//! Branches (`StaticMemberDeclaration::family`, `StaticMemberDeclaration::selection`, and `StaticMemberDeclaration::intrinsic_inner_families`):
//! - `BRANCH-STATIC-DECL-FAMILY-AND-SELECTION`: Condition: `self` is any of the `45` closed non-`Chain` `StaticMemberDeclaration` variants. Decision: exhaustive `45`-arm `match` maps each variant to its owning `OrchestratorFamilyIdentifier` and wraps the carried upstream declaration's member identifier into the matching `AdmittedMemberSelection` variant. Dependency: each upstream declaration's member-identifier getter (`identifier`, `member_identifier`, `member_id`, or `member`). Outcome: returns the exact `OrchestratorFamilyIdentifier` and `AdmittedMemberSelection`.
//! - `BRANCH-STATIC-DECL-INTRINSIC-INNER-FAMILIES`: Condition: `self` is any of the `45` closed `StaticMemberDeclaration` variants queried via `intrinsic_inner_families`.
//!   Decision: exhaustive `45`-arm `match` projects every declared inner-family dependency set across all `19` inner-selecting static families into `BTreeSet<OrchestratorFamilyIdentifier>`, and returns an empty `BTreeSet` on the remaining `26` leaf static families:
//!   `AtRestCipher` (`AtRestInnerDependencyKind`), `ClaimStage` (`ClaimStageInnerCapability`), `ConsumptionStage` (`ConsumptionInnerFamilyKind`), `DeliveryStage` (`DeliveryStageInnerFamilyRole`), `Discovery` (`DiscoveryInnerServiceExpectation::SeederMapChainLocators` -> `Chain`), `FirstFinderStage` (`FirstFinderInnerFamilySelection`), `IdentityStage` (`IdentityStageInnerFamilySelection`), `Ingest` (`IngestInnerSelection`), `InstallStage` (`InstallStageInnerFamilyKind`), `OperatorEscalation` (`OperatorEscalationInnerDependencyKind`), `PackageHost` (`PackageHostInnerSelection`), `PairingStage` (`PairingInnerCollaborator`), `PublishStage` (`PublishStageInnerFamilyKind`), `ResolutionStage` (`ResolutionInnerFamilySlot`), `SeedHost` (`SeedHostInnerFamilyKind`), `SidecarStage` (`SidecarRequiredInnerFamily`), `Signature` (`SignatureCollaboratorSet::RandomSource` -> `Entropy`), `Storage` (`StorageInnerBackingKind::ScopedFilesystem` -> `Filesystem`), and `Wallet` (`WalletInnerFamilyKind`).
//!   Dependency: each upstream declaration's inner-dependency accessor. Outcome: returns deterministic `BTreeSet<OrchestratorFamilyIdentifier>`.
//!
//! Branches (`StaticMemberDeclarationSet::try_new`, `empty`, `declarations`, and `get`):
//! - `BRANCH-STATIC-SET-INVALID-UPSTREAM-DECLARATION`: Condition: `params.declarations` contains a `StaticMemberDeclaration::ChainForms(decl)` failing `decl.validate()` or a `StaticMemberDeclaration::Payment(decl)` failing `decl.validate()`. Decision: refuses invalid `pub`-field static declarations fail-closed at collection entry and preserves the upstream validation error intact. Dependency: `ChainFormsDeclaration::validate` ([`chain_forms_port::declaration`]) and `PaymentMemberDeclaration::validate` ([`payment_port::declaration`]). Outcome: returns `Err(DeclarationGraphPrimitiveError::ChainFormsDeclaration(err))` or `Err(DeclarationGraphPrimitiveError::PaymentDeclaration(err))`.
//! - `BRANCH-STATIC-SET-DUPLICATE-MEMBER`: Condition: upstream validations pass on earlier entries and two entries in `params.declarations` project to the same `AdmittedMemberSelection`. Decision: refuses ambiguous duplicate member declarations fail-closed. Dependency: `StaticMemberDeclaration::selection` and `BTreeMap::contains_key`. Outcome: returns `Err(DeclarationGraphPrimitiveError::DuplicateStaticDeclaration { family: selection.family() })`.
//! - `BRANCH-STATIC-SET-VALID-AND-ACCESSORS`: Condition: every entry in `params.declarations` validates cleanly and projects to a distinct `AdmittedMemberSelection`, or `StaticMemberDeclarationSet::empty` is called, or an admitted set is queried via `declarations` or `get`. Decision: indexes each declaration under its own `selection()` (empty `BTreeMap` in `empty` with zero runtime checks) and returns shared references via `declarations` and `BTreeMap::get`. Dependency: `StaticMemberDeclaration::selection`, `ChainFormsDeclaration::validate`, `PaymentMemberDeclaration::validate`, and `BTreeMap::get`. Outcome: returns `Ok(StaticMemberDeclarationSet)`, `StaticMemberDeclarationSet`, `&StaticMemberDeclarationMap`, or `Option<&StaticMemberDeclaration>`.
//!
//! Branches (`CollectedChainServiceDeclaration::try_new`, `lift_chain_refusal`, `from_read_result`, and accessors):
//! - `BRANCH-CHAIN-DECL-IDENTITY-MISMATCH`: Condition: `params.output.member_declaration.identifier() != params.expected_chain` or `params.output.observed_head_reference.chain_identifier() != params.expected_chain`. Decision: refuses a service-read declaration or observed head reference whose `ChainIdentifier` disagrees with the requested chain adapter via `ServiceDeclarationRefusal::new`. Dependency: `ChainMemberDeclaration::identifier`, `SettlementReference::chain_identifier`, and `ServiceDeclarationRefusal::new`. Outcome: returns `Err(ServiceDeclarationRefusal)` carrying `family: OrchestratorFamilyIdentifier::Chain`, `stage_id: params.stage_id`, `kind: ServiceDeclarationRefusalKind::CapabilityReadFailed`, and `source: None`.
//! - `BRANCH-CHAIN-DECL-VALID-AND-ACCESSORS`: Condition: both `params.output.member_declaration.identifier()` and `params.output.observed_head_reference.chain_identifier()` equal `params.expected_chain`, or a validated `CollectedChainServiceDeclaration` is inspected via `chain_identifier`, `selection`, `member_declaration`, `service_capabilities`, or `observed_head_reference`. Decision: seals `member_declaration` and `observed_head_reference` into private storage and projects typed copy or shared-reference getters (`selection` returning `AdmittedMemberSelection::Chain(self.chain_identifier())`). Dependency: `ChainMemberDeclaration::identifier`, `ChainMemberDeclaration::service_capabilities`, and `SettlementReference::chain_identifier`. Outcome: returns `Ok(CollectedChainServiceDeclaration)`, `ChainIdentifier`, `AdmittedMemberSelection`, `&ChainMemberDeclaration`, `&ChainServiceCapabilities`, or `&SettlementReference`.
//! - `BRANCH-CHAIN-DECL-LIFT-REFUSAL`: Condition: `lift_chain_refusal(params)` is called or `from_read_result` receives `Err(chain_refusal)`.
//!   Decision: exhaustive `match` maps `chain_refusal.failure_kind()` (`EndpointUnreachable`, `TlsProfileRejected`, `QuorumReadinessInsufficient` -> `ReadSessionFailed`; `ChainIdMismatch`, `ContractBindingInvalid`, `CapabilityPolicyViolation` -> `CapabilityReadFailed`; `DeclarationInvariantRejected` -> `DeclarationUnavailable`) and preserves `chain_refusal` unchanged as uniquely owned boxed opaque `source` inside `ServiceDeclarationRefusal::new`.
//!   Dependency: `chain_port::error::ServiceDeclarationRefusal::failure_kind` and `crate::error::ServiceDeclarationRefusal::new`. Outcome: returns `ServiceDeclarationRefusal` (or `Err(ServiceDeclarationRefusal)`) downcasting intact via `downcast_source_ref::<chain_port::error::ServiceDeclarationRefusal>()`.
//! - `BRANCH-CHAIN-DECL-FROM-READ-RESULT-OK`: Condition: `from_read_result` receives `Ok(output)`. Decision: delegates directly to `CollectedChainServiceDeclaration::try_new`. Dependency: `CollectedChainServiceDeclaration::try_new`. Outcome: returns `Ok(CollectedChainServiceDeclaration)` or `Err(ServiceDeclarationRefusal)` on chain identity mismatch.
//!
//! Branches (`CollectedChainServiceDeclarations::try_new`, `empty`, `declarations`, and `get`):
//! - `BRANCH-CHAIN-SET-DUPLICATE-OR-UNEXPECTED`: Condition: `params.declarations` contains two entries with the same `ChainIdentifier` or an entry whose `ChainIdentifier` is absent from `params.acyclic_graph.required_chain_service_members()`. Decision: enforces least-authority pre-fold service reads (zero duplicate or unrequested chain sessions) via `ServiceDeclarationRefusal::new` with `ServiceDeclarationRefusalKind::DeclarationUnavailable` and emits a secret-free `tracing` refusal event. Dependency: `AcyclicDeclarationGraph::required_chain_service_members`, `AcyclicDeclarationGraph::attributing_stage_for_member`, `ServiceDeclarationRefusal::new`, and `tracing`. Outcome: returns `Err(ServiceDeclarationRefusal)` carrying `family: OrchestratorFamilyIdentifier::Chain` and `kind: ServiceDeclarationRefusalKind::DeclarationUnavailable`.
//! - `BRANCH-CHAIN-SET-MISSING-REQUIRED-CHAIN`: Condition: all provided declarations are distinct and required, and at least one `chain_id` in `params.acyclic_graph.required_chain_service_members()` (checked in ascending `ChainIdentifier` order) is absent from `params.declarations`. Decision: refuses incomplete pre-fold service-declaration collection via `ServiceDeclarationRefusal::new` carrying `ServiceDeclarationRefusalKind::MissingServiceDeclaration` and the attributing `StageId` from `acyclic_graph`, and emits a secret-free `tracing` refusal event. Dependency: `AcyclicDeclarationGraph::required_chain_service_members`, `AcyclicDeclarationGraph::attributing_stage_for_member`, `ServiceDeclarationRefusal::new`, and `tracing`. Outcome: returns `Err(ServiceDeclarationRefusal)` carrying `family: OrchestratorFamilyIdentifier::Chain`, `stage_id`, and `kind: ServiceDeclarationRefusalKind::MissingServiceDeclaration`.
//! - `BRANCH-CHAIN-SET-VALID-AND-ACCESSORS`: Condition: `params.declarations` matches `params.acyclic_graph.required_chain_service_members()` bijectively with zero duplicates or unrequested chains, or `CollectedChainServiceDeclarations::empty` is called, or an admitted collection is queried via `declarations` or `get`. Decision: stores the validated `ChainServiceDeclarationMap` privately (`empty` producing an empty `BTreeMap` with zero runtime checks), emits a secret-free `tracing` summary event in `try_new`, and exposes `&ChainServiceDeclarationMap` or `Option<&CollectedChainServiceDeclaration>`. Dependency: `AcyclicDeclarationGraph::required_chain_service_members`, `BTreeMap::get`, and `tracing`. Outcome: returns `Ok(CollectedChainServiceDeclarations)`, `CollectedChainServiceDeclarations`, `&ChainServiceDeclarationMap`, or `Option<&CollectedChainServiceDeclaration>`.
//!
//! Branches (`MemberDeclarationRef::selection`, `family`, `intrinsic_inner_families`, `as_static`, and `as_chain_service`):
//! - `BRANCH-MEMBER-DECL-REF-PROJECTIONS`: Condition: `self` is `MemberDeclarationRef::Static(static_decl)` or `MemberDeclarationRef::ChainServiceRead(chain_decl)`. Decision: exhaustive `match` delegates `selection`, `family`, and `intrinsic_inner_families` to `StaticMemberDeclaration` on `Static` and projects `chain_decl.selection()`, `OrchestratorFamilyIdentifier::Chain`, and an empty `BTreeSet` on `ChainServiceRead`, returning `Some`/`None` from `as_static` and `as_chain_service`. Dependency: `StaticMemberDeclaration::selection`, `StaticMemberDeclaration::family`, `StaticMemberDeclaration::intrinsic_inner_families`, and `CollectedChainServiceDeclaration::selection`. Outcome: returns the exact projected identifier, set, or typed borrowed reference.
//!
//! Branches (`DeclarationCollectionEnvelope::try_new` and accessors):
//! - `BRANCH-ENVELOPE-MISSING-STATIC-OR-CHAIN-DECLARATION`:
//!   Condition: at least one `member` in `params.acyclic_graph.required_static_members()` is absent from `params.static_declarations`, or at least one `chain_id` in `params.acyclic_graph.required_chain_service_members()` is absent from `params.chain_service_declarations` (checked in ascending `AdmittedMemberSelection` / `ChainIdentifier` order).
//!   Decision: refuses incomplete declaration collection infallibly via `CompositionRefusal::from_fold_violation` carrying `ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration { stage_id, family }` attributed to the lowest ascending `StageId` reaching that member, and emits a secret-free `tracing` refusal event.
//!   Dependency: `AcyclicDeclarationGraph::required_static_members`, `AcyclicDeclarationGraph::required_chain_service_members`, `AcyclicDeclarationGraph::attributing_stage_for_member`, `CompositionRefusal::from_fold_violation`, and `tracing`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration { stage_id, family }`.
//! - `BRANCH-ENVELOPE-UNCOVERED-INTRINSIC-INNER-FAMILY-CYCLE`:
//!   Condition: all required static and chain declarations are present, a collected declaration for reachable `member` declares an `inner_family` in `intrinsic_inner_families()` not covered by any target in `params.acyclic_graph.inner_selections_by_member()[member]`, and adding the directed family edge `member.family() -> inner_family` closes a cycle over the reachable family graph (including `inner_family == member.family()`).
//!   Decision: extracts the simple closing family cycle `[inner_family, ..., inner_family]`, refuses infallibly via `BoundedFamilyCyclePath::from_simple_cycle` and `CompositionRefusal::from_fold_violation`, and emits a secret-free `tracing` refusal event.
//!   Dependency: `StaticMemberDeclaration::intrinsic_inner_families`, `BoundedFamilyCyclePath::from_simple_cycle`, `CompositionRefusal::from_fold_violation`, and `tracing`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle { family_cycle }`.
//! - `BRANCH-ENVELOPE-UNCOVERED-INTRINSIC-INNER-FAMILY-MISSING`:
//!   Condition: all required static and chain declarations are present, a collected declaration for reachable `member` declares an `inner_family` in `intrinsic_inner_families()` not covered by `params.acyclic_graph.inner_selections_by_member()[member]`, and adding `member.family() -> inner_family` does not close a cycle.
//!   Decision: refuses the undeclared required inner family infallibly via `CompositionRefusal::from_fold_violation` carrying `ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration { stage_id, family: inner_family }` attributed to `member`'s lowest ascending `StageId`, and emits a secret-free `tracing` refusal event.
//!   Dependency: `StaticMemberDeclaration::intrinsic_inner_families`, `AcyclicDeclarationGraph::attributing_stage_for_member`, `CompositionRefusal::from_fold_violation`, and `tracing`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration { stage_id, family: inner_family }`.
//! - `BRANCH-ENVELOPE-VALID-AND-ACCESSORS`:
//!   Condition: every reachable static and chain member in `params.acyclic_graph` has its validated declaration present and every declared intrinsic inner family is covered by `params.acyclic_graph.inner_selections_by_member()`, or a sealed `DeclarationCollectionEnvelope` is inspected via `acyclic_graph`, `static_declarations`, `chain_service_declarations`, `declaration_for_member`, `declaration_for_stage`, `chain_service_declaration`, or `deepest_first_construction_order`.
//!   Decision: retains strictly the required static declarations and required chain service declarations in private maps, emits a secret-free `tracing` envelope-sealed summary event in `try_new`, and exposes deterministic shared-reference lookups across both static and pre-fold chain declarations.
//!   Dependency: `AcyclicDeclarationGraph::required_static_members`, `AcyclicDeclarationGraph::required_chain_service_members`, `StaticMemberDeclaration::intrinsic_inner_families`, `BTreeMap::get`, and `tracing`.
//!   Outcome: returns `Ok(DeclarationCollectionEnvelope)`, borrowed maps/slices, `Option<MemberDeclarationRef<'_>>`, or `Option<&CollectedChainServiceDeclaration>`.

mod chain_service;
mod cycle_check;
mod envelope;
mod interface;
mod interface_envelope;
mod interface_static;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_fixtures;
mod primitives;
mod static_declarations;
mod static_inner_families;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cycle_check;
#[cfg(test)]
mod test_envelope;
#[cfg(test)]
mod test_static_and_chain;

pub use self::interface::{
    AcyclicDeclarationGraph, ChainServiceDeclarationMap, CheckDeclarationGraphCyclesDeps,
    CheckDeclarationGraphCyclesFn, CheckDeclarationGraphCyclesParams,
    CheckDeclarationGraphCyclesPayload, CheckDeclarationGraphCyclesReturn,
    DeclarationGraphPrimitiveError, DeclarationOriginKind, DeclaredInnerSelections,
    DeclaredInnerSelectionsConstructorParams, DeclaredInnerSelectionsReturn,
    EmptyDeclaredInnerSelectionsParams, MAX_COLLECTED_CHAIN_DECLARATIONS,
    MAX_DECLARED_GRAPH_MEMBERS, MAX_INNER_SELECTIONS_PER_MEMBER, MemberInnerSelectionMap,
    MemberInnerSelectionSet, MemberStageAttributionMap, StageMemberSelectionMap,
    StaticMemberDeclarationMap,
};
pub use self::interface_envelope::{
    ChainServiceReadResultParams, CollectedChainServiceDeclaration,
    CollectedChainServiceDeclarationConstructorParams, CollectedChainServiceDeclarationReturn,
    CollectedChainServiceDeclarations, CollectedChainServiceDeclarationsConstructorParams,
    CollectedChainServiceDeclarationsReturn, DeclarationCollectionEnvelope,
    DeclarationCollectionEnvelopeConstructorParams, DeclarationCollectionEnvelopeReturn,
    EmptyCollectedChainServiceDeclarationsParams, LiftChainServiceRefusalParams,
    MemberDeclarationRef,
};
pub use self::interface_static::{
    EmptyStaticMemberDeclarationSetParams, StaticMemberDeclaration, StaticMemberDeclarationSet,
    StaticMemberDeclarationSetConstructorParams, StaticMemberDeclarationSetReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AcyclicDeclarationGraphOverrides, ChainServiceReadResultParamsOverrides,
    CheckDeclarationGraphCyclesDepsOverrides, CheckDeclarationGraphCyclesParamsOverrides,
    CheckDeclarationGraphCyclesPayloadOverrides,
    CollectedChainServiceDeclarationConstructorParamsOverrides,
    CollectedChainServiceDeclarationOverrides,
    CollectedChainServiceDeclarationsConstructorParamsOverrides,
    CollectedChainServiceDeclarationsOverrides,
    DeclarationCollectionEnvelopeConstructorParamsOverrides,
    DeclarationCollectionEnvelopeOverrides, DeclaredInnerSelectionsConstructorParamsOverrides,
    DeclaredInnerSelectionsOverrides, EmptyCollectedChainServiceDeclarationsParamsOverrides,
    EmptyDeclaredInnerSelectionsParamsOverrides, EmptyStaticMemberDeclarationSetParamsOverrides,
    LiftChainServiceRefusalParamsOverrides, StaticMemberDeclarationSetConstructorParamsOverrides,
    StaticMemberDeclarationSetOverrides, build_acyclic_declaration_graph,
    build_chain_service_read_result_params, build_check_declaration_graph_cycles_deps,
    build_check_declaration_graph_cycles_params, build_check_declaration_graph_cycles_payload,
    build_collected_chain_service_declaration,
    build_collected_chain_service_declaration_constructor_params,
    build_collected_chain_service_declarations,
    build_collected_chain_service_declarations_constructor_params,
    build_declaration_collection_envelope,
    build_declaration_collection_envelope_constructor_params, build_declared_inner_selections,
    build_declared_inner_selections_constructor_params,
    build_empty_collected_chain_service_declarations_params,
    build_empty_declared_inner_selections_params, build_empty_static_member_declaration_set_params,
    build_lift_chain_service_refusal_params, build_static_member_declaration_set,
    build_static_member_declaration_set_constructor_params, mock_check_declaration_graph_cycles,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_fixtures::{
    build_collected_chain_service_declaration_for_chain,
    build_static_member_declaration_for_selection,
};

/// Checks the pre-fold declaration graph for member-level and family-level inner-selection cycles ahead of adapter sessions (`IC-05`, `SI-10`).
///
/// Walks every stage selection in `payload.admitted_plan.stages()` in ascending [`crate::error::StageId`] order
/// transitively through `params.inner_selections` in ascending [`crate::plan_intake::AdmittedMemberSelection`] order,
/// refusing direct self-loops, multi-hop family cycles, and cross-member same-family cycles infallibly via
/// [`crate::error::CompositionRefusal::from_fold_violation`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-10, BRANCH-CYCLE-CHECK-ACYCLIC-ADMITTED, BRANCH-ACYCLIC-GRAPH-ACCESSORS
/// // Contract: check_declaration_graph_cycles admits an acyclic plan graph, records deepest_first_construction_order placing callees ahead of callers, and partitions required static and chain service members.
/// // Arrange: an admitted v1 plan with one Wallet stage and DeclaredInnerSelections wiring Wallet -> Signature(MlDsa87).
/// // Act: call check_declaration_graph_cycles and inspect reachable_members(), deepest_first_construction_order(), required_static_members(), and required_chain_service_members().
/// // Assert: returns Ok with both members reachable, Signature preceding Wallet in construction order, two static members, and zero chain service members.
/// use std::collections::{BTreeMap, BTreeSet};
/// use plan_orchestrator::declaration_graph::{
///     CheckDeclarationGraphCyclesDeps, CheckDeclarationGraphCyclesParams,
///     CheckDeclarationGraphCyclesPayload, DeclaredInnerSelections,
///     DeclaredInnerSelectionsConstructorParams, check_declaration_graph_cycles,
/// };
/// use plan_orchestrator::plan_intake::{
///     AdmitPlanDocumentDeps, AdmitPlanDocumentParams, AdmitPlanDocumentPayload,
///     AdmittedMemberSelection, PlanDocumentByteCeiling, PlanDocumentByteCeilingPreset,
///     PlanDocumentByteCeilingPresetParams, PlanDocumentVersion, admit_plan_document,
/// };
/// use signature_port::declaration::SignatureIdentifier;
/// use wallet_port::declaration::WalletIdentifier;
///
/// // Arrange
/// let raw = br#"{"schema_version":"v1","plan_name":"wallet_demo","stages":[{"stage_id":"stage_wallet","family":"wallet","member":"eip1193","parameters":{}}],"edges":[]}"#;
/// let plan = admit_plan_document(
///     &AdmitPlanDocumentDeps {},
///     AdmitPlanDocumentParams {
///         byte_ceiling: PlanDocumentByteCeiling::from_preset(PlanDocumentByteCeilingPresetParams {
///             preset: PlanDocumentByteCeilingPreset::Standard,
///         }),
///         admitted_versions: BTreeSet::from([PlanDocumentVersion::V1]),
///     },
///     AdmitPlanDocumentPayload {
///         raw_document_bytes: raw,
///     },
/// )?;
/// let wallet = AdmittedMemberSelection::Wallet(WalletIdentifier::Eip1193);
/// let sig = AdmittedMemberSelection::Signature(SignatureIdentifier::MlDsa87);
/// let inner_selections = DeclaredInnerSelections::try_new(
///     DeclaredInnerSelectionsConstructorParams {
///         edges: BTreeMap::from([(wallet, BTreeSet::from([sig]))]),
///     },
/// )?;
///
/// // Act
/// let graph = check_declaration_graph_cycles(
///     &CheckDeclarationGraphCyclesDeps {},
///     CheckDeclarationGraphCyclesParams { inner_selections },
///     CheckDeclarationGraphCyclesPayload {
///         admitted_plan: &plan,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(graph.reachable_members().len(), 2);
/// assert_eq!(graph.deepest_first_construction_order(), &[sig, wallet]);
/// assert_eq!(graph.required_static_members().len(), 2);
/// assert!(graph.required_chain_service_members().is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn check_declaration_graph_cycles(
    _deps: &CheckDeclarationGraphCyclesDeps,
    params: CheckDeclarationGraphCyclesParams,
    payload: CheckDeclarationGraphCyclesPayload<'_>,
) -> CheckDeclarationGraphCyclesReturn {
    let plan_name = payload.admitted_plan.plan_name().as_str();
    let stage_count = payload.admitted_plan.stages().len();
    let span = tracing::info_span!(
        target: "plan_orchestrator::declaration_graph",
        "check_declaration_graph_cycles",
        plan_name,
        stage_count,
        declared_outer_member_count = params.inner_selections.edges().len(),
    );
    let _entered = span.enter();

    match cycle_check::check_declaration_graph_cycles_inner(params, payload) {
        Ok(graph) => {
            tracing::info!(
                target: "plan_orchestrator::declaration_graph",
                plan_name,
                stage_count,
                reachable_member_count = graph.reachable_members().len(),
                required_chain_count = graph.required_chain_service_members().len(),
                "declaration graph admitted cycle-free"
            );
            Ok(graph)
        }
        Err(refusal) => {
            let cycle_length = match refusal.detail() {
                crate::error::CompositionRefusalDetail::DeclarationGraphCycle { family_cycle } => {
                    family_cycle.len()
                }
                crate::error::CompositionRefusalDetail::PlanDagCycle { .. }
                | crate::error::CompositionRefusalDetail::MissingStageDependency { .. }
                | crate::error::CompositionRefusalDetail::MissingMemberDeclaration { .. }
                | crate::error::CompositionRefusalDetail::FamilyAcceptance { .. }
                | crate::error::CompositionRefusalDetail::InnerServiceExpectationMismatch {
                    ..
                }
                | crate::error::CompositionRefusalDetail::CompatibilitySuiteMismatch { .. }
                | crate::error::CompositionRefusalDetail::SingleUseMultipleConsumers { .. }
                | crate::error::CompositionRefusalDetail::SecretFormMismatch { .. }
                | crate::error::CompositionRefusalDetail::UnadmittedCrashRepetition { .. }
                | crate::error::CompositionRefusalDetail::FinalityOrderingViolation { .. }
                | crate::error::CompositionRefusalDetail::UnwiredCompensableHandler { .. } => 0,
            };
            tracing::warn!(
                target: "plan_orchestrator::declaration_graph",
                plan_name,
                stage_count,
                cycle_length,
                recovery_action = refusal.recovery_action().name(),
                "declaration graph cycle refused"
            );
            Err(*refusal)
        }
    }
}
