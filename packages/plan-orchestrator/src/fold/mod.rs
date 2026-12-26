//! Pre-construction topological DAG fold over static and service-read declarations and plan parameters enforcing per-stage family acceptance, inner service-adapter form expectations, compatibility-suite alignment, single-use single-consumer uniqueness, stage crash-repetition admission, and irreversible finality ordering.
//!
//! Dependencies:
//! - [`crate::error`]
//! - [`crate::plan_intake`]
//! - [`crate::declaration_graph`]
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
//! - [`artifact_verifier_port::acceptance`]
//! - [`at_rest_cipher_port::declaration`]
//! - [`at_rest_cipher_port::acceptance`]
//! - [`cas_port::declaration`]
//! - [`cas_port::acceptance`]
//! - [`chain_forms_port::declaration`]
//! - [`chain_forms_port::acceptance`]
//! - [`chain_port::ledger_views`]
//! - [`chain_port::declaration`]
//! - [`chain_port::acceptance`]
//! - [`cipher_port::declaration`]
//! - [`cipher_port::acceptance`]
//! - [`claim_stage_port::declaration`]
//! - [`claim_stage_port::acceptance`]
//! - [`claim_verifier_port::declaration`]
//! - [`claim_verifier_port::acceptance`]
//! - [`clock_port::declaration`]
//! - [`clock_port::acceptance`]
//! - [`consumption_stage_port::declaration`]
//! - [`consumption_stage_port::acceptance`]
//! - [`credential_store_port::declaration`]
//! - [`credential_store_port::acceptance`]
//! - [`custody_port::declaration`]
//! - [`custody_port::acceptance`]
//! - [`delivery_stage_port::declaration`]
//! - [`delivery_stage_port::acceptance`]
//! - [`discovery_port::declaration`]
//! - [`discovery_port::acceptance`]
//! - [`entropy_port::declaration`]
//! - [`entropy_port::acceptance`]
//! - [`envelope_port::declaration`]
//! - [`envelope_port::acceptance`]
//! - [`filesystem_port::declaration`]
//! - [`filesystem_port::acceptance`]
//! - [`firewall_port::declaration`]
//! - [`firewall_port::acceptance`]
//! - [`first_finder_stage_port::declaration`]
//! - [`first_finder_stage_port::acceptance`]
//! - [`hashing_port::declaration`]
//! - [`hashing_port::acceptance`]
//! - [`idempotency_store_port::declaration`]
//! - [`idempotency_store_port::acceptance`]
//! - [`identity_port::declaration`]
//! - [`identity_port::acceptance`]
//! - [`identity_stage_port::declaration`]
//! - [`identity_stage_port::acceptance`]
//! - [`ingest_port::declaration`]
//! - [`ingest_port::acceptance`]
//! - [`install_stage_port::declaration`]
//! - [`install_stage_port::acceptance`]
//! - [`ipc_port::declaration`]
//! - [`ipc_port::acceptance`]
//! - [`kdf_port::declaration`]
//! - [`kdf_port::acceptance`]
//! - [`kem_port::declaration`]
//! - [`kem_port::acceptance`]
//! - [`lifecycle_port::declaration`]
//! - [`lifecycle_port::acceptance`]
//! - [`operator_escalation_port::declaration`]
//! - [`operator_escalation_port::acceptance`]
//! - [`package_host_port::declaration`]
//! - [`package_host_port::acceptance`]
//! - [`pairing_stage_port::declaration`]
//! - [`pairing_stage_port::acceptance`]
//! - [`payment_port::declaration`]
//! - [`payment_port::acceptance`]
//! - [`platform_paths_port::declaration`]
//! - [`platform_paths_port::acceptance`]
//! - [`proof_port::declaration`]
//! - [`proof_port::acceptance`]
//! - [`publish_stage_port::declaration`]
//! - [`publish_stage_port::acceptance`]
//! - [`publisher_proof_port::declaration`]
//! - [`publisher_proof_port::acceptance`]
//! - [`redirect_port::declaration`]
//! - [`redirect_port::acceptance`]
//! - [`resolution_stage_port::declaration`]
//! - [`resolution_stage_port::acceptance`]
//! - [`seed_host_port::declaration`]
//! - [`seed_host_port::acceptance`]
//! - [`sidecar_stage_port::derivation_context`]
//! - [`sidecar_stage_port::declaration`]
//! - [`sidecar_stage_port::acceptance`]
//! - [`signature_port::declaration`]
//! - [`signature_port::acceptance`]
//! - [`storage_port::declaration`]
//! - [`storage_port::acceptance`]
//! - [`submission_port::declaration`]
//! - [`submission_port::acceptance`]
//! - [`transport_port::declaration`]
//! - [`transport_port::acceptance`]
//! - [`wallet_port::declaration`]
//! - [`wallet_port::acceptance`]
//!
//! This orchestrator folder sits directly above [`crate::error`], [`crate::plan_intake`], and [`crate::declaration_graph`] with zero `canonical-codec`, concrete-only algebraic-capability, concrete, or adapter dependencies, and owns the pre-construction topological DAG fold (`fold_plan`) invoked ahead of non-service-reading member construction or any runtime side effect.
//! Folding exclusively over an `AdmittedPlanDocument` from [`crate::plan_intake`], a sealed `DeclarationCollectionEnvelope` from [`crate::declaration_graph`] (holding static declarations across all `45` non-chain upstream families plus pre-fold read-only `chain-port` service declarations), and per-stage typed `StageFoldSpec` descriptors guarantees that plan-DAG cycles, missing stage dependencies, missing member declarations, inner service-adapter expectation mismatches, per-stage family acceptance refusals, immutable [`protocol_products::compatibility_suite`] misalignments, secret form mismatches, single-use multi-consumer edges, unadmitted crash repetition, unwired compensable saga handlers, and irreversible finality-ordering violations are all refused with a distinct pre-run `CompositionRefusal` from [`crate::error`] before any non-service-reading collaborator is constructed or any effect runs.
//! Every fold refusal is constructed infallibly through `CompositionRefusal::from_fold_violation` over `ValidatedFoldCompositionRefusalDetail` (using `BoundedStageCyclePath::from_cycle_prefix` for stage cycles) or `CompositionRefusal::from_family_acceptance` (boxing each upstream family's concrete `*CompositionRefusal` unchanged for typed `downcast_acceptance_source_ref::<E>()` recovery without per-family wrapper variants), with zero panics, zero `unwrap`/`expect`, and zero synthetic fallback errors.
//!
//! Architectural surface and owned types (with zero production `Default` implementations, checked integer arithmetic on every production count or degree calculation, `BTreeSet`/`BTreeMap` across all unordered closed-set collections, and zero shared enum variant prefix or suffix):
//! - Declared fold bounds (preventing quadratic graph blowup and unbounded per-stage descriptor growth):
//!   - `MAX_FOLD_STAGES: usize = MAX_PLAN_STAGES` (`128`, matching [`crate::plan_intake`] so every admitted plan fits within the topological fold).
//!   - `MAX_FOLD_EDGES: usize = MAX_PLAN_EDGES` (`512`, matching [`crate::plan_intake`] so every admitted product-flow edge fits within DAG traversal and reachability closure).
//!   - `MAX_CUSTODY_SLOTS_PER_STAGE: usize = 64` (bounds per-stage single-use and secret slot-form declarations in `StageSlotCustodyBindings` in parity with `MAX_STAGE_PARAMETER_ENTRIES` from [`crate::plan_intake`]).
//! - Closed-set identifiers (each deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`, declaring `ALL` in strictly ascending `Ord` order, and declaring total lowercase snake-case `const fn name(self) -> &'static str`):
//!   - `StageCrashRepetitionRequirement` (`ALL: [Self; 2] = [Self::IdempotentOrDeduplicated, Self::RequiresExplicitPlanAdmission]`; spellings `"idempotent_or_deduplicated"`, `"requires_explicit_plan_admission"`): classifies whether a stage's upstream member declaration and operation execute idempotently/deduplicated or require explicit plan-level crash-repetition admission.
//!   - `StageRefusalPosture` (`ALL: [Self; 3] = [Self::NeverAfterAdmission, Self::PreEffectOnly, Self::MayFollowOwnEffect]`; spellings `"never_after_admission"`, `"pre_effect_only"`, `"may_follow_own_effect"`): encodes post-admission refusal capability and own-effect timing so the contradictory `refusal_can_follow_own_effect && !can_raise_post_admission_refusal` state is unrepresentable in infallible `StageEffectProfile::irreversible` construction, exposing `const fn can_raise_post_admission_refusal(self) -> bool` and `const fn refusal_can_follow_own_effect(self) -> bool`.
//!   - `FoldCheckPhase` (`ALL: [Self; 7]`: `DagStructure`, `DeclarationCoverage`, `InnerServiceExpectation`, `FamilyAcceptance`, `CompatibilitySuite`, `CustodyAndRepetition`, `FinalityOrdering`; canonical lowercase snake-case spellings): closed fold-phase identifier classifying each pre-construction verification step without formatting `Debug` text.
//! - Secret-free uniquely owned primitive validation error `FoldPrimitiveError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error` with `source` returning `None`, `Send + Sync + 'static`, zero `Arc`/`Rc`, omitting `Default`):
//!   - `CustodySlotsExceedMaximum { actual_count: usize, max_count: usize }`, `InvalidQuorumEndpointFloor { requested_endpoints: u8, min_required: u8 }`, `InvalidIrreversibleFinalityProfile`, and `InvalidRefusalFollowsOwnEffectProfile`.
//! - Named collection aliases (eliminating nested generics in public signatures):
//!   - `SingleUseSlotFormMap = BTreeMap<SlotName, SingleUseFormDescriptor>`, `SecretSlotFormMap = BTreeMap<SlotName, SecretFormDescriptor>`, `StageFoldSpecMap = BTreeMap<StageId, StageFoldSpec>`, `FoldedStageMap = BTreeMap<StageId, FoldedStage>`, `SingleUseConsumerMap = BTreeMap<SingleUseSlotOrigin, SingleUseConsumerBinding>`, and `StageDownstreamMap = BTreeMap<StageId, BTreeSet<StageId>>`.
//! - Saga wiring, authoritative effect profile, inner chain expectation, and slot custody value objects (omitting `Default` in production):
//!   - `StageSagaHandlerWiring` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub compensation_wired: bool, pub finalizer_wired: bool }`): exposes `const fn missing_compensable_handler(self) -> Option<MissingCompensableHandlerKind>` mapping `(false, false)` to `Some(CompensationAndFinalizer)`, `(false, true)` to `Some(Compensation)`, `(true, false)` to `Some(Finalizer)`, and `(true, true)` to `None` over [`crate::error`].
//!   - `StageEffectProfile` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private validated `performs_irreversible_effect: bool`, `finality_mode: Option<StageFinalityMode>`, `can_raise_post_admission_refusal: bool`, `refusal_can_follow_own_effect: bool`, `crash_repetition: StageCrashRepetitionRequirement`):
//!     - Constructed at boundaries via `StageEffectProfile::try_new(params: StageEffectProfileParams) -> StageEffectProfileReturn` (`Result<StageEffectProfile, FoldPrimitiveError>` enforcing `performs_irreversible_effect == finality_mode.is_some()` and forbidding `refusal_can_follow_own_effect` unless `performs_irreversible_effect && can_raise_post_admission_refusal`), or infallibly from typed state via `StageEffectProfile::non_irreversible(params: NonIrreversibleStageEffectParams) -> Self` (`{ pub can_raise_post_admission_refusal: bool }`) and `StageEffectProfile::irreversible(params: IrreversibleStageEffectParams) -> Self` (`{ pub finality_mode: StageFinalityMode, pub refusal_posture: StageRefusalPosture, pub crash_repetition: StageCrashRepetitionRequirement }`).
//!     - Exposes `const fn performs_irreversible_effect(self) -> bool`, `const fn finality_mode(self) -> Option<StageFinalityMode>`, `const fn can_raise_post_admission_refusal(self) -> bool`, `const fn refusal_can_follow_own_effect(self) -> bool`, and `const fn crash_repetition(self) -> StageCrashRepetitionRequirement`.
//!     - Rationale: `fold_plan` derives every stage's `StageEffectProfile` authoritatively from `DeclarationCollectionEnvelope`, `StageAcceptanceInput`, and `FoldedStageOutputForms` rather than trusting caller-supplied effect flags, ensuring no plan document can downgrade an irreversible stage's finality or crash-repetition obligations.
//!   - `ExpectedHashCardChainPolicy` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub hash_card_form: DeploymentHashCardFormDescriptor, pub is_priced: bool }`) and `StageInnerChainExpectation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private validated `target_chain: ChainIdentifier`, `expected_verifier_forms: BTreeSet<VerifierForm>`, `expected_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>`, `expected_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>`, `expected_hash_card_policy: Option<ExpectedHashCardChainPolicy>`, `expected_tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>`, `minimum_quorum_endpoints: Option<u8>`, `expected_deployment_id_form: Option<DeploymentIdFormDescriptor>`):
//!     - Constructed via `StageInnerChainExpectation::try_new(params: StageInnerChainExpectationParams) -> StageInnerChainExpectationReturn` (`Result<StageInnerChainExpectation, FoldPrimitiveError>`) enforcing `minimum_quorum_endpoints >= MIN_QUORUM_ENDPOINT_COUNT` (`3` from [`chain_port::declaration`]) when `Some` (each capability `BTreeSet` is bounded by the closed-enum cardinality of `VerifierForm`, `ContentTermsFormDescriptor`, or `PaymentAssetIdFormDescriptor`), exposing read-only accessors for every field.
//!   - `StageSlotCustodyBindings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private validated `produced_single_use_slots: SingleUseSlotFormMap`, `expected_single_use_input_slots: SingleUseSlotFormMap`, `produced_secret_slots: SecretSlotFormMap`, `expected_secret_input_slots: SecretSlotFormMap`):
//!     - Constructed via `StageSlotCustodyBindings::try_new(params: StageSlotCustodyBindingsParams) -> StageSlotCustodyBindingsReturn` (`Result<StageSlotCustodyBindings, FoldPrimitiveError>`) enforcing each map's `.len() <= MAX_CUSTODY_SLOTS_PER_STAGE` (`64`), or infallibly via `StageSlotCustodyBindings::empty(params: EmptyStageSlotCustodyBindingsParams) -> Self` (`EmptyStageSlotCustodyBindingsParams {}`, zero runtime checks).
//!     - Exposes `produced_single_use_slots`, `expected_single_use_input_slots`, `produced_secret_slots`, and `expected_secret_input_slots`.
//!   - Single-use edge tracking value objects (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `SingleUseSlotOrigin { pub producer_stage: StageId, pub output_slot: SlotName }`, `SingleUseConsumerBinding { pub consumer_stage: StageId, pub input_slot: SlotName, pub form_descriptor: SingleUseFormDescriptor }`, and `SingleUseEdgeBinding { pub producer_stage: StageId, pub output_slot: SlotName, pub input_slot: SlotName, pub form_descriptor: SingleUseFormDescriptor }`.
//! - Closed `46`-family stage acceptance input union `StageAcceptanceInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`, variants declared in strictly ascending `OrchestratorFamilyIdentifier::ALL` order, boxing composite upstream parameter and payload structs to keep enum stack footprint bounded below `clippy::large_enum_variant` without minting `46` redundant wrapper structs or builders; member declarations are omitted because `fold_plan` supplies every declaration authoritatively from `DeclarationCollectionEnvelope`):
//!   - `ArtifactVerifier { plan_params: Box<ArtifactVerifierPlanParams>, payload: Box<ArtifactVerifierAcceptancePayload> }`, `AtRestCipher { plan_params: Box<AtRestCipherPlanParams>, payload: Box<AtRestCipherAcceptancePayload> }`, `Cas { plan_params: Box<CasStagePlanParams>, payload: Box<CasAcceptancePayload> }`, `Chain { plan_params: Box<ChainStagePlanParams>, payload: Box<ChainAcceptancePayload> }`, `ChainForms { plan_params: Box<ChainFormsPlanParams>, payload: Box<ChainFormsAcceptancePayload> }`, `Cipher { plan_params: Box<CipherPlanParams>, suite_expectations: Option<CipherSuiteExpectations>, payload: Box<AcceptCipherFormsPayload> }`.
//!   - `ClaimStage { plan_params: Box<ClaimStageAcceptancePlanParams>, input_forms: Box<ClaimStageInputForms> }`, `ClaimVerifier { plan_params: Box<ClaimVerifierPlanParams>, bound_signature_schemes: Box<BTreeSet<SignatureSchemeId>>, payload: Box<ClaimVerifierAcceptancePayload> }`, `Clock { plan_params: Box<ClockStagePlanParams>, payload: Box<AcceptClockFormsPayload> }`, `ConsumptionStage { plan_params: Box<ConsumptionStagePlanParams>, input_forms: Box<ConsumptionStageInputForms> }`, `CredentialStore { plan_params: Box<CredentialStoreStagePlanParams>, payload: Box<CredentialStoreAcceptancePayload> }`, `Custody { plan_params: Box<CustodyStagePlanParams>, payload: Box<CustodyAcceptancePayload> }`.
//!   - `DeliveryStage { plan_params: Box<DeliveryStagePlanParams>, input_forms: Box<DeliveryStageInputForms> }`, `Discovery { stage_plan_params: Box<DiscoveryStagePlanParams>, seeder_map_chain_service: Option<Box<SeederMapChainServiceForms>>, payload: Box<AcceptDiscoveryPayload> }`, `Entropy { plan_params: Box<EntropyPlanParams>, payload: Box<EntropyAcceptancePayload> }`, `Envelope { plan_params: Box<EnvelopeStagePlanParams>, payload: Box<EnvelopeAcceptancePayload> }`, `Filesystem { plan_params: Box<FilesystemStagePlanParams>, payload: Box<AcceptFilesystemStagePayload> }`, `Firewall { plan_params: Box<FirewallStagePlanParams>, check_mode: FirewallAcceptanceMode, required_reachability: Option<PeerIpReachability>, payload: Box<FirewallAcceptancePayload> }`.
//!   - `FirstFinderStage { plan_parameters: Box<FirstFinderStagePlanParameters>, input_forms: Box<FirstFinderStageInputFormBundle>, collaborators: Box<FirstFinderStageCollaboratorSet>, finality_wiring: FirstFinderStageFinalityWiring }`, `Hashing { stage_params: Box<HashingStagePlanParams>, payload: Box<HashingAcceptancePayload> }`, `IdempotencyStore { plan_params: Box<IdempotencyStorePlanParams>, payload: Box<IdempotencyStoreAcceptancePayload> }`, `Identity { plan_params: Box<IdentityPlanParams>, payload: Box<IdentityAcceptancePayload> }`, `IdentityStage { plan_params: Box<IdentityStagePlanParameters>, input_forms: Box<IdentityStageInputFormBundle> }`, `Ingest { plan_params: Box<IngestStagePlanParams>, payload: Box<IngestAcceptancePayload> }`.
//!   - `InstallStage { plan_params: Box<InstallStageAcceptancePlanParams>, input_forms: Box<InstallStageInputForms> }`, `Ipc { plan_params: Box<IpcPlanParameters>, payload: Box<IpcAcceptancePayload> }`, `Kdf { plan_params: Box<KdfPlanParams>, suite_posture: Option<KdfSuitePosture>, payload: Box<KdfAcceptancePayload> }`, `Kem { plan_params: Box<KemStagePlanParams>, suite_expectations: Option<KemSuiteExpectations>, payload: Box<KemAcceptancePayload> }`, `Lifecycle { plan_params: Box<LifecycleStagePlanParams>, payload: Box<LifecycleAcceptancePayload> }`, `OperatorEscalation { plan_params: OperatorEscalationPlanParams, stage_expected_finality: OperatorEscalationFinalityMode, finality_order_context: EscalationFinalityOrderContext, repetition_policy: EscalationStageRepetitionPolicy, payload: Box<OperatorEscalationAcceptancePayload> }`.
//!   - `PackageHost { params: Box<PackageHostAcceptanceParams>, input_forms: Box<PackageHostInputFormBundle>, offered_single_use_forms: Box<BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>>, stage_idempotency_key: Option<Box<StageIdempotencyKey>> }`, `PairingStage { plan_params: Box<PairingStagePlanParams>, release_compatibility_form: ReleaseCompatibilitySetFormDescriptor, wired_collaborators: Box<BTreeSet<PairingInnerCollaborator>>, device_signer_scheme: SignatureSchemeId, replay_keying_mode: ReplayKeyingModeIdentifier, session_kdf: SuiteKdfIdentifier, required_credential_forms: Box<BTreeSet<CredentialForm>>, payload: Box<PairingStageAcceptancePayload> }`.
//!   - `Payment { plan_params: Box<PaymentPlanParams>, min_payment_amount: CheckedPaymentAmount, max_payment_amount: CheckedPaymentAmount, finality_wiring: PaymentStageFinalityWiring, payload: Box<PaymentAcceptancePayload> }`, `PlatformPaths { plan_parameters: Box<PlatformPathsPlanParameters>, payload: Box<PlatformPathsAcceptancePayload> }`, `Proof { plan_params: Box<DeliveryProofStagePlanParams>, payload: Box<DeliveryProofAcceptancePayload> }`, `PublishStage { plan_params: Box<PublishStagePlanParams>, input_forms: Box<PublishStageInputForms> }`, `PublisherProof { plan_params: Box<PublisherProofPlanParams>, payload: Box<PublisherProofAcceptancePayload> }`.
//!   - `Redirect { plan_params: Box<RedirectStagePlanParams>, execution_scope: Option<ExecutionIdempotencyScopeKind>, input_forms: Box<RedirectInputSlotForms> }`, `ResolutionStage { plan_parameters: Box<ResolutionStagePlanParameters>, input_form: Box<ResolutionStageInputForm> }`, `SeedHost { plan_params: Box<SeedHostPlanParams>, payload: Box<SeedHostAcceptancePayload> }`, `SidecarStage { params: Box<SidecarStageAcceptanceParams>, input_form: Box<SidecarStageInputForm> }`, `Signature { plan_params: Box<SignatureStagePlanParams>, collaborator_set: SignatureCollaboratorSet, payload: Box<SignatureAcceptancePayload> }`.
//!   - `Storage { params: Box<StorageAcceptanceParams>, input_forms: Box<StorageInputForms> }`, `Submission { plan_params: Box<SubmissionPlanParameters>, input_forms: Box<SubmissionInputFormDescriptors> }`, `Transport { holder_scope: Option<Box<TransportHolderScope>>, stage_plan_params: Box<TransportStagePlanParams>, execution_scope: IdempotencyScopeKind, payload: Box<AcceptTransportCompositionPayload> }`, and `Wallet { plan_params: Box<WalletStagePlanParams>, execution_scope: IdempotencyScopeKind, payload: Box<AcceptWalletFormsPayload> }`.
//!   - Exposes `const fn family(&self) -> OrchestratorFamilyIdentifier`.
//! - Closed `46`-family computed output-form union `FoldedStageOutputForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`, variants declared in strictly ascending `OrchestratorFamilyIdentifier::ALL` order, boxing each upstream acceptance output struct `Box<...>`):
//!   - `ArtifactVerifier(Box<ArtifactVerifierOutputForms>)`, `AtRestCipher(Box<AtRestComputedOutputForms>)`, `Cas(Box<CasOutputSlotForms>)`, `Chain(Box<ChainOutputForms>)`, `ChainForms(Box<ChainFormsOperationOutputForms>)`, `Cipher(Box<CipherAcceptedOutputForms>)`, `ClaimStage(Box<ClaimStageOutputForms>)`, `ClaimVerifier(Box<ClaimVerifierOutputFormDescriptor>)`, `Clock(Box<AcceptedClockForms>)`, `ConsumptionStage(Box<ConsumptionOutputFormDescriptor>)`, `CredentialStore(Box<CredentialStoreOutputSlotForms>)`, `Custody(Box<CustodyOutputFormDescriptor>)`, `DeliveryStage(Box<DeliveryStageOutputForms>)`, `Discovery(Box<DiscoveryAcceptedForms>)`, `Entropy(Box<EntropyOutputForms>)`, `Envelope(Box<EnvelopeOutputForms>)`.
//!   - `Filesystem(Box<FilesystemOutputFormDescriptor>)`, `Firewall(Box<FirewallAcceptedForms>)`, `FirstFinderStage(Box<FirstFinderStageAcceptedOutputForms>)`, `Hashing(Box<HashingOutputForm>)`, `IdempotencyStore(Box<IdempotencyStoreOutputForm>)`, `Identity(Box<IdentityOutputSlotForms>)`, `IdentityStage(Box<IdentityStageOutputFormBundle>)`, `Ingest(Box<IngestAcceptedComposition>)`, `InstallStage(Box<InstallStageOutputForms>)`, `Ipc(Box<IpcAcceptedForms>)`, `Kdf(Box<KdfAcceptedForms>)`, `Kem(Box<KemOutputSlotForms>)`, `Lifecycle(Box<LifecycleAcceptedForms>)`, `OperatorEscalation(Box<OperatorEscalationAcceptedForms>)`, `PackageHost(Box<PackageHostAcceptedForms>)`, `PairingStage(Box<PairingStageOutputForms>)`.
//!   - `Payment(Box<PaymentAcceptedForms>)`, `PlatformPaths(Box<PlatformPathsOutputForms>)`, `Proof(Box<DeliveryProofAcceptedForms>)`, `PublishStage(Box<PublishStageOutputForms>)`, `PublisherProof(Box<PublisherProofAcceptedForms>)`, `Redirect(Box<RedirectOutputSlotForms>)`, `ResolutionStage(Box<ResolutionStageOutputForm>)`, `SeedHost(Box<SeedHostOutputForm>)`, `SidecarStage(Box<SidecarStageAcceptedForms>)`, `Signature(Box<SignatureAcceptedForms>)`, `Storage(Box<StorageAcceptedForms>)`, `Submission(Box<SubmissionAcceptedOutputForms>)`, `Transport(Box<TransportAcceptedComposition>)`, and `Wallet(Box<WalletOutputForms>)`.
//!   - Exposes `const fn family(&self) -> OrchestratorFamilyIdentifier`.
//! - Stage specification, folded stage, finality summary, and sealed `FoldedPlan` records (omitting `Default` in production):
//!   - `StageFoldSpec` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub acceptance_input: StageAcceptanceInput, pub saga_wiring: StageSagaHandlerWiring, pub admits_crash_repetition: bool, pub inner_chain_expectation: Option<StageInnerChainExpectation>, pub custody_bindings: StageSlotCustodyBindings }`).
//!   - `FoldedFinalitySummary` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub non_irreversible_count: usize, pub compensable_count: usize, pub terminal_count: usize, pub resumable_count: usize, pub refusal_capable_count: usize }`).
//!   - `FoldedStage` (`Clone`, `Debug`, `PartialEq`, `Eq`; private validated fields `stage_id: StageId`, `selection: AdmittedMemberSelection`, `accepted_output: FoldedStageOutputForms`, `effect_profile: StageEffectProfile`, `saga_wiring: StageSagaHandlerWiring`, `admits_crash_repetition: bool`, `produced_single_use_slots: SingleUseSlotFormMap`, `consumed_single_use_edges: BTreeSet<SingleUseEdgeBinding>`, `produced_secret_slots: SecretSlotFormMap`, `consumed_secret_slots: SecretSlotFormMap`, `strictly_downstream_stages: BTreeSet<StageId>`):
//!     exposes copy and shared-reference accessors `stage_id`, `selection`, `family` (`self.selection.family()`), `accepted_output`, `effect_profile`, `saga_wiring`, `admits_crash_repetition`, `produced_single_use_slots`, `consumed_single_use_edges`, `produced_secret_slots`, `consumed_secret_slots`, and `strictly_downstream_stages`.
//!   - `FoldedPlan` (`Clone`, `Debug`, `PartialEq`, `Eq`; private validated fields constructed exclusively by `fold_plan` in production so an unfolded plan is unrepresentable downstream in `plan-orchestrator/saga_runner` and composition roots):
//!     - Holds `plan_name: PlanName`, `schema_version: PlanDocumentVersion`, `compatibility_suite: Option<AdmittedPlanCompatibilityBinding>`, `topological_stage_order: Vec<StageId>` (canonical deterministic Kahn topological order preserving forward execution sequence), `compensable_stage_order: Vec<StageId>` (forward topological order of `Compensable` stages for saga finalization), `reverse_compensable_stage_order: Vec<StageId>` (exact reverse topological order of `Compensable` stages for saga rollback compensation), `deepest_first_construction_order: Vec<AdmittedMemberSelection>` (propagated from `DeclarationCollectionEnvelope` for post-fold bottom-up member construction, each reachable member appearing once with no repeats), `stages: FoldedStageMap`, `edges: AdmittedEdgeSet`, `single_use_consumers: SingleUseConsumerMap`, and `finality_summary: FoldedFinalitySummary`.
//!     - Exposes `plan_name`, `schema_version`, `compatibility_suite`, `topological_stage_order`, `compensable_stage_order`, `reverse_compensable_stage_order`, `deepest_first_construction_order`, `stages`, `stage(&self, stage_id: &StageId) -> Option<&FoldedStage>`, `edges`, `single_use_consumers`, `finality_summary`, `has_compensable_stages(&self) -> bool`, and `has_refusal_capable_stages(&self) -> bool`.
//! - Primary standalone four-slot entrypoint `fold_plan` (`FoldPlanFn = for<'a> fn(&FoldPlanDeps, FoldPlanParams<'a>, FoldPlanPayload<'a>) -> FoldPlanReturn`, `FoldPlanReturn = Result<FoldedPlan, CompositionRefusal>`):
//!   - `FoldPlanDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, fieldless struct holding zero process-boundary collaborators because the fold evaluates declarations, stage plan parameters, and closed form descriptors purely in memory with zero side effects).
//!   - `FoldPlanParams<'a> { pub declaration_envelope: &'a DeclarationCollectionEnvelope }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) borrowing the sealed declaration envelope from [`crate::declaration_graph`].
//!   - `FoldPlanPayload<'a> { pub admitted_plan: &'a AdmittedPlanDocument, pub stage_specs: StageFoldSpecMap }` (`Clone`, `Debug`, `PartialEq`, `Eq`) borrowing the admitted plan from [`crate::plan_intake`] alongside per-stage typed fold specifications.
//!   - Reports zero telemetry (zero `tracing` or `telemetry-capture` dependencies; adapters alone report telemetry).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned production struct and parameter struct (`StageSagaHandlerWiring`, `StageEffectProfileParams`, `NonIrreversibleStageEffectParams`, `IrreversibleStageEffectParams`, `StageEffectProfile`, `ExpectedHashCardChainPolicy`, `StageInnerChainExpectationParams`, `StageInnerChainExpectation`, `StageSlotCustodyBindingsParams`, `EmptyStageSlotCustodyBindingsParams`, `StageSlotCustodyBindings`, `SingleUseSlotOrigin`, `SingleUseConsumerBinding`, `SingleUseEdgeBinding`, `StageFoldSpec`, `FoldedFinalitySummary`, `FoldedStage`, `FoldedPlan`, `FoldPlanDeps`, `FoldPlanParams<'a>` taking handed `&'a DeclarationCollectionEnvelope`, and `FoldPlanPayload<'a>` taking handed `&'a AdmittedPlanDocument`), with zero enum builders on closed enums (`StageCrashRepetitionRequirement`, `StageRefusalPosture`, `FoldCheckPhase`, `FoldPrimitiveError`, `StageAcceptanceInput`, `FoldedStageOutputForms`).
//!   - Standalone function mock `mock_fold_plan` matching `FoldPlanFn` with zero extra parameters, plus deterministic `build_stage_acceptance_input_for_selection` and `build_folded_stage_output_forms_for_selection` fixture helpers covering all `46` upstream families.
//!
//! Requirements:
//! - `IC-05`
//! - `IC-09`
//! - `SI-10`
//!
//! Branches (`StageCrashRepetitionRequirement`, `StageRefusalPosture`, and `FoldCheckPhase` canonical `Ord`, `ALL`, `name`, and posture projections):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `StageCrashRepetitionRequirement`, `StageRefusalPosture`, and `FoldCheckPhase` is inspected across adjacent pairs and `BTreeSet` insertion, and ordered structs (`StageSagaHandlerWiring`, `StageEffectProfile`, `ExpectedHashCardChainPolicy`, `StageInnerChainExpectation`, `StageSlotCustodyBindings`, `SingleUseSlotOrigin`, `SingleUseConsumerBinding`, `SingleUseEdgeBinding`, `FoldedFinalitySummary`, `FoldPlanDeps`) are compared across differing fields.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` order and orders composite structs lexicographically by declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and composite structs order deterministically.
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any variant of `StageCrashRepetitionRequirement`, `StageRefusalPosture`, or `FoldCheckPhase` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling without formatting `Debug` text.
//! - `BRANCH-REFUSAL-POSTURE-PROJECTIONS`: Condition: `self` is `StageRefusalPosture::NeverAfterAdmission`, `PreEffectOnly`, or `MayFollowOwnEffect` queried via `can_raise_post_admission_refusal(self)` and `refusal_can_follow_own_effect(self)`.
//!   Decision: exhaustive `match` maps `NeverAfterAdmission` to `(false, false)`, `PreEffectOnly` to `(true, false)`, and `MayFollowOwnEffect` to `(true, true)`.
//!   Dependency: none.
//!   Outcome: returns the exact post-admission refusal and own-effect timing booleans.
//!
//! Branches (`FoldPrimitiveError::fmt` for `std::fmt::Display` and `FoldPrimitiveError::source` for `std::error::Error`):
//! - `BRANCH-PRIMITIVE-ERROR-DISPLAY-AND-SOURCE`: Condition: any `FoldPrimitiveError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` writes secret-free numeric bounds or profile invariant diagnostics and reports zero underlying error cause.
//!   Dependency: `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result` and returns `None` from `Error::source`.
//!
//! Branches (`StageSagaHandlerWiring::missing_compensable_handler`):
//! - `BRANCH-SAGA-WIRING-COMPLETE`: Condition: `self.compensation_wired && self.finalizer_wired`.
//!   Decision: confirms both idempotent compensation and finalizer handlers are wired in the plan.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-SAGA-WIRING-MISSING-COMPENSATION`: Condition: `!self.compensation_wired && self.finalizer_wired`.
//!   Decision: reports missing compensation handler while finalizer is wired.
//!   Dependency: none.
//!   Outcome: returns `Some(MissingCompensableHandlerKind::Compensation)`.
//! - `BRANCH-SAGA-WIRING-MISSING-FINALIZER`: Condition: `self.compensation_wired && !self.finalizer_wired`.
//!   Decision: reports missing finalizer handler while compensation is wired.
//!   Dependency: none.
//!   Outcome: returns `Some(MissingCompensableHandlerKind::Finalizer)`.
//! - `BRANCH-SAGA-WIRING-MISSING-BOTH`: Condition: `!self.compensation_wired && !self.finalizer_wired`.
//!   Decision: reports both compensation and finalizer handlers unwired.
//!   Dependency: none.
//!   Outcome: returns `Some(MissingCompensableHandlerKind::CompensationAndFinalizer)`.
//!
//! Branches (`StageEffectProfile::try_new`, `non_irreversible`, `irreversible`, and accessors):
//! - `BRANCH-EFFECT-PROFILE-INVALID-FINALITY`: Condition: `params.performs_irreversible_effect != params.finality_mode.is_some()` in `StageEffectProfile::try_new`.
//!   Decision: refuses an irreversible stage lacking a `StageFinalityMode` or a non-irreversible stage declaring one.
//!   Dependency: none.
//!   Outcome: returns `Err(FoldPrimitiveError::InvalidIrreversibleFinalityProfile)`.
//! - `BRANCH-EFFECT-PROFILE-INVALID-SELF-REFUSAL`: Condition: `params.performs_irreversible_effect == params.finality_mode.is_some()`, and `params.refusal_can_follow_own_effect && (!params.performs_irreversible_effect || !params.can_raise_post_admission_refusal)`.
//!   Decision: refuses claiming a post-own-effect refusal on a non-irreversible or non-refusal-capable stage.
//!   Dependency: none.
//!   Outcome: returns `Err(FoldPrimitiveError::InvalidRefusalFollowsOwnEffectProfile)`.
//! - `BRANCH-EFFECT-PROFILE-VALID-AND-ACCESSORS`: Condition: `StageEffectProfile::try_new` satisfies finality and self-refusal invariants, or `non_irreversible` / `irreversible` is called with typed parameters, or an admitted `StageEffectProfile` is inspected via its accessors.
//!   Decision: seals validated effect posture into private storage (with zero runtime checks on `non_irreversible` and `irreversible`) and returns copy getters.
//!   Dependency: `StageRefusalPosture::can_raise_post_admission_refusal` and `StageRefusalPosture::refusal_can_follow_own_effect`.
//!   Outcome: returns `Ok(StageEffectProfile)`, `StageEffectProfile`, or the stored boolean, `Option<StageFinalityMode>`, and `StageCrashRepetitionRequirement` fields.
//!
//! Branches (`StageInnerChainExpectation::try_new` and accessors):
//! - `BRANCH-INNER-CHAIN-EXP-QUORUM-BELOW-MIN`: Condition: `params.minimum_quorum_endpoints` is `Some(requested)` with `requested < MIN_QUORUM_ENDPOINT_COUNT` (`3` from [`chain_port::declaration`]).
//!   Decision: refuses sub-quorum endpoint floors that weaken `2`-of-`3` read-censorship tolerance.
//!   Dependency: none.
//!   Outcome: returns `Err(FoldPrimitiveError::InvalidQuorumEndpointFloor { requested_endpoints: requested, min_required: MIN_QUORUM_ENDPOINT_COUNT })`.
//! - `BRANCH-INNER-CHAIN-EXP-VALID-AND-ACCESSORS`: Condition: `params.minimum_quorum_endpoints` is `None` or `Some(requested)` with `requested >= MIN_QUORUM_ENDPOINT_COUNT`, or an admitted `StageInnerChainExpectation` is inspected via its getters.
//!   Decision: stores validated expectation fields privately and returns copy or shared-reference getters.
//!   Dependency: none.
//!   Outcome: returns `Ok(StageInnerChainExpectation)` or each stored expectation field.
//!
//! Branches (`StageSlotCustodyBindings::try_new`, `empty`, and accessors):
//! - `BRANCH-CUSTODY-BINDINGS-EXCEEDS-MAX`: Condition: `params.produced_single_use_slots.len()`, `params.expected_single_use_input_slots.len()`, `params.produced_secret_slots.len()`, or `params.expected_secret_input_slots.len()` (checked in declared field order) exceeds `MAX_CUSTODY_SLOTS_PER_STAGE` (`64`).
//!   Decision: refuses oversized custody-binding maps fail-closed before edge validation.
//!   Dependency: none.
//!   Outcome: returns `Err(FoldPrimitiveError::CustodySlotsExceedMaximum { actual_count, max_count: MAX_CUSTODY_SLOTS_PER_STAGE })`.
//! - `BRANCH-CUSTODY-BINDINGS-VALID-AND-ACCESSORS`: Condition: all four maps satisfy `.len() <= MAX_CUSTODY_SLOTS_PER_STAGE`, or `StageSlotCustodyBindings::empty` is called, or an admitted binding is queried via its four getters.
//!   Decision: stores validated slot maps privately (empty `BTreeMap`s in `empty` with zero runtime checks) and returns shared references.
//!   Dependency: none.
//!   Outcome: returns `Ok(StageSlotCustodyBindings)`, `StageSlotCustodyBindings`, `&SingleUseSlotFormMap`, or `&SecretSlotFormMap`.
//!
//! Branches (`StageAcceptanceInput::family` and `FoldedStageOutputForms::family`):
//! - `BRANCH-STAGE-IO-FAMILY-PROJECTION`: Condition: `self` is any of the `46` closed variants of `StageAcceptanceInput` or `FoldedStageOutputForms`.
//!   Decision: exhaustive `46`-arm `match` projects each variant onto its owning `OrchestratorFamilyIdentifier` from [`crate::error`].
//!   Dependency: none.
//!   Outcome: returns the exact owning `OrchestratorFamilyIdentifier`.
//!
//! Branches (`FoldedStage` and `FoldedPlan` accessors):
//! - `BRANCH-FOLDED-STAGE-AND-PLAN-ACCESSORS`: Condition: an admitted `FoldedStage` or `FoldedPlan` is inspected via its copy, slice, map, or predicate accessors (`stage_id`, `selection`, `family`, `accepted_output`, `effect_profile`, `saga_wiring`, `admits_crash_repetition`, `produced_single_use_slots`, `consumed_single_use_edges`, `produced_secret_slots`, `consumed_secret_slots`, `strictly_downstream_stages`, `plan_name`, `schema_version`, `compatibility_suite`, `topological_stage_order`, `compensable_stage_order`, `reverse_compensable_stage_order`, `deepest_first_construction_order`, `stages`, `stage`, `edges`, `single_use_consumers`, `finality_summary`, `has_compensable_stages`, `has_refusal_capable_stages`).
//!   Decision: returns the sealed fields directly (`BTreeMap::get` on `stage`, `self.selection.family()` on `FoldedStage::family`, `!self.compensable_stage_order.is_empty()` on `has_compensable_stages`, and `self.finality_summary.refusal_capable_count > 0` on `has_refusal_capable_stages`).
//!   Dependency: `AdmittedMemberSelection::family` and `BTreeMap::get`.
//!   Outcome: returns each validated copy value, shared reference, slice, `Option<&FoldedStage>`, or `bool`.
//!
//! Branches (`fold_plan`):
//! - `BRANCH-FOLD-MISSING-STAGE-DEPENDENCY`:
//!   Condition: an edge in `payload.admitted_plan.edges()` (inspected in ascending `AdmittedPlanEdge` order) names a `from_stage` or `to_stage` absent from `payload.admitted_plan.stages()`, or a key in `payload.stage_specs` (inspected in ascending `StageId` order) is absent from `payload.admitted_plan.stages()`.
//!   Decision: refuses dangling edge endpoints or unreferenced stage fold specifications infallibly via `CompositionRefusal::from_fold_violation` (`ValidatedFoldCompositionRefusalDetail::MissingStageDependency`) ahead of cycle traversal.
//!   Dependency: `AdmittedPlanDocument::edges`, `AdmittedPlanDocument::stages`, and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::MissingStageDependency { stage_id, missing_upstream_stage }`.
//! - `BRANCH-FOLD-PLAN-DAG-CYCLE`:
//!   Condition: all edge endpoints and `stage_specs` keys belong to `payload.admitted_plan.stages()`, and deterministic three-color DFS over `payload.admitted_plan.stages()` in ascending `StageId` and ascending outgoing-neighbor order encounters a self-loop (`neighbor == current`) or back-edge to a stage on the active recursion stack (`closing_stage`).
//!   Decision: extracts the simple closing stage cycle `[closing_stage, intermediate_stages..., closing_stage]` and wraps it infallibly via `BoundedStageCyclePath::from_cycle_prefix` and `CompositionRefusal::from_fold_violation`.
//!   Dependency: `AdmittedPlanDocument::stages`, `AdmittedPlanDocument::edges`, `BoundedStageCyclePath::from_cycle_prefix`, and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::PlanDagCycle { stage_cycle }`.
//! - `BRANCH-FOLD-MISSING-DECLARATION-OR-SPEC`:
//!   Condition: the plan DAG is acyclic with canonical Kahn `topological_stage_order` (using a `BTreeSet<StageId>` ready queue and checked degree arithmetic), and for some `stage_id` in `topological_stage_order` either `params.declaration_envelope.declaration_for_stage(stage_id)` is `None`, its `selection()` disagrees with `plan_stage.selection`, `payload.stage_specs.get(stage_id)` is `None`, or `stage_spec.acceptance_input.family() != plan_stage.selection.family()`.
//!   Decision: refuses incomplete or mismatched declaration coverage or stage fold specification infallibly via `CompositionRefusal::from_fold_violation`.
//!   Dependency: `DeclarationCollectionEnvelope::declaration_for_stage`, `MemberDeclarationRef::selection`, `StageAcceptanceInput::family`, and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration { stage_id, family: plan_stage.selection.family() }`.
//! - `BRANCH-FOLD-INNER-SERVICE-EXPECTATION-MISMATCH`:
//!   Condition: declaration coverage holds, and for a `stage_id` in `topological_stage_order` either (a) the stage holds a `DiscoveryDeclaration` with `DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation)` whose inner `ChainIdentifier` has no `CollectedChainServiceDeclaration` in `params.declaration_envelope` or whose `seeder_map_chain_service` / `expectation.deployment_id_form()` disagrees with the collected `ChainMemberDeclaration::deployment_id_allocation_form()`, or (b) `stage_spec.inner_chain_expectation` is `Some(exp)` whose `exp.target_chain()` is absent from `params.declaration_envelope` or whose `ChainServiceCapabilities` / `ChainMemberDeclaration` fails any expected `VerifierForm`, `ContentTermsFormDescriptor`, `PaymentAssetIdFormDescriptor`, `ExpectedHashCardChainPolicy`, `TlsProfileDescriptorFormDescriptor`, `minimum_quorum_endpoints`, or `DeploymentIdFormDescriptor` check.
//!   Decision: enforces pre-fold service-adapter form expectations against read-only service declarations collected in `params.declaration_envelope` and refuses infallibly via `CompositionRefusal::from_fold_violation`.
//!   Dependency: `DeclarationCollectionEnvelope::{acyclic_graph, chain_service_declaration}`, `AcyclicDeclarationGraph::inner_selections_by_member`, `CollectedChainServiceDeclaration::{member_declaration, service_capabilities}`, `ChainServiceCapabilities::{admits_verifier_form, admits_content_terms_form, admits_payment_asset_form, admits_hash_card_form, tls_profile_form, quorum_endpoint_count}`, `ChainMemberDeclaration::deployment_id_allocation_form`, `DiscoveryDeclaration::inner_service_expectation`, and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::InnerServiceExpectationMismatch { stage_id, family: plan_stage.selection.family(), inner_family: OrchestratorFamilyIdentifier::Chain }`.
//! - `BRANCH-FOLD-FAMILY-ACCEPTANCE-REFUSED`:
//!   Condition: inner service-adapter checks pass for `stage_id` in `topological_stage_order`, and dispatching exhaustively across all `46` families onto the stage's owning `*-port/acceptance` function with the authoritative declaration from `params.declaration_envelope` returns `Err(acceptance_err)`:
//!   `admit_artifact_verifier_composition`, `accept_at_rest_cipher_forms`, `accept_cas_forms`, `accept_chain`, `accept_chain_forms`, `accept_cipher_forms`, `admit_claim_stage_composition`, `admit_claim_verifier_composition`, `accept_clock_forms`, `admit_consumption_stage_composition`, `accept_credential_store`, `accept_custody`, `admit_delivery_stage_composition`, `accept_discovery`, `accept_entropy`, `accept_envelope`, `accept_filesystem_stage`, `admit_firewall_composition`, `admit_first_finder_stage_composition`, `accept_hashing_forms`, `accept_idempotency_store_forms`, `admit_identity_composition`, `admit_identity_stage_composition`,
//!   `admit_ingest_composition`, `admit_install_stage_composition`, `accept_ipc_forms`, `accept_kdf`, `accept_kem_forms`, `accept_lifecycle`, `accept_operator_escalation`, `accept_package_host`, `admit_pairing_stage_composition`, `admit_payment_composition`, `accept_platform_paths`, `accept_delivery_proof_forms`, `admit_publish_stage_composition`, `admit_publisher_proof_composition`, `accept_redirect`, `admit_resolution_stage_composition`, `accept_seed_host`, `accept_sidecar_stage_forms`, `accept_signature_forms`, `accept_storage_forms`, `admit_submission_composition`, `accept_transport_composition`, or `accept_wallet_forms`.
//!   Decision: preserves `acceptance_err` unchanged as uniquely owned boxed opaque `acceptance_source` via `CompositionRefusal::from_family_acceptance` without per-family wrapper variants (supporting typed `downcast_acceptance_source_ref::<E>()`).
//!   Dependency: all `46` upstream `*-port/acceptance` entrypoints and `CompositionRefusal::from_family_acceptance`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `CompositionRefusalDetail::FamilyAcceptance { stage_id, family: plan_stage.selection.family() }` and the preserved upstream `*CompositionRefusal` source.
//! - `BRANCH-FOLD-COMPATIBILITY-SUITE-MISMATCH`:
//!   Condition: per-stage family acceptance succeeds for `stage_id`, `payload.admitted_plan.compatibility_suite()` is `Some(suite_binding)`, and `stage_id`'s suite-participating family disagrees with `suite_binding` (`IC-05`, `IC-09`):
//!   on `Kem`, `kem_construction`, `compatibility_statement_form`, `admits_suite_kdf`, `chain_forms.admits_capability_choice`, or pairing collaborator profile disagrees with `suite_binding`;
//!   on `Envelope` (`EnvelopeChannelRole::RecipientDelivery` only; `Q17g` pairwise device-pairing stages are orthogonal to deployment suites), `!suite_binding.envelope.admits_envelope_algebra(decl.envelope_algebra())` or `!decl.admitted_chain_forms().contains(&suite_binding.chain_forms)`;
//!   on `Proof`, `proof_construction`, `compatibility_statement_form`, `kem_construction`, `envelope_construction`, `chain_forms()`, `hash_to_scalar`, or `target_group_encoding` disagrees with `suite_binding`;
//!   on `ChainForms` or `Chain`, the chain-forms identifier disagrees with `suite_binding.chain_forms` or `ChainIdentifier::Base` pairs with `ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly`;
//!   on `Cipher`, `suite_payload_cipher` or `PieceGeometryForm::wire_encoding()` disagrees with `suite_binding.payload_cipher` or `suite_binding.canonical_codec.to_piece_geometry_wire_encoding()`;
//!   on `Kdf`, the member disagrees with `suite_binding.kdf` or a lattice statement form pairs with a non-post-quantum `SuiteKdfIdentifier`;
//!   on `SidecarStage`, `resolved_suite_kem`, `resolved_suite_kdf`, or `resolved_payload_cipher` disagrees with `suite_binding`;
//!   or on `DeliveryStage`, `FirstFinderStage`, `ClaimStage`, `PublishStage`, `ConsumptionStage` (`UnwrapCredentialAndDecryptGroup`), or `ResolutionStage` (`ResolvePackageHedged`), declared or accepted `release_form`, `compatibility_statement_form`, `chain_forms`/`caip2_namespace`, or `kdf_suite` disagrees with `suite_binding`.
//!   Decision: refuses incompatible suite alignment infallibly via `CompositionRefusal::from_fold_violation`.
//!   Dependency: `AdmittedPlanDocument::compatibility_suite`, `PlanCompatibilityReleaseBinding::{release_set_form, statement_form, hash_to_scalar, target_group_encoding}`, upstream [`protocol_products::compatibility_suite`] compatibility predicates, and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::CompatibilitySuiteMismatch { stage_id, family: plan_stage.selection.family() }`.
//! - `BRANCH-FOLD-SECRET-FORM-MISMATCH`:
//!   Condition: compatibility-suite checks pass for `stage_id`, and either (a) an incoming edge `(from_stage, from_output_slot) -> (stage_id, to_input_slot)` carries both a producer `SecretFormDescriptor` (from `from_stage`'s `produced_secret_slots` or `produced_single_use_slots[slot].secret_form()`) and a consumer `SecretFormDescriptor` (from `stage_id`'s `expected_secret_input_slots` or `expected_single_use_input_slots[slot].secret_form()`) with `expected_form != actual_form`, or (b) an `Entropy` stage's `produced_secret_slots` contains an entry disagreeing with `EntropyOutputForms::random_bytes.secret_form_descriptor()`.
//!   Decision: refuses mismatched secret form descriptors (material kind, custody class, or declared byte length) without reading raw secret bytes via `CompositionRefusal::from_fold_violation`.
//!   Dependency: `SingleUseFormDescriptor::secret_form`, `EntropyDrawFormDescriptor::secret_form_descriptor`, and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::SecretFormMismatch { stage_id, family: plan_stage.selection.family(), expected_form, actual_form }`.
//! - `BRANCH-FOLD-SINGLE-USE-MULTIPLE-CONSUMERS`:
//!   Condition: secret form checks pass for `stage_id`, and an incoming edge `(from_stage, from_output_slot) -> (stage_id, to_input_slot)` carries a `SingleUseFormDescriptor` (from `from_stage`'s `produced_single_use_slots` or `stage_id`'s `expected_single_use_input_slots`) whose `SingleUseSlotOrigin { producer_stage: from_stage, output_slot: from_output_slot }` is already bound in `single_use_consumers` to `existing_consumer_stage`.
//!   Decision: enforces single-use single-consumer uniqueness across the entire DAG via `CompositionRefusal::from_fold_violation`.
//!   Dependency: `BTreeMap::get` and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::SingleUseMultipleConsumers { producer_stage, output_slot, existing_consumer_stage, conflicting_consumer_stage: stage_id, form_descriptor }`.
//! - `BRANCH-FOLD-UNADMITTED-CRASH-REPETITION`:
//!   Condition: custody checks pass for `stage_id`, and deriving `effect_profile` authoritatively from `(decl_ref, acceptance_input, accepted_output)` across all `46` families (`AtRestCipher`, `Cas`, `ClaimStage`, `CredentialStore`, `Custody`, `DeliveryStage`, `Filesystem`, `Firewall`, `FirstFinderStage`, `IdentityStage`, `InstallStage`, `Lifecycle`, `OperatorEscalation`, `Payment`, `PublishStage`, `Redirect`, `ResolutionStage`, `SeedHost`, `Storage`, `Submission`, plus the `26` unconditionally non-irreversible families) yields `StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission` while `!stage_spec.admits_crash_repetition`.
//!   Decision: refuses an irreversible stage whose member effect may repeat after a crash without explicit plan-level crash-repetition admission via `CompositionRefusal::from_fold_violation`.
//!   Dependency: upstream declaration and accepted-output finality/crash-repetition getters and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::UnadmittedCrashRepetition { stage_id, family: plan_stage.selection.family() }`.
//! - `BRANCH-FOLD-UNWIRED-COMPENSABLE-HANDLER`:
//!   Condition: all stages in `topological_stage_order` pass acceptance, suite, custody, and crash-repetition checks, and a folded stage `S` (inspected in `topological_stage_order`) has `S.effect_profile.finality_mode() == Some(StageFinalityMode::Compensable)` while `S.saga_wiring.missing_compensable_handler()` returns `Some(missing_handler)` (`Compensation`, `Finalizer`, or `CompensationAndFinalizer`).
//!   Decision: refuses any `Compensable` irreversible stage lacking either its idempotent compensation hook or its idempotent finalizer hook in the plan via `CompositionRefusal::from_fold_violation`.
//!   Dependency: `StageSagaHandlerWiring::missing_compensable_handler` and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::UnwiredCompensableHandler { stage_id: S.stage_id, family: S.family, missing_handler }`.
//! - `BRANCH-FOLD-FINALITY-SELF-REFUSAL-AFTER-EFFECT`:
//!   Condition: every `Compensable` stage has both compensation and finalizer wired, and a folded stage `R` (inspected in `topological_stage_order`) satisfies `R.effect_profile.can_raise_post_admission_refusal() && R.effect_profile.performs_irreversible_effect() && R.effect_profile.refusal_can_follow_own_effect()` while `R.effect_profile.finality_mode()` is `Some(mode)` with `mode != StageFinalityMode::Compensable` (`Resumable` or `Terminal`).
//!   Decision: refuses an irreversible stage whose post-admission refusal can follow its own effect unless that stage is `Compensable` with both handlers wired via `CompositionRefusal::from_fold_violation`.
//!   Dependency: `StageEffectProfile` and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::FinalityOrderingViolation { refusal_stage: R.stage_id, conflicting_stage: R.stage_id, conflicting_family: R.family, conflicting_finality: mode }`.
//! - `BRANCH-FOLD-FINALITY-ORDERING-VIOLATION`:
//!   Condition: every `Compensable` stage has complete saga wiring and self-refusal checks pass, and for some post-admission refusal-capable stage `R` (in `topological_stage_order`) there exists another irreversible stage `S != R` (in `topological_stage_order`) such that `!strictly_downstream_of[&R.stage_id].contains(&S.stage_id)` (meaning `S` stands strictly upstream of `R` or runs concurrently/incomparably with `R`) and `S.effect_profile.finality_mode()` is `Some(mode)` with `mode != StageFinalityMode::Compensable` (`Resumable` or `Terminal`).
//!   Decision: enforces global irreversible finality ordering placing `Terminal` stages at the no-return commit point and `Resumable` stages strictly downstream of every other refusal-capable stage via `CompositionRefusal::from_fold_violation`.
//!   Dependency: `StageDownstreamMap`, `StageEffectProfile`, and `CompositionRefusal::from_fold_violation`.
//!   Outcome: returns `Err(CompositionRefusal)` carrying `ValidatedFoldCompositionRefusalDetail::FinalityOrderingViolation { refusal_stage: R.stage_id, conflicting_stage: S.stage_id, conflicting_family: S.family, conflicting_finality: mode }`.
//! - `BRANCH-FOLD-ADMITTED`:
//!   Condition: every DAG structure, declaration coverage, inner service expectation, per-stage `46`-family acceptance, `compatibility_suite`, secret form, single-use single-consumer, crash-repetition, compensable handler wiring, and irreversible finality ordering check passes across all stages in `topological_stage_order`.
//!   Decision: seals `topological_stage_order`, `compensable_stage_order`, `reverse_compensable_stage_order`, `deepest_first_construction_order` (from `params.declaration_envelope`), `stages`, `edges`, `single_use_consumers`, and checked `FoldedFinalitySummary` counts inside `FoldedPlan` with zero telemetry reporting.
//!   Dependency: `DeclarationCollectionEnvelope::deepest_first_construction_order`, `AdmittedPlanDocument::{plan_name, schema_version, compatibility_suite, edges}`, and `usize::checked_add`.
//!   Outcome: returns `Ok(FoldedPlan)` ready for post-fold bottom-up member construction and flat topological execution in `plan-orchestrator/saga_runner`.

mod compatibility_suite;
mod dag_check;
mod effect_profile;
mod effect_profile_tail;
mod family_acceptance;
mod family_acceptance_a_e;
mod family_acceptance_f_o;
mod family_acceptance_p_w;
mod fold_engine;
mod folded_accessors;
mod inner_service;
mod interface;
mod interface_stage_input;
mod interface_stage_output;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod mock_fixtures_input_a_k;
#[cfg(any(test, feature = "test-support"))]
mod mock_fixtures_input_l_w;
#[cfg(any(test, feature = "test-support"))]
mod mock_plan;
mod primitives;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_fold_dag_and_acceptance;
#[cfg(test)]
mod test_fold_finality_and_admitted;
#[cfg(test)]
mod test_fold_suite_and_custody;
#[cfg(test)]
mod test_primitives_and_accessors;

pub use self::interface::{
    EmptyStageSlotCustodyBindingsParams, ExpectedHashCardChainPolicy, FoldCheckPhase, FoldPlanDeps,
    FoldPlanFn, FoldPlanParams, FoldPlanPayload, FoldPlanReturn, FoldPrimitiveError,
    FoldedFinalitySummary, FoldedPlan, FoldedStage, FoldedStageMap, IrreversibleStageEffectParams,
    MAX_CUSTODY_SLOTS_PER_STAGE, MAX_FOLD_EDGES, MAX_FOLD_STAGES, NonIrreversibleStageEffectParams,
    SecretSlotFormMap, SingleUseConsumerBinding, SingleUseConsumerMap, SingleUseEdgeBinding,
    SingleUseSlotFormMap, SingleUseSlotOrigin, StageCrashRepetitionRequirement, StageDownstreamMap,
    StageEffectProfile, StageEffectProfileParams, StageEffectProfileReturn, StageFoldSpec,
    StageFoldSpecMap, StageInnerChainExpectation, StageInnerChainExpectationParams,
    StageInnerChainExpectationReturn, StageRefusalPosture, StageSagaHandlerWiring,
    StageSlotCustodyBindings, StageSlotCustodyBindingsParams, StageSlotCustodyBindingsReturn,
};
pub use self::interface_stage_input::StageAcceptanceInput;
pub use self::interface_stage_output::FoldedStageOutputForms;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EmptyStageSlotCustodyBindingsParamsOverrides, ExpectedHashCardChainPolicyOverrides,
    IrreversibleStageEffectParamsOverrides, NonIrreversibleStageEffectParamsOverrides,
    SingleUseConsumerBindingOverrides, SingleUseEdgeBindingOverrides, SingleUseSlotOriginOverrides,
    StageEffectProfileOverrides, StageEffectProfileParamsOverrides,
    StageInnerChainExpectationOverrides, StageInnerChainExpectationParamsOverrides,
    StageSagaHandlerWiringOverrides, StageSlotCustodyBindingsOverrides,
    StageSlotCustodyBindingsParamsOverrides, build_empty_stage_slot_custody_bindings_params,
    build_expected_hash_card_chain_policy, build_irreversible_stage_effect_params,
    build_non_irreversible_stage_effect_params, build_single_use_consumer_binding,
    build_single_use_edge_binding, build_single_use_slot_origin, build_stage_effect_profile,
    build_stage_effect_profile_params, build_stage_inner_chain_expectation,
    build_stage_inner_chain_expectation_params, build_stage_saga_handler_wiring,
    build_stage_slot_custody_bindings, build_stage_slot_custody_bindings_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_fixtures::{
    build_folded_stage_output_forms_for_selection, build_stage_acceptance_input_for_selection,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_plan::{
    FoldPlanDepsOverrides, FoldPlanParamsOverrides, FoldPlanPayloadOverrides,
    FoldedFinalitySummaryOverrides, FoldedPlanOverrides, FoldedStageOverrides,
    StageFoldSpecOverrides, build_fold_plan_deps, build_fold_plan_params, build_fold_plan_payload,
    build_folded_finality_summary, build_folded_plan, build_folded_stage, build_stage_fold_spec,
    mock_fold_plan,
};

/// Executes the pre-construction topological DAG fold over an admitted plan document, sealed declaration envelope, and per-stage typed fold specifications (`IC-05`, `IC-09`, `SI-10`).
///
/// Enforces DAG structure and cycle-freedom, declaration and specification coverage, pre-fold inner service-adapter form expectations,
/// per-stage `46`-family acceptance, immutable `protocol-products::compatibility_suite` alignment, secret form parity, single-use
/// single-consumer uniqueness, stage crash-repetition admission, compensable saga handler wiring, and irreversible finality ordering
/// ahead of non-service-reading member construction or any runtime side effect.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IC-09, SI-10, BRANCH-FOLD-ADMITTED
/// // Contract: fold_plan admits a valid single-stage Clock plan, seals topological_stage_order and deepest_first_construction_order, and summarizes non-irreversible refusal-capable finality counts.
/// // Arrange: an admitted v1 plan with one Clock(OsClock) stage, its sealed DeclarationCollectionEnvelope, and matching StageFoldSpec.
/// // Act: invoke fold_plan and inspect topological_stage_order(), deepest_first_construction_order(), has_compensable_stages(), and finality_summary().
/// // Assert: returns Ok(FoldedPlan) with topological order [stage_clock], one non-irreversible refusal-capable stage, and zero compensable stages.
/// use std::collections::{BTreeMap, BTreeSet};
/// use clock_port::acceptance::AcceptClockFormsPayload;
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
///     ClockRequestForm, ClockStagePlanParams,
/// };
/// use plan_orchestrator::declaration_graph::{
///     CheckDeclarationGraphCyclesDeps, CheckDeclarationGraphCyclesParams,
///     CheckDeclarationGraphCyclesPayload, CollectedChainServiceDeclarations,
///     DeclarationCollectionEnvelope, DeclarationCollectionEnvelopeConstructorParams,
///     DeclaredInnerSelections, EmptyCollectedChainServiceDeclarationsParams,
///     EmptyDeclaredInnerSelectionsParams, StaticMemberDeclaration, StaticMemberDeclarationSet,
///     StaticMemberDeclarationSetConstructorParams, check_declaration_graph_cycles,
/// };
/// use plan_orchestrator::error::{StageId, StageIdConstructorParams};
/// use plan_orchestrator::fold::{
///     EmptyStageSlotCustodyBindingsParams, FoldPlanDeps, FoldPlanParams, FoldPlanPayload,
///     StageAcceptanceInput, StageFoldSpec, StageSagaHandlerWiring, StageSlotCustodyBindings,
///     fold_plan,
/// };
/// use plan_orchestrator::plan_intake::{
///     AdmitPlanDocumentDeps, AdmitPlanDocumentParams, AdmitPlanDocumentPayload,
///     PlanDocumentByteCeiling, PlanDocumentByteCeilingPreset, PlanDocumentByteCeilingPresetParams,
///     PlanDocumentVersion, admit_plan_document,
/// };
///
/// // Arrange
/// let raw = br#"{"schema_version":"v1","plan_name":"clock_fold","stages":[{"stage_id":"stage_clock","family":"clock","member":"os_clock","parameters":{}}],"edges":[]}"#;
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
/// let graph = check_declaration_graph_cycles(
///     &CheckDeclarationGraphCyclesDeps {},
///     CheckDeclarationGraphCyclesParams {
///         inner_selections: DeclaredInnerSelections::empty(EmptyDeclaredInnerSelectionsParams {}),
///     },
///     CheckDeclarationGraphCyclesPayload {
///         admitted_plan: &plan,
///     },
/// )?;
/// let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })?;
/// let static_set = StaticMemberDeclarationSet::try_new(
///     StaticMemberDeclarationSetConstructorParams {
///         declarations: vec![StaticMemberDeclaration::Clock(Box::new(clock_decl))],
///     },
/// )?;
/// let envelope = DeclarationCollectionEnvelope::try_new(
///     DeclarationCollectionEnvelopeConstructorParams {
///         acyclic_graph: graph,
///         static_declarations: static_set,
///         chain_service_declarations: CollectedChainServiceDeclarations::empty(
///             EmptyCollectedChainServiceDeclarationsParams {},
///         ),
///     },
/// )?;
/// let stage_id = StageId::try_new(StageIdConstructorParams {
///     raw: "stage_clock".to_owned(),
/// })?;
/// let stage_spec = StageFoldSpec {
///     acceptance_input: StageAcceptanceInput::Clock {
///         plan_params: Box::new(ClockStagePlanParams {
///             required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///             requested_form: ClockRequestForm::MonotonicSample,
///         }),
///         payload: Box::new(AcceptClockFormsPayload {
///             request_form: ClockRequestForm::MonotonicSample,
///         }),
///     },
///     saga_wiring: StageSagaHandlerWiring {
///         compensation_wired: false,
///         finalizer_wired: false,
///     },
///     admits_crash_repetition: false,
///     inner_chain_expectation: None,
///     custody_bindings: StageSlotCustodyBindings::empty(EmptyStageSlotCustodyBindingsParams {}),
/// };
///
/// // Act
/// let folded = fold_plan(
///     &FoldPlanDeps {},
///     FoldPlanParams {
///         declaration_envelope: &envelope,
///     },
///     FoldPlanPayload {
///         admitted_plan: &plan,
///         stage_specs: BTreeMap::from([(stage_id.clone(), stage_spec)]),
///     },
/// )?;
///
/// // Assert
/// assert_eq!(folded.topological_stage_order(), &[stage_id]);
/// assert_eq!(
///     folded.deepest_first_construction_order(),
///     envelope.deepest_first_construction_order()
/// );
/// assert!(!folded.has_compensable_stages());
/// assert_eq!(folded.finality_summary().non_irreversible_count, 1);
/// assert_eq!(folded.finality_summary().refusal_capable_count, 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn fold_plan(
    _deps: &FoldPlanDeps,
    params: FoldPlanParams<'_>,
    payload: FoldPlanPayload<'_>,
) -> FoldPlanReturn {
    fold_engine::execute_fold_plan(params, payload)
}
