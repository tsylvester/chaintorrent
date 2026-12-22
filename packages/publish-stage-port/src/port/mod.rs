//! Dynamically dispatchable `Send`-future `IPublishStagePort` trait executing explicit publisher `KMAC256` key derivation, `R10` dynamic unbounded supply and pricing publication, mandatory `LI-01` `ContentTermsProduct` binding, `$0.00`-public and project dogfood `Base` `LC-03` catalog enforcement, and `FF-09` dependency-closure bootstrap without leaking concrete, adapter, algebraic, or vendor types.
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This port folder sits in the write-path irreversible in-process application plan-stage package `publish-stage-port` (carrying `reconcile` over `idempotency-store-port` and zero `port_substitute` because it is an in-process application stage rather than an OS or outside-service process boundary), depends strictly on [`crate::declaration`], [`crate::error`], `boundary-wrappers`, and `protocol-products` with zero sibling `acceptance`/`call`/`reconcile`, concrete, adapter, algebraic, or vendor dependencies, and owns the cohesive `dyn`-compatible `IPublishStagePort` trait, its named `Send`-future direct return aliases, and all operation-aligned boundary params, invocation envelopes, inputs, outputs, and settlement-observation types consumed by `publish-stage-port/{call,reconcile}`, `concrete-publish-stage`, and driving composition roots.
//! Every type carries zero production `Default` implementations and zero `Arc` or `Rc` sharing, keeps every secret and single-use encoding confined inside `SecretWrapper`, `SingleUseWrapper`, and move-only single-use products from `boundary-wrappers` and `protocol-products` so `Debug` remains strictly form-descriptor-only and zero raw secret bytes ever leak, and enforces posture separation by type (making publisher derivation seeds, authority vouchers, pricing, and maintainer-identity commitments unrepresentable on First Finder `BootstrapDependencyClosure` inputs per `PC-02`, `LC-03`, and `CR-05`).
//!
//! Requirements:
//! - `CR-05`
//! - `FF-09`
//! - `LC-03`
//! - `LI-01`
//! - `PC-01`
//! - `PC-02`
//! - `PC-03`
//! - `R10`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across any multi-variant closed enum):
//! - Named direct return, `Send`-future, and trait-object handle aliases in `interface.rs` (returning the family output or `PublishStageError` from [`crate::error`] directly with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrappers and zero inline trait-object or nested-generic signatures):
//!   - `PublishStagePortReturn = Result<PublishStageOutput, PublishStageError>` and `PublishStageCallFuture<'a> = Pin<Box<dyn Future<Output = PublishStagePortReturn> + Send + 'a>>`.
//!   - `PublishStageSettlementQueryReturn = Result<PublishStageSettlementObservation, PublishStageError>` and `PublishStageSettlementQueryFuture<'a> = Pin<Box<dyn Future<Output = PublishStageSettlementQueryReturn> + Send + 'a>>`.
//!   - `BoxedPublishStagePort = Box<dyn IPublishStagePort>` and `DynPublishStagePortRef<'a> = &'a dyn IPublishStagePort` (uniquely owned and borrowed `dyn`-compatible port handles consumed by `publish-stage-port/{call,reconcile}` without `Arc` or `Rc`).
//! - Cohesive, dynamically dispatchable port trait `IPublishStagePort: Send + Sync` (requiring zero `Sized` bound on implementers, declaring zero associated constants, zero associated types, zero generic methods, zero `async fn`, and zero `impl Trait` return types, taking `&'a self` by shared reference, naming `Self` nowhere but the receiver, and keeping every method strictly 3-arity `(&'a self, params, payload)`):
//!   - `fn invoke<'a>(&'a self, params: PublishStagePortParams, payload: PublishStagePayload) -> PublishStageCallFuture<'a>`: executes explicit publisher key derivation (`CR-05`), authenticated deployment publication with mandatory `LI-01` `ContentTermsProduct` and `LC-03` catalog admission (`PC-01`, `PC-03`, `LC-03`, `LI-01`, `FF-09`), First Finder dependency-closure bootstrap (`FF-09`, `PC-02`), or `R10` dynamic unbounded supply pricing and mint delivery (`R10`, `LC-03`, `LI-01`), under either `PublishInvocationEnvelope::Fresh` or key-only `PublishInvocationEnvelope::ResumeByKey` over durable store custody.
//!   - `fn observe_settlement<'a>(&'a self, params: PublishStagePortParams, payload: PublishStageSettlementQueryPayload) -> PublishStageSettlementQueryFuture<'a>`: queries external publication or dependency-closure settlement state under a reclaimed lease's `ExecutionStageIdempotencyKey`, `FencingToken`, and `InputFingerprint` so `publish-stage-port/reconcile` resolves lapsed leases without touching concrete or adapter internals; cohesive across all implementers because every member of `publish-stage-port` performs irreversible side effects (`PublishStageFinalityDeclaration`) and reports `PublishStageSettlementObservation::IndeterminateUnqueryable` whenever an outside service cannot query by identity.
//! - Shared port parameter, execution-context, pricing, and closure-tracking types (zero production `Default`, zero `Arc`/`Rc`):
//!   - `PublishStagePortParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub plan_params: PublishStagePlanParams }` carrying the fold-admitted `PublishStagePlanParams` from [`crate::declaration`] fixing operation, `Caip2ChainNamespace`, `CatalogPricingTier`, `SupplyIssuancePolicy`, `PublishKeyHierarchyForm`, `ContentTermsFormDescriptor`, `PlaintextRootDisclosureMode`, `CompatibilityStatementFormDescriptor`, `CredentialForm`, `DependencyClosureMode`, `declared_closure_dependency_count`, `PublishStageFinalityMode`, `admit_crash_repetition`, and `require_day_one_pq_key_commitment`.
//!   - `PublishStageSettlementQueryPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub idempotency_key: ExecutionStageIdempotencyKey, pub fencing_token: FencingToken, pub recorded_input_fingerprint: InputFingerprint, pub target_deployment_id: Option<DeploymentId> }` over [`boundary_wrappers::idempotency_primitives`] and [`protocol_products::deployment_identity`], carrying strictly validated non-zero execution-key, monotonic reclaimed lease-token, keyed input-fingerprint, and optional allocated deployment-identity values for lapsed-lease observation.
//!   - `PublishPricingSpecification` (`Clone`, `Debug`, `PartialEq`, `Eq`): closed two-arm pricing specification enumerating `ZeroPrice` (`$0.00`, `SettlementTierIdentifier::Included`) and `PricedCatalog { pub payment_asset: PaymentAssetId, pub unit_price: std::num::NonZeroU128 }` (pairing a validated `PaymentAssetId` from [`protocol_products::deployment_identity`] with a strictly positive `NonZeroU128` unit price so zero-price priced entries and unpaired payment-asset/price combinations are unrepresentable, `LC-03`, `R10`), exposing `pub const fn is_priced(&self) -> bool` and `pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier`.
//!   - `DependencyClosureEntry` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub dependency_plaintext_root: MerkleRootProduct, pub known_deployment_id: Option<DeploymentId>, pub requires_escrow_bootstrap: bool }` over [`protocol_products::merkle_commitment`] and [`protocol_products::deployment_identity`] recording one dependency in an explicit publication's `FF-09` transitive closure (ordered deterministically in topological dependency order, bounded ahead of execution by `PublishStagePlanParams::declared_closure_dependency_count <= MAX_DEPENDENCY_CLOSURE_ENTRIES` from [`crate::declaration`]).
//!   - `DependencyClosurePublicationSummary` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub verified_present_count: u16, pub bootstrapped_escrow_deployment_ids: Vec<DeploymentId> }` reporting verified-present and newly bootstrapped First Finder escrow dependency deployments after `FF-09` publication.
//! - Operation-aligned input and output types partitioned 1-to-1 with `PublishStageOperationKind` from [`crate::declaration`] (each input holding single-use or secret material is move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, implements form-descriptor-only `Debug` by delegating exclusively to secret/single-use wrapper `Debug` implementations, derives `PartialEq` and `Eq` strictly under `#[cfg(any(test, feature = "test-support"))]`, and omits production `Default`):
//!   - `DerivePublisherKeys` (`CR-05`, `PC-01`):
//!     - `DerivePublisherKeysInput`: holds `pub deployment_allocation: SingleUseDeploymentId`, `pub publisher_derivation_seed: SecretWrapper`, `pub plaintext_root: MerkleRootProduct`, `pub compatibility_statement: CompatibilityStatementProduct`, `pub piece_geometry: PieceGeometryProduct`, `pub target_group_indices: Vec<GroupIndexProduct>`, and `pub supplementary_single_use_entropy: Option<SingleUseWrapper>` over [`protocol_products::deployment_identity`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::merkle_commitment`], [`protocol_products::compatibility_suite`], and [`protocol_products::piece_geometry`].
//!       Supplies the Option H1 `KMAC256` `PublisherDerivationSeed` (`MIN_PUBLISHER_DERIVATION_SEED_BYTES..=MAX_PUBLISHER_DERIVATION_SEED_BYTES`), universal `CT-MERKLE-512-4K-V1` `plaintext_root`, single-use non-reusable `deployment_id`, ordered piece-group indices (`target_group_indices` ordered in caller derivation sequence), and optional single-use entropy.
//!     - `DerivedPieceGroupKeyMaterial` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, test-only `PartialEq`/`Eq`): `{ pub group_index: GroupIndexProduct, pub capsule: CapsuleProduct, pub encapsulated_key: SingleUseEncapsulatedKeyProduct, pub piece_group_key: SingleUsePieceGroupKeyProduct, pub wrapped_piece_group_key: WrappedPieceGroupKeyProduct, pub sidecar_entry: SidecarEntryProduct, pub wrap_coins: Option<WrapCoinsProduct> }` over [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::envelope_and_pop_forms`], carrying the supply-independent `O(1)` per-group capsule, sidecar entry, wrapped key, and move-only secret/single-use key handles derived for one group index.
//!     - `DerivePublisherKeysOutput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, test-only `PartialEq`/`Eq`): `{ pub deployment_id: DeploymentId, pub deployment_allocation_receipt: SingleUseCommitReceipt, pub parameter_set: ParameterSetProduct, pub issuance_secret: IssuanceSecretProduct, pub derived_group_keys: Vec<DerivedPieceGroupKeyMaterial>, pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope> }` over [`protocol_products::deployment_identity`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::credential_forms`], and [`boundary_wrappers::idempotency_primitives`] (with `derived_group_keys` ordered 1-to-1 with `target_group_indices`).
//!   - `PublishDeployment` (`PC-01`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`):
//!     - `PublishDeploymentInput`:
//!       - Authority and identity fields: `pub chain_id: Caip2ChainId`, `pub deployment_allocation: SingleUseDeploymentId`, `pub publisher_derivation_seed: SecretWrapper`, `pub authority_proof_class: ClaimProofClassIdentifier`, `pub authority_claim_voucher: Option<ClaimVoucherProduct>`, `pub authority_principal: PrincipalId`, `pub authority_pq_key_commitment: PqKeyCommitment`, `pub authority_did_anchor: DidDocumentAnchor`, and `pub authority_handshake_key_commitment: HandshakeKeyCommitment` over [`protocol_products::intent_and_voucher_forms`], [`protocol_products::deployment_identity`], [`boundary_wrappers::secret_wrapper`], and [`protocol_products::key_commitment`].
//!       - Suite, terms, geometry, and Merkle fields: `pub content_terms: ContentTermsProduct`, `pub compatibility_statement: CompatibilityStatementProduct`, `pub release_compatibility_set: ReleaseCompatibilitySetProduct`, `pub piece_geometry: PieceGeometryProduct`, `pub initialization_vector: PayloadCipherIv`, `pub plaintext_root: MerkleRootProduct`, `pub ciphertext_root: MerkleRootProduct`, and `pub sidecar_root: MerkleRootProduct` over [`protocol_products::deployment_identity`], [`protocol_products::compatibility_suite`], [`protocol_products::piece_geometry`], and [`protocol_products::merkle_commitment`].
//!       - Cryptographic, locator, pricing, intent, attestation, and closure fields: `pub parameter_set: ParameterSetProduct`, `pub issuance_secret: IssuanceSecretProduct`, `pub sidecar_entries: Vec<SidecarEntryProduct>`, `pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>`, `pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>`, `pub ciphertext_locators: Vec<SwarmLocatorProduct>`, `pub sidecar_locators: Vec<SwarmLocatorProduct>`, `pub pricing: PublishPricingSpecification`, `pub signed_intent: SignedIntentProduct`, `pub upstream_attestation: HashCardUpstreamAttestationView`, `pub advisory_backlink: HashCardAdvisoryBacklinkView`, and `pub dependency_closure_entries: Vec<DependencyClosureEntry>` over [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::swarm_locators`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!       - Invariants: makes `content_terms` and Day-1 `authority_pq_key_commitment` mandatory non-optional fields per `LI-01` and `PC-01`, carries optional move-only `CT-CLAIM-VOUCHER-V1` `authority_claim_voucher` per `PC-03`, and orders `sidecar_entries`, `encapsulated_keys`, `piece_group_keys`, locators, and `dependency_closure_entries` in deterministic caller slot order.
//!     - `PublishDeploymentOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub deployment_hash_card: DeploymentHashCardProduct, pub registered_sidecar_entries: Vec<SidecarEntryProduct>, pub seeded_ciphertext_locators: Vec<SwarmLocatorProduct>, pub seeded_sidecar_locators: Vec<SwarmLocatorProduct>, pub closure_summary: DependencyClosurePublicationSummary, pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope> }`.
//!   - `BootstrapDependencyClosure` (`FF-09`, `PC-02`, `CR-05`, `LC-03`, `LI-01`):
//!     - `PresentDependencyTarget` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub dependency_plaintext_root: MerkleRootProduct, pub existing_deployment_id: DeploymentId }` for verifying an already swarm-native dependency without creating a redundant escrow allocation.
//!     - `AbsentEscrowDependencyTarget` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, test-only `PartialEq`/`Eq`):
//!       - Holds `pub dependency_plaintext_root: MerkleRootProduct`, `pub escrow_allocation: SingleUseDeploymentId`, `pub piece_geometry: PieceGeometryProduct`, `pub initialization_vector: PayloadCipherIv`, `pub ciphertext_root: MerkleRootProduct`, `pub sidecar_root: MerkleRootProduct`, `pub escrow_content_terms: ContentTermsProduct`, `pub escrow_parameter_set: ParameterSetProduct`, `pub escrow_sidecar_entries: Vec<SidecarEntryProduct>`, `pub upstream_attestation: HashCardUpstreamAttestationView`, `pub ciphertext_locators: Vec<SwarmLocatorProduct>`, `pub sidecar_locators: Vec<SwarmLocatorProduct>`, and `pub signed_intent: SignedIntentProduct`.
//!       - Omits publisher derivation seeds, authority vouchers, pricing, and maintainer-identity commitments by type so First Finder escrow remains `$0.00`, cryptographic-random, and free of publisher rights or maintainer commitments (`PC-02`, `LC-03`, `CR-05`, `LI-01`).
//!     - `DependencyClosureBootstrapTarget` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, test-only `PartialEq`/`Eq`): closed two-arm union `Present(PresentDependencyTarget)` and `AbsentEscrow(Box<AbsentEscrowDependencyTarget>)` (boxing `AbsentEscrowDependencyTarget` to avoid large-enum stack disparity and making mutual exclusivity between present-verification and absent-escrow-bootstrap enforced by type).
//!     - `BootstrapDependencyClosureInput`: `{ pub chain_id: Caip2ChainId, pub parent_deployment_id: DeploymentId, pub compatibility_statement: CompatibilityStatementProduct, pub release_compatibility_set: ReleaseCompatibilitySetProduct, pub dependency_targets: Vec<DependencyClosureBootstrapTarget> }` (ordered deterministically in topological closure order).
//!     - `BootstrapDependencyClosureOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub parent_deployment_id: DeploymentId, pub verified_present_deployments: Vec<DeploymentId>, pub bootstrapped_escrow_hash_cards: Vec<DeploymentHashCardProduct>, pub seeded_ciphertext_locators: Vec<SwarmLocatorProduct>, pub seeded_sidecar_locators: Vec<SwarmLocatorProduct>, pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope> }`.
//!   - `SetDynamicPricingAndMint` (`R10`, `LC-03`, `LI-01`, `PC-01`):
//!     - `SetDynamicPricingAndMintInput`:
//!       - Identity, suite, and terms fields: `pub chain_id: Caip2ChainId`, `pub deployment_id: DeploymentId`, `pub authority_principal: PrincipalId`, `pub recipient_principal: PrincipalId`, `pub entitlement_id: EntitlementId`, `pub interval_index: IntervalIndex`, `pub compatibility_statement: CompatibilityStatementProduct`, and `pub content_terms: ContentTermsProduct` over [`protocol_products::intent_and_voucher_forms`], [`protocol_products::deployment_identity`], and [`protocol_products::compatibility_suite`].
//!       - Issuance, recipient-envelope, pricing, and intent fields: `pub parameter_set: ParameterSetProduct`, `pub issuance_secret: IssuanceSecretProduct`, `pub recipient_envelope_public_key: EnvelopePublicKeyProduct`, `pub recipient_pop_statement: PopStatementProduct`, `pub recipient_pq_key_commitment: PqKeyCommitment`, `pub wrap_coins: WrapCoinsProduct`, `pub pricing: PublishPricingSpecification`, and `pub signed_intent: SignedIntentProduct` over [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`], supporting unbounded post-registration discretionary entitlement issuance with zero setup-fixed supply cap (`R10`).
//!     - `SetDynamicPricingAndMintOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub deployment_id: DeploymentId, pub entitlement_id: EntitlementId, pub interval_index: IntervalIndex, pub recipient_envelope: EnvelopeProduct, pub delivery_statement: DeliveryStatementProduct, pub delivery_proof: DeliveryProofProduct, pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope> }` over [`protocol_products::envelope_and_pop_forms`] and [`protocol_products::delivery_statements`].
//! - Unified stage input, invocation envelope, call payload, stage output, and settlement observation unions (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, test-only `PartialEq`/`Eq`, zero production `Default`, zero `Arc`/`Rc`):
//!   - `PublishStageInput`: `DerivePublisherKeys(Box<DerivePublisherKeysInput>)`, `PublishDeployment(Box<PublishDeploymentInput>)`, `BootstrapDependencyClosure(Box<BootstrapDependencyClosureInput>)`, and `SetDynamicPricingAndMint(Box<SetDynamicPricingAndMintInput>)` (boxing each large operation struct keeps `PublishStageInput` compact on the stack and avoids stack bloat inside `PublishInvocationEnvelope`).
//!     Exposes `pub const fn operation(&self) -> PublishStageOperationKind`, `pub fn unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm>`, and consuming by-value move extractor `pub fn into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput>` extracting every carried single-use wrapper in fixed deterministic slot order matching [`crate::error`] so pre-effect refusals in `call`, `reconcile`, and concretes never drop or reorder unconsumed single-use inputs.
//!   - `PublishInvocationEnvelope`: `Fresh(PublishStageInput)` and `ResumeByKey`, exposing `pub const fn operation(&self) -> Option<PublishStageOperationKind>`, `pub fn unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm>`, and consuming `pub fn into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput>` (yielding empty vectors on `ResumeByKey` because single-use inputs reside in durable `idempotency-store-port` custody).
//!   - `PublishStagePayload`: `{ pub idempotency_key: ExecutionStageIdempotencyKey, pub fencing_token: Option<FencingToken>, pub envelope: PublishInvocationEnvelope }` over [`boundary_wrappers::idempotency_primitives`] (using narrowed `ExecutionStageIdempotencyKey` so `IdempotencyScopeKind::SagaRun` is unrepresentable on stage invocations while `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer` are all admitted, and carrying `None` for `fencing_token` before lease acquisition or `Some(FencingToken)` under an active/reclaimed lease), exposing `pub const fn operation(&self) -> Option<PublishStageOperationKind>`, `pub fn unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm>`, and consuming `pub fn into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput>`.
//!   - `PublishStageOutput`: `DerivePublisherKeys(Box<DerivePublisherKeysOutput>)`, `PublishDeployment(Box<PublishDeploymentOutput>)`, `BootstrapDependencyClosure(Box<BootstrapDependencyClosureOutput>)`, and `SetDynamicPricingAndMint(Box<SetDynamicPricingAndMintOutput>)`, exposing `pub const fn operation(&self) -> PublishStageOperationKind`.
//!   - `PublishStageSettlementObservation`: `Settled(PublishStageOutput)`, `DefinitiveRefusal(ObservedSettlementOutcome)` (carrying strictly data-only external settlement facts from [`boundary_wrappers::idempotency_primitives`] with zero stored errors or error codes), `NoEffectRecorded`, and `IndeterminateUnqueryable`, exposing `pub const fn is_settled(&self) -> bool`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders in `mock.rs` for every owned struct (`PublishStagePortParams`, `PublishStageSettlementQueryPayload`, `DerivePublisherKeysInput`, `DerivedPieceGroupKeyMaterial`, `DerivePublisherKeysOutput`, `DependencyClosureEntry`, `PublishDeploymentInput`, `DependencyClosurePublicationSummary`, `PublishDeploymentOutput`, `PresentDependencyTarget`, `AbsentEscrowDependencyTarget`, `BootstrapDependencyClosureInput`, `BootstrapDependencyClosureOutput`, `SetDynamicPricingAndMintInput`, `SetDynamicPricingAndMintOutput`, and `PublishStagePayload`), with zero enum builders for closed enums, zero `port_substitute`, and zero concrete or adapter fixture types.
//!
//! Branches (`PublishPricingSpecification::is_priced` and `PublishPricingSpecification::minimum_settlement_tier`):
//! - `BRANCH-PRICING-SPEC-ZERO-PRICE`: Condition: `self` is `PublishPricingSpecification::ZeroPrice`.
//!   Decision: exhaustive `match` classifies `$0.00` publication as unpriced with minimum settlement tier `SettlementTierIdentifier::Included` (`LC-03`, `R10`).
//!   Dependency: none.
//!   Outcome: `is_priced()` returns `false` and `minimum_settlement_tier()` returns `SettlementTierIdentifier::Included`.
//! - `BRANCH-PRICING-SPEC-PRICED-CATALOG`: Condition: `self` is `PublishPricingSpecification::PricedCatalog { .. }` holding a `PaymentAssetId` and `std::num::NonZeroU128` unit price.
//!   Decision: exhaustive `match` classifies priced publication as priced with minimum settlement tier `SettlementTierIdentifier::Soft` (`LC-03`, `R10`).
//!   Dependency: none.
//!   Outcome: `is_priced()` returns `true` and `minimum_settlement_tier()` returns `SettlementTierIdentifier::Soft`.
//!
//! Branches (`PublishStageInput::operation`):
//! - `BRANCH-INPUT-OPERATION-MAPPING`: Condition: `self` is any closed `PublishStageInput` variant (`DerivePublisherKeys`, `PublishDeployment`, `BootstrapDependencyClosure`, or `SetDynamicPricingAndMint`).
//!   Decision: exhaustive `match` maps each input variant onto its matching `PublishStageOperationKind` variant from [`crate::declaration`] (`PC-01`, `PC-02`, `CR-05`, `FF-09`, `R10`).
//!   Dependency: none.
//!   Outcome: returns the matching `PublishStageOperationKind`.
//!
//! Branches (`PublishStageInput::unconsumed_single_use_input_forms` and `PublishStageInput::into_unconsumed_single_use_inputs`):
//! - `BRANCH-SINGLE-USE-EXTRACT-DERIVE-KEYS`: Condition: `self` is `PublishStageInput::DerivePublisherKeys(input)`.
//!   Decision: borrows form descriptors or moves single-use wrappers in fixed slot order: `input.deployment_allocation` (`DeploymentAllocation`), followed by `input.supplementary_single_use_entropy` (`RawSingleUse`) when `Some` (`CR-05`, `PC-01`).
//!   Dependency: `SingleUseDeploymentId::form_descriptor` and `SingleUseWrapper::form_descriptor`.
//!   Outcome: returns the ordered `Vec<PublishStageSingleUseInputForm>` without consuming inputs, or moves the exact ordered `Vec<PublishStageSingleUseInput>` for pre-effect recovery in [`crate::error`].
//! - `BRANCH-SINGLE-USE-EXTRACT-PUBLISH-DEPLOYMENT`: Condition: `self` is `PublishStageInput::PublishDeployment(input)`.
//!   Decision: borrows form descriptors or moves single-use wrappers in fixed slot order: `input.deployment_allocation` (`DeploymentAllocation`), `input.authority_claim_voucher` (`ClaimVoucher`) when `Some`, `input.issuance_secret` (`IssuanceSecret`), each element of `input.encapsulated_keys` (`EncapsulatedKey`) in caller vector order, each element of `input.piece_group_keys` (`PieceGroupKey`) in caller vector order, and `input.signed_intent` (`SignedIntent`) (`PC-01`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`).
//!   Dependency: `SingleUseDeploymentId::form_descriptor`, `ClaimVoucherProduct::form_descriptor`, `IssuanceSecretProduct::form_descriptor`, `SingleUseEncapsulatedKeyProduct::form_descriptor`, `SingleUsePieceGroupKeyProduct::form_descriptor`, and `SignedIntentProduct::form_descriptor`.
//!   Outcome: returns the ordered `Vec<PublishStageSingleUseInputForm>` without consuming inputs, or moves the exact ordered `Vec<PublishStageSingleUseInput>` for pre-effect recovery in [`crate::error`].
//! - `BRANCH-SINGLE-USE-EXTRACT-BOOTSTRAP-CLOSURE`: Condition: `self` is `PublishStageInput::BootstrapDependencyClosure(input)`.
//!   Decision: traverses `input.dependency_targets` in caller topological order, skipping `DependencyClosureBootstrapTarget::Present(_)` and emitting `escrow.escrow_allocation` (`DeploymentAllocation`) followed by `escrow.signed_intent` (`SignedIntent`) for each `DependencyClosureBootstrapTarget::AbsentEscrow(escrow)` (`FF-09`, `PC-02`, `CR-05`).
//!   Dependency: `SingleUseDeploymentId::form_descriptor` and `SignedIntentProduct::form_descriptor`.
//!   Outcome: returns the ordered `Vec<PublishStageSingleUseInputForm>` without consuming inputs, or moves the exact ordered `Vec<PublishStageSingleUseInput>` for pre-effect recovery in [`crate::error`].
//! - `BRANCH-SINGLE-USE-EXTRACT-SET-PRICING-AND-MINT`: Condition: `self` is `PublishStageInput::SetDynamicPricingAndMint(input)`.
//!   Decision: borrows form descriptors or moves single-use wrappers in fixed slot order: `input.issuance_secret` (`IssuanceSecret`), `input.wrap_coins` (`WrapCoins`), and `input.signed_intent` (`SignedIntent`) (`R10`, `LC-03`, `LI-01`, `PC-01`).
//!   Dependency: `IssuanceSecretProduct::form_descriptor`, `WrapCoinsProduct::form_descriptor`, and `SignedIntentProduct::form_descriptor`.
//!   Outcome: returns the ordered `Vec<PublishStageSingleUseInputForm>` without consuming inputs, or moves the exact ordered `Vec<PublishStageSingleUseInput>` for pre-effect recovery in [`crate::error`].
//!
//! Branches (`PublishInvocationEnvelope` and `PublishStagePayload`: `operation`, `unconsumed_single_use_input_forms`, and `into_unconsumed_single_use_inputs`):
//! - `BRANCH-ENVELOPE-FRESH-DELEGATION`: Condition: `PublishInvocationEnvelope::Fresh(input)` (directly or inside `PublishStagePayload.envelope`).
//!   Decision: delegates `operation` to `Some(input.operation())`, `unconsumed_single_use_input_forms` to `input.unconsumed_single_use_input_forms()`, and `into_unconsumed_single_use_inputs` to `input.into_unconsumed_single_use_inputs()`.
//!   Dependency: `PublishStageInput::operation`, `PublishStageInput::unconsumed_single_use_input_forms`, and `PublishStageInput::into_unconsumed_single_use_inputs`.
//!   Outcome: returns `Some(PublishStageOperationKind)`, the ordered `Vec<PublishStageSingleUseInputForm>`, or the moved `Vec<PublishStageSingleUseInput>`.
//! - `BRANCH-ENVELOPE-RESUME-BY-KEY-EMPTY`: Condition: `PublishInvocationEnvelope::ResumeByKey` (directly or inside `PublishStagePayload.envelope`).
//!   Decision: reports absent fresh operation payload and zero caller-held single-use inputs because single-use inputs for an in-flight irreversible execution reside in durable `idempotency-store-port` custody.
//!   Dependency: none.
//!   Outcome: `operation()` returns `None`, `unconsumed_single_use_input_forms()` returns `Vec::new()`, and `into_unconsumed_single_use_inputs(self)` returns `Vec::new()`.
//!
//! Branches (`PublishStageOutput::operation`):
//! - `BRANCH-OUTPUT-OPERATION-MAPPING`: Condition: `self` is any closed `PublishStageOutput` variant (`DerivePublisherKeys`, `PublishDeployment`, `BootstrapDependencyClosure`, or `SetDynamicPricingAndMint`).
//!   Decision: exhaustive `match` maps each output variant onto its matching `PublishStageOperationKind` variant from [`crate::declaration`] (`PC-01`, `PC-02`, `CR-05`, `FF-09`, `R10`).
//!   Dependency: none.
//!   Outcome: returns the matching `PublishStageOperationKind`.
//!
//! Branches (`PublishStageSettlementObservation::is_settled`):
//! - `BRANCH-SETTLEMENT-OBSERVATION-SETTLED`: Condition: `self` is `PublishStageSettlementObservation::Settled(_)` or `PublishStageSettlementObservation::DefinitiveRefusal(_)`.
//!   Decision: exhaustive `match` classifies confirmed emitted outputs and confirmed definitive service refusals as settled external observations ready for outcome-record persistence without re-execution.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-SETTLEMENT-OBSERVATION-UNSETTLED`: Condition: `self` is `PublishStageSettlementObservation::NoEffectRecorded` or `PublishStageSettlementObservation::IndeterminateUnqueryable`.
//!   Decision: exhaustive `match` classifies absent external records and unqueryable external state as unsettled observations requiring deduplication or crash-repetition admission checks during reconciliation.
//!   Dependency: none.
//!   Outcome: returns `false`.

#[cfg(any(test, feature = "test-support"))]
mod ct_equality;
mod interface;
mod interface_inputs;
mod interface_outputs;
mod methods;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_closure_and_mint;
#[cfg(any(test, feature = "test-support"))]
mod mock_inputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_port_and_builders;
#[cfg(test)]
mod test_single_use_extraction;

pub use self::interface::{
    AbsentEscrowDependencyTarget, BootstrapDependencyClosureInput,
    BootstrapDependencyClosureOutput, BoxedPublishStagePort, DependencyClosureBootstrapTarget,
    DependencyClosureEntry, DependencyClosurePublicationSummary, DerivePublisherKeysInput,
    DerivePublisherKeysOutput, DerivedPieceGroupKeyMaterial, DynPublishStagePortRef,
    IPublishStagePort, PresentDependencyTarget, PublishDeploymentInput, PublishDeploymentOutput,
    PublishInvocationEnvelope, PublishPricingSpecification, PublishStageCallFuture,
    PublishStageInput, PublishStageOutput, PublishStagePayload, PublishStagePortParams,
    PublishStagePortReturn, PublishStageSettlementObservation, PublishStageSettlementQueryFuture,
    PublishStageSettlementQueryPayload, PublishStageSettlementQueryReturn,
    SetDynamicPricingAndMintInput, SetDynamicPricingAndMintOutput,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AbsentEscrowDependencyTargetOverrides, BootstrapDependencyClosureInputOverrides,
    BootstrapDependencyClosureOutputOverrides, DependencyClosureEntryOverrides,
    DependencyClosurePublicationSummaryOverrides, DerivePublisherKeysInputOverrides,
    DerivePublisherKeysOutputOverrides, DerivedPieceGroupKeyMaterialOverrides,
    PresentDependencyTargetOverrides, PublishDeploymentInputOverrides,
    PublishDeploymentOutputOverrides, PublishStagePayloadOverrides,
    PublishStagePortParamsOverrides, PublishStageSettlementQueryPayloadOverrides,
    SetDynamicPricingAndMintInputOverrides, SetDynamicPricingAndMintOutputOverrides,
    build_absent_escrow_dependency_target, build_bootstrap_dependency_closure_input,
    build_bootstrap_dependency_closure_output, build_dependency_closure_entry,
    build_dependency_closure_publication_summary, build_derive_publisher_keys_input,
    build_derive_publisher_keys_output, build_derived_piece_group_key_material,
    build_present_dependency_target, build_publish_deployment_input,
    build_publish_deployment_output, build_publish_stage_payload, build_publish_stage_port_params,
    build_publish_stage_settlement_query_payload, build_set_dynamic_pricing_and_mint_input,
    build_set_dynamic_pricing_and_mint_output,
};
