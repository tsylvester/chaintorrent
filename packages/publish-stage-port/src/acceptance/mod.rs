//! Publish-stage `LC-03` `Base` guard, `LI-01` `ContentTermsProduct`, `R10` dynamic supply, and finality acceptance function (`IC-05`, `PC-01` to `PC-03`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-acceptance folder of the write-path irreversible in-process application plan-stage package `publish-stage-port` owns the single pure acceptance function (`admit_publish_stage_composition`) and distinct pre-run composition refusal (`PublishStageCompositionRefusal`), consumed both by `plan-orchestrator/fold` ahead of execution using declared forms and plan parameters and by `publish-stage-port/call`, `publish-stage-port/reconcile`, and `concrete-publish-stage` on receipt ahead of product decoding.
//! Because pre-run composition refusals are distinct from runtime family errors and runtime value refusals, `PublishStageCompositionRefusal` is its own uniquely owned, secret-free, thread-safe error type with zero dependency on `publish-stage-port/error`, `publish-stage-port/port`, or `idempotency-store-port`, and `admit_publish_stage_composition` returns `Result<PublishStageOutputForms, PublishStageCompositionRefusal>` directly through the named `PublishStageAcceptanceReturn` alias with zero per-function return wrapper.
//! Every check inspects `PublishStageMemberDeclaration`, `PublishStagePlanParams`, and `PublishStageInputForms` from [`crate::declaration`] alone — reading zero runtime payload bytes, performing zero decoding, zero process-boundary I/O, and zero secret exposure, and leaking zero concrete, adapter, algebraic, or vendor types.
//!
//! Requirements:
//! - `IC-05`
//! - `PC-01`
//! - `PC-02`
//! - `PC-03`
//! - `LC-03`
//! - `LI-01`
//! - `FF-09`
//! - `R10`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across any closed enum and zero production `Default` implementations):
//! - Direct acceptance function and named signature aliases (returning `PublishStageOutputForms` or `PublishStageCompositionRefusal` directly with zero per-function return wrapper and zero `deps` collaborator struct because acceptance is a pure check over declarations, plan parameters, and form descriptors):
//!   - `pub type PublishStageAcceptanceReturn = Result<PublishStageOutputForms, PublishStageCompositionRefusal>;`
//!   - `pub type AdmitPublishStageCompositionFn = fn(&PublishStageMemberDeclaration, &PublishStagePlanParams, &PublishStageInputForms) -> PublishStageAcceptanceReturn;`
//!   - `pub fn admit_publish_stage_composition(declaration: &PublishStageMemberDeclaration, plan_params: &PublishStagePlanParams, input_forms: &PublishStageInputForms) -> PublishStageAcceptanceReturn`
//!   - Rationale: borrowing `declaration`, `plan_params`, and `input_forms` avoids cloning member `BTreeSet`/`BTreeMap` tables or copying composite form structs across pre-fold DAG checks and receipt checks while emitting owned `PublishStageOutputForms` carrying explicit `PublishStageOutputInheritance` provenance.
//!     Because `PublishStageIdentifier` (`ExplicitPublisher`), `SupplyIssuancePolicy` (`UnboundedDiscretionary`, `R10`), `DeploymentIdFormDescriptor` (`CanonicalBytes64`, projecting `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::DeploymentId, .. }` over [`boundary_wrappers::single_use_wrapper`]), and `SettlementOutcomeRecordVersion` (`V1` over [`boundary_wrappers::idempotency_primitives`]) each carry a single closed variant enforced on [`crate::declaration`] constructors, those invariants hold by construction without unreachable mismatch branches.
//!     Intra-bundle invariants already enforced by `PublishKeyHierarchyForm::try_new`, `PublishStagePlanParams::try_new`, `PublishStageInputForms::try_new`, `PublishStageFinalityDeclaration::try_new`, and `PublishStageMemberDeclaration::try_new` (including `LC-03` tier/chain/disclosure/terms/statement admission, `FirstFinderEscrow` `IdentityScope::Asset` scope, `IdempotencyStore` inner-family presence, Day-1 `pq_key_commitment` on `Base` explicit publishing, and intra-input `CredentialForm`/`CounterLayout`/`SidecarWrapSuiteIdentifier`/delivery-proof alignment) are relied upon directly rather than re-checked on unreachable branches, while inter-stage DAG topological finality ordering across neighboring stages is verified by `plan-orchestrator/fold` from `PublishStageMemberDeclaration::finality_declaration_for`.
//! - Distinct uniquely owned, secret-free, thread-safe pre-run composition refusal `PublishStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw strings or secret bytes, `std::error::Error::source` returning `Some(inner)` solely on `Declaration(inner)` and `None` on every direct variant; strictly separate from `PublishStageError` and runtime value refusals):
//!   - Member-declaration and closure-capacity refusals: `OperationNotAccepted { operation: PublishStageOperationKind }`, `ChainNamespaceNotAccepted { chain_namespace: Caip2ChainNamespace }`, `PricingTierNotAccepted { pricing_tier: CatalogPricingTier }`, `KeyLineageNotAccepted { lineage: KeyDerivationLineage }`, `KdfSuiteNotAccepted { kdf_suite: SuiteKdfIdentifier }`, `ContentTermsFormNotAccepted { content_terms_form: ContentTermsFormDescriptor }`, `DisclosureModeNotAccepted { disclosure_mode: PlaintextRootDisclosureMode }`, `StatementFormNotAccepted { statement_form: CompatibilityStatementFormDescriptor }`, `CredentialFormNotAccepted { credential_form: CredentialForm }`, `ClosureModeNotAccepted { closure_mode: DependencyClosureMode }`, and `ClosureDependencyCountExceedsDeclarationCapacity { declared_count: u16, declaration_max_count: u16 }`.
//!   - Finality, crash-repetition, forward execution-scope, and collaborator-set refusals: `FinalityModeNotDeclared { finality_mode: PublishStageFinalityMode }`, `CrashRepetitionNotAdmitted { operation: PublishStageOperationKind, finality_mode: PublishStageFinalityMode }`, `InvalidForwardExecutionScope { finality_mode: PublishStageFinalityMode, actual_scope: ExecutionIdempotencyScopeKind }`, and `RequiredInnerFamilyMissing { operation: PublishStageOperationKind, inner_family: PublishStageInnerFamilyKind }`.
//!   - Statement, release-set, geometry, and Merkle commitment input-slot refusals: `CompatibilityStatementFormMismatch { expected_form: CompatibilityStatementFormDescriptor, actual_form: CompatibilityStatementFormDescriptor }`, `ReleaseSetDisallowsStatementForm { release_set_form: ReleaseCompatibilitySetFormDescriptor, statement_form: CompatibilityStatementFormDescriptor }`, `CounterLayoutMismatch { expected_layout: CounterLayout, actual_layout: CounterLayout }`, `GroupIndexFormMismatch { expected_form: GroupIndexForm, actual_form: GroupIndexForm }`, `PlaintextDisclosureModeMismatch { expected_mode: PlaintextRootDisclosureMode, actual_mode: PlaintextRootDisclosureMode }`, `DisallowedCommitmentSchemeForCapability { capability_choice: AlgebraicCapabilityChoice, actual_scheme: CommitmentSchemeId }`, and `CommitmentSchemeSlotMismatch { slot: PublishStageInputSlotRole, expected_scheme: CommitmentSchemeId, actual_scheme: CommitmentSchemeId }`.
//!   - Content-terms, swarm-locator, and pricing-asset input-slot refusals: `ContentTermsFormMismatch { expected_form: ContentTermsFormDescriptor, actual_form: ContentTermsFormDescriptor }`, `SwarmLocatorFormNotAccepted { slot: PublishStageInputSlotRole, form: SwarmLocatorForm }`, `EmittedSwarmLocatorFormNotAccepted { slot: PublishStageOutputSlotRole, form: SwarmLocatorForm }`, `UnexpectedPaymentAssetForZeroPriceTier { pricing_tier: CatalogPricingTier, actual_form: PaymentAssetIdFormDescriptor }`, `MissingPaymentAssetForPricedTier { pricing_tier: CatalogPricingTier }`, and `NonCaip19PaymentAssetRefused { pricing_tier: CatalogPricingTier, actual_form: PaymentAssetIdFormDescriptor }`.
//!   - Publisher-seed, suite, sidecar, delivery-statement, and signed-intent refusals: `PublisherSeedFormMismatch { expected_form: Option<SecretFormDescriptor>, actual_form: Option<SecretFormDescriptor> }`, `CredentialFormMismatch { expected_form: CredentialForm, actual_form: CredentialForm }`, `SidecarWrapSuiteMismatch { expected_suite: SidecarWrapSuiteIdentifier, actual_suite: SidecarWrapSuiteIdentifier }`, `DeliveryStatementDisallowsMintIssuance { delivery_statement_form: DeliveryStatementFormDescriptor }`, `SignedIntentFormMismatch { expected_form: SignedIntentFormDescriptor, actual_form: SignedIntentFormDescriptor }`, and `SignedIntentFormNotAccepted { form: SignedIntentFormDescriptor }`.
//!   - Authority-proof, claim-voucher, key-commitment, and upstream declaration refusals: `MissingPublisherAuthorityProofClass { operation: PublishStageOperationKind }`, `AuthorityProofClassNotAccepted { proof_class: ClaimProofClassIdentifier }`, `UnexpectedPublisherAuthorityProofForEscrow { operation: PublishStageOperationKind, proof_class: ClaimProofClassIdentifier }`, `UnexpectedClaimVoucherForEscrow { operation: PublishStageOperationKind, voucher_form: ClaimVoucherFormDescriptor }`, `ClaimVoucherFormMismatch { expected_form: ClaimVoucherFormDescriptor, actual_form: ClaimVoucherFormDescriptor }`, `ClaimVoucherFormNotAccepted { form: ClaimVoucherFormDescriptor }`, `NonInitialPqKeyCommitmentForm { actual_form: PqKeyCommitmentFormDescriptor }`, `HandshakeKeyCommitmentDisallowedForChain { chain_namespace: Caip2ChainNamespace, actual_form: HandshakeKeyCommitmentFormDescriptor }`, and `Declaration(PublishStageDeclarationError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Production-typed function mock `mock_admit_publish_stage_composition(_declaration: &PublishStageMemberDeclaration, _plan_params: &PublishStagePlanParams, _input_forms: &PublishStageInputForms) -> PublishStageAcceptanceReturn` matching `AdmitPublishStageCompositionFn` with identical signature, zero extra arguments, zero option bags, and zero call-recording state, returning `Ok(build_publish_stage_output_forms(Default::default()))` via [`crate::declaration`].
//!   - Because this folder owns zero production structs (reusing `PublishStageMemberDeclaration`, `PublishStagePlanParams`, `PublishStageInputForms`, and `PublishStageOutputForms` owned and built by [`crate::declaration`]) and exports no builders on error enums, `mock.rs` exports `mock_admit_publish_stage_composition` alone (zero `port_substitute`).
//!
//! Branches (`admit_publish_stage_composition` — member-declaration, finality, and inner-collaborator admission):
//! - `BRANCH-ACCEPT-OPERATION-NOT-ACCEPTED`: Condition: `!declaration.supported_operations().contains(&plan_params.operation())`.
//!   Decision: refuses an operation outside the member declaration's admitted operation set ahead of chain, catalog, finality, collaborator, and input-slot checks (`IC-05`).
//!   Dependency: `PublishStageMemberDeclaration::supported_operations`, `PublishStagePlanParams::operation`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::OperationNotAccepted { operation: plan_params.operation() })`.
//! - `BRANCH-ACCEPT-CHAIN-NAMESPACE-NOT-ACCEPTED`: Condition: operation is accepted and `!declaration.accepted_chain_namespaces().contains(&plan_params.chain_namespace())`.
//!   Decision: refuses a `Caip2ChainNamespace` (`Eip155` or `ChainPq`) absent from the member declaration's admitted chain namespaces (`IC-05`, `LC-03`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_chain_namespaces`, `PublishStagePlanParams::chain_namespace`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::ChainNamespaceNotAccepted { chain_namespace: plan_params.chain_namespace() })`.
//! - `BRANCH-ACCEPT-PRICING-TIER-NOT-ACCEPTED`: Condition: operation and chain namespace are accepted and `!declaration.accepted_pricing_tiers().contains(&plan_params.catalog_pricing_tier())`.
//!   Decision: refuses a `CatalogPricingTier` absent from the member declaration's admitted launch-stage `Base` or `Chain_PQ` catalog pricing tiers (`IC-05`, `LC-03`, `R10`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_pricing_tiers`, `PublishStagePlanParams::catalog_pricing_tier`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::PricingTierNotAccepted { pricing_tier: plan_params.catalog_pricing_tier() })`.
//! - `BRANCH-ACCEPT-KEY-LINEAGE-NOT-ACCEPTED`: Condition: pricing tier is accepted and `!declaration.accepted_key_lineages().contains(&plan_params.key_hierarchy_form().lineage())`.
//!   Decision: refuses an explicit-publisher or First Finder key-derivation lineage absent from the member declaration (`IC-05`, `PC-01`, `PC-02`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_key_lineages`, `PublishStagePlanParams::key_hierarchy_form`, `PublishKeyHierarchyForm::lineage`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::KeyLineageNotAccepted { lineage })`.
//! - `BRANCH-ACCEPT-KDF-SUITE-NOT-ACCEPTED`: Condition: key lineage is accepted and `!declaration.accepted_kdf_suites().contains(&plan_params.key_hierarchy_form().kdf_suite())`.
//!   Decision: refuses a `SuiteKdfIdentifier` (`Kmac256` or `Blake3Keyed`) absent from the member declaration (`IC-05`, `PC-01`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_kdf_suites`, `PublishStagePlanParams::key_hierarchy_form`, `PublishKeyHierarchyForm::kdf_suite`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::KdfSuiteNotAccepted { kdf_suite })`.
//! - `BRANCH-ACCEPT-CONTENT-TERMS-NOT-ACCEPTED`: Condition: KDF suite is accepted and `!declaration.accepted_content_terms_forms().contains(&plan_params.content_terms_form())`.
//!   Decision: refuses a `ContentTermsFormDescriptor` (`RightsHolder` or `ProjectPackage`) absent from the member declaration (`IC-05`, `LI-01`, `LC-03`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_content_terms_forms`, `PublishStagePlanParams::content_terms_form`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::ContentTermsFormNotAccepted { content_terms_form })`.
//! - `BRANCH-ACCEPT-DISCLOSURE-MODE-NOT-ACCEPTED`: Condition: content-terms form is accepted and `!declaration.accepted_disclosure_modes().contains(&plan_params.plaintext_disclosure_mode())`.
//!   Decision: refuses a `PlaintextRootDisclosureMode` (`Public`, `Keyed`, or `Absent`) absent from the member declaration (`IC-05`, `LC-03`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_disclosure_modes`, `PublishStagePlanParams::plaintext_disclosure_mode`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::DisclosureModeNotAccepted { disclosure_mode })`.
//! - `BRANCH-ACCEPT-STATEMENT-FORM-NOT-ACCEPTED`: Condition: disclosure mode is accepted and `!declaration.accepted_statement_forms().contains(&plan_params.compatibility_statement_form())`.
//!   Decision: refuses a `CompatibilityStatementFormDescriptor` absent from the member declaration (`IC-05`, `LC-03`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_statement_forms`, `PublishStagePlanParams::compatibility_statement_form`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::StatementFormNotAccepted { statement_form })`.
//! - `BRANCH-ACCEPT-CREDENTIAL-FORM-NOT-ACCEPTED`: Condition: statement form is accepted and `!declaration.accepted_credential_forms().contains(&plan_params.credential_form())`.
//!   Decision: refuses a `CredentialForm` absent from the member declaration (`IC-05`, `PC-01`, `PC-02`, `R10`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_credential_forms`, `PublishStagePlanParams::credential_form`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::CredentialFormNotAccepted { credential_form })`.
//! - `BRANCH-ACCEPT-CLOSURE-MODE-NOT-ACCEPTED`: Condition: credential form is accepted and `!declaration.accepted_closure_modes().contains(&plan_params.dependency_closure_mode())`.
//!   Decision: refuses a `DependencyClosureMode` (`LeafPackageZeroDependencies` or `VerifyPresentAndBootstrapAbsentAsEscrow`) absent from the member declaration (`IC-05`, `FF-09`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_closure_modes`, `PublishStagePlanParams::dependency_closure_mode`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::ClosureModeNotAccepted { closure_mode })`.
//! - `BRANCH-ACCEPT-CLOSURE-COUNT-EXCEEDS-CAPACITY`: Condition: closure mode is accepted and `plan_params.declared_closure_dependency_count() > declaration.max_closure_dependencies()`.
//!   Decision: refuses a planned transitive dependency closure whose entry count exceeds the member declaration's bounded `max_closure_dependencies` ceiling (`IC-05`, `FF-09`).
//!   Dependency: `PublishStagePlanParams::declared_closure_dependency_count` and `PublishStageMemberDeclaration::max_closure_dependencies`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity { declared_count, declaration_max_count })`.
//! - `BRANCH-ACCEPT-FINALITY-MODE-NOT-DECLARED`: Condition: closure capacity holds and `declaration.finality_declaration_for(plan_params.finality_mode())` is `None`.
//!   Decision: refuses a planned `PublishStageFinalityMode` (`Compensable`, `Terminal`, or `Resumable`) lacking a static finality declaration on the member (`IC-05`).
//!   Dependency: `PublishStageMemberDeclaration::finality_declaration_for` and `PublishStagePlanParams::finality_mode`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::FinalityModeNotDeclared { finality_mode })`.
//! - `BRANCH-ACCEPT-CRASH-REPETITION-NOT-ADMITTED`: Condition: `finality_decl` is present with `finality_decl.crash_repetition() == PublishStageCrashRepetitionBehavior::MayRepeatAfterCrashRequiresPlanAdmission` and `!plan_params.admit_crash_repetition()`.
//!   Decision: refuses crash-repeatable irreversible stage execution unless the stage plan explicitly admits crash repetition (`IC-05`).
//!   Dependency: `PublishStageFinalityDeclaration::crash_repetition` and `PublishStagePlanParams::admit_crash_repetition`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::CrashRepetitionNotAdmitted { operation, finality_mode })`.
//! - `BRANCH-ACCEPT-INVALID-FORWARD-EXECUTION-SCOPE`: Condition: crash repetition is admitted and `finality_decl.execution_scope_kind()` is `ExecutionIdempotencyScopeKind::SagaCompensation` or `ExecutionIdempotencyScopeKind::SagaFinalizer`.
//!   Decision: exhaustive `match` restricts forward publish-stage composition strictly to `ExecutionIdempotencyScopeKind::StageExecution` or `ExecutionIdempotencyScopeKind::InnerFamilyCall`, refusing compensation and finalizer scopes on forward stage admission (`IC-05`).
//!   Dependency: `PublishStageFinalityDeclaration::execution_scope_kind`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::InvalidForwardExecutionScope { finality_mode, actual_scope })`.
//! - `BRANCH-ACCEPT-REQUIRED-INNER-FAMILY-MISSING`: Condition: finality checks pass and `declaration.fixed_inner_families()` omits a required `PublishStageInnerFamilyKind` for `(plan_params.operation(), plan_params.dependency_closure_mode())`, scanned in canonical `PublishStageInnerFamilyKind::ALL` ascending `Ord` order:
//!   `DerivePublisherKeys` requires `{ Kdf, Kem, Hashing, Identity, IdempotencyStore }`; `PublishDeployment` requires `{ Kdf, Kem, Hashing, Cipher, SidecarStage, PublisherProof, Identity, Chain, Submission, SeedHost, IdempotencyStore }` plus `Ingest` iff `dependency_closure_mode == VerifyPresentAndBootstrapAbsentAsEscrow`; `BootstrapDependencyClosure` requires `{ Kdf, Kem, Hashing, Cipher, SidecarStage, Identity, Chain, Submission, SeedHost, Ingest, IdempotencyStore }`; and `SetDynamicPricingAndMint` requires `{ Kem, PublisherProof, Identity, Chain, Submission, IdempotencyStore }`.
//!   Decision: enforces `IC-05` collaborator-set completeness (`declaration.collaborators == B::SET`) ahead of input-slot checks, reporting the earliest missing inner family in ascending `Ord` order (`IC-05`, `PC-01`, `PC-02`, `FF-09`, `R10`).
//!   Dependency: `PublishStageMemberDeclaration::fixed_inner_families`, `PublishStagePlanParams::operation`, `PublishStagePlanParams::dependency_closure_mode`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::RequiredInnerFamilyMissing { operation, inner_family })`.
//!
//! Branches (`admit_publish_stage_composition` — statement, release-set, geometry, Merkle commitment, terms, locator, and pricing-asset checks):
//! - `BRANCH-ACCEPT-STATEMENT-FORM-MISMATCH`: Condition: member-declaration, finality, and inner-collaborator checks pass and `input_forms.compatibility_statement_form() != plan_params.compatibility_statement_form()`.
//!   Decision: refuses an input compatibility-statement form differing from the planned `CompatibilityStatementFormDescriptor` (`IC-05`, `LC-03`).
//!   Dependency: `PublishStageInputForms::compatibility_statement_form` and `PublishStagePlanParams::compatibility_statement_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::CompatibilityStatementFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-RELEASE-SET-DISALLOWS-STATEMENT`: Condition: compatibility-statement form matches and `!input_forms.release_set_form().admits_statement_form(plan_params.compatibility_statement_form())`.
//!   Decision: refuses a `ReleaseCompatibilitySetFormDescriptor` (such as `PostQuantumOnly` paired with `ClassicalPairingLaunch`) that disallows the planned compatibility-statement form (`IC-05`, `LC-03`).
//!   Dependency: `PublishStageInputForms::release_set_form` and `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::ReleaseSetDisallowsStatementForm { release_set_form, statement_form })`.
//! - `BRANCH-ACCEPT-COUNTER-LAYOUT-MISMATCH`: Condition: release set admits the statement form and `input_forms.piece_geometry_form().counter_layout() != plan_params.key_hierarchy_form().piece_group_key_form().counter_layout()`.
//!   Decision: enforces `AES-256-CTR` counter-layout alignment across the planned key hierarchy and the input geometry, piece-group key, and wrapped piece-group key slots (`IC-05`, `PC-01`, `PC-02`).
//!   Dependency: `PublishStageInputForms::piece_geometry_form`, `PieceGeometryForm::counter_layout`, `PublishKeyHierarchyForm::piece_group_key_form`, and `PieceGroupKeyFormDescriptor::counter_layout`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::CounterLayoutMismatch { expected_layout, actual_layout })`.
//! - `BRANCH-ACCEPT-GROUP-INDEX-FORM-MISMATCH`: Condition: counter layout matches and `input_forms.group_index_form() != plan_params.key_hierarchy_form().group_index_form()`.
//!   Decision: enforces exact `GroupIndexForm` wire-encoding alignment (`FieldFrame` vs `EvmAbi`) between the key hierarchy and input geometry slots (`IC-05`, `PC-01`).
//!   Dependency: `PublishStageInputForms::group_index_form` and `PublishKeyHierarchyForm::group_index_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::GroupIndexFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-PLAINTEXT-DISCLOSURE-MISMATCH`: Condition: group-index form matches and `input_forms.plaintext_root_form().disclosure_mode() != Some(plan_params.plaintext_disclosure_mode())` (where `PublishStageInputForms::try_new` guarantees `Some(actual_mode)` across `PlaintextPublic`, `PlaintextKeyed`, and `PlaintextAbsent`).
//!   Decision: enforces Option C1 plaintext-root disclosure alignment between the planned `LC-03` catalog policy and the Merkle commitment input slot (`IC-05`, `LC-03`, `PC-01`, `PC-02`).
//!   Dependency: `PublishStageInputForms::plaintext_root_form`, `MerkleRootForm::disclosure_mode`, and `PublishStagePlanParams::plaintext_disclosure_mode`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::PlaintextDisclosureModeMismatch { expected_mode, actual_mode })`.
//! - `BRANCH-ACCEPT-DISALLOWED-COMMITMENT-SCHEME`: Condition: plaintext disclosure mode matches, `ciphertext_scheme` is extracted from `input_forms.ciphertext_root_form().scheme_id()`, `plan_params.credential_form().capability_choice().uses_lattice_algebra()` is `true`, and `ciphertext_scheme != CommitmentSchemeId::CtMerkle512_4kV1`.
//!   Decision: enforces `protocol_products::compatibility_suite` parity confining legacy `Blake3Bao1k` strictly to classical pairing suites while mandating `CtMerkle512_4kV1` on `ModuleLweCat5`, `ModuleLweCat3`, and `DualModuleLweBls12_381` suites (`IC-05`, `LC-03`, `PC-01`).
//!   Dependency: `PublishStageInputForms::ciphertext_root_form`, `MerkleRootForm::scheme_id`, `CredentialForm::capability_choice`, and `AlgebraicCapabilityChoice::uses_lattice_algebra`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::DisallowedCommitmentSchemeForCapability { capability_choice, actual_scheme: ciphertext_scheme })`.
//! - `BRANCH-ACCEPT-COMMITMENT-SCHEME-MISMATCH`: Condition: commitment scheme is admitted for `capability_choice`, and `input_forms.sidecar_root_form().scheme_id() != Some(ciphertext_scheme)` or `input_forms.plaintext_root_form()` is `MerkleRootForm::PlaintextKeyed { scheme_id, .. }` with `scheme_id != ciphertext_scheme` (checked in that order under `PublishStageInputSlotRole::MerkleCommitments`), or `input_forms.swarm_locator_form().scheme_id() != ciphertext_scheme` (under `PublishStageInputSlotRole::SignedIntentAndLocators`).
//!   Decision: enforces single deployment `CommitmentSchemeId` coherence across ciphertext root, sidecar root, keyed plaintext root (leaving universal `CtMerkle512_4kV1` `PlaintextPublic` decoupled under Option C1), and swarm locator slots (`IC-05`, `PC-01`, `PC-02`, `FF-09`).
//!   Dependency: `PublishStageInputForms::sidecar_root_form`, `PublishStageInputForms::plaintext_root_form`, `MerkleRootForm::scheme_id`, `PublishStageInputForms::swarm_locator_form`, and `SwarmLocatorForm::scheme_id`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch { slot, expected_scheme: ciphertext_scheme, actual_scheme })`.
//! - `BRANCH-ACCEPT-CONTENT-TERMS-MISMATCH`: Condition: Merkle commitment schemes align and `input_forms.content_terms_form() != plan_params.content_terms_form()`.
//!   Decision: enforces mandatory `LI-01` `ContentTermsProduct` form alignment (`RightsHolder` vs `ProjectPackage`) between the `LC-03` plan policy and received input slot (`IC-05`, `LI-01`, `LC-03`).
//!   Dependency: `PublishStageInputForms::content_terms_form` and `PublishStagePlanParams::content_terms_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::ContentTermsFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-SWARM-LOCATOR-NOT-ACCEPTED`: Condition: content-terms form matches and `!declaration.accepted_swarm_locator_forms().contains(&input_forms.swarm_locator_form())`.
//!   Decision: refuses an input `SwarmLocatorForm` absent from the member declaration's admitted locator forms (`IC-05`, `PC-01`, `FF-09`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_swarm_locator_forms`, `PublishStageInputForms::swarm_locator_form`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::SwarmLocatorFormNotAccepted { slot: PublishStageInputSlotRole::SignedIntentAndLocators, form })`.
//! - `BRANCH-ACCEPT-EMITTED-LOCATOR-NOT-ACCEPTED`: Condition: input swarm-locator form is accepted, `ciphertext_locator_form` (`SwarmLocatorScope::DeploymentCiphertext`) and `sidecar_locator_form` (`SwarmLocatorScope::DeploymentSidecar`) are projected from `input_forms.swarm_locator_form()` preserving `locator_kind`, `scheme_id`, and `codec_kind`, and `declaration.accepted_swarm_locator_forms()` omits `ciphertext_locator_form` (checked first under `PublishStageOutputSlotRole::CiphertextLocator`) or omits `sidecar_locator_form` (under `PublishStageOutputSlotRole::SidecarLocator`).
//!   Decision: refuses emitting deployment ciphertext or sidecar locator forms that the member declaration does not accept (`IC-05`, `PC-01`, `FF-09`).
//!   Dependency: `SwarmLocatorForm::locator_kind`, `SwarmLocatorForm::scheme_id`, `SwarmLocatorForm::codec_kind`, `PublishStageMemberDeclaration::accepted_swarm_locator_forms`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted { slot, form })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-PAYMENT-ASSET`: Condition: locator forms are accepted, `!plan_params.catalog_pricing_tier().is_priced()` (`EscrowZeroPricePublic`, `ExplicitZeroPricePublic`, or `ExplicitConfidentialZeroPrice`), and `input_forms.payment_asset_form()` is `Some(actual_form)`.
//!   Decision: enforces `LC-03` and `PC-02` `$0.00` tier invariance by refusing any payment-asset slot on zero-price escrow, public, or confidential tiers (`LC-03`, `PC-02`).
//!   Dependency: `CatalogPricingTier::is_priced` and `PublishStageInputForms::payment_asset_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::UnexpectedPaymentAssetForZeroPriceTier { pricing_tier, actual_form })`.
//! - `BRANCH-ACCEPT-MISSING-PAYMENT-ASSET`: Condition: locator forms are accepted, `plan_params.catalog_pricing_tier().is_priced()` (`ExplicitPricedProjectDogfood` or `ExplicitPricedGeneralCatalog`), and `input_forms.payment_asset_form()` is `None`.
//!   Decision: enforces `LC-03` and `R10` priced-tier requirements by refusing priced explicit publications or dynamic minting lacking a bound payment-asset form (`LC-03`, `R10`).
//!   Dependency: `CatalogPricingTier::is_priced` and `PublishStageInputForms::payment_asset_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::MissingPaymentAssetForPricedTier { pricing_tier })`.
//! - `BRANCH-ACCEPT-NON-CAIP19-PAYMENT-ASSET`: Condition: `plan_params.catalog_pricing_tier().is_priced()` is `true` and `input_forms.payment_asset_form()` is `Some(actual_form)` whose `actual_form.asset_kind()` is `None` (`PaymentAssetIdFormDescriptor::Digest`).
//!   Decision: enforces `CAIP-19` native or contract payment-asset form descriptors (`Caip19Native` or `Caip19ContractAsset`) on priced explicit publications and dynamic minting (`IC-05`, `LC-03`, `R10`).
//!   Dependency: `CatalogPricingTier::is_priced`, `PublishStageInputForms::payment_asset_form`, and `PaymentAssetIdFormDescriptor::asset_kind`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::NonCaip19PaymentAssetRefused { pricing_tier, actual_form })`.
//!
//! Branches (`admit_publish_stage_composition` — seed, cryptographic-suite, delivery, intent, authority, voucher, and key-commitment checks):
//! - `BRANCH-ACCEPT-PUBLISHER-SEED-MISMATCH`: Condition: pricing-asset checks pass and `input_forms.publisher_seed_form() != plan_params.key_hierarchy_form().publisher_seed_form()`.
//!   Decision: enforces exact publisher derivation-seed presence and `declared_byte_length` alignment (`Some(PublisherDerivationSeed { .. })` on explicit publishing; `None` on First Finder escrow) (`IC-05`, `PC-01`, `PC-02`).
//!   Dependency: `PublishStageInputForms::publisher_seed_form` and `PublishKeyHierarchyForm::publisher_seed_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::PublisherSeedFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-CREDENTIAL-FORM-MISMATCH`: Condition: publisher seed form matches and `input_forms.parameter_set_form().credential_form() != plan_params.credential_form()`.
//!   Decision: enforces shared `CredentialForm` alignment across all six cryptographic input slots (`parameter_set_form`, `issuance_secret_form`, `capsule_form`, `encapsulated_key_form`, `sidecar_entry_form`, and `delivery_statement_form`) and the planned `CredentialForm` (`IC-05`, `PC-01`, `PC-02`, `R10`).
//!   Dependency: `PublishStageInputForms::parameter_set_form`, `ParameterSetFormDescriptor::credential_form`, and `PublishStagePlanParams::credential_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::CredentialFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-SIDECAR-WRAP-SUITE-MISMATCH`: Condition: credential form matches and `input_forms.sidecar_entry_form().wrap_suite() != plan_params.key_hierarchy_form().sidecar_wrap_suite()`.
//!   Decision: enforces `SidecarWrapSuiteIdentifier` alignment across `wrapped_piece_group_key_form`, `sidecar_entry_form`, and the planned key hierarchy (`IC-05`, `PC-01`, `R10`).
//!   Dependency: `PublishStageInputForms::sidecar_entry_form`, `SidecarEntryFormDescriptor::wrap_suite`, and `PublishKeyHierarchyForm::sidecar_wrap_suite`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::SidecarWrapSuiteMismatch { expected_suite, actual_suite })`.
//! - `BRANCH-ACCEPT-DELIVERY-STATEMENT-DISALLOWS-MINT`: Condition: sidecar wrap suite matches and `!input_forms.delivery_statement_form().admits_purpose(DeliveryPurpose::Mint)`.
//!   Decision: refuses transfer-chained `*Transfer` delivery-statement forms during initial publication, escrow genesis self-grant, or `R10` dynamic minting, requiring a `DeliveryPurpose::Mint`-admitting statement form (`IC-05`, `PC-01`, `PC-02`, `R10`).
//!   Dependency: `PublishStageInputForms::delivery_statement_form` and `DeliveryStatementFormDescriptor::admits_purpose`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::DeliveryStatementDisallowsMintIssuance { delivery_statement_form })`.
//! - `BRANCH-ACCEPT-SIGNED-INTENT-MISMATCH`: Condition: delivery statement admits mint issuance and `input_forms.signed_intent_form() != plan_params.expected_signed_intent_form()`.
//!   Decision: enforces `CAIP-2` chain-namespace signed-intent alignment (`EvmEip712` on `Eip155`, `PqNativeMlDsa87` on `ChainPq`) (`IC-05`, `LC-03`, `PC-01`, `PC-02`).
//!   Dependency: `PublishStageInputForms::signed_intent_form` and `PublishStagePlanParams::expected_signed_intent_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::SignedIntentFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-SIGNED-INTENT-NOT-ACCEPTED`: Condition: signed-intent form matches `expected_signed_intent_form()` and `!declaration.accepted_signed_intent_forms().contains(&input_forms.signed_intent_form())`.
//!   Decision: refuses a signed-intent form absent from the member declaration's admitted intent forms (`IC-05`, `PC-01`, `PC-02`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_signed_intent_forms`, `PublishStageInputForms::signed_intent_form`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::SignedIntentFormNotAccepted { form })`.
//! - `BRANCH-ACCEPT-AUTHORITY-PROOF-MISSING`: Condition: signed-intent form is accepted, `plan_params.catalog_pricing_tier().authority_posture() == DeploymentAuthorityPosture::ExplicitPublisher`, and `input_forms.authority_proof_class()` is `None`.
//!   Decision: enforces `PC-01` requiring a publisher authority proof class (`Provenance` or `MaintainerOauth`) on every explicit-publisher operation (`PC-01`, `PC-03`).
//!   Dependency: `CatalogPricingTier::authority_posture` and `PublishStageInputForms::authority_proof_class`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::MissingPublisherAuthorityProofClass { operation })`.
//! - `BRANCH-ACCEPT-AUTHORITY-PROOF-NOT-ACCEPTED`: Condition: `authority_posture == DeploymentAuthorityPosture::ExplicitPublisher`, `input_forms.authority_proof_class()` is `Some(proof_class)`, and `!declaration.accepted_proof_classes().contains(&proof_class)`.
//!   Decision: refuses a publisher authority proof class absent from the member declaration (`IC-05`, `PC-01`, `PC-03`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_proof_classes`, `PublishStageInputForms::authority_proof_class`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::AuthorityProofClassNotAccepted { proof_class })`.
//! - `BRANCH-ACCEPT-AUTHORITY-PROOF-UNEXPECTED-ESCROW`: Condition: signed-intent form is accepted, `plan_params.catalog_pricing_tier().authority_posture() == DeploymentAuthorityPosture::FirstFinderEscrow` (`BootstrapDependencyClosure`), and `input_forms.authority_proof_class()` is `Some(proof_class)`.
//!   Decision: enforces `PC-02` forbidding publisher authority proofs or maintainer-identity commitments on First Finder escrow dependency-closure bootstrap (`PC-02`, `FF-09`).
//!   Dependency: `CatalogPricingTier::authority_posture` and `PublishStageInputForms::authority_proof_class`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::UnexpectedPublisherAuthorityProofForEscrow { operation, proof_class })`.
//! - `BRANCH-ACCEPT-CLAIM-VOUCHER-UNEXPECTED-ESCROW`: Condition: authority-proof check passes, `authority_posture == DeploymentAuthorityPosture::FirstFinderEscrow`, and `input_forms.claim_voucher_form()` is `Some(voucher_form)`.
//!   Decision: enforces `PC-02` and `PC-03` forbidding `CT-CLAIM-VOUCHER-V1` claim vouchers on First Finder escrow bootstrap (`PC-02`, `PC-03`, `FF-09`).
//!   Dependency: `CatalogPricingTier::authority_posture` and `PublishStageInputForms::claim_voucher_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::UnexpectedClaimVoucherForEscrow { operation, voucher_form })`.
//! - `BRANCH-ACCEPT-CLAIM-VOUCHER-MISMATCH`: Condition: `authority_posture == DeploymentAuthorityPosture::ExplicitPublisher` and `input_forms.claim_voucher_form()` is `Some(actual_form)` where `actual_form != plan_params.expected_claim_voucher_form()`.
//!   Decision: enforces `PC-03` dual-signed `BaseDualSigned` on `Eip155` versus `PqPureMlDsa87` on `ChainPq` whenever an optional `CT-CLAIM-VOUCHER-V1` voucher slot is supplied (`IC-05`, `PC-03`, `LC-03`).
//!   Dependency: `PublishStageInputForms::claim_voucher_form` and `PublishStagePlanParams::expected_claim_voucher_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::ClaimVoucherFormMismatch { expected_form, actual_form })`.
//! - `BRANCH-ACCEPT-CLAIM-VOUCHER-NOT-ACCEPTED`: Condition: `authority_posture == DeploymentAuthorityPosture::ExplicitPublisher`, `input_forms.claim_voucher_form()` is `Some(form)` matching `expected_claim_voucher_form()`, and `!declaration.accepted_claim_voucher_forms().contains(&form)`.
//!   Decision: refuses a claim-voucher form absent from the member declaration's admitted voucher forms (`IC-05`, `PC-03`).
//!   Dependency: `PublishStageMemberDeclaration::accepted_claim_voucher_forms`, `PublishStageInputForms::claim_voucher_form`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::ClaimVoucherFormNotAccepted { form })`.
//! - `BRANCH-ACCEPT-NON-INITIAL-PQ-COMMITMENT`: Condition: claim-voucher checks pass and `input_forms.pq_key_commitment_form() != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
//!   Decision: mandates `InitialMlDsa87Anchor` (refusing `RotationGuardedMlDsa87` rotation calldata) for Day-1 `bytes64` `pq_key_commitment` hash-card publication in parity with `protocol_products::compatibility_suite` (`IC-05`, `PC-01`).
//!   Dependency: `PublishStageInputForms::pq_key_commitment_form`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::NonInitialPqKeyCommitmentForm { actual_form })`.
//! - `BRANCH-ACCEPT-HANDSHAKE-KEY-DISALLOWED`: Condition: initial PQ anchor holds and `input_forms.handshake_key_commitment_form() == HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner`, or (`plan_params.chain_namespace() == Caip2ChainNamespace::ChainPq` and `input_forms.handshake_key_commitment_form() == HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake`).
//!   Decision: refuses arbitrary non-handshake signers across all chains and refuses classical launch-stage `Ed25519` handshakes on `ChainPq` (`IC-05`, `LC-03`, `PC-01`).
//!   Dependency: `PublishStageInputForms::handshake_key_commitment_form` and `PublishStagePlanParams::chain_namespace`.
//!   Outcome: returns `Err(PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain { chain_namespace, actual_form })`.
//!
//! Branches (`admit_publish_stage_composition` — valid admission and `PublishStageOutputForms` emission):
//! - `BRANCH-ACCEPT-ADMIT-EXPLICIT-PUBLISHER`: Condition: all member-declaration, finality, collaborator, and input-slot checks pass for `DerivePublisherKeys`, `PublishDeployment`, or `SetDynamicPricingAndMint` (`DeploymentAuthorityPosture::ExplicitPublisher`).
//!   Decision: derives `ciphertext_locator_form` (`SwarmLocatorScope::DeploymentCiphertext`) and `sidecar_locator_form` (`SwarmLocatorScope::DeploymentSidecar`) from `input_forms.swarm_locator_form()`, selects `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` on `DerivePublisherKeys` and `OutputSlotCustodyMode::PublicMultiUse` on `PublishDeployment` and `SetDynamicPricingAndMint`, records `PublishStageOutputInheritance` mapping `hash_card_authority_source` to `PublishStageInputSlotRole::PublisherAuthorityProof` (alongside `ContentTerms`, `CompatibilityStatement`, `PieceGeometry`, `MerkleCommitments`, `CredentialAndSidecar`, `MerkleCommitments`, and `EnvelopeAndDelivery`), and builds `PublishStageOutputForms` via `PublishStageOutputForms::try_new` under `SettlementOutcomeRecordVersion::V1` (`IC-05`, `PC-01`, `PC-03`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: `PublishStagePlanParams::expected_hash_card_form`, `PublishStageOutputInheritance::from_params`, and `PublishStageOutputForms::try_new`.
//!   Outcome: returns `Ok(PublishStageOutputForms)` or propagates any `PublishStageDeclarationError` via `Err(PublishStageCompositionRefusal::Declaration(_))`.
//! - `BRANCH-ACCEPT-ADMIT-ESCROW-CLOSURE`: Condition: all member-declaration, finality, collaborator (`Ingest` included), and input-slot checks pass for `BootstrapDependencyClosure` (`DeploymentAuthorityPosture::FirstFinderEscrow`, `EscrowZeroPricePublic` `$0.00` tier, `FirstFinderRandom` lineage with zero publisher seed, zero publisher authority proof, zero claim voucher, and `IdentityScope::Asset`).
//!   Decision: derives `ciphertext_locator_form` (`SwarmLocatorScope::DeploymentCiphertext`) and `sidecar_locator_form` (`SwarmLocatorScope::DeploymentSidecar`) from `input_forms.swarm_locator_form()`, sets `output_slot_custody_mode` to `OutputSlotCustodyMode::PublicMultiUse`, records `PublishStageOutputInheritance` mapping `hash_card_authority_source` to `PublishStageInputSlotRole::DeploymentAllocation` (never `PublisherAuthorityProof`, preserving zero maintainer-identity commitment per `PC-02`), and builds `PublishStageOutputForms` via `PublishStageOutputForms::try_new` under `SettlementOutcomeRecordVersion::V1` (`IC-05`, `PC-02`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: `PublishStagePlanParams::expected_hash_card_form`, `PublishStageOutputInheritance::from_params`, and `PublishStageOutputForms::try_new`.
//!   Outcome: returns `Ok(PublishStageOutputForms)` or propagates any `PublishStageDeclarationError` via `Err(PublishStageCompositionRefusal::Declaration(_))`.
//!
//! Branches (`PublishStageCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `PublishStageCompositionRefusal` variant is formatted via `Display::fmt` or inspected via `Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic message from non-secret closed identifier spellings, counts, and form descriptors alone; `Error::source` returns `Some(inner)` solely on `Declaration(inner)` and `None` on every direct variant.
//!   Dependency: identifier `name` accessors, `PublishStageDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and preserves upstream `PublishStageDeclarationError` source chaining.
