//! Closed `PublishStageIdentifier` member identifier (`explicit_publisher`), Option H1 `KMAC256` publisher key-derivation hierarchy, `R10` dynamic unbounded entitlement supply, `LI-01` mandatory `ContentTermsProduct`, `$0.00`-public and project dogfood `Base` `LC-03` catalog guard, `FF-09` dependency-closure bootstrap forms, and `compensable`, `terminal`, and `resumable` static member finality declarations.
//!
//! Cross-references [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This leaf family-declaration folder sits in the write-path irreversible in-process application plan-stage package `publish-stage-port` (carrying `reconcile` over `idempotency-store-port` and zero `port_substitute` because it is an in-process application stage rather than an OS or outside-service process boundary), depends solely on `boundary-wrappers` and `protocol-products` with zero sibling, concrete, or vendor dependencies, and owns every closed identifier, key-hierarchy form, `LC-03` catalog policy, `FF-09` dependency-closure mode, plan-parameter bundle, input/output slot form descriptor, slot-inheritance record, static finality declaration, and member declaration consumed by `publish-stage-port/{error,port,acceptance,call,reconcile}`, `concrete-publish-stage`, and pre-fold DAG composition.
//! Every form descriptor and plan parameter is computable strictly from declarations and plan parameters before execution without reading runtime payload bytes, derives `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash` (plus `Copy` wherever no ordered collection is held), stores unordered closed-set collections strictly in `BTreeSet` and `BTreeMap` for reproducible ordering and fingerprinting, carries zero production `Default` implementations, and constructs owned values with invariants exclusively through fallible boundary `try_new` constructors returning named `Result<_, PublishStageDeclarationError>` aliases or total infallible constructors over already-validated types.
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
//! - Domain-separation labels and bounded declaration ceilings:
//!   - Option H1 `KMAC256` explicit-publisher derivation labels (`CR-05`): `PUBLISHER_ROOT_KMAC_CUSTOMIZATION` (`b"ct.publisher-root.v1"`, `NIST SP 800-185` customization tag isolating `publisher_root` derived from `seed_phrase`), `ASSET_SEED_KMAC_CUSTOMIZATION` (`b"ct.asset-seed.v1"`, customization tag isolating per-asset `asset_seed` derived from `publisher_root` and the universal `64`-byte `CT-MERKLE-512-4K-V1` `plaintext_root`), `ISSUANCE_SECRET_DERIVATION_LABEL` (`b"issuance-secret"`), `PARAMETER_SET_PUBLIC_DERIVATION_LABEL` (`b"parameter-set-public"`), and `PIECE_GROUP_KEY_DERIVATION_LABEL` (`b"piece-group-key"`, separating per-group symmetric piece-group keys `k_j` from per-group capsule coins `t_j` under `(asset_seed, deployment_id, group_index)`).
//!   - Publisher recovery-seed byte bounds (`CR-05`): `MIN_PUBLISHER_DERIVATION_SEED_BYTES` (`32`, enforcing a `256`-bit entropy floor so weak or empty seeds fail closed) and `MAX_PUBLISHER_DERIVATION_SEED_BYTES` (`1_024`, accommodating passphrase-derived high-entropy recovery seeds while bounding allocation strictly inside `SecretWrapper`'s `MAX_SECRET_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`]).
//!   - Closure bound: `MAX_DEPENDENCY_CLOSURE_ENTRIES` (`4_096_u16`, bounding per-publication `FF-09` transitive dependency-closure size ahead of execution so pre-run plan admission and closure-bootstrap memory remain bounded while enclosing large package dependency trees).
//! - Closed domain, member, operation, lineage, supply, pricing, closure, finality, crash-repetition, refusal-profile, slot-role, accepted-form-set, and inner-family identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<Self, PublishStageDeclarationError>`, delegated by `TryFrom<&str>`):
//!   - `PublishStageDomain` (`PublishStageDomainAdmissionReturn`; `Domain`, `MemberIdentifier`, `OperationKind`, `KeyDerivationLineage`, `SupplyIssuancePolicy`, `CatalogPricingTier`, `DependencyClosureMode`, `FinalityMode`, `CrashRepetitionBehavior`, `PostAdmissionRefusalProfile`, `InputSlotRole`, `OutputSlotRole`, `AcceptedFormSetKind`, `InnerFamilySelection`; `ALL` of `14` variants; canonical snake-case spellings `"domain"` through `"inner_family_selection"`) typing unknown-spelling refusals across all owned closed identifiers without holding closed-set names as text.
//!   - `PublishStageIdentifier` (`PublishStageIdentifierAdmissionReturn`; `ExplicitPublisher`, `ALL` of `1` variant, spelling `"explicit_publisher"`) naming the sole admitted production member of `publish-stage-port` with zero mock or substitute variants.
//!   - `PublishStageOperationKind` (`PublishStageOperationKindAdmissionReturn`; `DerivePublisherKeys`, `PublishDeployment`, `BootstrapDependencyClosure`, `SetDynamicPricingAndMint`; `ALL` of `4` variants; spellings `"derive_publisher_keys"`, `"publish_deployment"`, `"bootstrap_dependency_closure"`, `"set_dynamic_pricing_and_mint"`) partitioning the four cohesive `IPublishStagePort` operations, with `const fn authority_posture(self) -> DeploymentAuthorityPosture` mapping `BootstrapDependencyClosure` to `DeploymentAuthorityPosture::FirstFinderEscrow` (`FF-09`, `PC-02`) and the remaining three operations to `DeploymentAuthorityPosture::ExplicitPublisher` (`PC-01`, `CR-05`, `R10`).
//!   - `KeyDerivationLineage` (`KeyDerivationLineageAdmissionReturn`; `ExplicitPublisherHierarchy`, `FirstFinderRandom`; `ALL` of `2` variants; spellings `"explicit_publisher_hierarchy"`, `"first_finder_random"`):
//!     - Separates deterministic Option H1 `KMAC256` publisher derivation over `PublisherDerivationSeed`, universal `CT-MERKLE-512-4K-V1` `plaintext_root`, single-use registry-assigned `deployment_id`, and `GroupIndex` (`CR-05`, `PC-01`) from cryptographic random First Finder generation with zero publisher hierarchy above it (`CR-05`, `PC-02`, `FF-09`).
//!     - Exposes `const fn authority_posture(self) -> DeploymentAuthorityPosture`, `const fn requires_publisher_derivation_seed(self) -> bool`, and `const fn admits_kdf_suite(self, kdf_suite: SuiteKdfIdentifier, capability_choice: AlgebraicCapabilityChoice) -> bool` (admitting `SuiteKdfIdentifier::Kmac256` across all `AlgebraicCapabilityChoice` variants and confining `SuiteKdfIdentifier::Blake3Keyed` strictly to classical `Bls12_381` and `Bn254` pairing suites).
//!   - `SupplyIssuancePolicy` (`SupplyIssuancePolicyAdmissionReturn`; `UnboundedDiscretionary`, `ALL` of `1` variant, spelling `"unbounded_discretionary"`) enforcing `R10` dynamic unbounded post-registration discretionary entitlement issuance with `O(1)` per-group sidecar and capsule cost independent of supply while making setup-fixed supply bounds (`X19`) unrepresentable at the type level.
//!   - `CatalogPricingTier` (`CatalogPricingTierAdmissionReturn`; `EscrowZeroPricePublic`, `ExplicitZeroPricePublic`, `ExplicitPricedProjectDogfood`, `ExplicitPricedGeneralCatalog`, `ExplicitConfidentialZeroPrice`; `ALL` of `5` variants; spellings `"escrow_zero_price_public"`, `"explicit_zero_price_public"`, `"explicit_priced_project_dogfood"`, `"explicit_priced_general_catalog"`, `"explicit_confidential_zero_price"`):
//!     - Encodes the `LC-03`, `LI-01`, `PC-02`, and `R10` launch-stage `Base` vs `Chain_PQ` catalog matrix so priced First Finder escrow is unrepresentable.
//!     - Exposes `const fn authority_posture(self) -> DeploymentAuthorityPosture`, `const fn is_priced(self) -> bool`, and `const fn minimum_settlement_tier(self) -> SettlementTierIdentifier` (`Soft` when priced, `Included` when `$0.00`).
//!     - Exposes `const fn admits_chain_namespace(self, namespace: Caip2ChainNamespace) -> bool` (refusing `ExplicitPricedGeneralCatalog` and `ExplicitConfidentialZeroPrice` on `Caip2ChainNamespace::Eip155` while admitting all five tiers on `Caip2ChainNamespace::ChainPq`), `const fn admits_disclosure_mode(self, mode: PlaintextRootDisclosureMode) -> bool`, and `const fn admits_content_terms_form(self, form: ContentTermsFormDescriptor) -> bool` (requiring `RightsHolder` on `EscrowZeroPricePublic` and `ProjectPackage` on `ExplicitPricedProjectDogfood`).
//!     - Exposes `const fn admits_compatibility_statement_form(self, namespace: Caip2ChainNamespace, form: CompatibilityStatementFormDescriptor) -> bool` (requiring `self.admits_chain_namespace(namespace)`, restricting `ChainPq` strictly to `PurePostQuantumLattice` or `HybridDualCombiner` `C12-MP`/`LNP22-VE` suites while refusing `ClassicalPairingLaunch`, and admitting `ClassicalPairingLaunch`, `PurePostQuantumLattice`, and `HybridDualCombiner` on `Eip155` for the three `Base`-allowed public tiers in parity with `SuiteChainFormsIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`]).
//!   - `DependencyClosureMode` (`DependencyClosureModeAdmissionReturn`; `LeafPackageZeroDependencies`, `VerifyPresentAndBootstrapAbsentAsEscrow`; `ALL` of `2` variants; spellings `"leaf_package_zero_dependencies"`, `"verify_present_and_bootstrap_absent_as_escrow"`) encoding `FF-09` dependency-closure completeness while omitting any skip-dependency mode so unbootstrapped closures remain unrepresentable.
//!   - `PublishStageFinalityMode` (`PublishStageFinalityModeAdmissionReturn`; `Compensable`, `Terminal`, `Resumable`; `ALL` of `3` variants; spellings `"compensable"`, `"terminal"`, `"resumable"`) declaring each irreversible stage binding's saga finality mode, exposing `const fn requires_compensation_and_finalizer(self) -> bool` (`true` solely for `Compensable`) and `const fn admits_post_effect_refusal(self) -> bool` (`true` solely for `Compensable`).
//!   - `PublishStageCrashRepetitionBehavior` (`PublishStageCrashRepetitionBehaviorAdmissionReturn`; `DeduplicatedByIdempotencyKey`, `MayRepeatAfterCrashRequiresPlanAdmission`; `ALL` of `2` variants; spellings `"deduplicated_by_idempotency_key"`, `"may_repeat_after_crash_requires_plan_admission"`) declaring whether lapsed-lease reconciliation deduplicates by key or requires explicit plan-parameter crash-repetition admission.
//!   - `PostAdmissionRefusalProfile` (`PostAdmissionRefusalProfileAdmissionReturn`; `NeverRefusesAfterAdmission`, `RefusesBeforeOwnEffectOnly`, `RefusesBeforeOrAfterOwnEffect`; `ALL` of `3` variants; spellings `"never_refuses_after_admission"`, `"refuses_before_own_effect_only"`, `"refuses_before_or_after_own_effect"`) making the invalid combination of non-refusal with post-effect refusal unrepresentable, exposing `const fn can_raise_post_admission_refusal(self) -> bool`, `const fn refusal_can_follow_own_effect(self) -> bool`, and `const fn is_compatible_with_finality(self, finality_mode: PublishStageFinalityMode) -> bool`.
//!   - `PublishStageInputSlotRole` (`PublishStageInputSlotRoleAdmissionReturn`; `DeploymentAllocation`, `PublisherDerivationSecret`, `PublisherAuthorityProof`, `ContentTerms`, `CompatibilityStatement`, `PieceGeometry`, `MerkleCommitments`, `CredentialAndSidecar`, `EnvelopeAndDelivery`, `SignedIntentAndLocators`, `DependencyClosurePlan`; `ALL` of `11` variants; canonical snake-case spellings `"deployment_allocation"` through `"dependency_closure_plan"`) and `PublishStageOutputSlotRole` (`PublishStageOutputSlotRoleAdmissionReturn`; `DeploymentHashCard`, `HeaderSidecarEntry`, `CiphertextLocator`, `SidecarLocator`, `DeliveryStatementAndProof`; `ALL` of `5` variants; spellings `"deployment_hash_card"`, `"header_sidecar_entry"`, `"ciphertext_locator"`, `"sidecar_locator"`, `"delivery_statement_and_proof"`), separating input and output slot domains so output provenance records cannot reference an output slot.
//!   - `PublishStageAcceptedFormSetKind` (`PublishStageAcceptedFormSetKindAdmissionReturn`; `Operations`, `ChainNamespaces`, `PricingTiers`, `KeyLineages`, `KdfSuites`, `SupplyPolicies`, `ContentTermsForms`, `DisclosureModes`, `StatementForms`, `CredentialForms`, `ClosureModes`, `ProofClasses`, `SignedIntentForms`, `ClaimVoucherForms`, `SwarmLocatorForms`, `FixedInnerFamilies`, `FinalityDeclarations`; `ALL` of `17` variants; canonical snake-case spellings `"operations"` through `"finality_declarations"`) naming each collection slot of `PublishStageMemberDeclaration` for typed `EmptyAcceptedFormSet` refusals without holding collection names as text.
//!   - `PublishStageInnerFamilyKind` (`PublishStageInnerFamilyKindAdmissionReturn`; `Kdf`, `Kem`, `Hashing`, `Cipher`, `SidecarStage`, `PublisherProof`, `Identity`, `Chain`, `Submission`, `SeedHost`, `Ingest`, `IdempotencyStore`; `ALL` of `12` variants; spellings `"kdf"`, `"kem"`, `"hashing"`, `"cipher"`, `"sidecar_stage"`, `"publisher_proof"`, `"identity"`, `"chain"`, `"submission"`, `"seed_host"`, `"ingest"`, `"idempotency_store"`) declaring the fixed inner family ports a publish-stage concrete selects without creating Ring 2a crate cycles.
//! - Closed bounded composite form bundles, plan parameters, slot-inheritance records, and member declarations (private fields, read-only getters, zero production `Default` implementations, named `*ConstructorParams` and `*Return` aliases):
//!   - `PublishKeyHierarchyForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PublishKeyHierarchyFormConstructorParams`, `PublishKeyHierarchyFormReturn = Result<PublishKeyHierarchyForm, PublishStageDeclarationError>`):
//!     - Binds `lineage: KeyDerivationLineage`, `kdf_suite: SuiteKdfIdentifier`, `sidecar_wrap_suite: SidecarWrapSuiteIdentifier`, `deployment_id_form: DeploymentIdFormDescriptor`, `group_index_form: GroupIndexForm`, `piece_group_key_form: PieceGroupKeyFormDescriptor`, and `publisher_seed_form: Option<SecretFormDescriptor>`.
//!     - `try_new` enforces `kdf_suite` and `sidecar_wrap_suite` alignment (`Kmac256` with `Kmac256OptionH1`, `Blake3Keyed` with `Blake3KeyedClassical`), requires `Some(SecretFormDescriptor::PublisherDerivationSeed { declared_byte_length })` within `MIN_PUBLISHER_DERIVATION_SEED_BYTES..=MAX_PUBLISHER_DERIVATION_SEED_BYTES` strictly for `ExplicitPublisherHierarchy`, and requires `None` strictly for `FirstFinderRandom` (`CR-05`, `PC-01`, `PC-02`).
//!     - Exposes read-only getters plus `const fn single_use_deployment_id_form(&self) -> SingleUseFormDescriptor` delegating to `DeploymentIdFormDescriptor::single_use_form_descriptor` (`PublicUnscoped` `DeploymentId`, `FF-04`).
//!   - `PublishStagePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PublishStagePlanParamsConstructorParams`, `PublishStagePlanParamsReturn = Result<PublishStagePlanParams, PublishStageDeclarationError>`):
//!     - Binds `operation: PublishStageOperationKind`, `chain_namespace: Caip2ChainNamespace`, `catalog_pricing_tier: CatalogPricingTier`, `supply_policy: SupplyIssuancePolicy`, `key_hierarchy_form: PublishKeyHierarchyForm`, `content_terms_form: ContentTermsFormDescriptor`, `plaintext_disclosure_mode: PlaintextRootDisclosureMode`, `compatibility_statement_form: CompatibilityStatementFormDescriptor`, `credential_form: CredentialForm`, `dependency_closure_mode: DependencyClosureMode`, `declared_closure_dependency_count: u16`, `finality_mode: PublishStageFinalityMode`, `admit_crash_repetition: bool`, and `require_day_one_pq_key_commitment: bool`.
//!     - `try_new` enforces `LC-03` chain-namespace admission, `DeploymentHashCardFormDescriptor::resolve` admission (`LI-01`), `LC-03`/`LI-01` disclosure-mode/content-terms/statement-form admission, `CR-05`/`PC-02` lineage-posture, `IdentityScope::Asset` escrow scope (`PC-02`), and KDF/capability alignment (which simultaneously guarantees `sidecar_wrap_suite.admits_credential_form` via `PublishKeyHierarchyForm`'s KDF/wrap bijection), `CompatibilityStatementFormDescriptor::from_capability_choice` agreement, operation-to-posture alignment (`BootstrapDependencyClosure` strictly `FirstFinderEscrow`, all other operations strictly `ExplicitPublisher`), mandatory `require_day_one_pq_key_commitment == true` for explicit publishing on `Caip2ChainNamespace::Eip155` (`PC-01`), and `FF-09` closure-count bounds (`0` on `LeafPackageZeroDependencies`, `1..=MAX_DEPENDENCY_CLOSURE_ENTRIES` on `VerifyPresentAndBootstrapAbsentAsEscrow`).
//!     - Exposes read-only getters plus total infallible projections `const fn expected_hash_card_form(&self) -> DeploymentHashCardFormDescriptor`, `const fn expected_chain_forms(&self) -> SuiteChainFormsIdentifier`, `const fn expected_principal_form(&self) -> PrincipalIdFormDescriptor`, `const fn expected_entitlement_form(&self) -> EntitlementIdFormDescriptor`, `const fn expected_signed_intent_form(&self) -> SignedIntentFormDescriptor`, `const fn expected_claim_voucher_form(&self) -> ClaimVoucherFormDescriptor`, and `const fn expected_minimum_settlement_tier(&self) -> SettlementTierIdentifier`.
//!   - `PublishStageInputForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PublishStageInputFormsConstructorParams`, `PublishStageInputFormsReturn = Result<PublishStageInputForms, PublishStageDeclarationError>`):
//!     - Carries deployment, geometry, commitment, and terms input-slot descriptors: `deployment_id_form: DeploymentIdFormDescriptor`, `compatibility_statement_form: CompatibilityStatementFormDescriptor`, `release_set_form: ReleaseCompatibilitySetFormDescriptor`, `piece_geometry_form: PieceGeometryForm`, `group_index_form: GroupIndexForm`, `plaintext_root_form: MerkleRootForm`, `ciphertext_root_form: MerkleRootForm`, `sidecar_root_form: MerkleRootForm`, `content_terms_form: ContentTermsFormDescriptor`, `swarm_locator_form: SwarmLocatorForm`, `payment_asset_form: Option<PaymentAssetIdFormDescriptor>`, `upstream_attestation_presence: UpstreamAttestationPresence`, and `publisher_seed_form: Option<SecretFormDescriptor>`.
//!     - Carries cryptographic and sidecar input-slot descriptors: `parameter_set_form: ParameterSetFormDescriptor`, `issuance_secret_form: IssuanceSecretFormDescriptor`, `capsule_form: CapsuleFormDescriptor`, `encapsulated_key_form: EncapsulatedKeyFormDescriptor`, `piece_group_key_form: PieceGroupKeyFormDescriptor`, `wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor`, and `sidecar_entry_form: SidecarEntryFormDescriptor`.
//!     - Carries envelope, delivery, authority, and intent input-slot descriptors: `envelope_public_key_form: EnvelopePublicKeyFormDescriptor`, `envelope_product_form: EnvelopeProductFormDescriptor`, `pop_statement_form: PopStatementFormDescriptor`, `delivery_statement_form: DeliveryStatementFormDescriptor`, `delivery_proof_form: DeliveryProofFormDescriptor`, `signed_intent_form: SignedIntentFormDescriptor`, `authority_proof_class: Option<ClaimProofClassIdentifier>`, `claim_voucher_form: Option<ClaimVoucherFormDescriptor>`, `pq_key_commitment_form: PqKeyCommitmentFormDescriptor`, `did_document_anchor_form: DidDocumentAnchorFormDescriptor`, and `handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor`.
//!     - `try_new` validates intra-bundle structural coherence: Merkle root slot roles (`PlaintextPublic`/`PlaintextKeyed`/`PlaintextAbsent`, `Ciphertext`, `Sidecar`), single shared `CredentialForm` across `parameter_set_form`, `issuance_secret_form`, `capsule_form`, `encapsulated_key_form`, `sidecar_entry_form`, and `delivery_statement_form`, shared `CounterLayout` across `piece_geometry_form`, `piece_group_key_form`, and `wrapped_piece_group_key_form`, shared `SidecarWrapSuiteIdentifier` across `wrapped_piece_group_key_form` and `sidecar_entry_form`, `delivery_statement_form` parity with `delivery_proof_form`, `envelope_public_key_form`, `envelope_product_form`, and `pop_statement_form`, and `PublisherDerivationSeed` material kind and byte bounds whenever `publisher_seed_form` is `Some`.
//!   - `PublishStageOutputInheritance` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PublishStageOutputInheritanceParams`, constructed infallibly via `const fn from_params(params: PublishStageOutputInheritanceParams) -> Self` because every field carries `PublishStageInputSlotRole`, making output-slot self-reference unrepresentable):
//!     - Declares explicit named input-slot provenance for every inherited output property: `hash_card_terms_source`, `hash_card_statement_source`, `hash_card_geometry_source`, `hash_card_commitments_source`, `hash_card_authority_source`, `sidecar_credential_source`, `locator_commitment_source`, and `delivery_envelope_source`.
//!   - `PublishStageOutputForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PublishStageOutputFormsConstructorParams`, `PublishStageOutputFormsReturn = Result<PublishStageOutputForms, PublishStageDeclarationError>`):
//!     - Declares emitted forms computed by `publish-stage-port/acceptance`: `hash_card_form: DeploymentHashCardFormDescriptor`, `sidecar_entry_form: SidecarEntryFormDescriptor`, `ciphertext_locator_form: SwarmLocatorForm`, `sidecar_locator_form: SwarmLocatorForm`, `delivery_statement_form: DeliveryStatementFormDescriptor`, `delivery_proof_form: DeliveryProofFormDescriptor`, `outcome_record_version: SettlementOutcomeRecordVersion`, `output_slot_custody_mode: OutputSlotCustodyMode`, and `inheritance: PublishStageOutputInheritance`.
//!     - `try_new` enforces `ciphertext_locator_form.scope() == SwarmLocatorScope::DeploymentCiphertext`, `sidecar_locator_form.scope() == SwarmLocatorScope::DeploymentSidecar`, `delivery_statement_form.expected_proof_form() == delivery_proof_form`, and `delivery_statement_form.credential_form() == sidecar_entry_form.credential_form()`.
//!   - `PublishStageFinalityDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PublishStageFinalityDeclarationConstructorParams`, `PublishStageFinalityDeclarationReturn = Result<PublishStageFinalityDeclaration, PublishStageDeclarationError>`):
//!     - Declares `finality_mode: PublishStageFinalityMode`, `performs_irreversible_side_effect: bool`, `crash_repetition: PublishStageCrashRepetitionBehavior`, `refusal_profile: PostAdmissionRefusalProfile`, and `execution_scope_kind: ExecutionIdempotencyScopeKind`.
//!     - `try_new` requires `performs_irreversible_side_effect == true` (because `publish-stage-port` is an irreversible write-path family) and enforces `refusal_profile.is_compatible_with_finality(finality_mode)` so post-effect refusals are admitted solely on `PublishStageFinalityMode::Compensable`.
//!   - `PublishStageMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PublishStageMemberDeclarationConstructorParams`, `PublishStageMemberDeclarationReturn = Result<PublishStageMemberDeclaration, PublishStageDeclarationError>`):
//!     - Carries `member_id: PublishStageIdentifier`, non-empty `BTreeSet` sets bounded by construction to each closed enum's finite `ALL` cardinality (`<= 24`: `supported_operations`, `accepted_chain_namespaces`, `accepted_pricing_tiers`, `accepted_key_lineages`, `accepted_kdf_suites`, `accepted_supply_policies`, `accepted_content_terms_forms`, `accepted_disclosure_modes`, `accepted_statement_forms`, `accepted_credential_forms`, `accepted_closure_modes`, `accepted_proof_classes`, `accepted_signed_intent_forms`, `accepted_claim_voucher_forms`, `accepted_swarm_locator_forms`, `fixed_inner_families`), non-empty `finality_declarations: BTreeMap<PublishStageFinalityMode, PublishStageFinalityDeclaration>` (bounded by construction to `PublishStageFinalityMode::ALL.len() == 3`), and `max_closure_dependencies: u16`.
//!     - `try_new` refuses any empty collection naming its exact `PublishStageAcceptedFormSetKind`, requires `PublishStageInnerFamilyKind::IdempotencyStore` in `fixed_inner_families`, enforces `key == value.finality_mode()` across `finality_declarations`, refuses `ExplicitPricedGeneralCatalog` or `ExplicitConfidentialZeroPrice` unless `Caip2ChainNamespace::ChainPq` is accepted (`LC-03`), bounds `max_closure_dependencies` to `0..=MAX_DEPENDENCY_CLOSURE_ENTRIES`, and requires `max_closure_dependencies >= 1` whenever `DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow` is accepted (`FF-09`).
//!     - Exposes read-only getters plus `fn finality_declaration_for(&self, mode: PublishStageFinalityMode) -> Option<&PublishStageFinalityDeclaration>`.
//! - Uniquely owned secret-free error `PublishStageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - Identifier and key-hierarchy variants: `UnknownIdentifierName { domain: PublishStageDomain, unrecognized_name: String }`, `KdfWrapSuiteMismatch { kdf_suite: SuiteKdfIdentifier, sidecar_wrap_suite: SidecarWrapSuiteIdentifier }`, `MissingPublisherDerivationSeedForm`, `UnexpectedPublisherDerivationSeedForm`, `InvalidPublisherSeedMaterialKind { actual_kind: SecretMaterialKind }`, and `PublisherSeedByteLengthOutOfBounds { declared_byte_length: usize, min_bytes: usize, max_bytes: usize }`.
//!   - Plan-parameter catalog and `LC-03`/`LI-01` policy variants: `PricingTierRefusedOnChainNamespace { pricing_tier: CatalogPricingTier, chain_namespace: Caip2ChainNamespace }`, `DisclosureModeRefusedForPricingTier { pricing_tier: CatalogPricingTier, disclosure_mode: PlaintextRootDisclosureMode }`, `ContentTermsRefusedForPricingTier { pricing_tier: CatalogPricingTier, content_terms_form: ContentTermsFormDescriptor }`, `StatementFormRefusedForCatalogPolicy { chain_namespace: Caip2ChainNamespace, pricing_tier: CatalogPricingTier, statement_form: CompatibilityStatementFormDescriptor }`, and `MissingDayOnePqKeyCommitmentOnBase`.
//!   - Plan-parameter lineage, suite, posture, and closure variants: `LineagePostureMismatch { lineage: KeyDerivationLineage, pricing_tier: CatalogPricingTier }`, `FirstFinderEscrowRequiresAssetScope { credential_form: CredentialForm }`, `KdfRefusedForCapabilityChoice { kdf_suite: SuiteKdfIdentifier, capability_choice: AlgebraicCapabilityChoice }`, `StatementFormCredentialCapabilityMismatch { statement_form: CompatibilityStatementFormDescriptor, credential_form: CredentialForm }`, `OperationAuthorityPostureMismatch { operation: PublishStageOperationKind, posture: DeploymentAuthorityPosture }`, and `ClosureDependencyCountMismatch { closure_mode: DependencyClosureMode, declared_count: u16, max_count: u16 }`.
//!   - Input/output slot coherence variants: `InvalidMerkleRootSlotRole { slot: PublishStageInputSlotRole, form: MerkleRootForm }`, `CredentialFormSlotMismatch { expected: CredentialForm, actual: CredentialForm }`, `CounterLayoutSlotMismatch { expected: CounterLayout, actual: CounterLayout }`, `WrapSuiteSlotMismatch { expected: SidecarWrapSuiteIdentifier, actual: SidecarWrapSuiteIdentifier }`, `DeliveryProofFormSlotMismatch { expected: DeliveryProofFormDescriptor, actual: DeliveryProofFormDescriptor }`, `EnvelopeFormSlotMismatch { expected: EnvelopeProductFormDescriptor, actual: EnvelopeProductFormDescriptor }`, `EnvelopePublicKeySlotMismatch { expected: EnvelopePublicKeyFormDescriptor, actual: EnvelopePublicKeyFormDescriptor }`, `PopAlgebraSlotMismatch { expected: EnvelopeAlgebraIdentifier, actual: EnvelopeAlgebraIdentifier }`, and `LocatorScopeMismatch { slot: PublishStageOutputSlotRole, expected_scope: SwarmLocatorScope, actual_scope: SwarmLocatorScope }`.
//!   - Finality, member-declaration, and upstream variants: `RefusalProfileIncompatibleWithFinality { refusal_profile: PostAdmissionRefusalProfile, finality_mode: PublishStageFinalityMode }`, `NonIrreversibleFinalityDeclarationRefused`, `EmptyAcceptedFormSet { set_kind: PublishStageAcceptedFormSetKind }`, `MissingIdempotencyStoreInnerFamily`, `FinalityMapKeyMismatch { map_key: PublishStageFinalityMode, declaration_mode: PublishStageFinalityMode }`, `ChainPqRequiredForGeneralOrConfidentialCatalog`, `ClosureCapacityRequiredForBootstrapMode { max_closure_dependencies: u16 }`, `ClosureCapacityExceedsMaximum { max_closure_dependencies: u16, ceiling: u16 }`, and `CompatibilitySuite(CompatibilitySuiteError)` (surfaced unchanged via `std::error::Error::source`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` and `build_*` builders for every owned struct and constructor-params struct (`PublishKeyHierarchyForm`, `PublishKeyHierarchyFormConstructorParams`, `PublishStagePlanParams`, `PublishStagePlanParamsConstructorParams`, `PublishStageInputForms`, `PublishStageInputFormsConstructorParams`, `PublishStageOutputInheritance`, `PublishStageOutputInheritanceParams`, `PublishStageOutputForms`, `PublishStageOutputFormsConstructorParams`, `PublishStageFinalityDeclaration`, `PublishStageFinalityDeclarationConstructorParams`, `PublishStageMemberDeclaration`, and `PublishStageMemberDeclarationConstructorParams`).
//!
//! Branches (closed-set `Ord` and `ALL` ordering across all owned closed identifiers and composite form bundles):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across all 14 closed identifier enums is inspected across adjacent pairs and `BTreeSet` insertion, and composite form structs are compared across distinct field values.
//!   Decision: derived `Ord` ranks every parameterless closed identifier in strictly ascending `ALL` declaration order and orders composite form structs deterministically by field declaration order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and composite form bundles participate reproducibly in ordered sets and maps.
//!
//! Branches (`name` across all 14 owned closed identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any variant of `PublishStageDomain`, `PublishStageIdentifier`, `PublishStageOperationKind`, `KeyDerivationLineage`, `SupplyIssuancePolicy`, `CatalogPricingTier`, `DependencyClosureMode`, `PublishStageFinalityMode`, `PublishStageCrashRepetitionBehavior`, `PostAdmissionRefusalProfile`, `PublishStageInputSlotRole`, `PublishStageOutputSlotRole`, `PublishStageAcceptedFormSetKind`, or `PublishStageInnerFamilyKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` projects each variant onto its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling without formatting `Debug` or `Display` output.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all 14 owned closed identifiers):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary text `name` equals the declared spelling of one member in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison over `ALL` locates the unique variant matching `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary text `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and refuses the unrecognized text fail-closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(PublishStageDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`PublishStageOperationKind::authority_posture`):
//! - `BRANCH-OPERATION-POSTURE-EXPLICIT`: Condition: `self` is `DerivePublisherKeys`, `PublishDeployment`, or `SetDynamicPricingAndMint`.
//!   Decision: exhaustive `match` classifies explicit-publisher operations under `DeploymentAuthorityPosture::ExplicitPublisher`.
//!   Dependency: none.
//!   Outcome: returns `DeploymentAuthorityPosture::ExplicitPublisher`.
//! - `BRANCH-OPERATION-POSTURE-ESCROW-CLOSURE`: Condition: `self` is `BootstrapDependencyClosure`.
//!   Decision: exhaustive `match` classifies `FF-09` absent-dependency bootstrapping under `DeploymentAuthorityPosture::FirstFinderEscrow` so finders never gain publisher authority (`PC-02`).
//!   Dependency: none.
//!   Outcome: returns `DeploymentAuthorityPosture::FirstFinderEscrow`.
//!
//! Branches (`KeyDerivationLineage::authority_posture`, `requires_publisher_derivation_seed`, and `admits_kdf_suite`):
//! - `BRANCH-LINEAGE-PROJECTIONS`: Condition: `self` is `ExplicitPublisherHierarchy` or `FirstFinderRandom`.
//!   Decision: exhaustive `match` maps `ExplicitPublisherHierarchy` to `DeploymentAuthorityPosture::ExplicitPublisher` and `requires_publisher_derivation_seed == true`, and `FirstFinderRandom` to `DeploymentAuthorityPosture::FirstFinderEscrow` and `requires_publisher_derivation_seed == false`.
//!   Dependency: none.
//!   Outcome: returns the lineage's `DeploymentAuthorityPosture` or `bool`.
//! - `BRANCH-LINEAGE-ADMIT-KDF-VALID`: Condition: `kdf_suite` is `SuiteKdfIdentifier::Kmac256` for any `AlgebraicCapabilityChoice`, or `SuiteKdfIdentifier::Blake3Keyed` strictly for `AlgebraicCapabilityChoice::Bls12_381` or `Bn254`.
//!   Decision: delegates to `SuiteKdfIdentifier::admits_capability_choice` so Option H1 `KMAC256` covers all suites and legacy `BLAKE3` stays confined to classical pairing suites (`CR-05`).
//!   Dependency: `SuiteKdfIdentifier::admits_capability_choice`.
//!   Outcome: returns `true`.
//! - `BRANCH-LINEAGE-REFUSE-KDF-CLASSICAL-ON-PQ`: Condition: `kdf_suite` is `SuiteKdfIdentifier::Blake3Keyed` paired with `ModuleLweCat5`, `ModuleLweCat3`, or `DualModuleLweBls12_381`.
//!   Decision: delegates to `SuiteKdfIdentifier::admits_capability_choice` and refuses legacy classical KDF under post-quantum or hybrid suites (`CR-05`).
//!   Dependency: `SuiteKdfIdentifier::admits_capability_choice`.
//!   Outcome: returns `false`.
//!
//! Branches (`CatalogPricingTier` posture, pricing, settlement-tier, chain-namespace, disclosure, content-terms, and statement-form predicates):
//! - `BRANCH-CATALOG-TIER-METADATA`: Condition: any `CatalogPricingTier` variant is queried for `authority_posture`, `is_priced`, or `minimum_settlement_tier`.
//!   Decision: exhaustive matches map `EscrowZeroPricePublic` to `FirstFinderEscrow`/`false`/`Included`, `ExplicitZeroPricePublic` and `ExplicitConfidentialZeroPrice` to `ExplicitPublisher`/`false`/`Included`, and `ExplicitPricedProjectDogfood` and `ExplicitPricedGeneralCatalog` to `ExplicitPublisher`/`true`/`Soft`.
//!   Dependency: none.
//!   Outcome: returns the tier's `DeploymentAuthorityPosture`, `bool`, or `SettlementTierIdentifier`.
//! - `BRANCH-CATALOG-TIER-CHAIN-ADMITTED`: Condition: `namespace` is `ChainPq` for any tier, or `Eip155` for `EscrowZeroPricePublic`, `ExplicitZeroPricePublic`, or `ExplicitPricedProjectDogfood`.
//!   Decision: exhaustive `match` admits all tiers on `ChainPq` and admits only `$0.00` escrow, `$0.00` public explicit, and priced public project dogfood on `Base` (`LC-03`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-CATALOG-TIER-CHAIN-REFUSED-BASE`: Condition: `namespace` is `Caip2ChainNamespace::Eip155` and `self` is `ExplicitPricedGeneralCatalog` or `ExplicitConfidentialZeroPrice`.
//!   Decision: exhaustive `match` enforces the `LC-03` launch guard refusing general paid or confidential catalogs on classical `Base`.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-CATALOG-TIER-DISCLOSURE-CHECK`: Condition: any `(self, mode)` pair over `PlaintextRootDisclosureMode` is tested via `admits_disclosure_mode`.
//!   Decision: exhaustive `match` requires `Public` for `EscrowZeroPricePublic`, `ExplicitZeroPricePublic`, and `ExplicitPricedProjectDogfood`, admits `Public`, `Keyed`, and `Absent` for `ExplicitPricedGeneralCatalog`, and requires `Keyed` or `Absent` for `ExplicitConfidentialZeroPrice`.
//!   Dependency: none.
//!   Outcome: returns `true` when admitted and `false` otherwise.
//! - `BRANCH-CATALOG-TIER-TERMS-CHECK`: Condition: any `(self, form)` pair over `ContentTermsFormDescriptor` is tested via `admits_content_terms_form`.
//!   Decision: exhaustive `match` restricts `EscrowZeroPricePublic` to `RightsHolder`, restricts `ExplicitPricedProjectDogfood` to `ProjectPackage` (`LI-01`, `LC-03`), and admits both forms on the remaining explicit tiers.
//!   Dependency: none.
//!   Outcome: returns `true` when admitted and `false` otherwise.
//! - `BRANCH-CATALOG-TIER-STATEMENT-CHECK`: Condition: any `(self, namespace, form)` triple is tested via `admits_compatibility_statement_form`.
//!   Decision: requires `self.admits_chain_namespace(namespace)` (refusing `ExplicitPricedGeneralCatalog` and `ExplicitConfidentialZeroPrice` on `Eip155` under every statement form), admits `PurePostQuantumLattice` and `HybridDualCombiner` while refusing `ClassicalPairingLaunch` on `ChainPq`, and admits `ClassicalPairingLaunch`, `PurePostQuantumLattice`, and `HybridDualCombiner` on `Eip155` for `EscrowZeroPricePublic`, `ExplicitZeroPricePublic`, and `ExplicitPricedProjectDogfood` in parity with `SuiteChainFormsIdentifier::admits_capability_choice` (`LC-03`).
//!   Dependency: `CatalogPricingTier::admits_chain_namespace`.
//!   Outcome: returns `true` when admitted and `false` otherwise.
//!
//! Branches (`PublishStageFinalityMode` and `PostAdmissionRefusalProfile` predicates):
//! - `BRANCH-FINALITY-MODE-PREDICATES`: Condition: any `PublishStageFinalityMode` variant is queried via `requires_compensation_and_finalizer` or `admits_post_effect_refusal`.
//!   Decision: exhaustive `match` returns `true` solely for `Compensable` and `false` for `Terminal` and `Resumable`.
//!   Dependency: none.
//!   Outcome: returns `bool`.
//! - `BRANCH-REFUSAL-PROFILE-PREDICATES`: Condition: any `PostAdmissionRefusalProfile` variant is queried via `can_raise_post_admission_refusal`, `refusal_can_follow_own_effect`, or `is_compatible_with_finality`.
//!   Decision: exhaustive `match` maps `NeverRefusesAfterAdmission` to `(false, false)`, `RefusesBeforeOwnEffectOnly` to `(true, false)`, and `RefusesBeforeOrAfterOwnEffect` to `(true, true)`, admitting `is_compatible_with_finality` iff `!self.refusal_can_follow_own_effect() || finality_mode.admits_post_effect_refusal()`.
//!   Dependency: `PublishStageFinalityMode::admits_post_effect_refusal`.
//!   Outcome: returns `bool`.
//!
//! Branches (`PublishKeyHierarchyForm::try_new` and `single_use_deployment_id_form`):
//! - `BRANCH-KEY-HIERARCHY-KDF-WRAP-MISMATCH`: Condition: `(params.kdf_suite, params.sidecar_wrap_suite)` pairs `Kmac256` with `Blake3KeyedClassical` or `Blake3Keyed` with `Kmac256OptionH1`.
//!   Decision: refuses mismatched derivation KDF and sidecar wrapping suite before admitting the hierarchy form (`CR-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(PublishStageDeclarationError::KdfWrapSuiteMismatch { kdf_suite, sidecar_wrap_suite })`.
//! - `BRANCH-KEY-HIERARCHY-MISSING-PUBLISHER-SEED`: Condition: `params.lineage` is `ExplicitPublisherHierarchy` and `params.publisher_seed_form` is `None`.
//!   Decision: refuses an explicit-publisher hierarchy lacking `PublisherDerivationSeed` (`CR-05`, `PC-01`).
//!   Dependency: `KeyDerivationLineage::requires_publisher_derivation_seed`.
//!   Outcome: returns `Err(PublishStageDeclarationError::MissingPublisherDerivationSeedForm)`.
//! - `BRANCH-KEY-HIERARCHY-UNEXPECTED-ESCROW-SEED`: Condition: `params.lineage` is `FirstFinderRandom` and `params.publisher_seed_form` is `Some(_)`.
//!   Decision: refuses a publisher derivation seed on First Finder random escrow lineage (`CR-05`, `PC-02`).
//!   Dependency: `KeyDerivationLineage::requires_publisher_derivation_seed`.
//!   Outcome: returns `Err(PublishStageDeclarationError::UnexpectedPublisherDerivationSeedForm)`.
//! - `BRANCH-KEY-HIERARCHY-INVALID-SEED-KIND`: Condition: `params.publisher_seed_form` is `Some(seed_form)` whose `seed_form.material_kind() != SecretMaterialKind::PublisherDerivationSeed`.
//!   Decision: refuses non-publisher secret material kinds in the publisher derivation seed slot (`CR-05`).
//!   Dependency: `SecretFormDescriptor::material_kind`.
//!   Outcome: returns `Err(PublishStageDeclarationError::InvalidPublisherSeedMaterialKind { actual_kind })`.
//! - `BRANCH-KEY-HIERARCHY-SEED-LENGTH-OUT-OF-BOUNDS`: Condition: `params.publisher_seed_form` is `Some(seed_form)` with `SecretMaterialKind::PublisherDerivationSeed` whose `declared_byte_length()` falls outside `MIN_PUBLISHER_DERIVATION_SEED_BYTES..=MAX_PUBLISHER_DERIVATION_SEED_BYTES`.
//!   Decision: refuses under-entropy or oversized publisher recovery seed forms (`CR-05`).
//!   Dependency: `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(PublishStageDeclarationError::PublisherSeedByteLengthOutOfBounds { declared_byte_length, min_bytes: MIN_PUBLISHER_DERIVATION_SEED_BYTES, max_bytes: MAX_PUBLISHER_DERIVATION_SEED_BYTES })`.
//! - `BRANCH-KEY-HIERARCHY-VALID`: Condition: KDF/wrap suites align and `publisher_seed_form` satisfies lineage presence, material kind, and byte bounds.
//!   Decision: constructs the validated `PublishKeyHierarchyForm` holding private descriptor fields.
//!   Dependency: none.
//!   Outcome: returns `Ok(PublishKeyHierarchyForm)`; `single_use_deployment_id_form` delegates to `DeploymentIdFormDescriptor::single_use_form_descriptor` returning `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::DeploymentId, .. }`.
//!
//! Branches (`PublishStagePlanParams::try_new` and total expected-form projections):
//! - `BRANCH-PLAN-PARAMS-REFUSE-TIER-ON-CHAIN`: Condition: `!params.catalog_pricing_tier.admits_chain_namespace(params.chain_namespace)`.
//!   Decision: enforces `LC-03` refusing general paid or confidential catalogs on classical `Base` (`Eip155`).
//!   Dependency: `CatalogPricingTier::admits_chain_namespace`.
//!   Outcome: returns `Err(PublishStageDeclarationError::PricingTierRefusedOnChainNamespace { pricing_tier, chain_namespace })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-HASH-CARD-RESOLVE`: Condition: `DeploymentHashCardFormDescriptor::resolve(params.catalog_pricing_tier.authority_posture(), params.plaintext_disclosure_mode, params.content_terms_form)` returns `Err(error)` (such as `EscrowZeroPricePublic` paired with `Keyed`/`Absent` disclosure or `ProjectPackage` terms), checked ahead of tier-specific disclosure and terms predicates so upstream `protocol_products::compatibility_suite` hash-card refusal stays single-source and reachable.
//!   Decision: surfaces upstream `protocol_products::compatibility_suite` hash-card form refusal unchanged (`LI-01`, `PC-01`, `PC-02`).
//!   Dependency: `CatalogPricingTier::authority_posture` and `DeploymentHashCardFormDescriptor::resolve`.
//!   Outcome: returns `Err(PublishStageDeclarationError::CompatibilitySuite(error))`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-DISCLOSURE`: Condition: hash-card resolution succeeds and `!params.catalog_pricing_tier.admits_disclosure_mode(params.plaintext_disclosure_mode)` (such as `Keyed`/`Absent` on `ExplicitZeroPricePublic` or `ExplicitPricedProjectDogfood`, or `Public` on `ExplicitConfidentialZeroPrice`).
//!   Decision: refuses plaintext-root disclosure modes forbidden by the selected `CatalogPricingTier` (`LC-03`).
//!   Dependency: `CatalogPricingTier::admits_disclosure_mode`.
//!   Outcome: returns `Err(PublishStageDeclarationError::DisclosureModeRefusedForPricingTier { pricing_tier, disclosure_mode })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-CONTENT-TERMS`: Condition: hash-card resolution and disclosure checks succeed and `!params.catalog_pricing_tier.admits_content_terms_form(params.content_terms_form)` (such as `RightsHolder` on `ExplicitPricedProjectDogfood`).
//!   Decision: enforces `LI-01` and `LC-03` content-terms policy requiring `ProjectPackage` on `ExplicitPricedProjectDogfood`.
//!   Dependency: `CatalogPricingTier::admits_content_terms_form`.
//!   Outcome: returns `Err(PublishStageDeclarationError::ContentTermsRefusedForPricingTier { pricing_tier, content_terms_form })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-STATEMENT-POLICY`: Condition: `!params.catalog_pricing_tier.admits_compatibility_statement_form(params.chain_namespace, params.compatibility_statement_form)`.
//!   Decision: refuses classical pairing suites on `ChainPq` or incompatible launch catalog statement forms (`LC-03`).
//!   Dependency: `CatalogPricingTier::admits_compatibility_statement_form`.
//!   Outcome: returns `Err(PublishStageDeclarationError::StatementFormRefusedForCatalogPolicy { chain_namespace, pricing_tier, statement_form })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-LINEAGE-POSTURE`: Condition: `params.key_hierarchy_form.lineage().authority_posture() != params.catalog_pricing_tier.authority_posture()`.
//!   Decision: enforces strict non-interchangeability of explicit-publisher vs First Finder escrow key lineages (`CR-05`, `PC-02`).
//!   Dependency: `KeyDerivationLineage::authority_posture` and `CatalogPricingTier::authority_posture`.
//!   Outcome: returns `Err(PublishStageDeclarationError::LineagePostureMismatch { lineage, pricing_tier })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-ESCROW-ENTITLEMENT-SCOPE`: Condition: `params.catalog_pricing_tier.authority_posture() == DeploymentAuthorityPosture::FirstFinderEscrow` and `params.credential_form.identity_scope() != IdentityScope::Asset`.
//!   Decision: enforces `PC-02` and `DeploymentHashCardProduct` escrow asset-scope invariance so First Finder escrow never pairs with entitlement-scoped suites where holders cannot author grants.
//!   Dependency: `CatalogPricingTier::authority_posture` and `CredentialForm::identity_scope`.
//!   Outcome: returns `Err(PublishStageDeclarationError::FirstFinderEscrowRequiresAssetScope { credential_form })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-KDF-FOR-CAPABILITY`: Condition: `!params.key_hierarchy_form.lineage().admits_kdf_suite(params.key_hierarchy_form.kdf_suite(), params.credential_form.capability_choice())`.
//!   Decision: refuses legacy `Blake3Keyed` on post-quantum or hybrid credential suites (`CR-05`), which also guarantees `sidecar_wrap_suite.admits_credential_form(credential_form)` via `PublishKeyHierarchyForm`'s KDF/wrap-suite bijection.
//!   Dependency: `KeyDerivationLineage::admits_kdf_suite` and `CredentialForm::capability_choice`.
//!   Outcome: returns `Err(PublishStageDeclarationError::KdfRefusedForCapabilityChoice { kdf_suite, capability_choice })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-STATEMENT-CAPABILITY`: Condition: `CompatibilityStatementFormDescriptor::from_capability_choice(params.credential_form.capability_choice()) != params.compatibility_statement_form`.
//!   Decision: refuses a compatibility statement form whose algebraic family disagrees with `params.credential_form`.
//!   Dependency: `CompatibilityStatementFormDescriptor::from_capability_choice` and `CredentialForm::capability_choice`.
//!   Outcome: returns `Err(PublishStageDeclarationError::StatementFormCredentialCapabilityMismatch { statement_form, credential_form })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-OPERATION-POSTURE`: Condition: `params.operation.authority_posture() != params.catalog_pricing_tier.authority_posture()`.
//!   Decision: refuses explicit-publisher operations paired with escrow posture or `BootstrapDependencyClosure` paired with explicit-publisher posture (`PC-01`, `PC-02`, `FF-09`).
//!   Dependency: `PublishStageOperationKind::authority_posture` and `CatalogPricingTier::authority_posture`.
//!   Outcome: returns `Err(PublishStageDeclarationError::OperationAuthorityPostureMismatch { operation, posture })`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-MISSING-BASE-PQ-COMMITMENT`: Condition: `params.chain_namespace == Caip2ChainNamespace::Eip155`, `params.catalog_pricing_tier.authority_posture() == DeploymentAuthorityPosture::ExplicitPublisher`, and `!params.require_day_one_pq_key_commitment`.
//!   Decision: refuses explicit `Base` publication plans omitting Day-1 `bytes64` `pq_key_commitment` registration (`PC-01`).
//!   Dependency: `CatalogPricingTier::authority_posture`.
//!   Outcome: returns `Err(PublishStageDeclarationError::MissingDayOnePqKeyCommitmentOnBase)`.
//! - `BRANCH-PLAN-PARAMS-REFUSE-CLOSURE-COUNT`: Condition: `(params.dependency_closure_mode == LeafPackageZeroDependencies && params.declared_closure_dependency_count != 0)` or `(params.dependency_closure_mode == VerifyPresentAndBootstrapAbsentAsEscrow && (params.declared_closure_dependency_count == 0 || params.declared_closure_dependency_count > MAX_DEPENDENCY_CLOSURE_ENTRIES))`.
//!   Decision: enforces bounded `FF-09` dependency-closure cardinality coherent with `dependency_closure_mode`.
//!   Dependency: none.
//!   Outcome: returns `Err(PublishStageDeclarationError::ClosureDependencyCountMismatch { closure_mode, declared_count, max_count: MAX_DEPENDENCY_CLOSURE_ENTRIES })`.
//! - `BRANCH-PLAN-PARAMS-VALID`: Condition: all policy, hash-card resolution, lineage, escrow-scope, suite, Day-1 `pq_key_commitment`, and closure-count checks pass.
//!   Decision: constructs validated `PublishStagePlanParams` storing resolved `DeploymentHashCardFormDescriptor`.
//!   Dependency: `DeploymentHashCardFormDescriptor::resolve`.
//!   Outcome: returns `Ok(PublishStagePlanParams)`; total `expected_*` projections map `Eip155` to `Evm`/`EvmBytes20`/`EvmUint256`/`EvmEip712`/`BaseDualSigned` and `ChainPq` to `ChainPq`/`ProtocolBytes64`/`ProtocolBytes64`/`PqNativeMlDsa87`/`PqPureMlDsa87`, and project `expected_hash_card_form` and `expected_minimum_settlement_tier` without fallible re-validation.
//!
//! Branches (`PublishStageInputForms::try_new`):
//! - `BRANCH-INPUT-FORMS-INVALID-MERKLE-ROLE`: Condition: `plaintext_root_form` is not `PlaintextPublic`/`PlaintextKeyed`/`PlaintextAbsent`, or `ciphertext_root_form` is not `Ciphertext`, or `sidecar_root_form` is not `Sidecar`.
//!   Decision: refuses misplaced Merkle root slot forms before receipt decoding (`PC-01`).
//!   Dependency: `MerkleRootForm::role`.
//!   Outcome: returns `Err(PublishStageDeclarationError::InvalidMerkleRootSlotRole { slot: PublishStageInputSlotRole::MerkleCommitments, form })`.
//! - `BRANCH-INPUT-FORMS-CREDENTIAL-MISMATCH`: Condition: any of `issuance_secret_form`, `capsule_form`, `encapsulated_key_form`, `sidecar_entry_form`, or `delivery_statement_form` carries a `CredentialForm` differing from `parameter_set_form.credential_form()`.
//!   Decision: enforces single shared `CredentialForm` across all cryptographic input slots (`PC-01`, `R10`).
//!   Dependency: `ParameterSetFormDescriptor::credential_form`, `IssuanceSecretFormDescriptor::credential_form`, `CapsuleFormDescriptor::credential_form`, `EncapsulatedKeyFormDescriptor::credential_form`, `SidecarEntryFormDescriptor::credential_form`, and `DeliveryStatementFormDescriptor::credential_form`.
//!   Outcome: returns `Err(PublishStageDeclarationError::CredentialFormSlotMismatch { expected, actual })`.
//! - `BRANCH-INPUT-FORMS-COUNTER-LAYOUT-MISMATCH`: Condition: `piece_group_key_form.counter_layout()` or `wrapped_piece_group_key_form.counter_layout()` disagrees with `piece_geometry_form.counter_layout()`.
//!   Decision: enforces `AES-256-CTR` counter-layout alignment across piece geometry and piece-group key slots (`CR-05`).
//!   Dependency: `PieceGeometryForm::counter_layout`, `PieceGroupKeyFormDescriptor::counter_layout`, and `WrappedPieceGroupKeyFormDescriptor::counter_layout`.
//!   Outcome: returns `Err(PublishStageDeclarationError::CounterLayoutSlotMismatch { expected, actual })`.
//! - `BRANCH-INPUT-FORMS-WRAP-SUITE-MISMATCH`: Condition: `wrapped_piece_group_key_form.wrap_suite() != sidecar_entry_form.wrap_suite()`.
//!   Decision: enforces consistent sidecar key-wrapping suite across wrapped-key and sidecar-entry slots (`CR-05`).
//!   Dependency: `WrappedPieceGroupKeyFormDescriptor::wrap_suite` and `SidecarEntryFormDescriptor::wrap_suite`.
//!   Outcome: returns `Err(PublishStageDeclarationError::WrapSuiteSlotMismatch { expected, actual })`.
//! - `BRANCH-INPUT-FORMS-DELIVERY-ENVELOPE-MISMATCH`: Condition: `delivery_statement_form.expected_proof_form() != delivery_proof_form`, or `delivery_statement_form.recipient_public_key_form() != envelope_public_key_form`, or `delivery_statement_form.envelope_form() != envelope_product_form`, or `pop_statement_form.envelope_algebra() != envelope_public_key_form.envelope_algebra()`.
//!   Decision: enforces delivery-statement, proof, recipient-envelope, and PoP algebra coherence (`PC-01`, `R10`).
//!   Dependency: `DeliveryStatementFormDescriptor::expected_proof_form`, `DeliveryStatementFormDescriptor::recipient_public_key_form`, `DeliveryStatementFormDescriptor::envelope_form`, `PopStatementFormDescriptor::envelope_algebra`, and `EnvelopePublicKeyFormDescriptor::envelope_algebra`.
//!   Outcome: returns `Err(DeliveryProofFormSlotMismatch | EnvelopePublicKeySlotMismatch | EnvelopeFormSlotMismatch | PopAlgebraSlotMismatch)`.
//! - `BRANCH-INPUT-FORMS-INVALID-PUBLISHER-SEED`: Condition: `publisher_seed_form` is `Some(seed_form)` whose `material_kind() != SecretMaterialKind::PublisherDerivationSeed` or whose `declared_byte_length()` falls outside `MIN_PUBLISHER_DERIVATION_SEED_BYTES..=MAX_PUBLISHER_DERIVATION_SEED_BYTES`.
//!   Decision: enforces publisher derivation seed classification and byte bounds (`CR-05`).
//!   Dependency: `SecretFormDescriptor::material_kind` and `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(InvalidPublisherSeedMaterialKind | PublisherSeedByteLengthOutOfBounds)`.
//! - `BRANCH-INPUT-FORMS-VALID`: Condition: all Merkle root roles, credential forms, counter layouts, wrap suites, delivery/envelope/PoP forms, and optional publisher seed form pass validation.
//!   Decision: constructs validated `PublishStageInputForms`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PublishStageInputForms)`.
//!
//! Branches (`PublishStageOutputInheritance::from_params`):
//! - `BRANCH-OUTPUT-INHERITANCE-FROM-PARAMS`: Condition: any `PublishStageOutputInheritanceParams` holding eight `PublishStageInputSlotRole` provenance values is passed.
//!   Decision: maps every field directly into private `PublishStageOutputInheritance` fields without runtime validation because `PublishStageInputSlotRole` excludes output slots by construction.
//!   Dependency: none.
//!   Outcome: returns `PublishStageOutputInheritance`.
//!
//! Branches (`PublishStageOutputForms::try_new`):
//! - `BRANCH-OUTPUT-FORMS-LOCATOR-SCOPE-MISMATCH`: Condition: `ciphertext_locator_form.scope() != SwarmLocatorScope::DeploymentCiphertext` or `sidecar_locator_form.scope() != SwarmLocatorScope::DeploymentSidecar`.
//!   Decision: refuses emitted locator forms carrying wrong deployment target scopes (`PC-01`, `FF-09`).
//!   Dependency: `SwarmLocatorForm::scope`.
//!   Outcome: returns `Err(PublishStageDeclarationError::LocatorScopeMismatch { slot, expected_scope, actual_scope })`.
//! - `BRANCH-OUTPUT-FORMS-PROOF-OR-CREDENTIAL-MISMATCH`: Condition: `delivery_statement_form.expected_proof_form() != delivery_proof_form` or `delivery_statement_form.credential_form() != sidecar_entry_form.credential_form()`.
//!   Decision: refuses incoherent emitted delivery-statement, proof, and header-sidecar forms (`PC-01`, `R10`).
//!   Dependency: `DeliveryStatementFormDescriptor::expected_proof_form`, `DeliveryStatementFormDescriptor::credential_form`, and `SidecarEntryFormDescriptor::credential_form`.
//!   Outcome: returns `Err(DeliveryProofFormSlotMismatch | CredentialFormSlotMismatch)`.
//! - `BRANCH-OUTPUT-FORMS-VALID`: Condition: locator scopes, delivery proof parity, and credential-form parity all hold.
//!   Decision: constructs validated `PublishStageOutputForms` carrying explicit `PublishStageOutputInheritance`, `SettlementOutcomeRecordVersion`, and `OutputSlotCustodyMode`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PublishStageOutputForms)`.
//!
//! Branches (`PublishStageFinalityDeclaration::try_new`):
//! - `BRANCH-FINALITY-DECL-REFUSE-NON-IRREVERSIBLE`: Condition: `!params.performs_irreversible_side_effect`.
//!   Decision: refuses non-irreversible declaration entries inside the irreversible `publish-stage-port` family.
//!   Dependency: none.
//!   Outcome: returns `Err(PublishStageDeclarationError::NonIrreversibleFinalityDeclarationRefused)`.
//! - `BRANCH-FINALITY-DECL-REFUSE-POST-EFFECT-ON-NON-COMPENSABLE`: Condition: `params.performs_irreversible_side_effect` is `true` and `!params.refusal_profile.is_compatible_with_finality(params.finality_mode)`.
//!   Decision: enforces finality ordering requiring `PublishStageFinalityMode::Compensable` whenever refusal can follow the stage's own effect.
//!   Dependency: `PostAdmissionRefusalProfile::is_compatible_with_finality`.
//!   Outcome: returns `Err(PublishStageDeclarationError::RefusalProfileIncompatibleWithFinality { refusal_profile, finality_mode })`.
//! - `BRANCH-FINALITY-DECL-VALID`: Condition: `performs_irreversible_side_effect == true` and `refusal_profile.is_compatible_with_finality(finality_mode)` holds.
//!   Decision: constructs validated `PublishStageFinalityDeclaration`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PublishStageFinalityDeclaration)`.
//!
//! Branches (`PublishStageMemberDeclaration::try_new` and `finality_declaration_for`):
//! - `BRANCH-MEMBER-DECL-EMPTY-SET`: Condition: any of the `16` accepted `BTreeSet` collections (`supported_operations` through `fixed_inner_families`) or `finality_declarations` map is empty (`is_empty()`).
//!   Decision: refuses empty declaration collections fail-closed, reporting the exact empty collection via `PublishStageAcceptedFormSetKind` (upper cardinality is bounded by construction to each finite closed enum's `ALL` length `<= 24`).
//!   Dependency: none.
//!   Outcome: returns `Err(PublishStageDeclarationError::EmptyAcceptedFormSet { set_kind })`.
//! - `BRANCH-MEMBER-DECL-MISSING-IDEMPOTENCY-STORE`: Condition: `!params.fixed_inner_families.contains(&PublishStageInnerFamilyKind::IdempotencyStore)`.
//!   Decision: refuses an irreversible publish-stage member declaration omitting durable idempotency-store custody.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageDeclarationError::MissingIdempotencyStoreInnerFamily)`.
//! - `BRANCH-MEMBER-DECL-FINALITY-KEY-MISMATCH`: Condition: any `(map_key, declaration)` entry in `params.finality_declarations` has `map_key != declaration.finality_mode()`.
//!   Decision: enforces exact key-to-declaration finality alignment across `Compensable`, `Terminal`, and `Resumable` entries.
//!   Dependency: `PublishStageFinalityDeclaration::finality_mode`.
//!   Outcome: returns `Err(PublishStageDeclarationError::FinalityMapKeyMismatch { map_key, declaration_mode })`.
//! - `BRANCH-MEMBER-DECL-MISSING-CHAIN-PQ-FOR-CATALOG`: Condition: `params.accepted_pricing_tiers` contains `ExplicitPricedGeneralCatalog` or `ExplicitConfidentialZeroPrice` and `!params.accepted_chain_namespaces.contains(&Caip2ChainNamespace::ChainPq)`.
//!   Decision: enforces `LC-03` refusing member declarations that advertise general paid or confidential catalogs without accepting `ChainPq`.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(PublishStageDeclarationError::ChainPqRequiredForGeneralOrConfidentialCatalog)`.
//! - `BRANCH-MEMBER-DECL-CLOSURE-CAPACITY-INVALID`: Condition: `params.max_closure_dependencies > MAX_DEPENDENCY_CLOSURE_ENTRIES`, or `params.accepted_closure_modes.contains(&DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow)` with `params.max_closure_dependencies == 0`.
//!   Decision: enforces bounded `FF-09` dependency-closure capacity coherent with accepted closure modes.
//!   Dependency: `BTreeSet::contains`.
//!   Outcome: returns `Err(ClosureCapacityExceedsMaximum | ClosureCapacityRequiredForBootstrapMode)`.
//! - `BRANCH-MEMBER-DECL-VALID`: Condition: all non-empty collection checks, `IdempotencyStore` presence, finality-map keys, `LC-03` namespace coverage, and `FF-09` closure capacity pass validation.
//!   Decision: constructs validated `PublishStageMemberDeclaration`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PublishStageMemberDeclaration)`; `finality_declaration_for(mode)` returns `self.finality_declarations.get(&mode)`.
//!
//! Branches (`PublishStageDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE`: Condition: any `PublishStageDeclarationError` variant is formatted via `Display::fmt` or inspected via `Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic message from non-secret closed identifier spellings, counts, and bounds; `Error::source` returns `Some(inner)` solely on `CompatibilitySuite(inner)` and `None` on every direct variant.
//!   Dependency: identifier `name` accessors, `CompatibilitySuiteError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and preserves upstream `CompatibilitySuiteError` source chaining.

mod declarations;
mod error_fmt;
mod forms_plan;
mod forms_slots;
mod identifiers;
mod identifiers_slots_and_policy;
mod interface;
mod interface_error;
mod interface_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_declarations;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declarations_and_error;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_plan_params;
#[cfg(test)]
mod test_policies;
#[cfg(test)]
mod test_slot_forms;

pub use self::interface::{
    ASSET_SEED_KMAC_CUSTOMIZATION, CatalogPricingTier, CatalogPricingTierAdmissionReturn,
    DependencyClosureMode, DependencyClosureModeAdmissionReturn, ISSUANCE_SECRET_DERIVATION_LABEL,
    KeyDerivationLineage, KeyDerivationLineageAdmissionReturn, MAX_DEPENDENCY_CLOSURE_ENTRIES,
    MAX_PUBLISHER_DERIVATION_SEED_BYTES, MIN_PUBLISHER_DERIVATION_SEED_BYTES,
    PARAMETER_SET_PUBLIC_DERIVATION_LABEL, PIECE_GROUP_KEY_DERIVATION_LABEL,
    PUBLISHER_ROOT_KMAC_CUSTOMIZATION, PostAdmissionRefusalProfile,
    PostAdmissionRefusalProfileAdmissionReturn, PublishKeyHierarchyForm,
    PublishKeyHierarchyFormConstructorParams, PublishKeyHierarchyFormReturn,
    PublishStageAcceptedFormSetKind, PublishStageAcceptedFormSetKindAdmissionReturn,
    PublishStageCrashRepetitionBehavior, PublishStageCrashRepetitionBehaviorAdmissionReturn,
    PublishStageDeclarationError, PublishStageDomain, PublishStageDomainAdmissionReturn,
    PublishStageFinalityDeclaration, PublishStageFinalityDeclarationConstructorParams,
    PublishStageFinalityDeclarationReturn, PublishStageFinalityMode,
    PublishStageFinalityModeAdmissionReturn, PublishStageIdentifier,
    PublishStageIdentifierAdmissionReturn, PublishStageInnerFamilyKind,
    PublishStageInnerFamilyKindAdmissionReturn, PublishStageInputForms,
    PublishStageInputFormsConstructorParams, PublishStageInputFormsReturn,
    PublishStageInputSlotRole, PublishStageInputSlotRoleAdmissionReturn,
    PublishStageMemberDeclaration, PublishStageMemberDeclarationConstructorParams,
    PublishStageMemberDeclarationReturn, PublishStageOperationKind,
    PublishStageOperationKindAdmissionReturn, PublishStageOutputForms,
    PublishStageOutputFormsConstructorParams, PublishStageOutputFormsReturn,
    PublishStageOutputInheritance, PublishStageOutputInheritanceParams, PublishStageOutputSlotRole,
    PublishStageOutputSlotRoleAdmissionReturn, PublishStagePlanParams,
    PublishStagePlanParamsConstructorParams, PublishStagePlanParamsReturn, SupplyIssuancePolicy,
    SupplyIssuancePolicyAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublishKeyHierarchyFormConstructorParamsOverrides, PublishKeyHierarchyFormOverrides,
    PublishStageFinalityDeclarationConstructorParamsOverrides,
    PublishStageFinalityDeclarationOverrides, PublishStageInputFormsConstructorParamsOverrides,
    PublishStageInputFormsOverrides, PublishStageMemberDeclarationConstructorParamsOverrides,
    PublishStageMemberDeclarationOverrides, PublishStageOutputFormsConstructorParamsOverrides,
    PublishStageOutputFormsOverrides, PublishStageOutputInheritanceOverrides,
    PublishStageOutputInheritanceParamsOverrides, PublishStagePlanParamsConstructorParamsOverrides,
    PublishStagePlanParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_key_hierarchy_form_constructor_params, build_publish_stage_finality_declaration,
    build_publish_stage_finality_declaration_constructor_params, build_publish_stage_input_forms,
    build_publish_stage_input_forms_constructor_params, build_publish_stage_member_declaration,
    build_publish_stage_member_declaration_constructor_params, build_publish_stage_output_forms,
    build_publish_stage_output_forms_constructor_params, build_publish_stage_output_inheritance,
    build_publish_stage_output_inheritance_params, build_publish_stage_plan_params,
    build_publish_stage_plan_params_constructor_params,
};
