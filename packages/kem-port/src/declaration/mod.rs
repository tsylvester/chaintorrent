//! Member identifier, operation, algebraic capability-choice, capsule-geometry, reissue-hop, identity-scope, collaborator-profile, slot-inheritance, and static member declaration forms for capability-isolated credential key encapsulation over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`].
//!
//! This leaf family-port folder sits at the base of `kem-port` with zero process-boundary dependencies and zero concrete, vendor, or algebraic-capability types.
//! It binds each plan-selectable credential-KEM instantiation to closed shared-product descriptors from [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::deployment_identity`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`], and binds secret custody and single-use scope transitions to [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], so pre-run DAG fold acceptance and pre-decode receipt checks verify capability, scope, geometry, hop-bound, collaborator, and cross-slot provenance properties without naming concrete packages or foreign family members.
//!
//! Requirements:
//! - `CD-08`
//! - `CR-08`
//! - `R01`
//! - `R09`
//! - `S32`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed domain, member, operation, capability, execution-posture, relation, and slot identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved outside `ALL` and refused so zero-initialized memory, cleared buffers, and `32`-byte ABI zero-padding bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named two-arm `Result<Self, KemDeclarationError>` boundary-admission return alias:
//!   - `KemDeclarationDomain` (`KemDeclarationDomainAdmissionReturn`; `Domain`, `MemberIdentifier`, `Operation`, `CapsuleGeometry`, `ReissueHopBound`, `SupportedScopes`, `CollaboratorSet`, `EffectPosture`, `CrashRepetition`, `RuntimeFailurePosture`, `CrossSlotRelation`, `InputSlot`, `OutputSlot`, `InheritedProperty`, spellings `"domain"`, `"kem_identifier"`, `"kem_operation"`, `"kem_capsule_geometry"`, `"kem_reissue_hop_bound"`, `"kem_supported_scopes"`, `"kem_collaborator_set"`, `"kem_effect_posture"`, `"kem_crash_repetition"`, `"kem_runtime_failure_posture"`, `"kem_cross_slot_relation"`, `"kem_input_slot"`, `"kem_output_slot"`, `"kem_inherited_property"`, wire codes `1_u8..=14_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as text.
//!   - `KemIdentifier` (`KemIdentifierAdmissionReturn`; `C12MpCat5` at `1_u8`, `C12MpCat3` at `2_u8`, `DualC12Bls12_381` at `3_u8`, `Bb1Bls12_381Arkworks` at `4_u8`, `Bb1Bls12_381Halo2curves` at `5_u8`, `Bb1Bn254Arkworks` at `6_u8`, `Bb1Bn254Halo2curves` at `7_u8`, spellings `"c12_mp_cat5"`, `"c12_mp_cat3"`, `"dual_c12_bls12_381"`, `"bb1_bls12_381_arkworks"`, `"bb1_bls12_381_halo2curves"`, `"bb1_bn254_arkworks"`, `"bb1_bn254_halo2curves"`, wire codes `1_u8..=7_u8`):
//!     - Closed capability, construction, statement-form, and collaborator projections: `const fn capability_choice(self) -> AlgebraicCapabilityChoice` (`ModuleLweCat5`, `ModuleLweCat3`, `DualModuleLweBls12_381`, `Bls12_381`, `Bn254` from [`protocol_products::credential_forms`]), `const fn kem_construction(self) -> SuiteKemConstructionIdentifier` (`C12Mp`, `AlternativeDDualC12MpBb1`, `Bb1DepthOne` from [`protocol_products::compatibility_suite`]), `const fn compatibility_statement_form(self) -> CompatibilityStatementFormDescriptor` (`PurePostQuantumLattice`, `HybridDualCombiner`, `ClassicalPairingLaunch` from [`protocol_products::compatibility_suite`]), `const fn collaborator_set(self) -> KemCollaboratorSet`, and `const fn collaborator_profile(self) -> KemCollaboratorProfile`.
//!     - Closed scope, form, geometry, and hop-bound projections: `const fn supported_scopes(self) -> KemSupportedScopes`, `const fn admitted_credential_forms(self) -> &'static [CredentialForm]` (ordered static constant slice in strictly ascending `Ord` order with zero repeated elements for `const fn` projection), `const fn capsule_geometry(self) -> KemCapsuleGeometry` (`SupplyIndependentConstant` per `R01`), and `const fn reissue_hop_bound(self) -> KemReissueHopBound` (`Unbounded` per `R09`).
//!     - Cross-family compatibility predicates: `const fn admits_identity_scope(self, identity_scope: IdentityScope) -> bool`, `const fn admits_credential_form(self, credential_form: CredentialForm) -> bool`, `const fn admits_suite_kdf(self, suite_kdf: SuiteKdfIdentifier) -> bool`, `const fn admits_sidecar_wrap_suite(self, wrap_suite: SidecarWrapSuiteIdentifier, credential_form: CredentialForm) -> bool`, `const fn admits_chain_forms(self, chain_forms: SuiteChainFormsIdentifier) -> bool`, and `const fn admits_verifier_form(self, verifier_form: VerifierForm, credential_form: CredentialForm) -> bool`.
//!     - Fallible form and declaration resolution: `resolve_credential_form(self, identity_scope: IdentityScope) -> KemCredentialFormResolveReturn` (`Result<CredentialForm, KemDeclarationError>`) and `canonical_declaration(self) -> KemMemberDeclarationReturn` (`Result<KemMemberDeclaration, KemDeclarationError>`).
//!   - `KemOperation` (`KemOperationAdmissionReturn`; `Setup`, `Issue`, `Reissue`, `Encapsulate`, `Decapsulate`, spellings `"setup"`, `"issue"`, `"reissue"`, `"encapsulate"`, `"decapsulate"`, wire codes `1_u8..=5_u8`) naming all five cohesive `kem-port` transforms, exposing `const fn requires_delivery_purpose(self) -> bool`, `const fn expected_witness_origin(self) -> Option<WitnessOrigin>`, `const fn admits_delivery_purpose(self, purpose: DeliveryPurpose) -> bool`, `const fn consumes_single_use_input(self) -> bool`, and `const fn single_use_commit_mode_for_purpose(self, purpose: DeliveryPurpose) -> Option<SingleUseCommitMode>` over `WitnessOrigin` from [`protocol_products::credential_forms`], `DeliveryPurpose` from [`protocol_products::delivery_statements`], and `SingleUseCommitMode` from [`boundary_wrappers::single_use_wrapper`].
//!   - `KemCapsuleGeometry` (`KemCapsuleGeometryAdmissionReturn`; `SupplyIndependentConstant`, spelling `"o1_supply_independent_capsule"`, wire code `1_u8`) declaring supply-independent `O(1)` per-piece-group capsule and header-sidecar entry geometry with zero per-holder or setup-time entitlement-count lists (`R01`).
//!   - `KemReissueHopBound` (`KemReissueHopBoundAdmissionReturn`; `Unbounded`, spelling `"unbounded_reissue_hops"`, wire code `1_u8`) declaring constant-size holder `reissue` without the issuance secret across unbounded secondary transfer and asset-scope grant hops (`R09`).
//!   - `KemSupportedScopes` (`KemSupportedScopesAdmissionReturn`; `AssetOnly`, `EntitlementOnly`, `AssetAndEntitlement`, spellings `"asset_only"`, `"entitlement_only"`, `"asset_and_entitlement"`, wire codes `1_u8..=3_u8`) classifying supported `IdentityScope` sets (`AssetOnly` on pure-PQ `C12MpCat5` and `C12MpCat3`; `EntitlementOnly` on `Alternative D` `DualC12Bls12_381` per `S32`; `AssetAndEntitlement` on classical `Bb1*` covering `C11c` escrow asset scope and `C11a` explicit-publisher entitlement scope), exposing `const fn as_slice(self) -> &'static [IdentityScope]` (strictly ascending `Ord` static constant slice with zero repeats), `const fn admits_scope(self, scope: IdentityScope) -> bool`, and `const fn admits_holder_assisted_grant_for_scope(self, scope: IdentityScope) -> bool` (`CD-08`).
//!   - `KemCollaboratorSet` (`KemCollaboratorSetAdmissionReturn`; `LatticeXof`, `PairingAndHashToScalar`, `DualLatticeAndPairing`, spellings `"lattice_xof"`, `"pairing_and_hash_to_scalar"`, `"dual_lattice_and_pairing"`, wire codes `1_u8..=3_u8`) with `const fn uses_lattice_xof(self) -> bool` and `const fn uses_pairing_and_hash_to_scalar(self) -> bool`.
//!   - `KemCollaboratorProfile` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `LatticeXofOnly`, `ClassicalPairing { hash_to_scalar: SuiteHashToScalarIdentifier, target_group_encoding: SuiteTargetGroupEncodingIdentifier }`, `DualCombiner { hash_to_scalar: SuiteHashToScalarIdentifier, target_group_encoding: SuiteTargetGroupEncodingIdentifier }`) carrying pairing collaborator identifiers from [`protocol_products::compatibility_suite`] solely on pairing-backed members (keeping `LatticeXofOnly` free of `Option` fields or placeholder sentinels so pure-PQ `PurePostQuantumLattice` compatibility statements carry zero pairing or hash-to-scalar slots), exposing `const fn collaborator_set(self) -> KemCollaboratorSet`, `const fn hash_to_scalar(self) -> Option<SuiteHashToScalarIdentifier>`, and `const fn target_group_encoding(self) -> Option<SuiteTargetGroupEncodingIdentifier>`.
//!   - `KemEffectPosture` (`KemEffectPostureAdmissionReturn`; `PureInProcessZeroIrreversibleEffects`, spelling `"pure_in_process_zero_irreversible_effects"`, wire code `1_u8`), `KemCrashRepetition` (`KemCrashRepetitionAdmissionReturn`; `StatelessSafeRerun`, spelling `"stateless_safe_rerun"`, wire code `1_u8`), and `KemRuntimeFailurePosture` (`KemRuntimeFailurePostureAdmissionReturn`; `PreOutputRefusalWithSingleUseMoveRecovery`, spelling `"pre_output_refusal_with_single_use_move_recovery"`, wire code `1_u8`) declaring that every `kem-port` member performs zero irreversible side effects (requiring no finality mode or lease reconciliation), admits stateless crash-repetition reruns, and can raise post-admission `ValueRefusal` or `PreEffectFailure` only before output emission while returning unconsumed single-use inputs by move.
//!   - `KemCrossSlotRelation` (`KemCrossSlotRelationAdmissionReturn`; `NoneRequired`, `CredentialFormAndDeploymentBinding`, `MatchingParameterSetDigestAndIdentityScope`, spellings `"none_required"`, `"credential_form_and_deployment_binding"`, `"matching_parameter_set_digest_and_identity_scope"`, wire codes `1_u8..=3_u8`) naming the cross-slot descriptor and decoded-digest invariants enforced per `KemOperation`.
//!   - `KemInputSlot` (`KemInputSlotAdmissionReturn`; `ParameterSet`, `IssuanceSecret`, `SourceCredential`, `Credential`, `Capsule`, `DeploymentId`, `IdentityBinding`, spellings `"parameter_set"`, `"issuance_secret"`, `"source_credential"`, `"credential"`, `"capsule"`, `"deployment_id"`, `"identity_binding"`, wire codes `1_u8..=7_u8`).
//!   - `KemOutputSlot` (`KemOutputSlotAdmissionReturn`; `ParameterSet`, `IssuanceSecret`, `ParameterSetDigest`, `RetainedIssuanceSecret`, `IssuedCredential`, `ReissuedCredential`, `ReissueWitness`, `Capsule`, `EncapsulatedKey`, spellings `"parameter_set"`, `"issuance_secret"`, `"parameter_set_digest"`, `"retained_issuance_secret"`, `"issued_credential"`, `"reissued_credential"`, `"reissue_witness"`, `"capsule"`, `"encapsulated_key"`, wire codes `1_u8..=9_u8`), exposing `const fn secret_material_kind(self) -> Option<SecretMaterialKind>`, `const fn secret_custody_class(self) -> Option<SecretCustodyClass>`, and `const fn carries_single_use_wrapper(self) -> bool` over `SecretMaterialKind` and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`].
//!   - `KemInheritedProperty` (`KemInheritedPropertyAdmissionReturn`; `CredentialForm`, `IdentityScope`, `ParameterSetDigest`, `DeploymentBinding`, `EntitlementBinding`, spellings `"credential_form"`, `"identity_scope"`, `"parameter_set_digest"`, `"deployment_binding"`, `"entitlement_binding"`, wire codes `1_u8..=5_u8`).
//! - Identity-binding, stage plan-parameter, slot-form, inheritance, static member declaration, and error types:
//!   - `KemIdentityBindingForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AssetDeployment { deployment_id_form: DeploymentIdFormDescriptor }` and `EntitlementToken { deployment_id_form: DeploymentIdFormDescriptor, entitlement_id_form: EntitlementIdFormDescriptor }` over [`protocol_products::deployment_identity`], modeling `IdentityScope::Asset` without an unused `Option<EntitlementIdFormDescriptor>` field while requiring `EntitlementIdFormDescriptor` on `IdentityScope::Entitlement`), exposing `const fn identity_scope(self) -> IdentityScope`, `const fn deployment_id_form(self) -> DeploymentIdFormDescriptor`, `const fn entitlement_id_form(self) -> Option<EntitlementIdFormDescriptor>`, and `const fn admits_capability_choice(self, capability_choice: AlgebraicCapabilityChoice) -> bool`.
//!   - `KemStagePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub operation: KemOperation, pub identity_scope: IdentityScope, pub delivery_purpose: Option<DeliveryPurpose> }`, keeping fields open so `kem-port/acceptance` and `plan-orchestrator/fold` receive candidate invalid scope and purpose combinations — including holder-assisted `DeliveryPurpose::Grant` under `IdentityScope::Entitlement` per `CD-08` — and refuse them with typed `CompositionRefusal` and `ReceiptFormRefusal` diagnostics), exposing `const fn admits_operation_purpose(self) -> bool`, `const fn is_holder_assisted_grant_under_entitlement_scope(self) -> bool`, and `const fn expected_single_use_commit_mode(self) -> Option<SingleUseCommitMode>`.
//!   - `KemInputSlotForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating per-operation input descriptor sets over [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`boundary_wrappers::single_use_wrapper`], exposing `const fn operation(self) -> KemOperation` and `const fn cross_slot_relation(self) -> KemCrossSlotRelation`:
//!     - `Setup` (zero upstream product slots);
//!     - `Issue { parameter_set_form: ParameterSetFormDescriptor, issuance_secret_form: IssuanceSecretFormDescriptor, identity_binding: KemIdentityBindingForm }`;
//!     - `Reissue { parameter_set_form: ParameterSetFormDescriptor, source_credential_form: CredentialProductFormDescriptor, source_single_use_scope: SingleUseScope, identity_binding: KemIdentityBindingForm }`;
//!     - `Encapsulate { parameter_set_form: ParameterSetFormDescriptor, deployment_id_form: DeploymentIdFormDescriptor }`;
//!     - `Decapsulate { parameter_set_form: ParameterSetFormDescriptor, credential_form: CredentialProductFormDescriptor, capsule_form: CapsuleFormDescriptor, identity_binding: KemIdentityBindingForm }`.
//!   - `KemSlotInheritanceRule` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub output_slot: KemOutputSlot, pub source_input_slot: KemInputSlot, pub property: KemInheritedProperty }`) and `KemOutputSlotForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `const fn operation(self) -> KemOperation`, `const fn credential_form(self) -> CredentialForm`, `const fn identity_scope(self) -> IdentityScope`, `const fn single_use_scope(self) -> SingleUseScope`, `const fn inheritance_rules(self) -> &'static [KemSlotInheritanceRule]` (ordered static constant slice in strictly ascending `Ord` order with zero repeated entries), and `const fn resolve_for_operation(operation: KemOperation, credential_form: CredentialForm) -> Self`:
//!     - `Setup { parameter_set_form: ParameterSetFormDescriptor, issuance_secret_form: IssuanceSecretFormDescriptor, parameter_set_digest_form: ParameterSetDigestFormDescriptor }`;
//!     - `Issue { retained_issuance_secret_form: IssuanceSecretFormDescriptor, issued_credential_form: CredentialProductFormDescriptor, reissue_witness_form: ReissueWitnessFormDescriptor }` (emitting `retained_issuance_secret_form` so move-only single-use `IssuanceSecretProduct` authority continues across dynamic post-registration mints without `Clone`, while escrow stages transfer or drop the successor wrapper);
//!     - `Reissue { reissued_credential_form: CredentialProductFormDescriptor, reissue_witness_form: ReissueWitnessFormDescriptor }`;
//!     - `Encapsulate { capsule_form: CapsuleFormDescriptor, encapsulated_key_form: EncapsulatedKeyFormDescriptor }`;
//!     - `Decapsulate { encapsulated_key_form: EncapsulatedKeyFormDescriptor }`.
//!   - `KemMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), keeping fields private behind `KemMemberDeclaration::try_new(params: KemMemberDeclarationConstructorParams) -> KemMemberDeclarationReturn` (`Result<KemMemberDeclaration, KemDeclarationError>` over `KemMemberDeclarationConstructorParams`, so inconsistent capability, construction, compatibility-statement form, collaborator profile, supported scopes, `O(1)` capsule geometry, `∞`-hop reissue bound, execution posture, or admitted credential forms cannot exist once constructed):
//!     - Exposes `const fn identifier(&self) -> KemIdentifier`, `const fn capability_choice(&self) -> AlgebraicCapabilityChoice`, `const fn kem_construction(&self) -> SuiteKemConstructionIdentifier`, `const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor`, `const fn collaborator_set(&self) -> KemCollaboratorSet`, `const fn collaborator_profile(&self) -> KemCollaboratorProfile`, `const fn supported_scopes(&self) -> KemSupportedScopes`, `const fn capsule_geometry(&self) -> KemCapsuleGeometry`, `const fn reissue_hop_bound(&self) -> KemReissueHopBound`, `const fn effect_posture(&self) -> KemEffectPosture`, `const fn crash_repetition(&self) -> KemCrashRepetition`, `const fn runtime_failure_posture(&self) -> KemRuntimeFailurePosture`, and `const fn admitted_credential_forms(&self) -> &BTreeSet<CredentialForm>`.
//!     - Exposes compatibility queries and output computation `const fn admits_identity_scope(&self, identity_scope: IdentityScope) -> bool`, `const fn admits_credential_form(&self, credential_form: CredentialForm) -> bool`, `const fn admits_suite_kdf(&self, suite_kdf: SuiteKdfIdentifier) -> bool`, `const fn admits_sidecar_wrap_suite(&self, wrap_suite: SidecarWrapSuiteIdentifier, credential_form: CredentialForm) -> bool`, `const fn admits_chain_forms(&self, chain_forms: SuiteChainFormsIdentifier) -> bool`, `const fn admits_verifier_form(&self, verifier_form: VerifierForm, credential_form: CredentialForm) -> bool`, `resolve_credential_form(&self, identity_scope: IdentityScope) -> KemCredentialFormResolveReturn`, and `compute_output_slot_forms(&self, operation: KemOperation, identity_scope: IdentityScope) -> KemComputedOutputFormsReturn` (`Result<KemOutputSlotForms, KemDeclarationError>`).
//!   - Secret-free uniquely owned error `KemDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!     - Boundary identifier admission variants: `UnknownIdentifierName { domain: KemDeclarationDomain, unrecognized_name: String }` and `UnknownWireCode { domain: KemDeclarationDomain, wire_code: u8 }`.
//!     - Capability, construction, statement-form, collaborator, and scope mismatch variants: `CapabilityChoiceMismatch { identifier: KemIdentifier, expected: AlgebraicCapabilityChoice, actual: AlgebraicCapabilityChoice }`, `KemConstructionMismatch { identifier: KemIdentifier, expected: SuiteKemConstructionIdentifier, actual: SuiteKemConstructionIdentifier }`, `CompatibilityStatementFormMismatch { identifier: KemIdentifier, expected: CompatibilityStatementFormDescriptor, actual: CompatibilityStatementFormDescriptor }`, `CollaboratorProfileMismatch { identifier: KemIdentifier, expected: KemCollaboratorProfile, actual: KemCollaboratorProfile }`, and `SupportedScopesMismatch { identifier: KemIdentifier, expected: KemSupportedScopes, actual: KemSupportedScopes }`.
//!     - Geometry, hop-bound, execution-posture, and credential-form mismatch variants: `CapsuleGeometryMismatch { identifier: KemIdentifier, expected: KemCapsuleGeometry, actual: KemCapsuleGeometry }`, `ReissueHopBoundMismatch { identifier: KemIdentifier, expected: KemReissueHopBound, actual: KemReissueHopBound }`, `EffectPostureMismatch { identifier: KemIdentifier, expected: KemEffectPosture, actual: KemEffectPosture }`, `CrashRepetitionMismatch { identifier: KemIdentifier, expected: KemCrashRepetition, actual: KemCrashRepetition }`, `RuntimeFailurePostureMismatch { identifier: KemIdentifier, expected: KemRuntimeFailurePosture, actual: KemRuntimeFailurePosture }`, and `AdmittedCredentialFormsMismatch { identifier: KemIdentifier, expected: BTreeSet<CredentialForm>, actual: BTreeSet<CredentialForm> }`.
//!     - Scope and upstream resolution variants: `UnsupportedIdentityScopeForMember { identifier: KemIdentifier, attempted_scope: IdentityScope, supported_scopes: KemSupportedScopes }` and `CredentialForms(CredentialFormsError)` (surfaced intact via `std::error::Error::source`).
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` and `build_*` builders (`KemStagePlanParamsOverrides`, `build_kem_stage_plan_params`, `KemSlotInheritanceRuleOverrides`, `build_kem_slot_inheritance_rule`, `KemMemberDeclarationConstructorParamsOverrides`, `build_kem_member_declaration_constructor_params`, and `build_kem_member_declaration`).
//!
//! Branches (`KemDeclarationDomain::name`, `KemIdentifier::name`, `KemOperation::name`, `KemCapsuleGeometry::name`, `KemReissueHopBound::name`, `KemSupportedScopes::name`, `KemCollaboratorSet::name`, `KemEffectPosture::name`, `KemCrashRepetition::name`, `KemRuntimeFailurePosture::name`, `KemCrossSlotRelation::name`, `KemInputSlot::name`, `KemOutputSlot::name`, `KemInheritedProperty::name`):
//! - `BRANCH-CLOSED-IDENTIFIER-SPELLING`:
//!   Condition: any closed variant of the fourteen declaration identifier enums is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"c12_mp_cat5"`..=`"bb1_bn254_halo2curves"` on `KemIdentifier`, `"o1_supply_independent_capsule"` on `KemCapsuleGeometry`, `"unbounded_reissue_hops"` on `KemReissueHopBound`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`KemDeclarationDomain::try_from_name`, `KemIdentifier::try_from_name`, `KemOperation::try_from_name`, `KemCapsuleGeometry::try_from_name`, `KemReissueHopBound::try_from_name`, `KemSupportedScopes::try_from_name`, `KemCollaboratorSet::try_from_name`, `KemEffectPosture::try_from_name`, `KemCrashRepetition::try_from_name`, `KemRuntimeFailurePosture::try_from_name`, `KemCrossSlotRelation::try_from_name`, `KemInputSlot::try_from_name`, `KemOutputSlot::try_from_name`, `KemInheritedProperty::try_from_name`, and `TryFrom<&str>`):
//! - `BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan over `ALL` locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and refuses the unrecognized boundary text under the target enum's `KemDeclarationDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(KemDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`KemDeclarationDomain::wire_code`, `KemIdentifier::wire_code`, `KemOperation::wire_code`, `KemCapsuleGeometry::wire_code`, `KemReissueHopBound::wire_code`, `KemSupportedScopes::wire_code`, `KemCollaboratorSet::wire_code`, `KemEffectPosture::wire_code`, `KemCrashRepetition::wire_code`, `KemRuntimeFailurePosture::wire_code`, `KemCrossSlotRelation::wire_code`, `KemInputSlot::wire_code`, `KemOutputSlot::wire_code`, `KemInheritedProperty::wire_code`):
//! - `BRANCH-CLOSED-IDENTIFIER-WIRE-CODE`:
//!   Condition: any closed variant of the fourteen declaration identifier enums is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code (`1_u8..=14_u8` on `KemDeclarationDomain`, `1_u8..=7_u8` on `KemIdentifier`, `1_u8..=5_u8` on `KemOperation`, `1_u8` on `KemCapsuleGeometry`/`KemReissueHopBound`/posture enums, `1_u8..=3_u8` on `KemSupportedScopes`/`KemCollaboratorSet`/`KemCrossSlotRelation`, `1_u8..=7_u8` on `KemInputSlot`, `1_u8..=9_u8` on `KemOutputSlot`, `1_u8..=5_u8` on `KemInheritedProperty`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`KemDeclarationDomain::try_from_wire_code`, `KemIdentifier::try_from_wire_code`, `KemOperation::try_from_wire_code`, `KemCapsuleGeometry::try_from_wire_code`, `KemReissueHopBound::try_from_wire_code`, `KemSupportedScopes::try_from_wire_code`, `KemCollaboratorSet::try_from_wire_code`, `KemEffectPosture::try_from_wire_code`, `KemCrashRepetition::try_from_wire_code`, `KemRuntimeFailurePosture::try_from_wire_code`, `KemCrossSlotRelation::try_from_wire_code`, `KemInputSlot::try_from_wire_code`, `KemOutputSlot::try_from_wire_code`, `KemInheritedProperty::try_from_wire_code`, and `TryFrom<u8>`):
//! - `BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison over `ALL` selects the owning identifier variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code admission fails closed under the target enum's `KemDeclarationDomain`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(KemDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`KemIdentifier::capability_choice`, `KemIdentifier::kem_construction`, `KemIdentifier::compatibility_statement_form`, `KemIdentifier::collaborator_set`, `KemIdentifier::collaborator_profile`, `KemIdentifier::supported_scopes`, `KemIdentifier::admitted_credential_forms`, `KemIdentifier::capsule_geometry`, `KemIdentifier::reissue_hop_bound`):
//! - `BRANCH-KEM-IDENTIFIER-STATIC-PROJECTIONS`:
//!   Condition: any of the seven closed `KemIdentifier` variants is queried for its algebraic capability, suite construction, compatibility-statement form, collaborator set or profile, supported scopes, admitted credential forms, capsule geometry, or reissue hop bound.
//!   Decision: exhaustive `match` maps `C12MpCat5` and `C12MpCat3` onto `ModuleLweCat5`/`ModuleLweCat3`, `SuiteKemConstructionIdentifier::C12Mp`, `PurePostQuantumLattice`, `LatticeXof`/`LatticeXofOnly`, `AssetOnly`, and `&[C12MpCat5Asset]`/`&[C12MpCat3Asset]`; `DualC12Bls12_381` onto `DualModuleLweBls12_381`, `AlternativeDDualC12MpBb1`, `HybridDualCombiner`, `DualLatticeAndPairing`/`DualCombiner { hash_to_scalar: CShake256Wide, target_group_encoding: Bls12_381CfrgEip2537 }`, `EntitlementOnly`, and `&[AlternativeDDualEntitlement]` (`S32`); `Bb1Bls12_381*` and `Bb1Bn254*` onto `Bls12_381`/`Bn254`, `Bb1DepthOne`, `ClassicalPairingLaunch`, `PairingAndHashToScalar`/`ClassicalPairing { hash_to_scalar: Keccak256, target_group_encoding }`, `AssetAndEntitlement`, and `&[BonehBoyen*Asset, BonehBoyen*Entitlement]`; and all seven onto `KemCapsuleGeometry::SupplyIndependentConstant` (`R01`) and `KemReissueHopBound::Unbounded` (`R09`).
//!   Dependency: `CompatibilityStatementFormDescriptor::from_capability_choice` from [`protocol_products::compatibility_suite`] and `KemCollaboratorProfile::collaborator_set`.
//!   Outcome: returns the exact projected closed identifier, profile, or static `&'static [CredentialForm]` slice.
//!
//! Branches (`KemIdentifier::admits_identity_scope`, `KemIdentifier::admits_credential_form`, `KemIdentifier::admits_suite_kdf`, `KemIdentifier::admits_sidecar_wrap_suite`, `KemIdentifier::admits_chain_forms`, `KemIdentifier::admits_verifier_form`):
//! - `BRANCH-KEM-IDENTIFIER-COMPATIBILITY-ADMITTED`:
//!   Condition: `self` is evaluated against a supported `IdentityScope`, one of `self.admitted_credential_forms()`, an admitted `SuiteKdfIdentifier` (`Kmac256` on all members; `Blake3Keyed` on classical `Bb1*`), an admitted `(SidecarWrapSuiteIdentifier, CredentialForm)` pair, an admitted `SuiteChainFormsIdentifier` (`Evm` on all members; `ChainPq` on `C12MpCat5`, `C12MpCat3`, and `DualC12Bls12_381`), or a matching `(VerifierForm, CredentialForm)` pair.
//!   Decision: delegates closed identifier comparisons to `KemSupportedScopes::admits_scope`, `SuiteKdfIdentifier::admits_capability_choice` and `SuiteChainFormsIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`], `SidecarWrapSuiteIdentifier::admits_credential_form` from [`protocol_products::capsule_and_key_forms`], and `VerifierForm::admits_credential_form` from [`protocol_products::delivery_statements`].
//!   Dependency: `KemSupportedScopes::admits_scope`, `SuiteKdfIdentifier::admits_capability_choice`, `SidecarWrapSuiteIdentifier::admits_credential_form`, `SuiteChainFormsIdentifier::admits_capability_choice`, and `VerifierForm::admits_credential_form`.
//!   Outcome: returns `true`.
//! - `BRANCH-KEM-IDENTIFIER-COMPATIBILITY-REFUSED`:
//!   Condition: `self` is evaluated against an unsupported `IdentityScope` (`Entitlement` on `C12MpCat5`/`C12MpCat3` or `Asset` on `DualC12Bls12_381`), a foreign or cross-category `CredentialForm`, classical `Blake3Keyed`/`Blake3KeyedClassical` on post-quantum or `Alternative D` members, purely classical `Bb1*` on `ChainPq`, or a disagreeing `VerifierForm`.
//!   Decision: closed identifier predicate fails closed without text comparison.
//!   Dependency: `KemSupportedScopes::admits_scope`, `SuiteKdfIdentifier::admits_capability_choice`, `SidecarWrapSuiteIdentifier::admits_credential_form`, `SuiteChainFormsIdentifier::admits_capability_choice`, and `VerifierForm::admits_credential_form`.
//!   Outcome: returns `false`.
//!
//! Branches (`KemIdentifier::resolve_credential_form`, `KemIdentifier::canonical_declaration`):
//! - `BRANCH-KEM-IDENTIFIER-RESOLVE-CREDENTIAL-FORM-UNSUPPORTED-SCOPE`:
//!   Condition: `!self.admits_identity_scope(identity_scope)` (such as `(C12MpCat5 | C12MpCat3, IdentityScope::Entitlement)` or `(DualC12Bls12_381, IdentityScope::Asset)`).
//!   Decision: refuses unsupported member scope ahead of `CredentialForm::resolve` (`CD-08`, `S32`).
//!   Dependency: `KemIdentifier::admits_identity_scope` and `KemIdentifier::supported_scopes`.
//!   Outcome: returns `Err(KemDeclarationError::UnsupportedIdentityScopeForMember { identifier: self, attempted_scope: identity_scope, supported_scopes: self.supported_scopes() })`.
//! - `BRANCH-KEM-IDENTIFIER-RESOLVE-CREDENTIAL-FORM-UPSTREAM-REFUSAL`:
//!   Condition: `self.admits_identity_scope(identity_scope)` holds and `CredentialForm::resolve(self.capability_choice(), identity_scope)` returns `Err(error)`.
//!   Decision: surfaces the upstream `CredentialFormsError` intact without conversion.
//!   Dependency: `CredentialForm::resolve` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(KemDeclarationError::CredentialForms(error))`.
//! - `BRANCH-KEM-IDENTIFIER-RESOLVE-CREDENTIAL-FORM-ADMITTED`:
//!   Condition: `self.admits_identity_scope(identity_scope)` holds and `CredentialForm::resolve(self.capability_choice(), identity_scope)` succeeds.
//!   Decision: resolves the unique `CredentialForm` matching `(self.capability_choice(), identity_scope)`.
//!   Dependency: `KemIdentifier::admits_identity_scope` and `CredentialForm::resolve` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Ok(credential_form)`.
//! - `BRANCH-KEM-IDENTIFIER-CANONICAL-DECLARATION@v2`:
//!   Condition: any closed `KemIdentifier` variant invokes `canonical_declaration(self)`.
//!   Decision: populates `KemMemberDeclarationConstructorParams` from `self`'s canonical projections (`PureInProcessZeroIrreversibleEffects`, `StatelessSafeRerun`, `PreOutputRefusalWithSingleUseMoveRecovery`, `self.admitted_credential_forms().iter().copied().collect()`) and validates via `KemMemberDeclaration::try_new`.
//!   Dependency: `KemMemberDeclaration::try_new`.
//!   Outcome: returns `Ok(KemMemberDeclaration)`.
//!
//! Branches (`KemOperation::requires_delivery_purpose`, `KemOperation::expected_witness_origin`, `KemOperation::admits_delivery_purpose`, `KemOperation::consumes_single_use_input`, `KemOperation::single_use_commit_mode_for_purpose`):
//! - `BRANCH-KEM-OPERATION-PURPOSE-AND-WITNESS-PROJECTIONS`:
//!   Condition: any closed `KemOperation` variant is queried for purpose requirement, witness origin, `DeliveryPurpose` admission, or single-use input consumption.
//!   Decision: exhaustive `match` maps `Issue` to `(true, Some(WitnessOrigin::MintIssuance), purpose == Mint || purpose == Replacement, true)`, `Reissue` to `(true, Some(WitnessOrigin::TransferReissue), purpose == Resale || purpose == Grant, true)`, and `Setup`, `Encapsulate`, and `Decapsulate` to `(false, None, false, false)`.
//!   Dependency: `DeliveryPurpose::witness_origin` from [`protocol_products::delivery_statements`].
//!   Outcome: returns the exact `bool` or `Option<WitnessOrigin>`.
//! - `BRANCH-KEM-OPERATION-SINGLE-USE-COMMIT-MODE`:
//!   Condition: `single_use_commit_mode_for_purpose(self, purpose)` is evaluated across `(KemOperation, DeliveryPurpose)`.
//!   Decision: exhaustive `match` maps `(Issue, Mint | Replacement)` and `(Reissue, Resale)` onto `Some(SingleUseCommitMode::OutputEmission)`, maps `(Reissue, Grant)` onto `Some(SingleUseCommitMode::HolderAssistedGrantEmission)` (`CD-08`), and maps every non-consuming or purpose-incompatible pair onto `None`.
//!   Dependency: none.
//!   Outcome: returns `Option<SingleUseCommitMode>`.
//!
//! Branches (`KemSupportedScopes::as_slice`, `KemSupportedScopes::admits_scope`, `KemSupportedScopes::admits_holder_assisted_grant_for_scope`, `KemCollaboratorSet::*`, `KemCollaboratorProfile::*`, `KemOutputSlot::*`):
//! - `BRANCH-SUPPORTED-SCOPES-SLICE-AND-ADMISSION`:
//!   Condition: `KemSupportedScopes` is queried via `as_slice(self)` or `admits_scope(self, scope)`.
//!   Decision: exhaustive `match` returns `&[IdentityScope::Asset]` on `AssetOnly`, `&[IdentityScope::Entitlement]` on `EntitlementOnly`, and `&[IdentityScope::Asset, IdentityScope::Entitlement]` on `AssetAndEntitlement`, admitting only member scopes present in that slice.
//!   Dependency: none.
//!   Outcome: returns `&'static [IdentityScope]` or `bool`.
//! - `BRANCH-SUPPORTED-SCOPES-HOLDER-GRANT-ADMITTED`:
//!   Condition: `admits_holder_assisted_grant_for_scope(self, scope)` is called with `self.admits_scope(scope)` and `scope.admits_holder_assisted_grant()` (`IdentityScope::Asset` on `AssetOnly` or `AssetAndEntitlement`).
//!   Decision: admits holder-assisted zero-price grant authorship solely under `IdentityScope::Asset` (`CD-08`).
//!   Dependency: `KemSupportedScopes::admits_scope` and `IdentityScope::admits_holder_assisted_grant` from [`protocol_products::credential_forms`].
//!   Outcome: returns `true`.
//! - `BRANCH-SUPPORTED-SCOPES-HOLDER-GRANT-REFUSED`:
//!   Condition: `admits_holder_assisted_grant_for_scope(self, scope)` is called with `!self.admits_scope(scope)` or `!scope.admits_holder_assisted_grant()` (including every `IdentityScope::Entitlement` check and every `EntitlementOnly` `Alternative D` check).
//!   Decision: refuses holder-assisted grant authorship under `IdentityScope::Entitlement` or an unsupported scope (`CD-08`, `S32`).
//!   Dependency: `KemSupportedScopes::admits_scope` and `IdentityScope::admits_holder_assisted_grant` from [`protocol_products::credential_forms`].
//!   Outcome: returns `false`.
//! - `BRANCH-COLLABORATOR-SET-AND-PROFILE-PROJECTIONS`:
//!   Condition: `KemCollaboratorSet` or `KemCollaboratorProfile` is queried for lattice/pairing collaborator usage, projected `KemCollaboratorSet`, `hash_to_scalar`, or `target_group_encoding`.
//!   Decision: exhaustive `match` returns `None` for pairing collaborators on `LatticeXofOnly` and `Some(hash_to_scalar)` / `Some(target_group_encoding)` on `ClassicalPairing` and `DualCombiner`.
//!   Dependency: none.
//!   Outcome: returns `bool`, `KemCollaboratorSet`, `Option<SuiteHashToScalarIdentifier>`, or `Option<SuiteTargetGroupEncodingIdentifier>`.
//! - `BRANCH-OUTPUT-SLOT-CUSTODY-AND-SINGLE-USE-PROJECTIONS`:
//!   Condition: any closed `KemOutputSlot` variant is queried via `secret_material_kind`, `secret_custody_class`, or `carries_single_use_wrapper`.
//!   Decision: exhaustive `match` classifies `ParameterSet`, `ParameterSetDigest`, and `Capsule` as public `(None, None, false)`; `IssuanceSecret` and `RetainedIssuanceSecret` as `(Some(SecretMaterialKind::IssuanceSecret), Some(SecretCustodyClass::CustodyProtected), true)`; `IssuedCredential` and `ReissuedCredential` as `(Some(SecretMaterialKind::DecryptedCredential), Some(SecretCustodyClass::MemoryOnly), false)`; `ReissueWitness` as `(Some(SecretMaterialKind::ProtocolWitness), Some(SecretCustodyClass::MemoryOnly), true)`; and `EncapsulatedKey` as `(Some(SecretMaterialKind::DerivedKeyMaterial), Some(SecretCustodyClass::MemoryOnly), true)`.
//!   Dependency: `SecretMaterialKind::custody_class` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Option<SecretMaterialKind>`, `Option<SecretCustodyClass>`, or `bool`.
//!
//! Branches (`KemIdentityBindingForm::identity_scope`, `KemIdentityBindingForm::deployment_id_form`, `KemIdentityBindingForm::entitlement_id_form`, `KemIdentityBindingForm::admits_capability_choice`):
//! - `BRANCH-IDENTITY-BINDING-SCOPE-AND-SLOT-PROJECTIONS`:
//!   Condition: `KemIdentityBindingForm` is queried for `identity_scope`, `deployment_id_form`, or `entitlement_id_form`.
//!   Decision: exhaustive `match` maps `AssetDeployment { deployment_id_form }` onto `(IdentityScope::Asset, deployment_id_form, None)` and `EntitlementToken { deployment_id_form, entitlement_id_form }` onto `(IdentityScope::Entitlement, deployment_id_form, Some(entitlement_id_form))`.
//!   Dependency: none.
//!   Outcome: returns `IdentityScope`, `DeploymentIdFormDescriptor`, or `Option<EntitlementIdFormDescriptor>`.
//! - `BRANCH-IDENTITY-BINDING-CAPABILITY-CHOICE-ADMITTED`:
//!   Condition: `admits_capability_choice(self, capability_choice)` is evaluated on `AssetDeployment` with `ModuleLweCat5`, `ModuleLweCat3`, `Bls12_381`, or `Bn254`, or on `EntitlementToken` with `(DualModuleLweBls12_381, EvmUint256 | ProtocolBytes64)` (`S32`) or `(Bls12_381 | Bn254, EvmUint256)`.
//!   Decision: exhaustive `match` confirms capability-scope and chain entitlement-width compatibility (`CD-08`, `S32`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-IDENTITY-BINDING-CAPABILITY-CHOICE-REFUSED`:
//!   Condition: `admits_capability_choice(self, capability_choice)` is evaluated on `(AssetDeployment, DualModuleLweBls12_381)`, `(EntitlementToken, ModuleLweCat5 | ModuleLweCat3)`, or `(EntitlementToken { entitlement_id_form: ProtocolBytes64, .. }, Bls12_381 | Bn254)`.
//!   Decision: refuses incompatible `(IdentityScope, AlgebraicCapabilityChoice)` combinations and refuses `Chain_PQ` `ProtocolBytes64` entitlement widths on purely classical pairing suites (`CD-08`, `S32`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`KemStagePlanParams::admits_operation_purpose`, `KemStagePlanParams::is_holder_assisted_grant_under_entitlement_scope`, `KemStagePlanParams::expected_single_use_commit_mode`):
//! - `BRANCH-STAGE-PLAN-PARAMS-OPERATION-PURPOSE`:
//!   Condition: `KemStagePlanParams` is evaluated via `admits_operation_purpose(self)` or `expected_single_use_commit_mode(self)`.
//!   Decision: `admits_operation_purpose` requires `delivery_purpose.is_none()` when `!operation.requires_delivery_purpose()` and `Some(purpose)` satisfying `operation.admits_delivery_purpose(purpose)` when `operation.requires_delivery_purpose()`; `expected_single_use_commit_mode` delegates `Some(purpose)` to `KemOperation::single_use_commit_mode_for_purpose` and maps `None` to `None`.
//!   Dependency: `KemOperation::requires_delivery_purpose`, `KemOperation::admits_delivery_purpose`, and `KemOperation::single_use_commit_mode_for_purpose`.
//!   Outcome: returns `bool` or `Option<SingleUseCommitMode>`.
//! - `BRANCH-STAGE-PLAN-PARAMS-HOLDER-GRANT-ENTITLEMENT-DETECTION`:
//!   Condition: `is_holder_assisted_grant_under_entitlement_scope(self)` is evaluated on `KemStagePlanParams`.
//!   Decision: checks whether `self.delivery_purpose == Some(DeliveryPurpose::Grant)` and `!self.identity_scope.admits_holder_assisted_grant()` (`IdentityScope::Entitlement` per `CD-08` and `S32`).
//!   Dependency: `IdentityScope::admits_holder_assisted_grant` from [`protocol_products::credential_forms`].
//!   Outcome: returns `true` on attempted holder-assisted grant authorship under `IdentityScope::Entitlement` and `false` otherwise.
//!
//! Branches (`KemInputSlotForms::*`, `KemOutputSlotForms::*`):
//! - `BRANCH-INPUT-SLOT-FORMS-OPERATION-AND-RELATIONS`:
//!   Condition: any closed `KemInputSlotForms` variant (`Setup`, `Issue`, `Reissue`, `Encapsulate`, `Decapsulate`) is queried via `operation(self)` or `cross_slot_relation(self)`.
//!   Decision: exhaustive `match` maps each variant to its `KemOperation` and returns `KemCrossSlotRelation::NoneRequired` on `Setup`, `CredentialFormAndDeploymentBinding` on `Encapsulate`, and `MatchingParameterSetDigestAndIdentityScope` on `Issue`, `Reissue`, and `Decapsulate`.
//!   Dependency: none.
//!   Outcome: returns `KemOperation` or `KemCrossSlotRelation`.
//! - `BRANCH-OUTPUT-SLOT-FORMS-RESOLVE-AND-PROJECTIONS`:
//!   Condition: `KemOutputSlotForms::resolve_for_operation(operation, credential_form)` is called or any `KemOutputSlotForms` variant is queried for `operation`, `credential_form`, `identity_scope`, or `single_use_scope`.
//!   Decision: derives exact output descriptors via `ParameterSetFormDescriptor::from_credential_form`, `IssuanceSecretFormDescriptor::from_credential_form`, `ParameterSetDigestFormDescriptor::CanonicalBytes64`, `CredentialProductFormDescriptor::from_credential_form`, `ReissueWitnessFormDescriptor::resolve` (`WitnessOrigin::MintIssuance` on `Issue`, `WitnessOrigin::TransferReissue` on `Reissue`), `CapsuleFormDescriptor::from_credential_form`, and `EncapsulatedKeyFormDescriptor::from_credential_form`, and projects `SingleUseScope` through `IdentityScope::to_single_use_scope`.
//!   Dependency: descriptor constructors in [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`], and `IdentityScope::to_single_use_scope` over [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the resolved `KemOutputSlotForms` or projected `KemOperation`, `CredentialForm`, `IdentityScope`, or `SingleUseScope`.
//! - `BRANCH-OUTPUT-SLOT-FORMS-INHERITANCE-RULES`:
//!   Condition: any `KemOutputSlotForms` variant is queried via `inheritance_rules(self)`.
//!   Decision: exhaustive `match` over `(self, self.identity_scope())` returns `&[]` on `Setup` and returns the static `&'static [KemSlotInheritanceRule]` slice recording each output slot's provenance from `ParameterSet`, `IssuanceSecret`, `SourceCredential`, `Credential`, `Capsule`, `DeploymentId`, and `IdentityBinding` across `Issue`, `Reissue`, `Encapsulate`, and `Decapsulate` (including `KemInheritedProperty::EntitlementBinding` from `KemInputSlot::IdentityBinding` solely when `self.identity_scope() == IdentityScope::Entitlement`).
//!   Dependency: `KemOutputSlotForms::identity_scope`.
//!   Outcome: returns `&'static [KemSlotInheritanceRule]`.
//!
//! Branches (`KemMemberDeclaration::try_new`, `KemMemberDeclaration::*`):
//! - `BRANCH-MEMBER-DECLARATION-CAPABILITY-OR-SUITE-MISMATCH`:
//!   Condition: `params.capability_choice != params.identifier.capability_choice()`, `params.kem_construction != params.identifier.kem_construction()`, `params.compatibility_statement_form != params.identifier.compatibility_statement_form()`, `params.collaborator_profile != params.identifier.collaborator_profile()`, or `params.supported_scopes != params.identifier.supported_scopes()`.
//!   Decision: refuses static member declaration construction on the first mismatched capability, construction, statement-form, collaborator-profile, or supported-scopes invariant.
//!   Dependency: `KemIdentifier::capability_choice`, `KemIdentifier::kem_construction`, `KemIdentifier::compatibility_statement_form`, `KemIdentifier::collaborator_profile`, and `KemIdentifier::supported_scopes`.
//!   Outcome: returns `Err(KemDeclarationError::CapabilityChoiceMismatch { .. })`, `Err(KemDeclarationError::KemConstructionMismatch { .. })`, `Err(KemDeclarationError::CompatibilityStatementFormMismatch { .. })`, `Err(KemDeclarationError::CollaboratorProfileMismatch { .. })`, or `Err(KemDeclarationError::SupportedScopesMismatch { .. })`.
//! - `BRANCH-MEMBER-DECLARATION-GEOMETRY-POSTURE-OR-FORMS-MISMATCH@v2`:
//!   Condition: capability, construction, statement-form, collaborator, and scope invariants hold, and `params.capsule_geometry != params.identifier.capsule_geometry()`, `params.reissue_hop_bound != params.identifier.reissue_hop_bound()`, `params.effect_posture != KemEffectPosture::PureInProcessZeroIrreversibleEffects`, `params.crash_repetition != KemCrashRepetition::StatelessSafeRerun`, `params.runtime_failure_posture != KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery`, or `params.admitted_credential_forms != params.identifier.admitted_credential_forms().iter().copied().collect::<BTreeSet<_>>()`.
//!   Decision: refuses static member declaration construction when `O(1)` capsule geometry (`R01`), `∞`-hop reissue (`R09`), execution posture, or admitted `CredentialForm` set disagrees with `params.identifier`.
//!   Dependency: `KemIdentifier::capsule_geometry`, `KemIdentifier::reissue_hop_bound`, and `KemIdentifier::admitted_credential_forms`.
//!   Outcome: returns `Err(KemDeclarationError::CapsuleGeometryMismatch { .. })`, `Err(KemDeclarationError::ReissueHopBoundMismatch { .. })`, `Err(KemDeclarationError::EffectPostureMismatch { .. })`, `Err(KemDeclarationError::CrashRepetitionMismatch { .. })`, `Err(KemDeclarationError::RuntimeFailurePostureMismatch { .. })`, or `Err(KemDeclarationError::AdmittedCredentialFormsMismatch { .. })`.
//! - `BRANCH-MEMBER-DECLARATION-TRY-NEW-VALID`:
//!   Condition: every field of `params` equals `params.identifier`'s canonical capability, construction, compatibility-statement form, collaborator profile, supported scopes, `O(1)` capsule geometry (`R01`), `∞`-hop reissue bound (`R09`), execution posture, and admitted `CredentialForm` set.
//!   Decision: constructs `KemMemberDeclaration` keeping all fields private so every live declaration satisfies its member invariants by construction.
//!   Dependency: `KemIdentifier` projection methods.
//!   Outcome: returns `Ok(KemMemberDeclaration)`.
//! - `BRANCH-MEMBER-DECLARATION-ACCESSORS-AND-COMPUTE-OUTPUTS@v2`:
//!   Condition: a constructed `KemMemberDeclaration` is queried via its read-only getters, `admits_*` compatibility methods, `resolve_credential_form(&self, identity_scope)`, or `compute_output_slot_forms(&self, operation, identity_scope)`.
//!   Decision: getters borrow `&BTreeSet<CredentialForm>` or copy the validated private fields, `admits_*` and `resolve_credential_form` delegate to `self.identifier()`, and `compute_output_slot_forms` resolves `credential_form` via `self.resolve_credential_form(identity_scope)` before computing `KemOutputSlotForms::resolve_for_operation(operation, credential_form)`.
//!   Dependency: `KemIdentifier` compatibility methods, `KemIdentifier::resolve_credential_form`, and `KemOutputSlotForms::resolve_for_operation`.
//!   Outcome: returns the projected field, `&BTreeSet<CredentialForm>`, `bool`, `KemCredentialFormResolveReturn`, or `KemComputedOutputFormsReturn` (`Ok(KemOutputSlotForms)` when `identity_scope` is supported, or `Err(KemDeclarationError::UnsupportedIdentityScopeForMember { .. })` when unsupported).
//!
//! Branches (`KemDeclarationError::fmt` for `std::fmt::Display` and `KemDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `KemDeclarationError` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats the diagnostic message from canonical identifier spellings (`name()`), wire codes, and non-secret descriptors alone.
//!   Dependency: `<Identifier>::name`, `CredentialFormsError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free human-readable error message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE`:
//!   Condition: `KemDeclarationError` is inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` returns `Some(inner)` on `KemDeclarationError::CredentialForms(inner)` and `None` on every variant originating directly in `kem-port/declaration`.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (canonical closed-set ordering across all fourteen declaration identifier enums, `KemCollaboratorProfile`, `KemIdentityBindingForm`, `KemStagePlanParams`, `KemInputSlotForms`, `KemSlotInheritanceRule`, `KemOutputSlotForms`, and `KemMemberDeclaration`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod error_fmt;
mod forms_and_declaration;
mod identifiers;
mod identifiers_operations_and_scopes;
mod identifiers_posture_and_slots;
mod interface;
mod interface_identifiers;
mod member_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_forms_and_declaration;
#[cfg(test)]
mod test_member_declaration;
#[cfg(test)]
mod test_member_identifier;
#[cfg(test)]
mod test_operations_and_scopes;
#[cfg(test)]
mod test_output_slot_forms;

pub use self::interface::{
    KemCapsuleGeometry, KemCapsuleGeometryAdmissionReturn, KemCollaboratorProfile,
    KemCollaboratorSet, KemCollaboratorSetAdmissionReturn, KemComputedOutputFormsReturn,
    KemCrashRepetition, KemCrashRepetitionAdmissionReturn, KemCredentialFormResolveReturn,
    KemCrossSlotRelation, KemCrossSlotRelationAdmissionReturn, KemDeclarationDomain,
    KemDeclarationDomainAdmissionReturn, KemDeclarationError, KemEffectPosture,
    KemEffectPostureAdmissionReturn, KemIdentifier, KemIdentifierAdmissionReturn,
    KemIdentityBindingForm, KemInheritedProperty, KemInheritedPropertyAdmissionReturn,
    KemInputSlot, KemInputSlotAdmissionReturn, KemInputSlotForms, KemMemberDeclaration,
    KemMemberDeclarationConstructorParams, KemMemberDeclarationReturn, KemOperation,
    KemOperationAdmissionReturn, KemOutputSlot, KemOutputSlotAdmissionReturn, KemOutputSlotForms,
    KemReissueHopBound, KemReissueHopBoundAdmissionReturn, KemRuntimeFailurePosture,
    KemRuntimeFailurePostureAdmissionReturn, KemSlotInheritanceRule, KemStagePlanParams,
    KemSupportedScopes, KemSupportedScopesAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    KemMemberDeclarationConstructorParamsOverrides, KemSlotInheritanceRuleOverrides,
    KemStagePlanParamsOverrides, build_kem_member_declaration,
    build_kem_member_declaration_constructor_params, build_kem_slot_inheritance_rule,
    build_kem_stage_plan_params,
};
