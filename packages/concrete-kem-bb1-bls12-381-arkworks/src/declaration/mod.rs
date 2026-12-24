//! Static `BLS12-381` `arkworks` Boneh–Boyen credential KEM member declaration over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`], [`entropy_port::declaration`], [`hashing_port::declaration`], [`kdf_port::declaration`], and [`kem_port::declaration`].
//!
//! Declares `KemIdentifier::Bb1Bls12_381Arkworks`, `KemSupportedScopes::AssetAndEntitlement`, `ClassicalPairing` (`Keccak256` scalar hashing and `Bls12_381CfrgEip2537` target-group encoding), supply-independent `O(1)` capsule geometry, unbounded-hop `reissue`, public pairing pre-decapsulation verification posture, fixed inner `entropy-port`, `hashing-port`, and `kdf-port` selections with least-authority holder-scoped entropy draw bounds, and zero `lattice-capability` dependency.
//!
//! This concrete declaration folder binds admitted zero settings from [`crate::settings`] and least-authority holder-scoped entropy draw bounds over [`entropy_port::declaration`] to the canonical `kem-port` static member declaration for `KemIdentifier::Bb1Bls12_381Arkworks` from [`kem_port::declaration`] and fixed inner `entropy-port`, `hashing-port`, and `kdf-port` selections without leaking concrete I/O, vendor, or algebraic-capability types onto the public surface.
//! It fixes classical `BLS12-381` `arkworks` depth-one Boneh–Boyen capabilities (`AlgebraicCapabilityChoice::Bls12_381`, `SuiteKemConstructionIdentifier::Bb1DepthOne`, `CompatibilityStatementFormDescriptor::ClassicalPairingLaunch`, `KemCollaboratorSet::PairingAndHashToScalar`, `KemCollaboratorProfile::ClassicalPairing { hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256, target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537 }`) across both `IdentityScope::Asset` (`C11c` escrow asset scope, admitting holder-assisted `DeliveryPurpose::Grant`) and `IdentityScope::Entitlement` (`C11a` explicit-publisher entitlement scope, refusing holder-assisted `DeliveryPurpose::Grant`), declares `O(1)` supply-independent capsule geometry (`KemCapsuleGeometry::SupplyIndependentConstant`) and unbounded-hop `reissue` (`KemReissueHopBound::Unbounded`), and verifies compatible pre-fold inner `EntropyDeclaration`, `HashingMemberDeclaration`, and `KdfMemberDeclaration` records.
//!
//! Requirements:
//! - `CR-08`
//! - `CD-08`
//! - `EC-06`
//! - `R01`
//! - `R09`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero leaked vendor or algebraic-capability types):
//! - Least-authority draw-width and inner KDF-profile constants:
//!   - `BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES: usize = PAIRING_SCALAR_BYTES` (`32`, matching the `256`-bit `BLS12-381` scalar and seed floor from [`protocol_products::credential_forms`], strictly above `MIN_ENTROPY_DRAW_BYTE_LENGTH` `1` from [`entropy_port::declaration`] so sub-`256`-bit draws are excluded from this holder's scope).
//!   - `BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES: usize = BYTES64_IDENTIFIER_BYTES` (`64`, matching `512`-bit wide-reduction scalar draws and `KDF_OUTPUT_512_BYTES` seed widths from [`protocol_products::deployment_identity`] and [`kdf_port::declaration`], strictly narrowing `MAX_ENTROPY_DRAW_BYTE_LENGTH` `4096` from [`entropy_port::declaration`] to least-authority holder bounds).
//!   - `BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES: [KdfDomainProfile; 3] = [KdfDomainProfile::ParameterSetIssuanceSeed, KdfDomainProfile::ParameterSetPublicCoins, KdfDomainProfile::PieceGroupCapsuleCoins]` (strictly ascending `Ord` and `wire_code` order from [`kdf_port::declaration`], naming the three single-key `DomainSeparatedDerivation` profiles used for deterministic Boneh–Boyen parameter-set setup and piece-group capsule coin derivation).
//! - Closed verification posture enum `Bb1Bls12_381ArkworksVerificationPosture` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Declares `PublicPairingCredentialAndCapsuleCheck`, `ALL: [Self; 1] = [Self::PublicPairingCredentialAndCapsuleCheck]`, and total lowercase snake-case `const fn name(self) -> &'static str` (`"public_pairing_credential_and_capsule_check"`).
//!   - Declares `EC-06`'s mandatory public pairing credential validity check and public pairing capsule well-formedness check ahead of emitting the `576`-byte `Bls12_381CfrgEip2537` `Fp12` `EncapsulatedKeyProduct` (`BLS12_381_GT_ENCAPSULATED_KEY_BYTES` from [`protocol_products::capsule_and_key_forms`]), contrasting with `c12_mp` `0`-byte FO re-encryption.
//! - Fixed inner-selection record `Bb1Bls12_381ArkworksInnerSelections` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Keeps all fields private so callers cannot construct inconsistent or widened inner family selections: `entropy_member: EntropyIdentifier` (`EntropyIdentifier::Os`), `entropy_handle_scope: EntropyHandleScope` (`[32, 64]` B), `hashing_member: HashingIdentifier` (`HashingIdentifier::CtMerkle`), `hashing_security_tier: HashingSecurityTier` (`HashingSecurityTier::PostQuantumCategory5`), `hashing_operation_kind: HashingOperationKind` (`HashingOperationKind::DigestBytes64`, computing `BYTES64_DIGEST_BYTE_LENGTH` `64`-byte `ParameterSetDigest` values), `hashing_customization_mode: HashingCustomizationMode` (`HashingCustomizationMode::DomainSeparated`), `kdf_member: KdfIdentifier` (`KdfIdentifier::Kmac256`), `kdf_operation_mode: KdfOperationMode` (`KdfOperationMode::DomainSeparatedDerivation`), and `kdf_domain_profiles: BTreeSet<KdfDomainProfile>` (populated from `BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES`).
//!   - Exposes read-only accessors `const fn entropy_member(&self) -> EntropyIdentifier`, `const fn entropy_handle_scope(&self) -> EntropyHandleScope`, `const fn hashing_member(&self) -> HashingIdentifier`, `const fn hashing_security_tier(&self) -> HashingSecurityTier`, `const fn hashing_operation_kind(&self) -> HashingOperationKind`, `const fn hashing_customization_mode(&self) -> HashingCustomizationMode`, `const fn kdf_member(&self) -> KdfIdentifier`, `const fn kdf_operation_mode(&self) -> KdfOperationMode`, and `fn kdf_domain_profiles(&self) -> &BTreeSet<KdfDomainProfile>`.
//! - Concrete member declaration value object `Bb1Bls12_381ArkworksDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Keeps all fields private (`member_declaration: KemMemberDeclaration`, `settings: Bb1Bls12_381ArkworksSettings`, `inner_selections: Bb1Bls12_381ArkworksInnerSelections`, `verification_posture: Bb1Bls12_381ArkworksVerificationPosture`) so every live instance binds `KemIdentifier::Bb1Bls12_381Arkworks` (`AssetAndEntitlement`, `ClassicalPairing { hash_to_scalar: Keccak256, target_group_encoding: Bls12_381CfrgEip2537 }`, `SupplyIndependentConstant`, `Unbounded`, `PureInProcessZeroIrreversibleEffects`, `StatelessSafeRerun`, `PreOutputRefusalWithSingleUseMoveRecovery`, and admitted `CredentialForm`s `{BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement}`), admitted zero settings, least-authority inner selections, and `PublicPairingCredentialAndCapsuleCheck` by construction.
//!   - Exposes read-only accessors `fn member_declaration(&self) -> &KemMemberDeclaration`, `const fn settings(&self) -> Bb1Bls12_381ArkworksSettings`, `fn inner_selections(&self) -> &Bb1Bls12_381ArkworksInnerSelections`, `const fn verification_posture(&self) -> Bb1Bls12_381ArkworksVerificationPosture`, `const fn entropy_handle_scope(&self) -> EntropyHandleScope`, `const fn expected_encapsulated_key_bytes(&self) -> usize` (`BLS12_381_GT_ENCAPSULATED_KEY_BYTES` `576` B), and `const fn expected_capsule_encoded_bytes(&self) -> usize` (`BLS12_381_CAPSULE_ENCODED_BYTES` `833` B).
//!   - Exposes total compatibility and custody queries `const fn admits_identity_binding(&self, binding: KemIdentityBindingForm) -> bool` (admitting `AssetDeployment` and `EntitlementToken` with `EntitlementIdFormDescriptor::EvmUint256` from [`protocol_products::deployment_identity`] while refusing `ProtocolBytes64` entitlement widths on classical pairing suites), `const fn admits_single_use_commit_mode(&self, stage_params: KemStagePlanParams) -> Option<SingleUseCommitMode>` (enforcing `SingleUseCommitMode` from [`boundary_wrappers::single_use_wrapper`] and returning `None` on invalid operation-purpose pairs or `DeliveryPurpose::Grant` under `IdentityScope::Entitlement` per `CD-08`), `const fn admits_stage_plan_params(&self, stage_params: KemStagePlanParams) -> bool`, and `const fn output_slot_custody_class(&self, output_slot: KemOutputSlot) -> Option<SecretCustodyClass>` (over [`boundary_wrappers::secret_wrapper`] and [`kem_port::declaration`]).
//!   - Exposes fallible pre-fold stage-output and inner-declaration checks `fn resolve_stage_output_forms(&self, stage_params: KemStagePlanParams) -> Bb1Bls12_381ArkworksStageOutputFormsReturn`, `fn narrow_entropy_declaration(&self, entropy_declaration: &EntropyDeclaration) -> Bb1Bls12_381ArkworksEntropyScopeReturn`, `fn verify_inner_hashing_declaration(&self, hashing_declaration: &HashingMemberDeclaration) -> Bb1Bls12_381ArkworksHashingCheckReturn`, and `fn verify_inner_kdf_declaration(&self, kdf_declaration: &KdfMemberDeclaration) -> Bb1Bls12_381ArkworksKdfCheckReturn`.
//! - Secret-free, uniquely owned pre-fold declaration error `Bb1Bls12_381ArkworksDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, distinct from `kem-port` family errors and runtime value refusals):
//!   - `EntropyScope(EntropyDeclarationError)` — preserves `EntropyDeclarationError` intact via `std::error::Error::source` when `EntropyHandleScope::try_new` or `EntropyDeclaration::try_with_handle_scope` refuses draw-bound narrowing.
//!   - `KemDeclaration(KemDeclarationError)` — preserves `KemDeclarationError` intact via `std::error::Error::source` when an upstream `kem-port` declaration operation fails.
//!   - `InvalidOperationPurpose { operation: KemOperation, delivery_purpose: Option<DeliveryPurpose> }` — refuses invalid `(operation, delivery_purpose)` combinations.
//!   - `HolderGrantRefusedUnderEntitlementScope { operation: KemOperation, identity_scope: IdentityScope }` — refuses holder-assisted `DeliveryPurpose::Grant` under `IdentityScope::Entitlement` (`CD-08`).
//!   - `UnexpectedInnerHashingMember { expected: HashingIdentifier, actual: HashingIdentifier }`, `InsufficientInnerHashingSecurityTier { expected: HashingSecurityTier, actual: HashingSecurityTier }`, and `MissingDomainSeparatedHashingMode { member: HashingIdentifier }` — refuse incompatible inner `HashingMemberDeclaration` records.
//!   - `UnexpectedInnerKdfMember { expected: KdfIdentifier, actual: KdfIdentifier }` and `MissingInnerKdfDomainProfile { member: KdfIdentifier, missing_profile: KdfDomainProfile }` — refuse incompatible inner `KdfMemberDeclaration` records.
//! - Four-slot trusted standalone declaration-resolution surface:
//!   - Fieldless `Bb1Bls12_381ArkworksDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero collaborator handles because pure static declaration assembly invokes no port) and `Bb1Bls12_381ArkworksDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub entropy_member_draw_bounds: EntropyDrawBounds }`).
//!   - Named two-arm return aliases `Bb1Bls12_381ArkworksDeclarationReturn = Result<Bb1Bls12_381ArkworksDeclaration, Bb1Bls12_381ArkworksDeclarationError>`, `Bb1Bls12_381ArkworksStageOutputFormsReturn = Result<KemOutputSlotForms, Bb1Bls12_381ArkworksDeclarationError>`, `Bb1Bls12_381ArkworksEntropyScopeReturn = Result<EntropyDeclaration, Bb1Bls12_381ArkworksDeclarationError>`, `Bb1Bls12_381ArkworksHashingCheckReturn = Result<HashingIdentifier, Bb1Bls12_381ArkworksDeclarationError>`, and `Bb1Bls12_381ArkworksKdfCheckReturn = Result<KdfIdentifier, Bb1Bls12_381ArkworksDeclarationError>`.
//!   - Named function type `Bb1Bls12_381ArkworksDeclarationFn = fn(&Bb1Bls12_381ArkworksDeclarationDeps, Bb1Bls12_381ArkworksDeclarationParams, Bb1Bls12_381ArkworksSettings) -> Bb1Bls12_381ArkworksDeclarationReturn` and primary exported function `declare_bb1_bls12_381_arkworks_member(deps: &Bb1Bls12_381ArkworksDeclarationDeps, params: Bb1Bls12_381ArkworksDeclarationParams, payload: Bb1Bls12_381ArkworksSettings) -> Bb1Bls12_381ArkworksDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object builders (`build_bb1_bls12_381_arkworks_declaration_deps`, `Bb1Bls12_381ArkworksDeclarationParamsOverrides`, `build_bb1_bls12_381_arkworks_declaration_params`, `build_bb1_bls12_381_arkworks_inner_selections`, and `build_bb1_bls12_381_arkworks_declaration`).
//!
//! Branches (`Bb1Bls12_381ArkworksVerificationPosture::name`):
//! - `BRANCH-VERIFICATION-POSTURE-NAME`:
//!   Condition: any closed variant of `Bb1Bls12_381ArkworksVerificationPosture` (`PublicPairingCredentialAndCapsuleCheck`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps `PublicPairingCredentialAndCapsuleCheck` to its canonical lowercase snake-case `&'static str` spelling (`"public_pairing_credential_and_capsule_check"`).
//!   Dependency: none.
//!   Outcome: returns `"public_pairing_credential_and_capsule_check"`.
//!
//! Branches (`declare_bb1_bls12_381_arkworks_member`):
//! - `BRANCH-DECLARE-ENTROPY-SCOPE-REFUSED`:
//!   Condition: `params.entropy_member_draw_bounds` does not enclose `[BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES, BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES]` (`[32, 64]`).
//!   Decision: constructs holder bounds via `EntropyDrawBounds::try_new`, delegates holder-scope admission to `EntropyHandleScope::try_new` against `params.entropy_member_draw_bounds`, and wraps the upstream `EntropyDeclarationError` unchanged without widening the holder scope.
//!   Dependency: `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new` from [`entropy_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope(EntropyDeclarationError::HandleScopeExceedsBounds { .. }))`.
//! - `BRANCH-DECLARE-MEMBER-VALID`:
//!   Condition: `params.entropy_member_draw_bounds` encloses `[32, 64]` and `payload` is an admitted `Bb1Bls12_381ArkworksSettings` bound to `KemIdentifier::Bb1Bls12_381Arkworks` from [`crate::settings`].
//!   Decision: constructs the holder-scoped `EntropyHandleScope` (`[32, 64]`), resolves `KemIdentifier::Bb1Bls12_381Arkworks.canonical_declaration()` (propagating any upstream `KemDeclarationError` via `Bb1Bls12_381ArkworksDeclarationError::KemDeclaration` without panicking), binds fixed inner selections (`EntropyIdentifier::Os`, `HashingIdentifier::CtMerkle` with `PostQuantumCategory5`/`DigestBytes64`/`DomainSeparated`, `KdfIdentifier::Kmac256` with `DomainSeparatedDerivation` and `BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES`), and binds `Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck`.
//!   Dependency: `EntropyDrawBounds::try_new`, `EntropyHandleScope::try_new` from [`entropy_port::declaration`], and `KemIdentifier::canonical_declaration` from [`kem_port::declaration`].
//!   Outcome: returns `Ok(Bb1Bls12_381ArkworksDeclaration)`.
//!
//! Branches (`Bb1Bls12_381ArkworksInnerSelections` and `Bb1Bls12_381ArkworksDeclaration` read-only accessors):
//! - `BRANCH-DECLARATION-READ-ONLY-ACCESSORS`:
//!   Condition: a constructed `Bb1Bls12_381ArkworksInnerSelections` or `Bb1Bls12_381ArkworksDeclaration` is queried via any read-only field or size accessor (`entropy_member`, `entropy_handle_scope`, `hashing_member`, `hashing_security_tier`, `hashing_operation_kind`, `hashing_customization_mode`, `kdf_member`, `kdf_operation_mode`, `kdf_domain_profiles`, `member_declaration`, `settings`, `inner_selections`, `verification_posture`, `expected_encapsulated_key_bytes`, or `expected_capsule_encoded_bytes`).
//!   Decision: borrows or copies the validated private field or returns `BLS12_381_GT_ENCAPSULATED_KEY_BYTES` (`576`) or `BLS12_381_CAPSULE_ENCODED_BYTES` (`833`) from [`protocol_products::capsule_and_key_forms`].
//!   Dependency: none.
//!   Outcome: returns the projected identifier, handle scope, `&BTreeSet<KdfDomainProfile>`, `&KemMemberDeclaration`, `Bb1Bls12_381ArkworksSettings`, `&Bb1Bls12_381ArkworksInnerSelections`, `Bb1Bls12_381ArkworksVerificationPosture`, or exact `usize` byte width.
//!
//! Branches (`Bb1Bls12_381ArkworksDeclaration::admits_identity_binding`, `admits_single_use_commit_mode`, `admits_stage_plan_params`, `output_slot_custody_class`):
//! - `BRANCH-DECLARATION-SCOPE-AND-IDENTITY-ADMITTED`:
//!   Condition: `admits_identity_binding` receives `KemIdentityBindingForm::AssetDeployment` or `KemIdentityBindingForm::EntitlementToken` with `EntitlementIdFormDescriptor::EvmUint256`; or `admits_stage_plan_params` / `admits_single_use_commit_mode` receives a `KemStagePlanParams` with valid `(operation, delivery_purpose)` and non-entitlement `DeliveryPurpose::Grant` (including `Reissue` + `Grant` under `IdentityScope::Asset`, and `Issue`/`Reissue` with `Mint`/`Replacement`/`Resale` under both `IdentityScope::Asset` and `IdentityScope::Entitlement`).
//!   Decision: delegates capability-binding checks to `KemIdentityBindingForm::admits_capability_choice(self.member_declaration.capability_choice())` and scope/purpose/commit-mode checks to `KemMemberDeclaration::admits_identity_scope`, `KemStagePlanParams::admits_operation_purpose`, `KemStagePlanParams::is_holder_assisted_grant_under_entitlement_scope`, and `KemStagePlanParams::expected_single_use_commit_mode` (`CD-08`).
//!   Dependency: `KemMemberDeclaration::capability_choice`, `KemMemberDeclaration::admits_identity_scope`, `KemIdentityBindingForm::admits_capability_choice`, and `KemStagePlanParams::{admits_operation_purpose, is_holder_assisted_grant_under_entitlement_scope, expected_single_use_commit_mode}` from [`kem_port::declaration`].
//!   Outcome: returns `true` for `admits_identity_binding` / `admits_stage_plan_params`, and returns `Some(SingleUseCommitMode::OutputEmission)` on `Mint`/`Replacement`/`Resale`, `Some(SingleUseCommitMode::HolderAssistedGrantEmission)` on `Asset` + `Reissue` + `Grant`, or `None` on non-consuming `Setup`/`Encapsulate`/`Decapsulate`.
//! - `BRANCH-DECLARATION-SCOPE-AND-IDENTITY-REFUSED`:
//!   Condition: `admits_identity_binding` receives `KemIdentityBindingForm::EntitlementToken` carrying `EntitlementIdFormDescriptor::ProtocolBytes64`; or `admits_stage_plan_params` / `admits_single_use_commit_mode` receives an invalid `(operation, delivery_purpose)` pair or `DeliveryPurpose::Grant` under `IdentityScope::Entitlement`.
//!   Decision: refuses `Chain_PQ` `ProtocolBytes64` entitlement bindings on classical `BLS12-381` pairing suites, refuses mismatched operation/purpose pairs, and refuses holder-assisted `DeliveryPurpose::Grant` under `IdentityScope::Entitlement` (`CD-08`).
//!   Dependency: `KemMemberDeclaration::capability_choice`, `KemIdentityBindingForm::admits_capability_choice`, and `KemStagePlanParams::{admits_operation_purpose, is_holder_assisted_grant_under_entitlement_scope}` from [`kem_port::declaration`].
//!   Outcome: returns `false` for `admits_identity_binding` / `admits_stage_plan_params`, and returns `None` for `admits_single_use_commit_mode`.
//! - `BRANCH-DECLARATION-OUTPUT-SLOT-CUSTODY`:
//!   Condition: `output_slot_custody_class` is queried across any closed `KemOutputSlot` variant.
//!   Decision: delegates custody classification to `output_slot.secret_custody_class()` over [`boundary_wrappers::secret_wrapper`] and [`kem_port::declaration`].
//!   Dependency: `KemOutputSlot::secret_custody_class` from [`kem_port::declaration`].
//!   Outcome: returns `Some(SecretCustodyClass::CustodyProtected)` on `IssuanceSecret` and `RetainedIssuanceSecret`, `Some(SecretCustodyClass::MemoryOnly)` on `IssuedCredential`, `ReissuedCredential`, `ReissueWitness`, and `EncapsulatedKey`, and `None` on `ParameterSet`, `ParameterSetDigest`, and `Capsule`.
//!
//! Branches (`Bb1Bls12_381ArkworksDeclaration::resolve_stage_output_forms`):
//! - `BRANCH-RESOLVE-STAGE-INVALID-OPERATION-PURPOSE`:
//!   Condition: `!stage_params.admits_operation_purpose()` (a `DeliveryPurpose` supplied to `Setup`, `Encapsulate`, or `Decapsulate`, omitted on `Issue` or `Reissue`, or paired inconsistently with `Issue` or `Reissue`).
//!   Decision: refuses invalid `(operation, delivery_purpose)` combination ahead of scope and output-form resolution.
//!   Dependency: `KemStagePlanParams::admits_operation_purpose` from [`kem_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::InvalidOperationPurpose { operation: stage_params.operation, delivery_purpose: stage_params.delivery_purpose })`.
//! - `BRANCH-RESOLVE-STAGE-HOLDER-GRANT-REFUSED-ENTITLEMENT`:
//!   Condition: `stage_params.admits_operation_purpose()` holds and `stage_params.is_holder_assisted_grant_under_entitlement_scope()` is `true` (`KemOperation::Reissue`, `IdentityScope::Entitlement`, `Some(DeliveryPurpose::Grant)`).
//!   Decision: refuses holder-assisted zero-price grant authorship under `IdentityScope::Entitlement` per `CD-08`.
//!   Dependency: `KemStagePlanParams::admits_operation_purpose` and `KemStagePlanParams::is_holder_assisted_grant_under_entitlement_scope` from [`kem_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::HolderGrantRefusedUnderEntitlementScope { operation: stage_params.operation, identity_scope: stage_params.identity_scope })`.
//! - `BRANCH-RESOLVE-STAGE-OUTPUT-FORMS-ADMITTED`:
//!   Condition: `stage_params.admits_operation_purpose()` holds and `!stage_params.is_holder_assisted_grant_under_entitlement_scope()` across `Setup`, `Issue`, `Reissue`, `Encapsulate`, or `Decapsulate` under `IdentityScope::Asset` or `IdentityScope::Entitlement`.
//!   Decision: delegates output-slot resolution to `self.member_declaration.compute_output_slot_forms(stage_params.operation, stage_params.identity_scope)` (propagating any upstream `KemDeclarationError` via `Bb1Bls12_381ArkworksDeclarationError::KemDeclaration` without panicking).
//!   Dependency: `KemMemberDeclaration::compute_output_slot_forms` from [`kem_port::declaration`].
//!   Outcome: returns `Ok(KemOutputSlotForms)` for `BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement` carrying `O(1)` `CapsuleFormDescriptor` (`R01`), constant-size unbounded-hop `CredentialProductFormDescriptor` and `ReissueWitnessFormDescriptor` (`R09`), and `576`-byte `EncapsulatedKeyFormDescriptor` (`CR-08`, `EC-06`).
//!
//! Branches (`Bb1Bls12_381ArkworksDeclaration::narrow_entropy_declaration`):
//! - `BRANCH-NARROW-ENTROPY-DECLARATION-SCOPE-REFUSED`:
//!   Condition: `entropy_declaration` identifies `EntropyIdentifier::Os` and `entropy_declaration.draw_bounds()` does not enclose `self.inner_selections.entropy_handle_scope().allowed_draw_bounds()` (`[32, 64]`).
//!   Decision: matches `entropy_declaration.identifier()` exhaustively on `EntropyIdentifier::Os`, delegates least-authority narrowing to `entropy_declaration.try_with_handle_scope(self.inner_selections.entropy_handle_scope())`, and preserves the upstream `EntropyDeclarationError` unchanged.
//!   Dependency: `EntropyDeclaration::identifier` and `EntropyDeclaration::try_with_handle_scope` from [`entropy_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope(EntropyDeclarationError::HandleScopeExceedsBounds { .. }))`.
//! - `BRANCH-NARROW-ENTROPY-DECLARATION-ADMITTED`:
//!   Condition: `entropy_declaration` identifies `EntropyIdentifier::Os` and `entropy_declaration.draw_bounds()` encloses `[32, 64]`.
//!   Decision: matches `entropy_declaration.identifier()` exhaustively on `EntropyIdentifier::Os` and narrows `entropy_declaration` strictly to `[32, 64]` via `EntropyDeclaration::try_with_handle_scope`.
//!   Dependency: `EntropyDeclaration::identifier` and `EntropyDeclaration::try_with_handle_scope` from [`entropy_port::declaration`].
//!   Outcome: returns `Ok(EntropyDeclaration)` whose `draw_bounds()` equals `[32, 64]`.
//!
//! Branches (`Bb1Bls12_381ArkworksDeclaration::verify_inner_hashing_declaration`):
//! - `BRANCH-VERIFY-INNER-HASHING-UNEXPECTED-MEMBER`:
//!   Condition: `hashing_declaration.identifier() != HashingIdentifier::CtMerkle` (for example `HashingIdentifier::Blake3Bao`).
//!   Decision: refuses an inner hashing member other than `HashingIdentifier::CtMerkle`.
//!   Dependency: `HashingMemberDeclaration::identifier` from [`hashing_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::UnexpectedInnerHashingMember { expected: HashingIdentifier::CtMerkle, actual: hashing_declaration.identifier() })`.
//! - `BRANCH-VERIFY-INNER-HASHING-INSUFFICIENT-TIER`:
//!   Condition: `hashing_declaration.identifier() == HashingIdentifier::CtMerkle` and `hashing_declaration.security_tier() != HashingSecurityTier::PostQuantumCategory5`.
//!   Decision: refuses an inner hashing declaration lacking `HashingSecurityTier::PostQuantumCategory5` for `bytes64` `ParameterSetDigest` hashing.
//!   Dependency: `HashingMemberDeclaration::identifier` and `HashingMemberDeclaration::security_tier` from [`hashing_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::InsufficientInnerHashingSecurityTier { expected: HashingSecurityTier::PostQuantumCategory5, actual: hashing_declaration.security_tier() })`.
//! - `BRANCH-VERIFY-INNER-HASHING-MISSING-DOMAIN-SEPARATION`:
//!   Condition: `hashing_declaration.identifier() == HashingIdentifier::CtMerkle`, `hashing_declaration.security_tier() == HashingSecurityTier::PostQuantumCategory5`, and `!hashing_declaration.accepted_customization_modes().contains(&HashingCustomizationMode::DomainSeparated)`.
//!   Decision: refuses an inner hashing declaration that does not admit `HashingCustomizationMode::DomainSeparated`.
//!   Dependency: `HashingMemberDeclaration::accepted_customization_modes` from [`hashing_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::MissingDomainSeparatedHashingMode { member: HashingIdentifier::CtMerkle })`.
//! - `BRANCH-VERIFY-INNER-HASHING-ADMITTED`:
//!   Condition: `hashing_declaration.identifier() == HashingIdentifier::CtMerkle`, `hashing_declaration.security_tier() == HashingSecurityTier::PostQuantumCategory5`, and `hashing_declaration.accepted_customization_modes()` contains `HashingCustomizationMode::DomainSeparated`.
//!   Decision: admits the compatible inner `HashingMemberDeclaration`.
//!   Dependency: `HashingMemberDeclaration::{identifier, security_tier, accepted_customization_modes}` from [`hashing_port::declaration`].
//!   Outcome: returns `Ok(HashingIdentifier::CtMerkle)`.
//!
//! Branches (`Bb1Bls12_381ArkworksDeclaration::verify_inner_kdf_declaration`):
//! - `BRANCH-VERIFY-INNER-KDF-UNEXPECTED-MEMBER`:
//!   Condition: `kdf_declaration.member() != KdfIdentifier::Kmac256` (for example `KdfIdentifier::Blake3Keyed`).
//!   Decision: refuses an inner KDF member other than `KdfIdentifier::Kmac256`.
//!   Dependency: `KdfMemberDeclaration::member` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::UnexpectedInnerKdfMember { expected: KdfIdentifier::Kmac256, actual: kdf_declaration.member() })`.
//! - `BRANCH-VERIFY-INNER-KDF-MISSING-PROFILE`:
//!   Condition: `kdf_declaration.member() == KdfIdentifier::Kmac256` and at least one required profile in `BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES` (`ParameterSetIssuanceSeed`, `ParameterSetPublicCoins`, or `PieceGroupCapsuleCoins`) is absent from `kdf_declaration.accepted_domain_profiles()`.
//!   Decision: scans `BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES` in canonical ascending order and refuses at the first missing required profile.
//!   Dependency: `KdfMemberDeclaration::{member, accepted_domain_profiles}` from [`kdf_port::declaration`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksDeclarationError::MissingInnerKdfDomainProfile { member: KdfIdentifier::Kmac256, missing_profile })`.
//! - `BRANCH-VERIFY-INNER-KDF-ADMITTED`:
//!   Condition: `kdf_declaration.member() == KdfIdentifier::Kmac256` and `kdf_declaration.accepted_domain_profiles()` encloses every profile in `BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES`.
//!   Decision: admits the compatible inner `KdfMemberDeclaration` (which also guarantees `KdfOperationMode::DomainSeparatedDerivation` by `KdfMemberDeclaration::try_new` invariant).
//!   Dependency: `KdfMemberDeclaration::{member, accepted_domain_profiles}` from [`kdf_port::declaration`].
//!   Outcome: returns `Ok(KdfIdentifier::Kmac256)`.
//!
//! Branches (`Bb1Bls12_381ArkworksDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any variant of `Bb1Bls12_381ArkworksDeclarationError` is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats diagnostic text strictly from typed identifier `name()` spellings and wrapped upstream secret-free errors with zero raw secret bytes.
//!   Dependency: `<Identifier>::name`, `EntropyDeclarationError::fmt`, `KemDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE`:
//!   Condition: `Bb1Bls12_381ArkworksDeclarationError` is queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` returns `Some(inner)` on `EntropyScope(inner)` and `KemDeclaration(inner)`, and returns `None` on every locally originated variant.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (canonical closed-set ordering across `Bb1Bls12_381ArkworksVerificationPosture`, `Bb1Bls12_381ArkworksDeclarationDeps`, `Bb1Bls12_381ArkworksDeclarationParams`, `Bb1Bls12_381ArkworksInnerSelections`, and `Bb1Bls12_381ArkworksDeclaration`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set and ordered declaration values in this folder are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks `Bb1Bls12_381ArkworksVerificationPosture::ALL` in strictly ascending declaration order and orders declaration value structs deterministically by declared fields.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` matching canonical ascending order.
