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
//!   - Keeps all fields private so callers cannot construct inconsistent or widened inner family selections: `entropy_member: EntropyIdentifier` (`EntropyIdentifier::Os`), `entropy_handle_scope: EntropyHandleScope` (`[32, 64]` B), `hashing_member: HashingIdentifier` (`HashingIdentifier::CtMerkle`), `hashing_security_tier: HashingSecurityTier` (`HashingSecurityTier::PostQuantumCategory5`),
//!     `hashing_operation_kind: HashingOperationKind` (`HashingOperationKind::DigestBytes64`, computing `BYTES64_DIGEST_BYTE_LENGTH` `64`-byte `ParameterSetDigest` values and expanding short `< 16`-byte (`MIN_KDF_KEY_BYTES`) `PublisherDerived` `PublisherDerivationSeed` inputs to `64` bytes via `HashingIdentifier::CtMerkle` (`DigestBytes64`, `DomainSeparated`, `SecretMaterial` -> `SecretDigest`) before `Kmac256` derivation),
//!     `hashing_customization_mode: HashingCustomizationMode` (`HashingCustomizationMode::DomainSeparated`), `kdf_member: KdfIdentifier` (`KdfIdentifier::Kmac256`), `kdf_operation_mode: KdfOperationMode` (`KdfOperationMode::DomainSeparatedDerivation`), and `kdf_domain_profiles: BTreeSet<KdfDomainProfile>` (populated from `BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES`).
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

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test_declaration;
#[cfg(test)]
mod test_inner_and_error;
#[cfg(test)]
mod test_stage_and_scope;

use std::collections::BTreeSet;
use std::fmt;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyHandleScope,
    EntropyHandleScopeConstructorParams, EntropyIdentifier,
};
use hashing_port::declaration::{
    HashingCustomizationMode, HashingIdentifier, HashingMemberDeclaration, HashingOperationKind,
    HashingSecurityTier,
};
use kdf_port::declaration::{
    KdfDomainProfile, KdfIdentifier, KdfMemberDeclaration, KdfOperationMode,
};
use kem_port::declaration::{
    KemIdentifier, KemIdentityBindingForm, KemMemberDeclaration, KemOutputSlot, KemStagePlanParams,
};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_CAPSULE_ENCODED_BYTES, BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::settings::Bb1Bls12_381ArkworksSettings;

pub use interface::{
    BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES, BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES,
    BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES, Bb1Bls12_381ArkworksDeclaration,
    Bb1Bls12_381ArkworksDeclarationDeps, Bb1Bls12_381ArkworksDeclarationError,
    Bb1Bls12_381ArkworksDeclarationFn, Bb1Bls12_381ArkworksDeclarationParams,
    Bb1Bls12_381ArkworksDeclarationReturn, Bb1Bls12_381ArkworksEntropyScopeReturn,
    Bb1Bls12_381ArkworksHashingCheckReturn, Bb1Bls12_381ArkworksInnerSelections,
    Bb1Bls12_381ArkworksKdfCheckReturn, Bb1Bls12_381ArkworksStageOutputFormsReturn,
    Bb1Bls12_381ArkworksVerificationPosture,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    Bb1Bls12_381ArkworksDeclarationParamsOverrides, build_bb1_bls12_381_arkworks_declaration,
    build_bb1_bls12_381_arkworks_declaration_deps, build_bb1_bls12_381_arkworks_declaration_params,
    build_bb1_bls12_381_arkworks_inner_selections, mock_declare_bb1_bls12_381_arkworks_member,
};

impl Bb1Bls12_381ArkworksVerificationPosture {
    /// Complete closed member array in declared ascending `Ord` order.
    pub const ALL: [Self; 1] = [Self::PublicPairingCredentialAndCapsuleCheck];

    /// Projects the canonical lowercase snake-case spelling for this closed verification posture (`BRANCH-VERIFICATION-POSTURE-NAME`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicPairingCredentialAndCapsuleCheck => {
                "public_pairing_credential_and_capsule_check"
            }
        }
    }
}

impl Bb1Bls12_381ArkworksInnerSelections {
    /// Returns the fixed inner `entropy-port` member identifier (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn entropy_member(&self) -> EntropyIdentifier {
        self.entropy_member
    }

    /// Returns the least-authority holder-scoped `entropy-port` draw bounds (`[32, 64]`, `BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn entropy_handle_scope(&self) -> EntropyHandleScope {
        self.entropy_handle_scope
    }

    /// Returns the fixed inner `hashing-port` member identifier (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn hashing_member(&self) -> HashingIdentifier {
        self.hashing_member
    }

    /// Returns the required inner `hashing-port` security tier (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn hashing_security_tier(&self) -> HashingSecurityTier {
        self.hashing_security_tier
    }

    /// Returns the required inner `hashing-port` operation kind (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn hashing_operation_kind(&self) -> HashingOperationKind {
        self.hashing_operation_kind
    }

    /// Returns the required inner `hashing-port` customization mode (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn hashing_customization_mode(&self) -> HashingCustomizationMode {
        self.hashing_customization_mode
    }

    /// Returns the fixed inner `kdf-port` member identifier (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn kdf_member(&self) -> KdfIdentifier {
        self.kdf_member
    }

    /// Returns the required inner `kdf-port` operation mode (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn kdf_operation_mode(&self) -> KdfOperationMode {
        self.kdf_operation_mode
    }

    /// Returns the fixed required inner `kdf-port` domain-separation profile set (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn kdf_domain_profiles(&self) -> &BTreeSet<KdfDomainProfile> {
        &self.kdf_domain_profiles
    }
}

impl Bb1Bls12_381ArkworksDeclaration {
    /// Returns the canonical `kem-port` static member declaration bound to `KemIdentifier::Bb1Bls12_381Arkworks` (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn member_declaration(&self) -> &KemMemberDeclaration {
        &self.member_declaration
    }

    /// Returns the admitted zero-setting configuration value bound to this declaration (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn settings(&self) -> Bb1Bls12_381ArkworksSettings {
        self.settings
    }

    /// Returns the fixed least-authority inner `entropy-port`, `hashing-port`, and `kdf-port` selections (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn inner_selections(&self) -> &Bb1Bls12_381ArkworksInnerSelections {
        &self.inner_selections
    }

    /// Returns the closed verification posture declaring `EC-06` public pairing credential and capsule checks (`BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn verification_posture(&self) -> Bb1Bls12_381ArkworksVerificationPosture {
        self.verification_posture
    }

    /// Returns the holder-scoped least-authority `entropy-port` draw bounds (`[32, 64]`, `BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn entropy_handle_scope(&self) -> EntropyHandleScope {
        self.inner_selections.entropy_handle_scope()
    }

    /// Returns the exact `BLS12-381` `GT` encapsulated-key byte width (`576`, `EC-06`, `BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn expected_encapsulated_key_bytes(&self) -> usize {
        let _ = self;
        BLS12_381_GT_ENCAPSULATED_KEY_BYTES
    }

    /// Returns the exact `O(1)` versioned `BLS12-381` capsule encoded byte width (`833`, `R01`, `BRANCH-DECLARATION-READ-ONLY-ACCESSORS`).
    #[must_use]
    pub const fn expected_capsule_encoded_bytes(&self) -> usize {
        let _ = self;
        BLS12_381_CAPSULE_ENCODED_BYTES
    }

    /// Reports whether `binding` is admitted by `AlgebraicCapabilityChoice::Bls12_381` (`BRANCH-DECLARATION-SCOPE-AND-IDENTITY-ADMITTED`, `BRANCH-DECLARATION-SCOPE-AND-IDENTITY-REFUSED`).
    #[must_use]
    pub const fn admits_identity_binding(&self, binding: KemIdentityBindingForm) -> bool {
        binding.admits_capability_choice(self.member_declaration.capability_choice())
    }

    /// Reports whether `stage_params` satisfies member scope, operation-purpose pairing, and `CD-08` entitlement holder-grant exclusion (`BRANCH-DECLARATION-SCOPE-AND-IDENTITY-ADMITTED`, `BRANCH-DECLARATION-SCOPE-AND-IDENTITY-REFUSED`).
    #[must_use]
    pub const fn admits_stage_plan_params(&self, stage_params: KemStagePlanParams) -> bool {
        self.member_declaration
            .admits_identity_scope(stage_params.identity_scope)
            && stage_params.admits_operation_purpose()
            && !stage_params.is_holder_assisted_grant_under_entitlement_scope()
    }

    /// Projects the required [`SingleUseCommitMode`] for an admitted `stage_params`, returning `None` on non-consuming operations, invalid operation-purpose pairs, or `DeliveryPurpose::Grant` under `IdentityScope::Entitlement` (`CD-08`, `BRANCH-DECLARATION-SCOPE-AND-IDENTITY-ADMITTED`, `BRANCH-DECLARATION-SCOPE-AND-IDENTITY-REFUSED`).
    #[must_use]
    pub const fn admits_single_use_commit_mode(
        &self,
        stage_params: KemStagePlanParams,
    ) -> Option<SingleUseCommitMode> {
        if !self.admits_stage_plan_params(stage_params) {
            return None;
        }
        stage_params.expected_single_use_commit_mode()
    }

    /// Projects the secret custody class of `output_slot`, returning `None` for public slots (`BRANCH-DECLARATION-OUTPUT-SLOT-CUSTODY`).
    #[must_use]
    pub const fn output_slot_custody_class(
        &self,
        output_slot: KemOutputSlot,
    ) -> Option<SecretCustodyClass> {
        let _ = self;
        output_slot.secret_custody_class()
    }

    /// Resolves canonical `kem-port` output slot form descriptors for `stage_params` after enforcing operation-purpose pairing and `CD-08` entitlement holder-grant exclusion (`CR-08`, `CD-08`, `EC-06`, `R01`, `R09`).
    pub fn resolve_stage_output_forms(
        &self,
        stage_params: KemStagePlanParams,
    ) -> Bb1Bls12_381ArkworksStageOutputFormsReturn {
        if !stage_params.admits_operation_purpose() {
            return Err(
                Bb1Bls12_381ArkworksDeclarationError::InvalidOperationPurpose {
                    operation: stage_params.operation,
                    delivery_purpose: stage_params.delivery_purpose,
                },
            );
        }
        if stage_params.is_holder_assisted_grant_under_entitlement_scope() {
            return Err(
                Bb1Bls12_381ArkworksDeclarationError::HolderGrantRefusedUnderEntitlementScope {
                    operation: stage_params.operation,
                    identity_scope: stage_params.identity_scope,
                },
            );
        }
        self.member_declaration
            .compute_output_slot_forms(stage_params.operation, stage_params.identity_scope)
            .map_err(Bb1Bls12_381ArkworksDeclarationError::KemDeclaration)
    }

    /// Narrows a pre-fold inner [`EntropyDeclaration`] strictly to this holder's `[32, 64]` least-authority draw scope (`CR-08`).
    pub fn narrow_entropy_declaration(
        &self,
        entropy_declaration: &EntropyDeclaration,
    ) -> Bb1Bls12_381ArkworksEntropyScopeReturn {
        match entropy_declaration.identifier() {
            EntropyIdentifier::Os => {}
        }
        entropy_declaration
            .try_with_handle_scope(self.inner_selections.entropy_handle_scope())
            .map_err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope)
    }

    /// Verifies that a pre-fold inner [`HashingMemberDeclaration`] binds `HashingIdentifier::CtMerkle`, `HashingSecurityTier::PostQuantumCategory5`, and `HashingCustomizationMode::DomainSeparated` (`CR-08`).
    pub fn verify_inner_hashing_declaration(
        &self,
        hashing_declaration: &HashingMemberDeclaration,
    ) -> Bb1Bls12_381ArkworksHashingCheckReturn {
        let expected_member = self.inner_selections.hashing_member();
        if hashing_declaration.identifier() != expected_member {
            return Err(
                Bb1Bls12_381ArkworksDeclarationError::UnexpectedInnerHashingMember {
                    expected: expected_member,
                    actual: hashing_declaration.identifier(),
                },
            );
        }
        let expected_tier = self.inner_selections.hashing_security_tier();
        if hashing_declaration.security_tier() != expected_tier {
            return Err(
                Bb1Bls12_381ArkworksDeclarationError::InsufficientInnerHashingSecurityTier {
                    expected: expected_tier,
                    actual: hashing_declaration.security_tier(),
                },
            );
        }
        if !hashing_declaration
            .accepted_customization_modes()
            .contains(&self.inner_selections.hashing_customization_mode())
        {
            return Err(
                Bb1Bls12_381ArkworksDeclarationError::MissingDomainSeparatedHashingMode {
                    member: expected_member,
                },
            );
        }
        Ok(expected_member)
    }

    /// Verifies that a pre-fold inner [`KdfMemberDeclaration`] binds `KdfIdentifier::Kmac256` and encloses all required profiles in [`BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES`] (`CR-08`).
    pub fn verify_inner_kdf_declaration(
        &self,
        kdf_declaration: &KdfMemberDeclaration,
    ) -> Bb1Bls12_381ArkworksKdfCheckReturn {
        let expected_member = self.inner_selections.kdf_member();
        if kdf_declaration.member() != expected_member {
            return Err(
                Bb1Bls12_381ArkworksDeclarationError::UnexpectedInnerKdfMember {
                    expected: expected_member,
                    actual: kdf_declaration.member(),
                },
            );
        }
        for required_profile in BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES {
            if !kdf_declaration
                .accepted_domain_profiles()
                .contains(&required_profile)
            {
                return Err(
                    Bb1Bls12_381ArkworksDeclarationError::MissingInnerKdfDomainProfile {
                        member: expected_member,
                        missing_profile: required_profile,
                    },
                );
            }
        }
        Ok(expected_member)
    }
}

impl fmt::Display for Bb1Bls12_381ArkworksDeclarationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyScope(inner) => write!(
                formatter,
                "bb1_bls12_381_arkworks declaration entropy scope refused: {inner}"
            ),
            Self::KemDeclaration(inner) => write!(
                formatter,
                "bb1_bls12_381_arkworks kem-port declaration refused: {inner}"
            ),
            Self::InvalidOperationPurpose {
                operation,
                delivery_purpose,
            } => write!(
                formatter,
                "bb1_bls12_381_arkworks declaration refused invalid operation-purpose pair ('{}', '{}')",
                operation.name(),
                delivery_purpose.map_or("none", DeliveryPurpose::name)
            ),
            Self::HolderGrantRefusedUnderEntitlementScope {
                operation,
                identity_scope,
            } => write!(
                formatter,
                "bb1_bls12_381_arkworks declaration refused holder-assisted grant for operation '{}' under '{}'",
                operation.name(),
                identity_scope.name()
            ),
            Self::UnexpectedInnerHashingMember { expected, actual } => write!(
                formatter,
                "bb1_bls12_381_arkworks declaration expected inner hashing member '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::InsufficientInnerHashingSecurityTier { expected, actual } => write!(
                formatter,
                "bb1_bls12_381_arkworks declaration expected inner hashing security tier '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::MissingDomainSeparatedHashingMode { member } => write!(
                formatter,
                "bb1_bls12_381_arkworks declaration requires '{}' customization mode on inner hashing member '{}'",
                HashingCustomizationMode::DomainSeparated.name(),
                member.name()
            ),
            Self::UnexpectedInnerKdfMember { expected, actual } => write!(
                formatter,
                "bb1_bls12_381_arkworks declaration expected inner KDF member '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::MissingInnerKdfDomainProfile {
                member,
                missing_profile,
            } => write!(
                formatter,
                "bb1_bls12_381_arkworks declaration requires domain profile '{}' on inner KDF member '{}'",
                missing_profile.name(),
                member.name()
            ),
        }
    }
}

impl std::error::Error for Bb1Bls12_381ArkworksDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EntropyScope(inner) => Some(inner),
            Self::KemDeclaration(inner) => Some(inner),
            Self::InvalidOperationPurpose { .. }
            | Self::HolderGrantRefusedUnderEntitlementScope { .. }
            | Self::UnexpectedInnerHashingMember { .. }
            | Self::InsufficientInnerHashingSecurityTier { .. }
            | Self::MissingDomainSeparatedHashingMode { .. }
            | Self::UnexpectedInnerKdfMember { .. }
            | Self::MissingInnerKdfDomainProfile { .. } => None,
        }
    }
}

/// Assembles the static `BLS12-381` `arkworks` Boneh–Boyen concrete member declaration from admitted zero settings and enclosing `entropy-port` member draw bounds (`CR-08`, `CD-08`, `EC-06`, `R01`, `R09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-DECLARE-ENTROPY-SCOPE-REFUSED, BRANCH-DECLARE-MEMBER-VALID
/// // Contract: declare_bb1_bls12_381_arkworks_member conforms to Bb1Bls12_381ArkworksDeclarationFn, admits enclosing [1, 4096] entropy bounds, and refuses narrow [1, 32] bounds that exclude 64-byte draws.
/// // Arrange: fieldless deps, admitted zero settings, wide [1, 4096] entropy bounds, and narrow [1, 32] entropy bounds.
/// // Act: invoke declare_bb1_bls12_381_arkworks_member through Bb1Bls12_381ArkworksDeclarationFn on both parameter sets.
/// // Assert: wide bounds return Ok with [32, 64] holder scope and narrow bounds return Err(EntropyScope(HandleScopeExceedsBounds { .. })).
/// use concrete_kem_bb1_bls12_381_arkworks::declaration::{
///     BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES, BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES,
///     Bb1Bls12_381ArkworksDeclarationDeps, Bb1Bls12_381ArkworksDeclarationError,
///     Bb1Bls12_381ArkworksDeclarationFn, Bb1Bls12_381ArkworksDeclarationParams,
///     declare_bb1_bls12_381_arkworks_member,
/// };
/// use concrete_kem_bb1_bls12_381_arkworks::settings::{
///     Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksZeroSettingsParams,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
///     MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let declare: Bb1Bls12_381ArkworksDeclarationFn = declare_bb1_bls12_381_arkworks_member;
/// let deps = Bb1Bls12_381ArkworksDeclarationDeps {};
/// let settings = Bb1Bls12_381ArkworksSettings::new(Bb1Bls12_381ArkworksZeroSettingsParams {});
/// let wide_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: MIN_ENTROPY_DRAW_BYTE_LENGTH,
///     max_draw_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
/// })
/// .map_err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope)?;
/// let narrow_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: MIN_ENTROPY_DRAW_BYTE_LENGTH,
///     max_draw_byte_length: BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES,
/// })
/// .map_err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope)?;
/// let expected_holder = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES,
///     max_draw_byte_length: BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES,
/// })
/// .map_err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope)?;
///
/// // Act
/// let admitted = declare(
///     &deps,
///     Bb1Bls12_381ArkworksDeclarationParams {
///         entropy_member_draw_bounds: wide_bounds,
///     },
///     settings,
/// )?;
/// let refused = declare(
///     &deps,
///     Bb1Bls12_381ArkworksDeclarationParams {
///         entropy_member_draw_bounds: narrow_bounds,
///     },
///     settings,
/// );
///
/// // Assert
/// assert_eq!(
///     admitted.entropy_handle_scope().allowed_draw_bounds(),
///     expected_holder
/// );
/// assert_eq!(
///     refused,
///     Err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope(
///         EntropyDeclarationError::HandleScopeExceedsBounds {
///             allowed_bounds: narrow_bounds,
///             requested_bounds: expected_holder,
///         }
///     ))
/// );
/// # Ok::<(), Bb1Bls12_381ArkworksDeclarationError>(())
/// ```
pub fn declare_bb1_bls12_381_arkworks_member(
    deps: &Bb1Bls12_381ArkworksDeclarationDeps,
    params: Bb1Bls12_381ArkworksDeclarationParams,
    payload: Bb1Bls12_381ArkworksSettings,
) -> Bb1Bls12_381ArkworksDeclarationReturn {
    let Bb1Bls12_381ArkworksDeclarationDeps {} = *deps;
    let holder_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES,
        max_draw_byte_length: BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES,
    })
    .map_err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope)?;
    let entropy_handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
        member_draw_bounds: params.entropy_member_draw_bounds,
        holder_draw_bounds,
    })
    .map_err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope)?;
    let member_declaration = KemIdentifier::Bb1Bls12_381Arkworks
        .canonical_declaration()
        .map_err(Bb1Bls12_381ArkworksDeclarationError::KemDeclaration)?;
    let inner_selections = Bb1Bls12_381ArkworksInnerSelections {
        entropy_member: EntropyIdentifier::Os,
        entropy_handle_scope,
        hashing_member: HashingIdentifier::CtMerkle,
        hashing_security_tier: HashingSecurityTier::PostQuantumCategory5,
        hashing_operation_kind: HashingOperationKind::DigestBytes64,
        hashing_customization_mode: HashingCustomizationMode::DomainSeparated,
        kdf_member: KdfIdentifier::Kmac256,
        kdf_operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        kdf_domain_profiles: BTreeSet::from(BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES),
    };
    Ok(Bb1Bls12_381ArkworksDeclaration {
        member_declaration,
        settings: payload,
        inner_selections,
        verification_posture:
            Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck,
    })
}
