//! Static Category 5 `[MP12]` `Module-LWE` `C12-MP` member declaration (`IdentityScope::Asset`, supply-independent `O(1)` capsule geometry, unbounded-hop `reissue`, fixed inner `entropy-port`, `hashing-port`, and `kdf-port` selections, and zero pairing or hash-to-scalar collaborator dependency).
//!
//! Composes [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`], [`entropy_port::declaration`], [`hashing_port::declaration`], [`kdf_port::declaration`], and [`kem_port::declaration`].
//!
//! This declaration folder of `concrete-kem-c12-mp-cat5` sits directly above [`crate::settings`] with zero process-boundary calls, zero algebraic-capability types on its public surface, and zero pairing or hash-to-scalar collaborator dependencies (`CR-08`).
//! It binds an admitted zero-setting `C12MpCat5Settings` value from [`crate::settings`] to the canonical `KemMemberDeclaration` for `KemIdentifier::C12MpCat5` from [`kem_port::declaration`]:
//! `IdentityScope::Asset`, `AlgebraicCapabilityChoice::ModuleLweCat5`, `SuiteKemConstructionIdentifier::C12Mp`, `CompatibilityStatementFormDescriptor::PurePostQuantumLattice`, `KemCollaboratorSet::LatticeXof`, `KemCollaboratorProfile::LatticeXofOnly`, `KemSupportedScopes::AssetOnly`, `KemCapsuleGeometry::SupplyIndependentConstant`, `KemReissueHopBound::Unbounded`, `KemEffectPosture::PureInProcessZeroIrreversibleEffects`, `KemCrashRepetition::StatelessSafeRerun`, `KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery`, and sole admitted credential form `CredentialForm::C12MpCat5Asset`.
//! Declaring fixed inner family selections — `EntropyIdentifier::Os` over [`entropy_port::declaration`] narrowed to `32..=512`-byte secret draws, `HashingIdentifier::CtMerkle` over [`hashing_port::declaration`] at `HashingSecurityTier::PostQuantumCategory5` under `HashingCustomizationMode::DomainSeparated` for `DigestBytes64` and `ExpandXof`, and `KdfIdentifier::Kmac256` over [`kdf_port::declaration`] under `KdfOperationMode::DomainSeparatedDerivation` and `KdfDomainProfile::KemEncapsulatedKey` (`"ct.kem.encaps.v1"`, `512`-bit output) — enables pre-fold declaration-graph cycle detection and DAG fold collaborator verification before any collaborator is constructed or any transform runs.
//! Fixing `IdentityScope::Asset` (`SingleUseScope::AssetScope` over [`boundary_wrappers::single_use_wrapper`]) admits holder-assisted zero-price grant authorship (`DeliveryPurpose::Grant` on `KemOperation::Reissue` committing under `SingleUseCommitMode::HolderAssistedGrantEmission`) while failing closed on any `IdentityScope::Entitlement` request (`CD-08`).
//!
//! Requirements:
//! - `CD-08`
//! - `CR-08`
//!
//! Architectural surface and owned symbols (with zero production `Default` derives and zero shared prefix or suffix across every enum's variants):
//! - Member-binding, capability, scope, and inner-selection constants:
//!   - `C12_MP_CAT5_DECLARATION_MEMBER: KemIdentifier = C12_MP_CAT5_MEMBER_IDENTIFIER` (`KemIdentifier::C12MpCat5` from [`kem_port::declaration`], aligned with [`crate::settings`]);
//!   - `C12_MP_CAT5_CAPABILITY_CHOICE: AlgebraicCapabilityChoice = AlgebraicCapabilityChoice::ModuleLweCat5`, `C12_MP_CAT5_IDENTITY_SCOPE: IdentityScope = IdentityScope::Asset`, and `C12_MP_CAT5_CREDENTIAL_FORM: CredentialForm = CredentialForm::C12MpCat5Asset` over [`protocol_products::credential_forms`];
//!   - `C12_MP_CAT5_SUITE_CONSTRUCTION: SuiteKemConstructionIdentifier = SuiteKemConstructionIdentifier::C12Mp` and `C12_MP_CAT5_STATEMENT_FORM: CompatibilityStatementFormDescriptor = CompatibilityStatementFormDescriptor::PurePostQuantumLattice` over [`protocol_products::compatibility_suite`];
//!   - `C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES: usize = 32` (`256`-bit floor refusing sub-Category-5 degenerate draws while admitting `32`-byte `d = 256` `{0, 1}^{256}` Fujisaki–Okamoto preimage coins) and `C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES: usize = 512` (`4,096`-bit ceiling within `MAX_ENTROPY_DRAW_BYTE_LENGTH` `4_096` from [`entropy_port::declaration`], admitting `32`-byte `FO` coins, `64`-byte `512`-bit `issue` and `reissue` Gaussian sampler seeds, and multi-seed `setup` draws up to eight `512`-bit seeds while scoping the holder's `EntropyHandleScope` to one eighth of the `4 KiB` family ceiling);
//!   - `C12_MP_CAT5_INNER_ENTROPY_MEMBER: EntropyIdentifier = EntropyIdentifier::Os` over [`entropy_port::declaration`];
//!   - `C12_MP_CAT5_INNER_HASHING_MEMBER: HashingIdentifier = HashingIdentifier::CtMerkle`, `C12_MP_CAT5_HASHING_SECURITY_TIER: HashingSecurityTier = HashingSecurityTier::PostQuantumCategory5`, `C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE: HashingCustomizationMode = HashingCustomizationMode::DomainSeparated`, `C12_MP_CAT5_HASHING_INPUT_ROLE: HashingByteInputRole = HashingByteInputRole::DomainMessage`, and `C12_MP_CAT5_HASHING_OPERATIONS: [HashingOperationKind; 2] = [HashingOperationKind::DigestBytes64, HashingOperationKind::ExpandXof]` (strictly ascending `Ord` and `wire_code` order) over [`hashing_port::declaration`];
//!   - `C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES: usize = 131_072` (`128 KiB` minimum public and secret XOF output ceiling required on the inner `hashing-port` declaration to enclose Category 5 `MAX_C12_MP_CREDENTIAL_E_REST_BYTES` and `MAX_C12_MP_CAPSULE_C_A_BYTES` streams within `MAX_HASHING_XOF_OUTPUT_BYTES` and `MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`, alongside `BYTES64_DIGEST_BYTE_LENGTH` `64`-byte parameter-set digests) over [`hashing_port::declaration`];
//!   - `C12_MP_CAT5_INNER_KDF_MEMBER: KdfIdentifier = KdfIdentifier::Kmac256`, `C12_MP_CAT5_KDF_OPERATION_MODE: KdfOperationMode = KdfOperationMode::DomainSeparatedDerivation`, `C12_MP_CAT5_KDF_ENCAPS_PROFILE: KdfDomainProfile = KdfDomainProfile::KemEncapsulatedKey` (`KEM_ENCAPS_CUSTOMIZATION` `"ct.kem.encaps.v1"`), `C12_MP_CAT5_KDF_ENCAPS_WIDTH: KdfOutputWidthDescriptor = KdfOutputWidthDescriptor::Bits512` (`KDF_OUTPUT_512_BYTES = 64`, matching `C12_MP_ENCAPSULATED_KEY_BYTES` from [`protocol_products::capsule_and_key_forms`]), and `C12_MP_CAT5_KDF_CROSS_SLOT_RELATION: KdfCrossSlotRelation = KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm` over [`kdf_port::declaration`].
//! - Closed domain and inner-family identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in declared and strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved outside `ALL` and refused so zero-initialized bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`):
//!   - `C12MpCat5DeclarationDomain` (`C12MpCat5DeclarationDomainAdmissionReturn = Result<C12MpCat5DeclarationDomain, C12MpCat5DeclarationError>`; `Domain`, `InnerFamily`, spellings `"domain"`, `"inner_family"`, wire codes `1_u8..=2_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `C12MpCat5InnerFamily` (`C12MpCat5InnerFamilyAdmissionReturn = Result<C12MpCat5InnerFamily, C12MpCat5DeclarationError>`; `Entropy`, `Hashing`, `Kdf`, spellings `"entropy_port"`, `"hashing_port"`, `"kdf_port"`, wire codes `1_u8..=3_u8`, holding zero pairing, hash-to-scalar, or store variant per `CR-08`).
//! - Validated fixed inner-selection profile `C12MpCat5InnerSelections` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `C12MpCat5InnerSelectionsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) carrying public fields `declared_families: BTreeSet<C12MpCat5InnerFamily>`, `entropy_member: EntropyIdentifier`, `entropy_draw_bounds: EntropyDrawBounds`, `entropy_handle_scope: EntropyHandleScope`, `hashing_member: HashingIdentifier`, `hashing_security_tier: HashingSecurityTier`, `hashing_customization_mode: HashingCustomizationMode`, `hashing_byte_input_role: HashingByteInputRole`, `hashing_operations: BTreeSet<HashingOperationKind>`, `min_hashing_xof_ceiling_bytes: usize`, `kdf_member: KdfIdentifier`, `kdf_operation_mode: KdfOperationMode`, `kdf_domain_profile: KdfDomainProfile`, `kdf_output_width: KdfOutputWidthDescriptor`, and `kdf_cross_slot_relation: KdfCrossSlotRelation`.
//!   - Constructed solely through `C12MpCat5InnerSelections::try_new(params: C12MpCat5InnerSelectionsConstructorParams) -> C12MpCat5InnerSelectionsConstructReturn` (`Result<C12MpCat5InnerSelections, C12MpCat5DeclarationError>`) — with zero infallible constructor because upstream `EntropyDrawBounds` and `EntropyHandleScope` from [`entropy_port::declaration`] span `1..=4_096` bytes and require runtime narrowing verification to `32..=512` bytes — keeping all fields private so no live profile can deviate from `{ Entropy, Hashing, Kdf }`, `EntropyIdentifier::Os` (`32..=512` bytes), `HashingIdentifier::CtMerkle` (`PostQuantumCategory5`, `DomainSeparated`, `DomainMessage`, `{ DigestBytes64, ExpandXof }`, `131_072`-byte XOF floor), and `KdfIdentifier::Kmac256` (`DomainSeparatedDerivation`, `KemEncapsulatedKey`, `Bits512`, `KemEncapsulatedLatticeWidthAndForm`).
//!   - Read-only `const fn` getters by inner collaborator domain:
//!     - Set and entropy getters: `declared_families(&self) -> &BTreeSet<C12MpCat5InnerFamily>`, `entropy_member(&self) -> EntropyIdentifier`, `entropy_draw_bounds(&self) -> EntropyDrawBounds`, and `entropy_handle_scope(&self) -> EntropyHandleScope`.
//!     - Hashing getters: `hashing_member(&self) -> HashingIdentifier`, `hashing_security_tier(&self) -> HashingSecurityTier`, `hashing_customization_mode(&self) -> HashingCustomizationMode`, `hashing_byte_input_role(&self) -> HashingByteInputRole`, `hashing_operations(&self) -> &BTreeSet<HashingOperationKind>`, and `min_hashing_xof_ceiling_bytes(&self) -> usize`.
//!     - KDF getters: `kdf_member(&self) -> KdfIdentifier`, `kdf_operation_mode(&self) -> KdfOperationMode`, `kdf_domain_profile(&self) -> KdfDomainProfile`, `kdf_output_width(&self) -> KdfOutputWidthDescriptor`, and `kdf_cross_slot_relation(&self) -> KdfCrossSlotRelation`.
//!   - Bounded entropy form constructors `expected_entropy_request_form(&self, draw_byte_length: usize) -> C12MpCat5EntropyRequestFormReturn` (`Result<EntropyRequestFormDescriptor, C12MpCat5DeclarationError>`) and `expected_entropy_draw_form(&self, draw_byte_length: usize) -> C12MpCat5EntropyDrawFormReturn` (`Result<EntropyDrawFormDescriptor, C12MpCat5DeclarationError>`) verifying `SecretMaterialKind::EntropyDraw` and `SecretCustodyClass::MemoryOnly` over [`boundary_wrappers::secret_wrapper`] and [`entropy_port::declaration`].
//! - Validated static Category 5 `C12-MP` member declaration `C12MpCat5Declaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `C12MpCat5DeclarationConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub settings: C12MpCat5Settings, pub kem_declaration: KemMemberDeclaration, pub inner_selections: C12MpCat5InnerSelections }`).
//!   - Constructed solely through `C12MpCat5Declaration::try_new(params: C12MpCat5DeclarationConstructorParams) -> C12MpCat5DeclarationConstructReturn` (`Result<C12MpCat5Declaration, C12MpCat5DeclarationError>`), trusting the boundary-validated zero-setting `C12MpCat5Settings` invariant from [`crate::settings`] while enforcing `kem_declaration.identifier() == KemIdentifier::C12MpCat5` (whose private `KemMemberDeclaration` constructor in [`kem_port::declaration`] guarantees canonical Category 5 `C12-MP` capability, construction, statement-form, collaborator, scope, geometry, hop-bound, posture, and credential-form fields).
//!   - Read-only `const fn` projections:
//!     - Component, identity, and scope projections: `settings(&self) -> C12MpCat5Settings`, `kem_declaration(&self) -> &KemMemberDeclaration`, `inner_selections(&self) -> &C12MpCat5InnerSelections`, `member_identifier(&self) -> KemIdentifier`, `capability_choice(&self) -> AlgebraicCapabilityChoice`, `identity_scope(&self) -> IdentityScope`, `single_use_scope(&self) -> SingleUseScope`, and `credential_form(&self) -> CredentialForm`.
//!     - Suite, collaborator, geometry, and posture projections: `kem_construction(&self) -> SuiteKemConstructionIdentifier`, `compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor`, `collaborator_set(&self) -> KemCollaboratorSet`, `collaborator_profile(&self) -> KemCollaboratorProfile`, `supported_scopes(&self) -> KemSupportedScopes`, `capsule_geometry(&self) -> KemCapsuleGeometry`, `reissue_hop_bound(&self) -> KemReissueHopBound`, `effect_posture(&self) -> KemEffectPosture`, `crash_repetition(&self) -> KemCrashRepetition`, `runtime_failure_posture(&self) -> KemRuntimeFailurePosture`, and `uses_pairing_collaborators(&self) -> bool`.
//!   - Per-operation slot, stage-plan, and suite resolvers:
//!     - Slot and stage-plan resolvers: `const fn accepted_input_slot_forms(&self, operation: KemOperation) -> KemInputSlotForms`, `const fn required_cross_slot_relation(&self, operation: KemOperation) -> KemCrossSlotRelation`, `compute_output_slot_forms(&self, operation: KemOperation, identity_scope: IdentityScope) -> C12MpCat5OutputFormsReturn` (`Result<KemOutputSlotForms, C12MpCat5DeclarationError>`), and `admit_stage_plan_params(&self, stage_plan_params: KemStagePlanParams) -> C12MpCat5StagePlanAdmissionReturn` (`Result<Option<SingleUseCommitMode>, C12MpCat5DeclarationError>`).
//!     - Suite-compatibility predicates: `const fn admits_suite_kdf(&self, suite_kdf: SuiteKdfIdentifier) -> bool`, `const fn admits_sidecar_wrap_suite(&self, wrap_suite: SidecarWrapSuiteIdentifier) -> bool`, `const fn admits_chain_forms(&self, chain_forms: SuiteChainFormsIdentifier) -> bool`, `const fn admits_verifier_form(&self, verifier_form: VerifierForm) -> bool`, and `const fn admits_statement_version(&self, statement_version: DeliveryStatementVersion) -> bool`.
//!   - Pre-fold inner collaborator declaration admissions: `admit_inner_entropy_declaration(&self, entropy_declaration: &EntropyDeclaration) -> C12MpCat5ScopedEntropyDeclarationReturn` (`Result<EntropyDeclaration, C12MpCat5DeclarationError>`), `admit_inner_hashing_declaration(&self, hashing_declaration: &HashingMemberDeclaration) -> C12MpCat5HashingAdmissionReturn` (`Result<HashingIdentifier, C12MpCat5DeclarationError>`), and `admit_inner_kdf_declaration(&self, kdf_declaration: &KdfMemberDeclaration) -> C12MpCat5KdfAdmissionReturn` (`Result<KdfIdentifier, C12MpCat5DeclarationError>`).
//! - Standalone four-slot static declaration-resolution signature and entrypoint:
//!   - `ResolveC12MpCat5DeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{}` holding zero collaborator handles because Category 5 `C12-MP` declaration resolution is static and in-process), `ResolveC12MpCat5DeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub expected_member: KemIdentifier }`), and `ResolveC12MpCat5DeclarationPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub settings: C12MpCat5Settings }`).
//!   - `ResolveC12MpCat5DeclarationSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub declaration: C12MpCat5Declaration }`), `ResolveC12MpCat5DeclarationErrorReturn` (`C12MpCat5DeclarationError`), and `ResolveC12MpCat5DeclarationReturn` (`Result<ResolveC12MpCat5DeclarationSuccessReturn, ResolveC12MpCat5DeclarationErrorReturn>`).
//!   - `ResolveC12MpCat5DeclarationFn` (`fn(&ResolveC12MpCat5DeclarationDeps, ResolveC12MpCat5DeclarationParams, ResolveC12MpCat5DeclarationPayload) -> ResolveC12MpCat5DeclarationReturn`) and `resolve_c12_mp_cat5_declaration(deps: &ResolveC12MpCat5DeclarationDeps, params: ResolveC12MpCat5DeclarationParams, payload: ResolveC12MpCat5DeclarationPayload) -> ResolveC12MpCat5DeclarationReturn`.
//! - Secret-free uniquely owned thread-safe error `C12MpCat5DeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes; single-variant `EntropyIdentifier::Os` enforced via exhaustive `match` and boundary-validated `C12MpCat5Settings` hold by type construction with zero unreachable error variants):
//!   - Boundary identifier and member-selection variants: `UnknownIdentifierName { domain: C12MpCat5DeclarationDomain, unrecognized_name: String }`, `UnknownWireCode { domain: C12MpCat5DeclarationDomain, wire_code: u8 }`, and `MemberSelectionMismatch { expected: KemIdentifier, actual: KemIdentifier }`.
//!   - Inner-family set and entropy collaborator refusal variants: `InnerFamiliesSetMismatch { expected: BTreeSet<C12MpCat5InnerFamily>, actual: BTreeSet<C12MpCat5InnerFamily> }`, `InvalidEntropyDrawInterval { min_draw_bytes: usize, max_draw_bytes: usize }`, `EntropyHandleScopeDisagreement { expected_bounds: EntropyDrawBounds, actual_bounds: EntropyDrawBounds }`, and `EntropyDrawWidthOutOfScope { requested_draw_bytes: usize, allowed_bounds: EntropyDrawBounds }`.
//!   - Hashing collaborator refusal variants: `UnexpectedHashingMember { expected: HashingIdentifier, actual: HashingIdentifier }`, `InsufficientHashingSecurityTier { expected: HashingSecurityTier, actual: HashingSecurityTier }`, `UnsupportedHashingCustomization { required_mode: HashingCustomizationMode }`, `UnsupportedHashingInputRole { required_role: HashingByteInputRole }`, `HashingOperationsSetMismatch { expected: BTreeSet<HashingOperationKind>, actual: BTreeSet<HashingOperationKind> }`, `InvalidHashingXofCeilingFloor { expected_min_bytes: usize, actual_min_bytes: usize }`, and `InsufficientHashingXofCeiling { required_min_bytes: usize, actual_public_xof_bytes: usize, actual_secret_xof_bytes: usize }`.
//!   - KDF collaborator refusal variants: `UnexpectedKdfMember { expected: KdfIdentifier, actual: KdfIdentifier }`, `UnsupportedKdfOperationMode { required_mode: KdfOperationMode }`, `UnsupportedKdfDomainProfile { required_profile: KdfDomainProfile }`, `InvalidKdfOutputWidth { expected_width: KdfOutputWidthDescriptor, actual_width: KdfOutputWidthDescriptor }`, `IncompatibleKdfOutputBounds { required_bytes: usize, min_output_bytes: usize, max_output_bytes: usize }`, and `MissingKdfCrossSlotRelation { required_relation: KdfCrossSlotRelation }`.
//!   - Scope, grant-policy, stage-purpose, and upstream declaration variants: `HolderAssistedGrantRefusedForEntitlementScope`, `UnsupportedIdentityScope { attempted_scope: IdentityScope }`, `IncompatibleOperationDeliveryPurpose { operation: KemOperation, delivery_purpose: Option<DeliveryPurpose> }`, `KemDeclaration(KemDeclarationError)`, and `EntropyDeclaration(EntropyDeclarationError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for inner-selection and declaration records: `C12MpCat5InnerSelectionsConstructorParamsOverrides`, `build_c12_mp_cat5_inner_selections_constructor_params`, `build_c12_mp_cat5_inner_selections` (taking `C12MpCat5InnerSelectionsConstructorParamsOverrides`), `C12MpCat5DeclarationConstructorParamsOverrides`, `build_c12_mp_cat5_declaration_constructor_params`, and `build_c12_mp_cat5_declaration` (taking `C12MpCat5DeclarationConstructorParamsOverrides`).
//!   - Four-slot builders and standalone function mock: `ResolveC12MpCat5DeclarationDepsOverrides`, `build_resolve_c12_mp_cat5_declaration_deps`, `ResolveC12MpCat5DeclarationParamsOverrides`, `build_resolve_c12_mp_cat5_declaration_params`, `ResolveC12MpCat5DeclarationPayloadOverrides`, `build_resolve_c12_mp_cat5_declaration_payload`, `ResolveC12MpCat5DeclarationSuccessReturnOverrides`, `build_resolve_c12_mp_cat5_declaration_success_return`, and `mock_resolve_c12_mp_cat5_declaration`.
//!
//! Branches (`C12MpCat5DeclarationDomain::name`, `C12MpCat5InnerFamily::name`):
//! - `BRANCH-DECLARATION-IDENTIFIER-SPELLING`:
//!   Condition: any closed variant of `C12MpCat5DeclarationDomain` (`Domain`, `InnerFamily`) or `C12MpCat5InnerFamily` (`Entropy`, `Hashing`, `Kdf`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"domain"`, `"inner_family"`; `"entropy_port"`, `"hashing_port"`, `"kdf_port"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`C12MpCat5DeclarationDomain::try_from_name`, `C12MpCat5InnerFamily::try_from_name`, and `TryFrom<&str>`):
//! - `BRANCH-DECLARATION-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan over `ALL` locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-DECLARATION-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice (including empty text, non-canonical casing, or pairing/scalar port names).
//!   Decision: spelling scan exhausts `ALL` without a match and refuses the unrecognized boundary text under the target enum's `C12MpCat5DeclarationDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(C12MpCat5DeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`C12MpCat5DeclarationDomain::wire_code`, `C12MpCat5InnerFamily::wire_code`):
//! - `BRANCH-DECLARATION-IDENTIFIER-WIRE-CODE`:
//!   Condition: any closed variant of `C12MpCat5DeclarationDomain` or `C12MpCat5InnerFamily` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code (`1_u8..=2_u8` on `C12MpCat5DeclarationDomain`, `1_u8..=3_u8` on `C12MpCat5InnerFamily`, reserving `0_u8` outside `ALL`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`C12MpCat5DeclarationDomain::try_from_wire_code`, `C12MpCat5InnerFamily::try_from_wire_code`, and `TryFrom<u8>`):
//! - `BRANCH-DECLARATION-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison over `ALL` selects the owning identifier variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-DECLARATION-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code admission fails closed under the target enum's `C12MpCat5DeclarationDomain`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(C12MpCat5DeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`C12MpCat5InnerSelections::try_new`, getters, `expected_entropy_request_form`, and `expected_entropy_draw_form`):
//! - `BRANCH-INNER-SELECTIONS-REFUSE-FAMILY-SET-MISMATCH`:
//!   Condition: `params.declared_families != BTreeSet::from(C12MpCat5InnerFamily::ALL)`.
//!   Decision: refuses an incomplete inner-family declaration set missing `Entropy`, `Hashing`, or `Kdf` (`CR-08`).
//!   Dependency: none.
//!   Outcome: returns `Err(C12MpCat5DeclarationError::InnerFamiliesSetMismatch { expected: BTreeSet::from(C12MpCat5InnerFamily::ALL), actual: params.declared_families })`.
//! - `BRANCH-INNER-SELECTIONS-REFUSE-ENTROPY-BOUNDS-OR-SCOPE`:
//!   Condition: `params.declared_families` matches `{ Entropy, Hashing, Kdf }`, and `(params.entropy_draw_bounds.min_draw_byte_length(), params.entropy_draw_bounds.max_draw_byte_length()) != (C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES)` (`32..=512`) or `params.entropy_handle_scope.allowed_draw_bounds() != params.entropy_draw_bounds`.
//!   Decision: matches `params.entropy_member` exhaustively on `EntropyIdentifier::Os` and refuses entropy draw intervals outside `32..=512` bytes ahead of handle scopes disagreeing with `params.entropy_draw_bounds` so least-authority CSPRNG narrowing never drifts (`CR-08`).
//!   Dependency: `EntropyDrawBounds::min_draw_byte_length`, `EntropyDrawBounds::max_draw_byte_length`, and `EntropyHandleScope::allowed_draw_bounds` from [`entropy_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::InvalidEntropyDrawInterval { min_draw_bytes, max_draw_bytes })` or `Err(C12MpCat5DeclarationError::EntropyHandleScopeDisagreement { expected_bounds: params.entropy_draw_bounds, actual_bounds: params.entropy_handle_scope.allowed_draw_bounds() })`.
//! - `BRANCH-INNER-SELECTIONS-REFUSE-HASHING-PROFILE`:
//!   Condition: declared families and entropy bounds/scope match, and in check order `params.hashing_member != C12_MP_CAT5_INNER_HASHING_MEMBER`, `params.hashing_security_tier != C12_MP_CAT5_HASHING_SECURITY_TIER`, `params.hashing_customization_mode != C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE`, `params.hashing_byte_input_role != C12_MP_CAT5_HASHING_INPUT_ROLE`, `params.hashing_operations != BTreeSet::from(C12_MP_CAT5_HASHING_OPERATIONS)`, or `params.min_hashing_xof_ceiling_bytes != C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES` (`131_072`).
//!   Decision: refuses classical `Blake3Bao`, sub-Category-5 `Classical128` security tiers, uncustomized sponges, non-`DomainMessage` byte roles, missing or extra hashing operations, or XOF ceiling floors disagreeing with `131_072` bytes (`CR-08`).
//!   Dependency: closed identifier and `BTreeSet` comparisons over [`hashing_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::UnexpectedHashingMember { .. })`, `Err(C12MpCat5DeclarationError::InsufficientHashingSecurityTier { .. })`, `Err(C12MpCat5DeclarationError::UnsupportedHashingCustomization { .. })`, `Err(C12MpCat5DeclarationError::UnsupportedHashingInputRole { .. })`, `Err(C12MpCat5DeclarationError::HashingOperationsSetMismatch { .. })`, or `Err(C12MpCat5DeclarationError::InvalidHashingXofCeilingFloor { expected_min_bytes: C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES, actual_min_bytes: params.min_hashing_xof_ceiling_bytes })`.
//! - `BRANCH-INNER-SELECTIONS-REFUSE-KDF-PROFILE`:
//!   Condition: declared families, entropy profile, and hashing profile match, and in check order `params.kdf_member != C12_MP_CAT5_INNER_KDF_MEMBER`, `params.kdf_operation_mode != C12_MP_CAT5_KDF_OPERATION_MODE`, `params.kdf_domain_profile != C12_MP_CAT5_KDF_ENCAPS_PROFILE`, `params.kdf_output_width != C12_MP_CAT5_KDF_ENCAPS_WIDTH` (`KdfOutputWidthDescriptor::Bits512`), or `params.kdf_cross_slot_relation != C12_MP_CAT5_KDF_CROSS_SLOT_RELATION`.
//!   Decision: refuses classical `Blake3Keyed`, dual-PRF combiner modes on pure-PQ `Alternative B` `C12-MP`, non-`KemEncapsulatedKey` profiles, non-`Bits512` output-width descriptors (including `Bits256`, `Bits384`, and `BoundedStream` descriptors even at `64` bytes), or missing `KemEncapsulatedLatticeWidthAndForm` cross-slot provenance (`CR-08`).
//!   Dependency: closed identifier and `KdfOutputWidthDescriptor` equality over [`kdf_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::UnexpectedKdfMember { .. })`, `Err(C12MpCat5DeclarationError::UnsupportedKdfOperationMode { .. })`, `Err(C12MpCat5DeclarationError::UnsupportedKdfDomainProfile { .. })`, `Err(C12MpCat5DeclarationError::InvalidKdfOutputWidth { expected_width: C12_MP_CAT5_KDF_ENCAPS_WIDTH, actual_width: params.kdf_output_width })`, or `Err(C12MpCat5DeclarationError::MissingKdfCrossSlotRelation { .. })`.
//! - `BRANCH-INNER-SELECTIONS-ADMIT-CANONICAL`:
//!   Condition: all declared-family, entropy (`Os`, `32..=512` bytes), hashing (`CtMerkle`, `PostQuantumCategory5`, `DomainSeparated`, `DomainMessage`, `{ DigestBytes64, ExpandXof }`, `131_072`-byte XOF floor), and KDF (`Kmac256`, `DomainSeparatedDerivation`, `KemEncapsulatedKey`, `Bits512`, `KemEncapsulatedLatticeWidthAndForm`) invariants hold on `params`.
//!   Decision: `C12MpCat5InnerSelections::try_new` seals the validated canonical inner-selection fields privately inside `C12MpCat5InnerSelections` (`CR-08`).
//!   Dependency: `EntropyDrawBounds::min_draw_byte_length`, `EntropyDrawBounds::max_draw_byte_length`, and `EntropyHandleScope::allowed_draw_bounds` from [`entropy_port::declaration`], plus closed identifier and `BTreeSet` comparisons over [`hashing_port::declaration`] and [`kdf_port::declaration`].
//!   Outcome: returns `Ok(C12MpCat5InnerSelections)`.
//! - `BRANCH-INNER-SELECTIONS-GETTERS`:
//!   Condition: a validated `C12MpCat5InnerSelections` value is queried through its read-only getters.
//!   Decision: borrows `&BTreeSet<C12MpCat5InnerFamily>` / `&BTreeSet<HashingOperationKind>` or copies the validated scalar and identifier fields without mutation.
//!   Dependency: none.
//!   Outcome: returns the canonical Category 5 `C12-MP` inner-selection metadata.
//! - `BRANCH-INNER-SELECTIONS-ENTROPY-FORM-OUT-OF-SCOPE`:
//!   Condition: `expected_entropy_request_form(&self, draw_byte_length)` or `expected_entropy_draw_form(&self, draw_byte_length)` is called with `!self.entropy_handle_scope.admits_draw_byte_length(draw_byte_length)` (`draw_byte_length < 32` or `draw_byte_length > 512`).
//!   Decision: refuses out-of-scope entropy draw widths against the holder's narrowed `EntropyHandleScope` before constructing any `entropy-port` form descriptor.
//!   Dependency: `EntropyHandleScope::admits_draw_byte_length` from [`entropy_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::EntropyDrawWidthOutOfScope { requested_draw_bytes: draw_byte_length, allowed_bounds: self.entropy_draw_bounds })`.
//! - `BRANCH-INNER-SELECTIONS-ENTROPY-FORM-ADMITTED`:
//!   Condition: `expected_entropy_request_form(&self, draw_byte_length)` or `expected_entropy_draw_form(&self, draw_byte_length)` is called with `self.entropy_handle_scope.admits_draw_byte_length(draw_byte_length)` (`32 <= draw_byte_length <= 512`).
//!   Decision: constructs `EntropyRequestFormDescriptor::FreshDraw { draw_byte_length }` or `EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length }` (mapping to `SecretMaterialKind::EntropyDraw` under `SecretCustodyClass::MemoryOnly` from [`boundary_wrappers::secret_wrapper`]).
//!   Dependency: `EntropyHandleScope::admits_draw_byte_length`, `EntropyDrawFormDescriptor::secret_form_descriptor`, and `EntropyDrawFormDescriptor::custody_class` from [`entropy_port::declaration`] over [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(EntropyRequestFormDescriptor)` or `Ok(EntropyDrawFormDescriptor)`.
//!
//! Branches (`C12MpCat5Declaration::try_new`, projections, slot-form resolvers, `admit_stage_plan_params`, suite predicates, and inner collaborator declaration admissions):
//! - `BRANCH-DECLARATION-TRY-NEW-REFUSE-MEMBER-MISMATCH`:
//!   Condition: `params.kem_declaration.identifier() != KemIdentifier::C12MpCat5` (such as `C12MpCat3`, `DualC12Bls12_381`, or any `Bb1*` declaration from [`kem_port::declaration`]).
//!   Decision: refuses foreign `KemMemberDeclaration` instances closed so `C12MpCat5Declaration` never wraps another KEM member's family declaration.
//!   Dependency: `KemMemberDeclaration::identifier` from [`kem_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::MemberSelectionMismatch { expected: KemIdentifier::C12MpCat5, actual: params.kem_declaration.identifier() })`.
//! - `BRANCH-DECLARATION-TRY-NEW-ADMIT-VALID`:
//!   Condition: `params.kem_declaration.identifier() == KemIdentifier::C12MpCat5` alongside boundary-validated `params.settings` (`C12MpCat5Settings` from [`crate::settings`]) and `params.inner_selections` (`C12MpCat5InnerSelections`).
//!   Decision: seals `settings`, `kem_declaration`, and `inner_selections` privately inside `C12MpCat5Declaration` (`CD-08`, `CR-08`).
//!   Dependency: `KemMemberDeclaration::identifier` from [`kem_port::declaration`].
//!   Outcome: returns `Ok(C12MpCat5Declaration)`.
//! - `BRANCH-DECLARATION-STATIC-PROJECTIONS`:
//!   Condition: a validated `C12MpCat5Declaration` is queried through its read-only projection methods.
//!   Decision: copies or borrows the validated fields, projects `SingleUseScope::AssetScope` via `IdentityScope::Asset.to_single_use_scope()`, returns `CredentialForm::C12MpCat5Asset`, and reports `uses_pairing_collaborators() == false` via `self.collaborator_set().uses_pairing_and_hash_to_scalar()` (`CD-08`, `CR-08`).
//!   Dependency: `KemMemberDeclaration` getters and `KemCollaboratorSet::uses_pairing_and_hash_to_scalar` from [`kem_port::declaration`], plus `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`] over [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `C12MpCat5Settings`, `&KemMemberDeclaration`, `&C12MpCat5InnerSelections`, `KemIdentifier::C12MpCat5`, `AlgebraicCapabilityChoice::ModuleLweCat5`, `IdentityScope::Asset`, `SingleUseScope::AssetScope`, `CredentialForm::C12MpCat5Asset`, `SuiteKemConstructionIdentifier::C12Mp`, `CompatibilityStatementFormDescriptor::PurePostQuantumLattice`,
//!   `KemCollaboratorSet::LatticeXof`, `KemCollaboratorProfile::LatticeXofOnly`, `KemSupportedScopes::AssetOnly`, `KemCapsuleGeometry::SupplyIndependentConstant`, `KemReissueHopBound::Unbounded`, `KemEffectPosture::PureInProcessZeroIrreversibleEffects`, `KemCrashRepetition::StatelessSafeRerun`, `KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery`, or `false`.
//! - `BRANCH-DECLARATION-ACCEPTED-INPUT-FORMS-AND-RELATIONS`:
//!   Condition: `accepted_input_slot_forms(&self, operation)` or `required_cross_slot_relation(&self, operation)` is queried for `KemOperation::Setup`, `Issue`, `Reissue`, `Encapsulate`, or `Decapsulate`.
//!   Decision: exhaustive `match` binds each operation to its fixed `C12MpCat5Asset` descriptors (`ParameterSetFormDescriptor::C12MpCat5Asset`, `IssuanceSecretFormDescriptor::C12MpCat5Asset`, `CredentialProductFormDescriptor::C12MpCat5Asset`, `CapsuleFormDescriptor::C12MpCat5Asset`, `SingleUseScope::AssetScope`, and `KemIdentityBindingForm::AssetDeployment { deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64 }`) and projects `KemInputSlotForms::cross_slot_relation` (`NoneRequired` on `Setup`, `CredentialFormAndDeploymentBinding` on `Encapsulate`, `MatchingParameterSetDigestAndIdentityScope` on `Issue`, `Reissue`, and `Decapsulate`).
//!   Dependency: `KemInputSlotForms::cross_slot_relation` from [`kem_port::declaration`] over [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the canonical `KemInputSlotForms` or `KemCrossSlotRelation`.
//! - `BRANCH-DECLARATION-COMPUTE-OUTPUT-FORMS-REFUSE-ENTITLEMENT-SCOPE`:
//!   Condition: `compute_output_slot_forms(&self, operation, identity_scope)` is invoked with `identity_scope == IdentityScope::Entitlement`.
//!   Decision: delegates to `self.kem_declaration.compute_output_slot_forms(operation, identity_scope)` and surfaces the upstream `KemDeclarationError::UnsupportedIdentityScopeForMember` refusal intact (`CD-08`).
//!   Dependency: `KemMemberDeclaration::compute_output_slot_forms` from [`kem_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::KemDeclaration(error))`.
//! - `BRANCH-DECLARATION-COMPUTE-OUTPUT-FORMS-ADMIT-ASSET-SCOPE`:
//!   Condition: `compute_output_slot_forms(&self, operation, IdentityScope::Asset)` is invoked for any `KemOperation`.
//!   Decision: delegates to `self.kem_declaration.compute_output_slot_forms(operation, IdentityScope::Asset)` to compute the `C12MpCat5Asset` `KemOutputSlotForms` (`ParameterSetDigestFormDescriptor::CanonicalBytes64`, `ReissueWitnessFormDescriptor::C12MpCat5AssetMint` for `WitnessOrigin::MintIssuance` on `Issue`, `ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer` for `WitnessOrigin::TransferReissue` on `Reissue`, `CapsuleFormDescriptor::C12MpCat5Asset`, and `EncapsulatedKeyFormDescriptor::C12MpCat5Asset`, with `KemSlotInheritanceRule` provenance).
//!   Dependency: `KemMemberDeclaration::compute_output_slot_forms` from [`kem_port::declaration`] over [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(KemOutputSlotForms)`.
//! - `BRANCH-STAGE-PLAN-REFUSE-HOLDER-GRANT-UNDER-ENTITLEMENT-SCOPE`:
//!   Condition: `admit_stage_plan_params(&self, stage_plan_params)` receives `stage_plan_params.is_holder_assisted_grant_under_entitlement_scope() == true` (`delivery_purpose == Some(DeliveryPurpose::Grant)` with `identity_scope == IdentityScope::Entitlement`).
//!   Decision: refuses holder-assisted zero-price grant authorship under `IdentityScope::Entitlement` explicitly ahead of generic scope and operation-purpose checks (`CD-08`).
//!   Dependency: `KemStagePlanParams::is_holder_assisted_grant_under_entitlement_scope` from [`kem_port::declaration`] over [`protocol_products::delivery_statements`] and [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::HolderAssistedGrantRefusedForEntitlementScope)`.
//! - `BRANCH-STAGE-PLAN-REFUSE-UNSUPPORTED-IDENTITY-SCOPE`:
//!   Condition: `!stage_plan_params.is_holder_assisted_grant_under_entitlement_scope()` and `stage_plan_params.identity_scope != IdentityScope::Asset`.
//!   Decision: refuses `IdentityScope::Entitlement` on pure-PQ asset-scope `C12-MP` (`CD-08`).
//!   Dependency: `KemMemberDeclaration::admits_identity_scope` from [`kem_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::UnsupportedIdentityScope { attempted_scope: stage_plan_params.identity_scope })`.
//! - `BRANCH-STAGE-PLAN-REFUSE-INCOMPATIBLE-OPERATION-PURPOSE`:
//!   Condition: `stage_plan_params.identity_scope == IdentityScope::Asset` and `!stage_plan_params.admits_operation_purpose()`.
//!   Decision: refuses missing `delivery_purpose` on `Issue` or `Reissue`, extraneous `Some(purpose)` on `Setup`, `Encapsulate`, or `Decapsulate`, and mismatched `(Issue, Grant | Resale)` or `(Reissue, Mint | Replacement)` combinations.
//!   Dependency: `KemStagePlanParams::admits_operation_purpose` from [`kem_port::declaration`] over [`protocol_products::delivery_statements`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::IncompatibleOperationDeliveryPurpose { operation: stage_plan_params.operation, delivery_purpose: stage_plan_params.delivery_purpose })`.
//! - `BRANCH-STAGE-PLAN-ADMIT-ASSET-OPERATION-AND-COMMIT-MODE`:
//!   Condition: `stage_plan_params.identity_scope == IdentityScope::Asset` and `stage_plan_params.admits_operation_purpose()`.
//!   Decision: admits the asset-scope stage plan parameters and resolves `stage_plan_params.expected_single_use_commit_mode()` (`None` on `Setup`, `Encapsulate`, and `Decapsulate`; `Some(SingleUseCommitMode::OutputEmission)` on `(Issue, Some(Mint | Replacement))` and `(Reissue, Some(Resale))`; `Some(SingleUseCommitMode::HolderAssistedGrantEmission)` on `(Reissue, Some(Grant))` per `CD-08`).
//!   Dependency: `KemStagePlanParams::expected_single_use_commit_mode` from [`kem_port::declaration`] over [`boundary_wrappers::single_use_wrapper`] and [`protocol_products::delivery_statements`].
//!   Outcome: returns `Ok(expected_commit_mode)`.
//! - `BRANCH-SUITE-COMPATIBILITY-ADMITTED`:
//!   Condition: `admits_suite_kdf`, `admits_sidecar_wrap_suite`, `admits_chain_forms`, `admits_verifier_form`, or `admits_statement_version` is evaluated on `SuiteKdfIdentifier::Kmac256`, `SidecarWrapSuiteIdentifier::Kmac256OptionH1`, `SuiteChainFormsIdentifier::Evm` or `ChainPq`, `VerifierForm::Lnp22VeCat5RegimeB` or `Lnp22VeCat5RegimeA`, or `DeliveryStatementVersion::UnchainedLnp22`.
//!   Decision: delegates suite KDF, sidecar-wrap, chain-forms, and verifier-form compatibility with `CredentialForm::C12MpCat5Asset` to `self.kem_declaration` and admits `DeliveryStatementVersion::UnchainedLnp22`.
//!   Dependency: `KemMemberDeclaration::admits_suite_kdf`, `admits_sidecar_wrap_suite`, `admits_chain_forms`, and `admits_verifier_form` from [`kem_port::declaration`] over [`protocol_products::compatibility_suite`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::delivery_statements`].
//!   Outcome: returns `true`.
//! - `BRANCH-SUITE-COMPATIBILITY-REFUSED`:
//!   Condition: `admits_suite_kdf`, `admits_sidecar_wrap_suite`, `admits_verifier_form`, or `admits_statement_version` is evaluated on classical `SuiteKdfIdentifier::Blake3Keyed`, `SidecarWrapSuiteIdentifier::Blake3KeyedClassical`, Category 3 / `Alternative D` / classical `Schnorr*` `VerifierForm` variants, or `DeliveryStatementVersion::ChainedSchnorr` / `AlternativeDConjunctive`.
//!   Decision: closed suite-compatibility predicate fails closed so Category 5 `C12-MP` never composes with classical KDFs, pairing/chained statements, or mismatched verifier regimes.
//!   Dependency: `KemMemberDeclaration::admits_suite_kdf`, `admits_sidecar_wrap_suite`, and `admits_verifier_form` from [`kem_port::declaration`] over [`protocol_products::compatibility_suite`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::delivery_statements`].
//!   Outcome: returns `false`.
//! - `BRANCH-INNER-ENTROPY-DECLARATION-NARROWING-REFUSED`:
//!   Condition: `admit_inner_entropy_declaration(&self, entropy_declaration)` receives an `EntropyDeclaration` whose `draw_bounds()` does not enclose `32..=512` bytes.
//!   Decision: matches `entropy_declaration.identifier()` exhaustively on `EntropyIdentifier::Os`, invokes `entropy_declaration.try_with_handle_scope(self.inner_selections.entropy_handle_scope())`, refuses widening beyond the service-read or member draw bounds, and surfaces `EntropyDeclarationError` intact.
//!   Dependency: `EntropyDeclaration::identifier` and `EntropyDeclaration::try_with_handle_scope` from [`entropy_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::EntropyDeclaration(error))`.
//! - `BRANCH-INNER-ENTROPY-DECLARATION-SCOPED-ADMITTED`:
//!   Condition: `admit_inner_entropy_declaration(&self, entropy_declaration)` receives an `EntropyDeclaration` (`EntropyIdentifier::Os`) whose `draw_bounds()` encloses `32..=512` bytes.
//!   Decision: matches `entropy_declaration.identifier()` exhaustively on `EntropyIdentifier::Os` and narrows `entropy_declaration` to `self.inner_selections.entropy_handle_scope()` (`32..=512` bytes) via `EntropyDeclaration::try_with_handle_scope`.
//!   Dependency: `EntropyDeclaration::identifier` and `EntropyDeclaration::try_with_handle_scope` from [`entropy_port::declaration`].
//!   Outcome: returns `Ok(scoped_entropy_declaration)`.
//! - `BRANCH-INNER-HASHING-DECLARATION-REFUSED`:
//!   Condition: `admit_inner_hashing_declaration(&self, hashing_declaration)` receives a `HashingMemberDeclaration` where in check order `identifier() != self.inner_selections.hashing_member()`, `security_tier() != self.inner_selections.hashing_security_tier()`, `!accepted_customization_modes().contains(&self.inner_selections.hashing_customization_mode())`, `!accepted_byte_input_roles().contains(&self.inner_selections.hashing_byte_input_role())`, or `max_xof_output_bytes() < self.inner_selections.min_hashing_xof_ceiling_bytes() || max_secret_xof_output_bytes() < self.inner_selections.min_hashing_xof_ceiling_bytes()`.
//!   Decision: refuses classical, sub-Category-5, uncustomized, role-restricted, or under-capacity inner hashing declarations before collaborator construction (`CR-08`).
//!   Dependency: `HashingMemberDeclaration` accessors from [`hashing_port::declaration`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::UnexpectedHashingMember { .. })`, `Err(C12MpCat5DeclarationError::InsufficientHashingSecurityTier { .. })`, `Err(C12MpCat5DeclarationError::UnsupportedHashingCustomization { .. })`, `Err(C12MpCat5DeclarationError::UnsupportedHashingInputRole { .. })`, or `Err(C12MpCat5DeclarationError::InsufficientHashingXofCeiling { required_min_bytes: self.inner_selections.min_hashing_xof_ceiling_bytes(), actual_public_xof_bytes: hashing_declaration.max_xof_output_bytes(), actual_secret_xof_bytes: hashing_declaration.max_secret_xof_output_bytes() })`.
//! - `BRANCH-INNER-HASHING-DECLARATION-ADMITTED`:
//!   Condition: `admit_inner_hashing_declaration(&self, hashing_declaration)` receives a `HashingMemberDeclaration` for `HashingIdentifier::CtMerkle` satisfying `PostQuantumCategory5`, `DomainSeparated`, `DomainMessage`, and `>= 131_072`-byte public and secret XOF ceilings.
//!   Decision: admits the Category 5 inner `hashing-port` declaration (`CR-08`).
//!   Dependency: `HashingMemberDeclaration` accessors from [`hashing_port::declaration`].
//!   Outcome: returns `Ok(HashingIdentifier::CtMerkle)`.
//! - `BRANCH-INNER-KDF-DECLARATION-REFUSED`:
//!   Condition: `admit_inner_kdf_declaration(&self, kdf_declaration)` receives a `KdfMemberDeclaration` where in check order `member() != self.inner_selections.kdf_member()`, `!accepted_operation_modes().contains(&self.inner_selections.kdf_operation_mode())`, `!accepted_domain_profiles().contains(&self.inner_selections.kdf_domain_profile())`, `min_output_bytes() > C12_MP_ENCAPSULATED_KEY_BYTES || max_output_bytes() < C12_MP_ENCAPSULATED_KEY_BYTES` (`64`), or `!required_cross_slot_relations().contains(&self.inner_selections.kdf_cross_slot_relation())`.
//!   Decision: refuses classical `Blake3Keyed` or capability-deficient inner KDF declarations before collaborator construction, recording `(C12_MP_ENCAPSULATED_KEY_BYTES, min_output_bytes(), max_output_bytes())` when the declaration's output interval excludes `64` bytes (`CR-08`).
//!   Dependency: `KdfMemberDeclaration` accessors from [`kdf_port::declaration`] and `C12_MP_ENCAPSULATED_KEY_BYTES` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::UnexpectedKdfMember { .. })`, `Err(C12MpCat5DeclarationError::UnsupportedKdfOperationMode { .. })`, `Err(C12MpCat5DeclarationError::UnsupportedKdfDomainProfile { .. })`, `Err(C12MpCat5DeclarationError::IncompatibleKdfOutputBounds { required_bytes: C12_MP_ENCAPSULATED_KEY_BYTES, min_output_bytes: kdf_declaration.min_output_bytes(), max_output_bytes: kdf_declaration.max_output_bytes() })`, or `Err(C12MpCat5DeclarationError::MissingKdfCrossSlotRelation { .. })`.
//! - `BRANCH-INNER-KDF-DECLARATION-ADMITTED`:
//!   Condition: `admit_inner_kdf_declaration(&self, kdf_declaration)` receives a `KdfMemberDeclaration` for `KdfIdentifier::Kmac256` admitting `DomainSeparatedDerivation`, `KemEncapsulatedKey`, `64`-byte (`512`-bit) outputs, and `KemEncapsulatedLatticeWidthAndForm`.
//!   Decision: admits the Category 5 Option H1 inner `kdf-port` declaration (`CR-08`).
//!   Dependency: `KdfMemberDeclaration` accessors from [`kdf_port::declaration`].
//!   Outcome: returns `Ok(KdfIdentifier::Kmac256)`.
//!
//! Branches (`resolve_c12_mp_cat5_declaration`):
//! - `BRANCH-RESOLVE-REFUSE-MEMBER-SELECTION-MISMATCH`:
//!   Condition: `resolve_c12_mp_cat5_declaration(deps, params, payload)` is invoked with `params.expected_member != KemIdentifier::C12MpCat5` (such as `C12MpCat3`, `DualC12Bls12_381`, or any `Bb1*` member from [`kem_port::declaration`]).
//!   Decision: refuses mismatched member selection ahead of resolving `KemMemberDeclaration` or `C12MpCat5InnerSelections` so a foreign KEM member's pre-fold declaration query never resolves to `C12MpCat5Declaration`.
//!   Dependency: closed `KemIdentifier` equality from [`kem_port::declaration`] and `C12MpCat5Settings::member_identifier` from [`crate::settings`].
//!   Outcome: returns `Err(C12MpCat5DeclarationError::MemberSelectionMismatch { expected: payload.settings.member_identifier(), actual: params.expected_member })`.
//! - `BRANCH-RESOLVE-STATIC-DECLARATION-ADMITTED`:
//!   Condition: `resolve_c12_mp_cat5_declaration(deps, params, payload)` is invoked with `params.expected_member == KemIdentifier::C12MpCat5` and boundary-admitted zero-setting `payload.settings` (`C12MpCat5Settings` from [`crate::settings`]).
//!   Decision: resolves `KemIdentifier::C12MpCat5.canonical_declaration()` from [`kem_port::declaration`] (surfacing any `KemDeclarationError` intact via `C12MpCat5DeclarationError::KemDeclaration`), constructs `EntropyDrawBounds` (`1..=4_096` and `32..=512`) and `EntropyHandleScope::try_new` over [`entropy_port::declaration`] (surfacing any `EntropyDeclarationError` intact via `C12MpCat5DeclarationError::EntropyDeclaration`), validates and seals `C12MpCat5InnerSelections::try_new` over the canonical Category 5 inner-selection constants and `C12MpCat5Declaration::try_new(C12MpCat5DeclarationConstructorParams { settings: payload.settings, kem_declaration, inner_selections })`, and wraps the declaration in `ResolveC12MpCat5DeclarationSuccessReturn` (`CD-08`, `CR-08`).
//!   Dependency: `C12MpCat5Settings::member_identifier` from [`crate::settings`], `KemIdentifier::canonical_declaration` from [`kem_port::declaration`], `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new` from [`entropy_port::declaration`], `C12MpCat5InnerSelections::try_new`, and `C12MpCat5Declaration::try_new`.
//!   Outcome: returns `Ok(ResolveC12MpCat5DeclarationSuccessReturn { declaration })`.
//!
//! Branches (`C12MpCat5DeclarationError::fmt` for `std::fmt::Display` and `C12MpCat5DeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `C12MpCat5DeclarationError` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free human-readable diagnostic from canonical identifier `name()` spellings (`C12MpCat5DeclarationDomain::name`, `C12MpCat5InnerFamily::name`, `KemIdentifier::name`, `KemOperation::name`, `IdentityScope::name`, `DeliveryPurpose::name`, `HashingIdentifier::name`, `HashingSecurityTier::name`, `HashingCustomizationMode::name`, `HashingByteInputRole::name`, `HashingOperationKind::name`, `KdfIdentifier::name`, `KdfOperationMode::name`, `KdfDomainProfile::name`, `KdfOutputWidthKind::name`, `KdfCrossSlotRelation::name`),
//!   wire codes, `KdfOutputWidthDescriptor::byte_length`, byte-width bounds, or delegated `KemDeclarationError::fmt` and `EntropyDeclarationError::fmt` alone, omitting `Debug` identifier text and raw secret bytes.
//!   Dependency: closed identifier `name` methods and `KdfOutputWidthDescriptor::{kind, byte_length}` across [`kem_port::declaration`], [`protocol_products::credential_forms`], [`protocol_products::delivery_statements`], [`hashing_port::declaration`], and [`kdf_port::declaration`], `KemDeclarationError::fmt`, `EntropyDeclarationError::fmt` from [`entropy_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE`:
//!   Condition: `C12MpCat5DeclarationError` is inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` returns `Some(inner)` on `C12MpCat5DeclarationError::KemDeclaration(inner)` and `C12MpCat5DeclarationError::EntropyDeclaration(inner)` so callers recover wrapped upstream errors intact by reference, and returns `None` on every variant originating directly in `concrete-kem-c12-mp-cat5/declaration`.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (canonical closed-set ordering across `C12MpCat5DeclarationDomain`, `C12MpCat5InnerFamily`, `C12MpCat5InnerSelections`, `C12MpCat5Declaration`, `ResolveC12MpCat5DeclarationDeps`, `ResolveC12MpCat5DeclarationParams`, `ResolveC12MpCat5DeclarationPayload`, and `ResolveC12MpCat5DeclarationSuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set and ordered values in `declaration` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `C12MpCat5DeclarationDomain` and `C12MpCat5InnerFamily` strictly in declaration and ascending `wire_code` order matching their `ALL` slices, and orders `C12MpCat5InnerSelections`, `C12MpCat5Declaration`, `ResolveC12MpCat5DeclarationDeps`, `ResolveC12MpCat5DeclarationParams`, `ResolveC12MpCat5DeclarationPayload`, and `ResolveC12MpCat5DeclarationSuccessReturn` deterministically by their declared fields.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

use std::collections::BTreeSet;

use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyHandleScope,
    EntropyHandleScopeConstructorParams, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    MIN_ENTROPY_DRAW_BYTE_LENGTH,
};

mod error_fmt;
mod inner_selections;
mod interface;
mod interface_error;
mod member_declaration;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_collaborators_and_resolve;
#[cfg(test)]
mod test_declaration;
#[cfg(test)]
mod test_errors;
#[cfg(test)]
mod test_inner_selections;
#[cfg(test)]
mod test_inner_selections_kdf_and_forms;

pub use self::interface::{
    C12_MP_CAT5_CAPABILITY_CHOICE, C12_MP_CAT5_CREDENTIAL_FORM, C12_MP_CAT5_DECLARATION_MEMBER,
    C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE, C12_MP_CAT5_HASHING_INPUT_ROLE,
    C12_MP_CAT5_HASHING_OPERATIONS, C12_MP_CAT5_HASHING_SECURITY_TIER, C12_MP_CAT5_IDENTITY_SCOPE,
    C12_MP_CAT5_INNER_ENTROPY_MEMBER, C12_MP_CAT5_INNER_HASHING_MEMBER,
    C12_MP_CAT5_INNER_KDF_MEMBER, C12_MP_CAT5_KDF_CROSS_SLOT_RELATION,
    C12_MP_CAT5_KDF_ENCAPS_PROFILE, C12_MP_CAT5_KDF_ENCAPS_WIDTH, C12_MP_CAT5_KDF_OPERATION_MODE,
    C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
    C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES, C12_MP_CAT5_STATEMENT_FORM,
    C12_MP_CAT5_SUITE_CONSTRUCTION, C12MpCat5Declaration, C12MpCat5DeclarationConstructReturn,
    C12MpCat5DeclarationConstructorParams, C12MpCat5DeclarationDomain,
    C12MpCat5DeclarationDomainAdmissionReturn, C12MpCat5DeclarationError,
    C12MpCat5EntropyDrawFormReturn, C12MpCat5EntropyRequestFormReturn,
    C12MpCat5HashingAdmissionReturn, C12MpCat5InnerFamily, C12MpCat5InnerFamilyAdmissionReturn,
    C12MpCat5InnerSelections, C12MpCat5InnerSelectionsConstructReturn,
    C12MpCat5InnerSelectionsConstructorParams, C12MpCat5KdfAdmissionReturn,
    C12MpCat5OutputFormsReturn, C12MpCat5ScopedEntropyDeclarationReturn,
    C12MpCat5StagePlanAdmissionReturn, ResolveC12MpCat5DeclarationDeps,
    ResolveC12MpCat5DeclarationErrorReturn, ResolveC12MpCat5DeclarationFn,
    ResolveC12MpCat5DeclarationParams, ResolveC12MpCat5DeclarationPayload,
    ResolveC12MpCat5DeclarationReturn, ResolveC12MpCat5DeclarationSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    C12MpCat5DeclarationConstructorParamsOverrides,
    C12MpCat5InnerSelectionsConstructorParamsOverrides, ResolveC12MpCat5DeclarationDepsOverrides,
    ResolveC12MpCat5DeclarationParamsOverrides, ResolveC12MpCat5DeclarationPayloadOverrides,
    ResolveC12MpCat5DeclarationSuccessReturnOverrides, build_c12_mp_cat5_declaration,
    build_c12_mp_cat5_declaration_constructor_params, build_c12_mp_cat5_inner_selections,
    build_c12_mp_cat5_inner_selections_constructor_params,
    build_resolve_c12_mp_cat5_declaration_deps, build_resolve_c12_mp_cat5_declaration_params,
    build_resolve_c12_mp_cat5_declaration_payload,
    build_resolve_c12_mp_cat5_declaration_success_return, mock_resolve_c12_mp_cat5_declaration,
};

impl C12MpCat5DeclarationDomain {
    /// Complete ordered array of all closed [`C12MpCat5DeclarationDomain`] variants.
    pub const ALL: [Self; 2] = [Self::Domain, Self::InnerFamily];

    /// Total canonical lowercase snake-case spelling for this declaration domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::InnerFamily => "inner_family",
        }
    }

    /// Admits boundary text into its owning closed [`C12MpCat5DeclarationDomain`] variant.
    pub fn try_from_name(name: &str) -> C12MpCat5DeclarationDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(C12MpCat5DeclarationError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`, `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::InnerFamily => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning closed [`C12MpCat5DeclarationDomain`] variant (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> C12MpCat5DeclarationDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(C12MpCat5DeclarationError::UnknownWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl TryFrom<&str> for C12MpCat5DeclarationDomain {
    type Error = C12MpCat5DeclarationError;

    fn try_from(value: &str) -> C12MpCat5DeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for C12MpCat5DeclarationDomain {
    type Error = C12MpCat5DeclarationError;

    fn try_from(value: u8) -> C12MpCat5DeclarationDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl C12MpCat5InnerFamily {
    /// Complete ordered array of all three closed [`C12MpCat5InnerFamily`] variants (`CR-08`).
    pub const ALL: [Self; 3] = [Self::Entropy, Self::Hashing, Self::Kdf];

    /// Total canonical lowercase snake-case spelling for this inner collaborator family.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Entropy => "entropy_port",
            Self::Hashing => "hashing_port",
            Self::Kdf => "kdf_port",
        }
    }

    /// Admits boundary text into its owning closed [`C12MpCat5InnerFamily`] variant.
    pub fn try_from_name(name: &str) -> C12MpCat5InnerFamilyAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(C12MpCat5DeclarationError::UnknownIdentifierName {
            domain: C12MpCat5DeclarationDomain::InnerFamily,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`, `0_u8` reserved outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Entropy => 1_u8,
            Self::Hashing => 2_u8,
            Self::Kdf => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning closed [`C12MpCat5InnerFamily`] variant (`0_u8` refused).
    pub fn try_from_wire_code(wire_code: u8) -> C12MpCat5InnerFamilyAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(C12MpCat5DeclarationError::UnknownWireCode {
            domain: C12MpCat5DeclarationDomain::InnerFamily,
            wire_code,
        })
    }
}

impl TryFrom<&str> for C12MpCat5InnerFamily {
    type Error = C12MpCat5DeclarationError;

    fn try_from(value: &str) -> C12MpCat5InnerFamilyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for C12MpCat5InnerFamily {
    type Error = C12MpCat5DeclarationError;

    fn try_from(value: u8) -> C12MpCat5InnerFamilyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

/// Resolves the validated static [`C12MpCat5Declaration`] for `KemIdentifier::C12MpCat5` from an admitted zero-setting [`crate::settings::C12MpCat5Settings`] payload (`CD-08`, `CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, BRANCH-RESOLVE-STATIC-DECLARATION-ADMITTED, BRANCH-RESOLVE-REFUSE-MEMBER-SELECTION-MISMATCH
/// // Contract: resolve_c12_mp_cat5_declaration seals the canonical Category 5 C12-MP declaration for KemIdentifier::C12MpCat5 and refuses mismatched member selections closed.
/// // Arrange: zero-setting C12MpCat5Settings, ResolveC12MpCat5DeclarationDeps, C12MpCat5 params, and DualC12Bls12_381 params.
/// // Act: invoke resolve_c12_mp_cat5_declaration on both parameter records.
/// // Assert: C12MpCat5 resolves Ok with Asset scope and zero pairing collaborators, and DualC12Bls12_381 returns Err(MemberSelectionMismatch).
/// use concrete_kem_c12_mp_cat5::declaration::{
///     C12MpCat5DeclarationError, ResolveC12MpCat5DeclarationDeps,
///     ResolveC12MpCat5DeclarationParams, ResolveC12MpCat5DeclarationPayload,
///     resolve_c12_mp_cat5_declaration,
/// };
/// use concrete_kem_c12_mp_cat5::settings::{
///     C12MpCat5Settings, C12MpCat5SettingsConstructorParams,
/// };
/// use kem_port::declaration::KemIdentifier;
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let settings = C12MpCat5Settings::try_new(C12MpCat5SettingsConstructorParams {
///     expected_member: KemIdentifier::C12MpCat5,
///     raw_document: serde_json::json!({}),
/// })
/// .expect("empty JSON object satisfies zero-setting admission");
/// let deps = ResolveC12MpCat5DeclarationDeps {};
/// let payload = ResolveC12MpCat5DeclarationPayload { settings };
///
/// // Act
/// let admitted = resolve_c12_mp_cat5_declaration(
///     &deps,
///     ResolveC12MpCat5DeclarationParams {
///         expected_member: KemIdentifier::C12MpCat5,
///     },
///     payload,
/// )?;
/// let refused = resolve_c12_mp_cat5_declaration(
///     &deps,
///     ResolveC12MpCat5DeclarationParams {
///         expected_member: KemIdentifier::DualC12Bls12_381,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(admitted.declaration.identity_scope(), IdentityScope::Asset);
/// assert!(!admitted.declaration.uses_pairing_collaborators());
/// assert_eq!(
///     refused,
///     Err(C12MpCat5DeclarationError::MemberSelectionMismatch {
///         expected: KemIdentifier::C12MpCat5,
///         actual: KemIdentifier::DualC12Bls12_381,
///     })
/// );
/// # Ok::<(), C12MpCat5DeclarationError>(())
/// ```
pub fn resolve_c12_mp_cat5_declaration(
    deps: &ResolveC12MpCat5DeclarationDeps,
    params: ResolveC12MpCat5DeclarationParams,
    payload: ResolveC12MpCat5DeclarationPayload,
) -> ResolveC12MpCat5DeclarationReturn {
    let _ = deps;
    let expected = payload.settings.member_identifier();
    if params.expected_member != expected {
        return Err(C12MpCat5DeclarationError::MemberSelectionMismatch {
            expected,
            actual: params.expected_member,
        });
    }

    let kem_declaration = expected
        .canonical_declaration()
        .map_err(C12MpCat5DeclarationError::KemDeclaration)?;

    let member_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: MIN_ENTROPY_DRAW_BYTE_LENGTH,
        max_draw_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
    })
    .map_err(C12MpCat5DeclarationError::EntropyDeclaration)?;

    let entropy_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
        max_draw_byte_length: C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES,
    })
    .map_err(C12MpCat5DeclarationError::EntropyDeclaration)?;

    let entropy_handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
        member_draw_bounds,
        holder_draw_bounds: entropy_draw_bounds,
    })
    .map_err(C12MpCat5DeclarationError::EntropyDeclaration)?;

    let inner_selections =
        C12MpCat5InnerSelections::try_new(C12MpCat5InnerSelectionsConstructorParams {
            declared_families: BTreeSet::from(C12MpCat5InnerFamily::ALL),
            entropy_member: C12_MP_CAT5_INNER_ENTROPY_MEMBER,
            entropy_draw_bounds,
            entropy_handle_scope,
            hashing_member: C12_MP_CAT5_INNER_HASHING_MEMBER,
            hashing_security_tier: C12_MP_CAT5_HASHING_SECURITY_TIER,
            hashing_customization_mode: C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE,
            hashing_byte_input_role: C12_MP_CAT5_HASHING_INPUT_ROLE,
            hashing_operations: BTreeSet::from(C12_MP_CAT5_HASHING_OPERATIONS),
            min_hashing_xof_ceiling_bytes: C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES,
            kdf_member: C12_MP_CAT5_INNER_KDF_MEMBER,
            kdf_operation_mode: C12_MP_CAT5_KDF_OPERATION_MODE,
            kdf_domain_profile: C12_MP_CAT5_KDF_ENCAPS_PROFILE,
            kdf_output_width: C12_MP_CAT5_KDF_ENCAPS_WIDTH,
            kdf_cross_slot_relation: C12_MP_CAT5_KDF_CROSS_SLOT_RELATION,
        })?;

    let declaration = C12MpCat5Declaration::try_new(C12MpCat5DeclarationConstructorParams {
        settings: payload.settings,
        kem_declaration,
        inner_selections,
    })?;

    Ok(ResolveC12MpCat5DeclarationSuccessReturn { declaration })
}
