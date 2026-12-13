//! Generic depth-one Boneh–Boyen credential KEM algebraic capability over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`pairing_capability::pairing_trait`], and [`hash_to_scalar_capability::scalar_hash_trait`].
//!
//! This folder sits in the upstream pure-Rust algebraic-capability package `pairing-protocol-capability` strictly below
//! classical Boneh–Boyen KEM concretes, `Alternative D` dual-KEM combiner concretes, and sibling pairing-protocol prover
//! folders, with zero process-boundary dependencies and zero family-port coupling. It operates over owned algebraic and
//! boundary-product value types generic over `P: IPairingCapability` from [`pairing_capability::pairing_trait`] and
//! `H: IHashToScalarCapability` from [`hash_to_scalar_capability::scalar_hash_trait`]: no pairing element or scalar value
//! crosses a family boundary outside an owning product wrapper's canonical encoding from
//! [`protocol_products::credential_forms`] or [`protocol_products::capsule_and_key_forms`], secret and single-use material
//! stays confined inside `SecretWrapper` from [`boundary_wrappers::secret_wrapper`] and move-only `SingleUseWrapper` from
//! [`boundary_wrappers::single_use_wrapper`], and every transient `P::Scalar` or secret staging buffer is scrubbed via
//! `zeroize::Zeroize` before exit.
//!
//! Requirements:
//! - `CR-08`
//! - `CD-08`
//!
//! Architectural surface — constants and closed identifiers:
//! - Domain-separation tags and identity byte bounds: `BB1_ASSET_IDENTITY_DOMAIN_TAG`
//!   (`"chaintorrent.bb1-kem.identity.asset.v1"`), `BB1_ENTITLEMENT_IDENTITY_DOMAIN_TAG`
//!   (`"chaintorrent.bb1-kem.identity.entitlement.v1"`), `MIN_BB1_IDENTITY_COMPONENT_BYTES` (`1`),
//!   `MAX_BB1_IDENTITY_COMPONENT_BYTES` (`512`), `BN254_COMPRESSED_BB1_CAPSULE_BYTES` (`128`, `64 + 32 + 32`), and
//!   `BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES` (`192`, `96 + 48 + 48`).
//! - Closed typed identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), never carried or compared as text
//!   between boundaries:
//!   - `Bb1KemIdentifierDomain` (`ReissuePurpose`, `CoinRole`) exposing `ALL`, `const fn name(self) -> &'static str`
//!     (`"reissue_purpose"`, `"coin_role"`), `const fn tag(self) -> u8` (`1_u8`, `2_u8`), and boundary text admission
//!     `try_from_name(name: &str) -> Bb1KemIdentifierDomainAdmissionReturn` (`TryFrom<&str>`).
//!   - `Bb1ReissuePurpose` (`SaleTransfer`, `HolderAssistedGrant`) exposing `ALL`, `const fn name(self) -> &'static str`
//!     (`"sale_transfer"`, `"holder_assisted_grant"`), `const fn tag(self) -> u8` (`1_u8`, `2_u8`),
//!     `try_from_name(name: &str) -> Bb1ReissuePurposeAdmissionReturn` (`TryFrom<&str>`),
//!     `const fn admits_identity_scope(self, scope: IdentityScope) -> bool` admitting both `AssetScope` and
//!     `EntitlementScope` under `SaleTransfer` while delegating `HolderAssistedGrant` to
//!     `IdentityScope::admits_holder_assisted_grant` from [`protocol_products::credential_forms`] (`CD-08`), and
//!     `const fn single_use_commit_mode(self) -> SingleUseCommitMode` mapping `SaleTransfer` to
//!     `SingleUseCommitMode::OutputEmission` and `HolderAssistedGrant` to
//!     `SingleUseCommitMode::HolderAssistedGrantEmission` from [`boundary_wrappers::single_use_wrapper`].
//!   - `Bb1CoinRole` (`MasterScalarAlpha`, `GeneratorU0`, `GeneratorU1`, `IssuanceScalarR`, `RerandomizationScalarS`,
//!     `EncapsulationScalarT`) exposing `ALL`, `const fn name(self) -> &'static str` (`"master_scalar_alpha"`,
//!     `"generator_u0"`, `"generator_u1"`, `"issuance_scalar_r"`, `"rerandomization_scalar_s"`, `"encapsulation_scalar_t"`),
//!     `const fn tag(self) -> u8` (`1_u8..=6_u8`), and `try_from_name(name: &str) -> Bb1CoinRoleAdmissionReturn`
//!     (`TryFrom<&str>`).
//!
//! Architectural surface — capability trait, generic implementation, value types, errors, and `test-support`:
//! - Collaborator-admitting capability adapter `Bb1KemCapability<P, H>` (`P: IPairingCapability`,
//!   `H: IHashToScalarCapability`) constructed exclusively through
//!   `Bb1KemCapability::try_new(params: Bb1KemCapabilityConstructorParams<P, H>) -> Bb1KemCapabilityTryNewReturn<P, H>`
//!   (`Result<Bb1KemCapability<P, H>, Bb1KemError>` over `expected_curve: PairingCurveIdentifier`,
//!   `expected_hash_algorithm: HashToScalarAlgorithmId`, `pairing: P`, and `scalar_hash: H`), enforcing
//!   `admit_pairing_collaborator` from [`pairing_capability::pairing_trait`] and `IHashToScalarCapability::algorithm_id` from
//!   [`hash_to_scalar_capability::scalar_hash_trait`] ahead of any algebraic evaluation.
//! - Owned algebraic, reference, and output value types carrying only the type parameters their fields depend on:
//!   - Setup and parameter-set decoding: `Bb1PublicGeneratorsPayload<'a>` (`FromSecretCoins { u0_coin: &'a SecretWrapper,
//!     u1_coin: &'a SecretWrapper }`, `PrecomputedPoints { u0_evm_bytes: &'a [u8], u1_evm_bytes: &'a [u8] }`),
//!     `Bb1DecodedParameterSet<G1, G2>` (`credential_form`, `identity_scope`, `curve`, `g1`, `u0`, `u1`, `g2`, `hpub`), and
//!     `Bb1SetupSuccessReturn<G1, G2>` (`credential_form`, `identity_scope`, `curve`, `g1`, `u0`, `u1`, `g2`, `hpub`,
//!     `g1_evm_bytes`, `u0_evm_bytes`, `u1_evm_bytes`, `g2_evm_bytes`, `hpub_evm_bytes`, and `master_scalar_alpha: SecretWrapper`
//!     under `SecretMaterialKind::IssuanceSecret`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - Identity target binding: `Bb1IdentityTarget<'a>` (`Asset { asset_id_bytes: &'a [u8] }` with `target_scope() ->
//!     IdentityScope::AssetScope`; `Entitlement { asset_id_bytes: &'a [u8], entitlement_id_bytes: &'a [u8] }` with
//!     `target_scope() -> IdentityScope::EntitlementScope`) and `Bb1BoundIdentity<S, G1>` (`credential_form`,
//!     `identity_scope`, `curve`, `identity_scalar_i: S`, `target_point_f_i: G1`, `target_point_f_i_evm_bytes: Vec<u8>`).
//!   - Borrowed credential and capsule inputs: `Bb1CredentialRef<'a>` (`MultiUse(&'a CredentialProduct)`,
//!     `SingleUse(&'a SingleUseCredentialProduct)`, `RawPoints { point_a_g1: &'a SecretWrapper,
//!     point_b_g2: &'a SecretWrapper }`) and `Bb1CapsuleRef<'a>` (`Product(&'a CapsuleProduct)`,
//!     `CompressedBytes(&'a [u8])`).
//!   - Material and product outputs: `Bb1IssuedMaterial` (`point_a_g1`, `point_b_g2` under
//!     `SecretMaterialKind::DecryptedCredential`; `master_scalar_alpha_witness`, `issuance_scalar_r_witness` under
//!     `SecretMaterialKind::ProtocolWitness`), `Bb1IssueSuccessReturn` (`credential: SingleUseCredentialProduct`,
//!     `reissue_witness: ReissueWitnessProduct`, `commit_receipt: SingleUseCommitReceipt`), `Bb1ReissuedMaterial`
//!     (`point_a_g1`, `point_b_g2`, `rerandomization_scalar_s_witness`), `Bb1ReissueSuccessReturn` (`credential`,
//!     `reissue_witness`, `commit_receipt`), `Bb1CheckCredentialSuccessReturn { is_valid: bool }`,
//!     `Bb1EncapsulatedMaterial` (`point_u_g2_evm_bytes`, `point_v_g1_evm_bytes`, `point_w_g1_evm_bytes`,
//!     `compressed_capsule_bytes`, `gt_key_material: SecretWrapper` under `SecretMaterialKind::DerivedKeyMaterial`),
//!     `Bb1EncapsulateSuccessReturn` (`capsule: CapsuleProduct`, `encapsulated_key: EncapsulatedKeyProduct`,
//!     `compressed_capsule_bytes: Vec<u8>`), `Bb1CheckCapsuleSuccessReturn { is_valid: bool }`,
//!     `Bb1DecapsulatedMaterial { gt_key_material: SecretWrapper }`, and
//!     `Bb1DecapsulateSuccessReturn { encapsulated_key: EncapsulatedKeyProduct }`.
//! - Generic capability trait `IBb1KemCapability: Send + Sync + 'static` with associated type `Pairing: IPairingCapability`,
//!   exposing fixed 3-arity `(&self, params, payload)` methods over named types:
//!   - Metadata and parameter-set validation: `pairing_declaration` (`Bb1DeclarationParams`, `Bb1DeclarationPayload` ->
//!     `PairingCapabilityDeclaration`), `hash_algorithm_id` (`Bb1HashAlgorithmParams`, `Bb1HashAlgorithmPayload` ->
//!     `HashToScalarAlgorithmId`), and `decode_parameter_set` (`Bb1DecodeParameterSetParams { accepted_form }`,
//!     `Bb1DecodeParameterSetPayload<'_> { parameter_set }` -> `Bb1DecodeParameterSetReturn<G1, G2>`).
//!   - Setup, issuance-secret sealing, and identity binding: `setup` (`Bb1SetupParams { credential_form }`,
//!     `Bb1SetupPayload<'_> { master_scalar_coin, public_generators }` -> `Bb1SetupReturn<G1, G2>`),
//!     `seal_issuance_secret` (`Bb1SealIssuanceSecretParams { parameter_set_form }`,
//!     `Bb1SealIssuanceSecretPayload<'_> { parameter_set, master_scalar_alpha }` -> `Bb1SealIssuanceSecretReturn` returning
//!     `Result<IssuanceSecretProduct, Bb1KemError>`), and `bind_identity` (`Bb1BindIdentityParams { parameter_set_form }`,
//!     `Bb1BindIdentityPayload<'_> { parameter_set, target }` -> `Bb1BindIdentityReturn<S, G1>`).
//!   - Issuance, reissuance, and credential verification: `issue_material` (`Bb1IssueMaterialParams { parameter_set_form }`,
//!     `Bb1IssueMaterialPayload<'_, S, G1> { parameter_set, bound_identity, master_scalar_alpha, issuance_coin_r }` ->
//!     `Bb1IssueMaterialReturn`), `issue` (`Bb1IssueParams { parameter_set_form }`,
//!     `Bb1IssuePayload<'_, S, G1> { parameter_set, bound_identity, issuance_secret, issuance_coin_r }` -> `Bb1IssueReturn`
//!     returning `Result<Bb1IssueSuccessReturn, Bb1IssueError>`), `reissue_material`
//!     (`Bb1ReissueMaterialParams { parameter_set_form, purpose }`,
//!     `Bb1ReissueMaterialPayload<'_, S, G1> { parameter_set, bound_identity, point_a_g1, point_b_g2, rerandomization_coin_s }`
//!     -> `Bb1ReissueMaterialReturn`), `reissue` (`Bb1ReissueParams { parameter_set_form, purpose }`,
//!     `Bb1ReissuePayload<'_, S, G1> { parameter_set, bound_identity, credential, rerandomization_coin_s }` ->
//!     `Bb1ReissueReturn` returning `Result<Bb1ReissueSuccessReturn, Bb1ReissueError>`), and `check_credential`
//!     (`Bb1CheckCredentialParams { parameter_set_form }`,
//!     `Bb1CheckCredentialPayload<'_, S, G1> { parameter_set, bound_identity, credential }` -> `Bb1CheckCredentialReturn`).
//!   - Capsule encapsulation, verification, and decapsulation: `encapsulate_material`
//!     (`Bb1EncapsulateMaterialParams { parameter_set_form }`,
//!     `Bb1EncapsulateMaterialPayload<'_> { parameter_set, encapsulation_coin_t }` -> `Bb1EncapsulateMaterialReturn`),
//!     `encapsulate` (`Bb1EncapsulateParams { parameter_set_form }`,
//!     `Bb1EncapsulatePayload<'_> { parameter_set, encapsulation_coin_t }` -> `Bb1EncapsulateReturn`), `check_capsule`
//!     (`Bb1CheckCapsuleParams { parameter_set_form }`, `Bb1CheckCapsulePayload<'_> { parameter_set, capsule }` ->
//!     `Bb1CheckCapsuleReturn`), `decapsulate_material` (`Bb1DecapsulateMaterialParams { parameter_set_form }`,
//!     `Bb1DecapsulateMaterialPayload<'_, S, G1> { parameter_set, bound_identity, credential, capsule }` ->
//!     `Bb1DecapsulateMaterialReturn`), and `decapsulate` (`Bb1DecapsulateParams { parameter_set_form }`,
//!     `Bb1DecapsulatePayload<'_, S, G1> { parameter_set, bound_identity, credential, capsule }` -> `Bb1DecapsulateReturn`).
//! - Uniquely owned thread-safe secret-free error `Bb1KemError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`,
//!   `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error variants: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`,
//!     `CredentialForms(CredentialFormsError)`, `CapsuleAndKeyForms(CapsuleAndKeyFormsError)`,
//!     `PairingCapability(PairingCapabilityError)`, and `ScalarHash(ScalarHashError)`.
//!   - Admission, form, curve, scope, and cross-slot variants:
//!     `UnknownIdentifierName { domain: Bb1KemIdentifierDomain, unrecognized_name: String }`,
//!     `CollaboratorHashAlgorithmMismatch { expected: HashToScalarAlgorithmId, actual: HashToScalarAlgorithmId }`,
//!     `UnsupportedCredentialForm { credential_form: CredentialForm }`,
//!     `CredentialFormCurveMismatch { expected_curve: PairingCurveIdentifier, credential_form: CredentialForm }`,
//!     `CredentialFormDisagreement { expected_form: CredentialForm, actual_form: CredentialForm }`,
//!     `IdentityTargetScopeMismatch { parameter_set_scope: IdentityScope, target_scope: IdentityScope }`,
//!     `HolderAssistedGrantRefusedForScope { scope: IdentityScope }`, and `ParameterSetDigestMismatch`.
//!   - Coin, bound, generator, and Boneh–Boyen algebraic variants:
//!     `SecretCoinMaterialKindMismatch { role: Bb1CoinRole, expected_kind: SecretMaterialKind, actual_kind: SecretMaterialKind }`,
//!     `InvalidSecretCoinByteLength { role: Bb1CoinRole, actual_bytes: usize }`,
//!     `IdentityComponentLengthOutOfBounds { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`,
//!     `InvalidCompressedCapsuleByteLength { expected_bytes: usize, actual_bytes: usize }`,
//!     `ParameterSetGeneratorMismatch { group: PairingGroupIdentifier }`, `IdentityTargetPointIsIdentity`,
//!     `IssuanceSecretPublicKeyMismatch`, `DegenerateCredentialPoint { group: PairingGroupIdentifier }`,
//!     `InvalidCredentialPairingEquation`, and `InvalidCapsulePairingEquation`.
//! - Move-only single-use pre-effect recovery errors `Bb1IssueError` (carrying `reason: Bb1KemError` and
//!   `unconsumed_issuance_secret: IssuanceSecretProduct`, exposing `reason(&self) -> &Bb1KemError` and consuming
//!   `into_unconsumed_issuance_secret(self) -> IssuanceSecretProduct`) and `Bb1ReissueError` (carrying `reason: Bb1KemError`
//!   and `unconsumed_credential: SingleUseCredentialProduct`, exposing `reason(&self) -> &Bb1KemError` and consuming
//!   `into_unconsumed_credential(self) -> SingleUseCredentialProduct`), implementing form-descriptor-only `Debug` and
//!   `Display`, `std::error::Error` (`source` returning `Some(&self.reason)`), `Send + Sync + 'static`, and
//!   `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` and `build_*` builders across all
//!   constructor-params, trait-method `Params`/`Payload`/output structs, recovery errors, and conformance structs (implementing
//!   `Default` manually on generic `Overrides` structs without `Default` bounds on `P`, `H`, or their associated types, and
//!   handing borrows, generic capability instances, and move-only single-use products as leading parameters ahead of
//!   `overrides`), `build_bb1_kem_capability`, `Bb1KemConformanceCheck` (`ALL`, `name`), and reusable four-slot capability
//!   conformance runner
//!   `run_bb1_kem_conformance<P: IPairingCapability, H: IHashToScalarCapability>(deps: &Bb1KemConformanceDeps<P, H>, params: Bb1KemConformanceParams, payload: Bb1KemConformancePayload) -> Bb1KemConformanceReturn`
//!   (`Bb1KemConformanceFn<P, H>`, `mock_run_bb1_kem_conformance`).
//!
//! Branches (`Bb1KemIdentifierDomain`, `Bb1ReissuePurpose`, `Bb1CoinRole`, and `Bb1IdentityTarget` methods):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: any closed variant of `Bb1KemIdentifierDomain`, `Bb1ReissuePurpose`, or
//!   `Bb1CoinRole` is queried via `name(self)` or `tag(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical snake-case `&'static str` spelling and
//!   distinct nonzero `u8` tag.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` tag.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in `ALL` of
//!   `Bb1KemIdentifierDomain`, `Bb1ReissuePurpose`, or `Bb1CoinRole`.
//!   Decision: total spelling scan selects the unique closed variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in `ALL` of the target closed
//!   identifier.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(Bb1KemError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-REISSUE-PURPOSE-SCOPE-AND-COMMIT-MODE`: Condition: caller evaluates
//!   `Bb1ReissuePurpose::admits_identity_scope(self, scope)` or `Bb1ReissuePurpose::single_use_commit_mode(self)`.
//!   Decision: `SaleTransfer` admits both `IdentityScope::AssetScope` and `IdentityScope::EntitlementScope` and maps to
//!   `SingleUseCommitMode::OutputEmission`; `HolderAssistedGrant` delegates scope admission to
//!   `IdentityScope::admits_holder_assisted_grant` (`true` for `AssetScope`, `false` for `EntitlementScope`, `CD-08`) and
//!   maps to `SingleUseCommitMode::HolderAssistedGrantEmission`.
//!   Dependency: `IdentityScope::admits_holder_assisted_grant` from [`protocol_products::credential_forms`] and
//!   `SingleUseCommitMode` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `bool` or `SingleUseCommitMode`.
//! - `BRANCH-IDENTITY-TARGET-SCOPE-PROJECTION`: Condition: caller inspects `Bb1IdentityTarget::target_scope(&self)`.
//!   Decision: exhaustive `match` maps `Bb1IdentityTarget::Asset { .. }` to `IdentityScope::AssetScope` and
//!   `Bb1IdentityTarget::Entitlement { .. }` to `IdentityScope::EntitlementScope`.
//!   Dependency: `IdentityScope` from [`protocol_products::credential_forms`].
//!   Outcome: returns the matching `IdentityScope`.
//!
//! Branches (`Bb1KemError`, `Bb1IssueError`, and `Bb1ReissueError` formatting, `source`, recovery, and test equality):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `Bb1KemError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`name()`), non-secret byte bounds, or inner
//!   secret-free error text without reading or emitting any scalar, credential, witness, or target-group byte.
//!   Dependency: identifier `name` methods and `Display` on callee errors from [`boundary_wrappers::secret_wrapper`],
//!   [`boundary_wrappers::single_use_wrapper`], [`protocol_products::credential_forms`],
//!   [`protocol_products::capsule_and_key_forms`], [`pairing_capability::pairing_trait`], and
//!   [`hash_to_scalar_capability::scalar_hash_trait`].
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATION-AND-LEAF`: Condition: `std::error::Error::source` is queried on `Bb1KemError`.
//!   Decision: returns `Some(inner)` for callee-error variants (`SecretWrapper`, `SingleUseWrapper`, `CredentialForms`,
//!   `CapsuleAndKeyForms`, `PairingCapability`, `ScalarHash`) and `None` for refusals originating in `bb1_kem`.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-RECOVERY-ERROR-DEBUG-DISPLAY-AND-EXTRACT`: Condition: `Bb1IssueError` or `Bb1ReissueError` is formatted via
//!   `Debug` or `Display`, queried via `reason()` or `std::error::Error::source()`, or consumed via
//!   `into_unconsumed_issuance_secret(self)` / `into_unconsumed_credential(self)`.
//!   Decision: renders `reason` alongside the unconsumed product's form-descriptor-only diagnostic summary (`CR-07`),
//!   exposes `&self.reason` as `source()`, or consumes `self` by value to move out the unconsumed single-use product intact.
//!   Dependency: `IssuanceSecretProduct` and `SingleUseCredentialProduct` form-descriptor-only formatting from
//!   [`protocol_products::credential_forms`].
//!   Outcome: writes secret-free diagnostic output, returns `Some(&self.reason)`, or returns unconsumed
//!   `IssuanceSecretProduct` or `SingleUseCredentialProduct` by move.
//! - `BRANCH-TEST-RECOVERY-ERROR-EQ`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `Bb1IssueError` or
//!   `Bb1ReissueError` values are compared via `PartialEq::eq`.
//!   Decision: compares `self.reason == other.reason` and delegates unconsumed single-use product equality to test-only
//!   constant-time equality on `IssuanceSecretProduct` or `SingleUseCredentialProduct`.
//!   Dependency: `Bb1KemError::eq` and test-only `PartialEq::eq` from [`protocol_products::credential_forms`].
//!   Outcome: returns `true` when both `reason` and unconsumed single-use product match and `false` otherwise.
//!
//! Branches (`Bb1KemCapability::try_new`, `IBb1KemCapability::pairing_declaration`, and `IBb1KemCapability::hash_algorithm_id`):
//! - `BRANCH-CAPABILITY-TRY-NEW-PAIRING-REFUSAL`: Condition: `params.pairing.declaration(...)` fails
//!   `admit_pairing_collaborator` against `params.expected_curve`, `params.expected_curve.verifier_form()`,
//!   `params.expected_curve.canonical_target_group_encoding()`, and `params.expected_curve.scalar_modulus_be()`.
//!   Decision: refuses the mismatched pairing collaborator before any group, scalar, or pairing evaluation executes.
//!   Dependency: `IPairingCapability::declaration` and `admit_pairing_collaborator` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError::PairingCapability(error))` unchanged.
//! - `BRANCH-CAPABILITY-TRY-NEW-HASH-ALGORITHM-MISMATCH`: Condition: `admit_pairing_collaborator` succeeds, and
//!   `params.scalar_hash.algorithm_id(...) != params.expected_hash_algorithm`.
//!   Decision: refuses the mismatched scalar-hash collaborator ahead of identity mapping.
//!   Dependency: `IHashToScalarCapability::algorithm_id` from [`hash_to_scalar_capability::scalar_hash_trait`].
//!   Outcome: returns
//!   `Err(Bb1KemError::CollaboratorHashAlgorithmMismatch { expected: params.expected_hash_algorithm, actual })`.
//! - `BRANCH-CAPABILITY-TRY-NEW-ADMITTED`: Condition: `admit_pairing_collaborator` admits `params.pairing` for
//!   `params.expected_curve` and `params.scalar_hash.algorithm_id(...) == params.expected_hash_algorithm`.
//!   Decision: maps `Bn254` to `ScalarFieldModulusId::Bn254ScalarField` and `Bls12_381` to
//!   `ScalarFieldModulusId::Bls12381ScalarField` and constructs `Bb1KemCapability<P, H>`.
//!   Dependency: `admit_pairing_collaborator` from [`pairing_capability::pairing_trait`] and `ScalarFieldModulusId` plus
//!   `IHashToScalarCapability::algorithm_id` from [`hash_to_scalar_capability::scalar_hash_trait`].
//!   Outcome: returns `Ok(Bb1KemCapability)`.
//! - `BRANCH-CAPABILITY-METADATA-PROJECTIONS`: Condition: caller queries `pairing_declaration` or `hash_algorithm_id` on an
//!   admitted `Bb1KemCapability<P, H>`.
//!   Decision: returns the validated `PairingCapabilityDeclaration` or `HashToScalarAlgorithmId` by value.
//!   Dependency: none.
//!   Outcome: returns `PairingCapabilityDeclaration` or `HashToScalarAlgorithmId`.
//!
//! Branches (`IBb1KemCapability::decode_parameter_set`):
//! - `BRANCH-DECODE-PARAM-SET-UNSUPPORTED-FORM`: Condition: `!params.accepted_form.capability_choice().uses_pairing_algebra()`
//!   (`ParameterSetFormDescriptor::C12MpAsset`).
//!   Decision: refuses pure-lattice parameter-set form descriptor before receipt decoding.
//!   Dependency: `ParameterSetFormDescriptor::capability_choice` and `AlgebraicCapabilityChoice::uses_pairing_algebra` from
//!   [`protocol_products::credential_forms`].
//!   Outcome: returns
//!   `Err(Bb1KemError::UnsupportedCredentialForm { credential_form: params.accepted_form.credential_form() })`.
//! - `BRANCH-DECODE-PARAM-SET-CURVE-MISMATCH`: Condition: `params.accepted_form` uses pairing algebra (`BonehBoyen*` or
//!   `AlternativeDDualEntitlement`), and its pairing curve (`Bls12_381` for `BonehBoyenBls12_381*` and
//!   `AlternativeDDualEntitlement`; `Bn254` for `BonehBoyenBn254*`) differs from `self.pairing_declaration(...).curve()`.
//!   Decision: refuses cross-curve parameter-set form ahead of wire or point decoding.
//!   Dependency: `PairingCapabilityDeclaration::curve` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError::CredentialFormCurveMismatch { expected_curve, credential_form })`.
//! - `BRANCH-DECODE-PARAM-SET-RECEIPT-REFUSAL`: Condition: `params.accepted_form` matches `self`'s pairing curve, and
//!   `payload.parameter_set.decode_receipt(ParameterSetProductReceiptParams { accepted_form: params.accepted_form })` fails.
//!   Decision: propagates canonical wire, header, digest, zero-component, or `EIP-2537` padding refusal unchanged.
//!   Dependency: `ParameterSetProduct::decode_receipt` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(Bb1KemError::CredentialForms(error))` unchanged.
//! - `BRANCH-DECODE-PARAM-SET-POINT-DECODE-REFUSAL`: Condition: `ParameterSetProduct::decode_receipt` returns
//!   `ParameterSetView`, and any Boneh–Boyen public element (`g1`, `u0`, `u1` via `decode_g1`; `g2`, `hpub` via `decode_g2`
//!   under `SourceGroupEncodingFormat::EvmPrecompile` and `IdentityPointPolicy::RejectIdentity`) fails field, curve/twist,
//!   prime-subgroup, or non-identity checks.
//!   Decision: refuses off-curve, cofactor-coset, or identity public parameter points.
//!   Dependency: `IPairingCapability::decode_g1` and `IPairingCapability::decode_g2` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError::PairingCapability(error))` unchanged.
//! - `BRANCH-DECODE-PARAM-SET-GENERATOR-MISMATCH`: Condition: `(g1, u0, u1, g2, hpub)` decode into prime-order non-identity
//!   subgroup elements, and `g1 != self.pairing.g1_generator(...)` or `g2 != self.pairing.g2_generator(...)`.
//!   Decision: enforces canonical curve generator binding across parameter sets, recipient keys, and delivery statements.
//!   Dependency: `IPairingCapability::g1_generator` and `IPairingCapability::g2_generator` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError::ParameterSetGeneratorMismatch { group })` naming `G1` or `G2`.
//! - `BRANCH-DECODE-PARAM-SET-VALID`: Condition: `params.accepted_form` matches `self`'s curve, `decode_receipt` succeeds,
//!   all five public elements lie in their non-identity prime subgroups, and `g1` and `g2` equal the canonical generators.
//!   Decision: assembles `Bb1DecodedParameterSet` over the validated group elements and form metadata.
//!   Dependency: `ParameterSetProduct::decode_receipt` from [`protocol_products::credential_forms`] and
//!   `IPairingCapability` point decoders and generators from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1DecodedParameterSet)`.
//!
//! Branches (`IBb1KemCapability::setup` and `IBb1KemCapability::seal_issuance_secret`):
//! - `BRANCH-SETUP-FORM-OR-CURVE-REFUSAL`: Condition: `!params.credential_form.capability_choice().uses_pairing_algebra()`
//!   (`C12MpAsset`) or `params.credential_form`'s pairing curve differs from `self.pairing_declaration(...).curve()`.
//!   Decision: refuses non-pairing or cross-curve `CredentialForm` before inspecting secret coins.
//!   Dependency: `CredentialForm::capability_choice` from [`protocol_products::credential_forms`] and
//!   `PairingCapabilityDeclaration::curve` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError::UnsupportedCredentialForm { credential_form })` or
//!   `Err(Bb1KemError::CredentialFormCurveMismatch { expected_curve, credential_form })`.
//! - `BRANCH-SETUP-COIN-LENGTH-OR-SCALAR-REFUSAL`: Condition: `payload.master_scalar_coin` or either coin in
//!   `Bb1PublicGeneratorsPayload::FromSecretCoins` has byte length outside
//!   `{SCALAR_CANONICAL_BYTES, WIDE_SCALAR_REDUCTION_BYTES}` or fails `decode_secret_scalar` / `reduce_secret_wide_scalar`
//!   under `ScalarZeroPolicy::RequireNonZero`.
//!   Decision: scrubs any already-decoded transient `P::Scalar` via `zeroize::Zeroize` and refuses invalid-width, zero, or
//!   non-canonical setup coins.
//!   Dependency: `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`] and
//!   `IPairingCapability::decode_secret_scalar` / `reduce_secret_wide_scalar` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError::InvalidSecretCoinByteLength { role, actual_bytes })` or
//!   `Err(Bb1KemError::PairingCapability(error))`.
//! - `BRANCH-SETUP-PRECOMPUTED-POINT-REFUSAL`: Condition: `payload.public_generators` is
//!   `Bb1PublicGeneratorsPayload::PrecomputedPoints { u0_evm_bytes, u1_evm_bytes }`, and `u0_evm_bytes` or `u1_evm_bytes`
//!   fails `IPairingCapability::decode_g1` under `SourceGroupEncodingFormat::EvmPrecompile` and
//!   `IdentityPointPolicy::RejectIdentity`.
//!   Decision: zeroizes decoded `alpha` and refuses malformed, off-curve, wrong-subgroup, or identity `u0`/`u1`.
//!   Dependency: `IPairingCapability::decode_g1` from [`pairing_capability::pairing_trait`].
//!   Outcome: zeroizes `alpha` and returns `Err(Bb1KemError::PairingCapability(error))`.
//! - `BRANCH-SETUP-VALID`: Condition: `params.credential_form` matches `self`'s curve, `master_scalar_coin` yields nonzero
//!   `alpha`, and `public_generators` yields non-identity prime-subgroup `u0, u1` (immediately zeroizing `c_0, c_1` under
//!   `FromSecretCoins` so discrete logs among `g1, u0, u1` are erased).
//!   Decision: computes `g1 = g1_generator()`, `g2 = g2_generator()`, and `hpub = g2_mul(&g2, &alpha)`, encodes `(g1, u0,
//!   u1, g2, hpub)` under `SourceGroupEncodingFormat::EvmPrecompile`, wraps `alpha` via `encode_secret_scalar` under
//!   `SecretFormDescriptor::IssuanceSecret { declared_byte_length: SCALAR_CANONICAL_BYTES }`, and zeroizes `alpha`.
//!   Dependency: `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] and `IPairingCapability` generators,
//!   `g1_mul`, `g2_mul`, `encode_g1`, `encode_g2`, and `encode_secret_scalar` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1SetupSuccessReturn)`.
//! - `BRANCH-SEAL-ISSUANCE-SECRET-STANDALONE-FORM-OR-PARAM-SET-REFUSAL`: Condition: `params.parameter_set_form` is
//!   `C12MpAsset` or `AlternativeDDualEntitlement`, or `self.decode_parameter_set` refuses `payload.parameter_set`.
//!   Decision: restricts standalone `IssuanceSecretProduct` sealing to pure `BonehBoyen*` forms and validates
//!   `payload.parameter_set` ahead of secret sealing.
//!   Dependency: `IBb1KemCapability::decode_parameter_set`.
//!   Outcome: returns `Err(Bb1KemError::UnsupportedCredentialForm { credential_form })` or propagates the
//!   `decode_parameter_set` error unchanged.
//! - `BRANCH-SEAL-ISSUANCE-SECRET-MATERIAL-OR-SCALAR-REFUSAL`: Condition: `payload.master_scalar_alpha` has
//!   `material_kind() != SecretMaterialKind::IssuanceSecret`, `declared_byte_length() != SCALAR_CANONICAL_BYTES`, or fails
//!   `IPairingCapability::decode_secret_scalar` under `ScalarZeroPolicy::RequireNonZero`.
//!   Decision: refuses misclassified, wrong-width, zero, or non-canonical issuance scalar before product assembly.
//!   Dependency: `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`] and
//!   `IPairingCapability::decode_secret_scalar` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError::SecretCoinMaterialKindMismatch { .. })`,
//!   `Err(Bb1KemError::InvalidSecretCoinByteLength { .. })`, or `Err(Bb1KemError::PairingCapability(error))`.
//! - `BRANCH-SEAL-ISSUANCE-SECRET-PUBLIC-KEY-MISMATCH`: Condition: `payload.master_scalar_alpha` decodes to nonzero `alpha`,
//!   and `g2_mul(&decoded.g2, &alpha) != decoded.hpub`.
//!   Decision: zeroizes `alpha` and refuses sealing an issuance secret that does not generate `parameter_set`'s `hpub`.
//!   Dependency: `IPairingCapability::g2_mul` from [`pairing_capability::pairing_trait`].
//!   Outcome: zeroizes `alpha` and returns `Err(Bb1KemError::IssuanceSecretPublicKeyMismatch)`.
//! - `BRANCH-SEAL-ISSUANCE-SECRET-VALID`: Condition: `payload.parameter_set` validates as a standalone `BonehBoyen*` form and
//!   `g2_mul(&decoded.g2, &alpha) == decoded.hpub`.
//!   Decision: zeroizes `alpha` and encodes move-only `IssuanceSecretProduct` via `IssuanceSecretProduct::try_new` inheriting
//!   `parameter_set_digest` from the decoded `ParameterSetView`.
//!   Dependency: `IssuanceSecretProduct::try_new` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Ok(IssuanceSecretProduct)`.
//!
//! Branches (`IBb1KemCapability::bind_identity`):
//! - `BRANCH-BIND-IDENTITY-PARAM-SET-OR-SCOPE-REFUSAL`: Condition: `self.decode_parameter_set` refuses
//!   `payload.parameter_set`, or `params.parameter_set_form.identity_scope() != payload.target.target_scope()`.
//!   Decision: validates `parameter_set` and enforces `CD-08` scope agreement between `ParameterSetFormDescriptor` and
//!   `Bb1IdentityTarget` (`Asset` iff `AssetScope`; `Entitlement` iff `EntitlementScope`).
//!   Dependency: `IBb1KemCapability::decode_parameter_set` and `ParameterSetFormDescriptor::identity_scope` from
//!   [`protocol_products::credential_forms`].
//!   Outcome: propagates the `decode_parameter_set` error or returns
//!   `Err(Bb1KemError::IdentityTargetScopeMismatch { parameter_set_scope, target_scope })`.
//! - `BRANCH-BIND-IDENTITY-COMPONENT-BOUNDS-REFUSAL`: Condition: `asset_id_bytes.len()` (or `entitlement_id_bytes.len()`
//!   under `Bb1IdentityTarget::Entitlement`) lies outside `MIN_BB1_IDENTITY_COMPONENT_BYTES..=MAX_BB1_IDENTITY_COMPONENT_BYTES`.
//!   Decision: refuses empty or oversized identity byte slices ahead of scalar hashing.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(Bb1KemError::IdentityComponentLengthOutOfBounds { min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES, max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES, actual_bytes })`.
//! - `BRANCH-BIND-IDENTITY-TARGET-POINT-IS-IDENTITY`: Condition: identity slice bounds pass, injective transcript
//!   `[identity_scope.wire_code()] || u32be(asset_id.len()) || asset_id` (plus `|| u32be(entitlement_id.len()) ||
//!   entitlement_id` under `EntitlementScope`) maps through `IHashToScalarCapability::hash_bytes_to_scalar` under
//!   `BB1_ASSET_IDENTITY_DOMAIN_TAG` or `BB1_ENTITLEMENT_IDENTITY_DOMAIN_TAG` into `I`, and `F_I = u0 · u1^I` satisfies
//!   `g1_is_identity(&F_I)`.
//!   Decision: rejects degenerate identity-element target `F_I == O` (`CR-08`).
//!   Dependency: `ScalarHashDomainTag::try_new` and `IHashToScalarCapability::hash_bytes_to_scalar` from
//!   [`hash_to_scalar_capability::scalar_hash_trait`] and `IPairingCapability::decode_scalar`, `g1_mul`, `g1_add`, and
//!   `g1_is_identity` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError::IdentityTargetPointIsIdentity)`.
//! - `BRANCH-BIND-IDENTITY-VALID`: Condition: `parameter_set`, `CD-08` scope match, and component bounds hold, and
//!   `F_I = u0 · u1^I` is non-identity in `G1`.
//!   Decision: encodes `target_point_f_i_evm_bytes` via `IPairingCapability::encode_g1` (`EvmPrecompile`) and constructs
//!   `Bb1BoundIdentity`.
//!   Dependency: `IHashToScalarCapability::hash_bytes_to_scalar` from [`hash_to_scalar_capability::scalar_hash_trait`] and
//!   `IPairingCapability` operations from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1BoundIdentity)`.
//!
//! Branches (`IBb1KemCapability::issue_material` and `IBb1KemCapability::issue`):
//! - `BRANCH-ISSUE-MATERIAL-SLOT-OR-SECRET-REFUSAL`: Condition: `self.decode_parameter_set` fails, `payload.bound_identity`
//!   disagrees in `credential_form`, `curve`, or `u0 · u1^I == target_point_f_i` (`F_I != O`), `payload.master_scalar_alpha`
//!   fails `SecretMaterialKind::IssuanceSecret` / `32`-byte `RequireNonZero` decoding or `g2^alpha == hpub`
//!   (`IssuanceSecretPublicKeyMismatch`), or `payload.issuance_coin_r` fails `{32, 64}`-byte `RequireNonZero` decoding or
//!   wide reduction.
//!   Decision: scrubs any decoded transient `P::Scalar` via `zeroize::Zeroize` and refuses inconsistent slots or invalid
//!   secret material ahead of credential emission.
//!   Dependency: `IBb1KemCapability::decode_parameter_set`, `SecretWrapper::form_descriptor` from
//!   [`boundary_wrappers::secret_wrapper`], and `IPairingCapability` operations from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError)` naming the exact slot, material, public-key, or scalar refusal.
//! - `BRANCH-ISSUE-MATERIAL-DEGENERATE-CREDENTIAL-POINT`: Condition: inputs and `g2^alpha == hpub` validate, and
//!   `A = g1^alpha · F_I^r` satisfies `g1_is_identity(&A)` (or `B = g2^r` satisfies `g2_is_identity(&B)`).
//!   Decision: zeroizes `alpha` and `r` and refuses degenerate identity-point credential emission (`CR-08`).
//!   Dependency: `IPairingCapability::g1_mul`, `g1_add`, `g1_is_identity`, `g2_mul`, and `g2_is_identity` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: zeroizes `alpha` and `r` and returns `Err(Bb1KemError::DegenerateCredentialPoint { group })`.
//! - `BRANCH-ISSUE-MATERIAL-VALID`: Condition: all slot checks and `g2^alpha == hpub` pass and `(A, B) = (g1^alpha · F_I^r,
//!   g2^r)` are non-identity prime-subgroup points satisfying `e(A, g2) · e(-g1, hpub) · e(-F_I, B) == 1_GT`.
//!   Decision: encodes `A` and `B` (`EvmPrecompile`) into `SecretWrapper::try_new` under
//!   `SecretFormDescriptor::DecryptedCredential` (`MemoryOnly`), encodes `alpha` and `r` via `encode_secret_scalar` under
//!   `SecretFormDescriptor::ProtocolWitness` (`MemoryOnly`), and zeroizes `alpha`, `r`, and staging buffers.
//!   Dependency: `SecretWrapper::try_new` and `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] and
//!   `IPairingCapability` operations (`pairing_product_is_one`, `encode_g1`, `encode_g2`, `encode_secret_scalar`) from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1IssuedMaterial)`.
//! - `BRANCH-ISSUE-PRE-COMMIT-REFUSAL-RECOVERED`: Condition: in `issue`, `params.parameter_set_form` is not a standalone
//!   `BonehBoyen*` form, borrow-only `payload.issuance_secret.decode_receipt` fails, `issuance_secret`'s
//!   `parameter_set_digest` differs from `parameter_set`'s (`ParameterSetDigestMismatch`), or `self.issue_material` fails.
//!   Decision: performs all receipt, cross-slot digest, and algebraic checks before committing `payload.issuance_secret`,
//!   returning `payload.issuance_secret` unconsumed by move inside `Bb1IssueError`.
//!   Dependency: `IssuanceSecretProduct::decode_receipt` from [`protocol_products::credential_forms`] and
//!   `IBb1KemCapability::issue_material`.
//!   Outcome: returns `Err(Bb1IssueError { reason, unconsumed_issuance_secret: payload.issuance_secret })`.
//! - `BRANCH-ISSUE-COMMIT-AND-EMIT-VALID`: Condition: standalone `BonehBoyen*` `issuance_secret` borrow-decodes with matching
//!   `parameter_set_digest`, `issue_material` succeeds, and `SingleUseCredentialProduct::try_new` plus
//!   `ReissueWitnessProduct::try_new` (`WitnessOrigin::MintIssuance`) succeed.
//!   Decision: commits `payload.issuance_secret` under `SingleUseCommitMode::OutputEmission` (`CR-07`) and emits the
//!   single-use credential, mint witness, and commit receipt.
//!   Dependency: `SingleUseCommitMode` from [`boundary_wrappers::single_use_wrapper`] and `IssuanceSecretProduct::commit`,
//!   `SingleUseCredentialProduct::try_new`, and `ReissueWitnessProduct::try_new` from
//!   [`protocol_products::credential_forms`].
//!   Outcome: returns `Ok(Bb1IssueSuccessReturn { credential, reissue_witness, commit_receipt })`.
//!
//! Branches (`IBb1KemCapability::reissue_material` and `IBb1KemCapability::reissue`):
//! - `BRANCH-REISSUE-MATERIAL-HOLDER-GRANT-SCOPE-REFUSED`: Condition: `params.purpose == Bb1ReissuePurpose::HolderAssistedGrant`
//!   and `!params.purpose.admits_identity_scope(params.parameter_set_form.identity_scope())`
//!   (`IdentityScope::EntitlementScope`).
//!   Decision: refuses holder-assisted grant authorship under `EntitlementScope` ahead of secret decoding (`CD-08`).
//!   Dependency: `Bb1ReissuePurpose::admits_identity_scope` and `ParameterSetFormDescriptor::identity_scope` from
//!   [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(Bb1KemError::HolderAssistedGrantRefusedForScope { scope: IdentityScope::EntitlementScope })`.
//! - `BRANCH-REISSUE-MATERIAL-SLOT-POINT-OR-COIN-REFUSAL`: Condition: `CD-08` scope check passes, and
//!   `self.decode_parameter_set` fails, `payload.bound_identity` disagrees in `credential_form`, `curve`, or
//!   `u0 · u1^I == target_point_f_i`, `payload.point_a_g1` or `payload.point_b_g2` fails
//!   `SecretMaterialKind::DecryptedCredential` or `decode_g1`/`decode_g2` (`EvmPrecompile`, `RejectIdentity`), or
//!   `payload.rerandomization_coin_s` fails `{32, 64}`-byte `RequireNonZero` decoding or wide reduction.
//!   Decision: scrubs any decoded transient `P::Scalar` and refuses inconsistent or malformed reissuance inputs.
//!   Dependency: `IBb1KemCapability::decode_parameter_set`, `SecretWrapper::form_descriptor` from
//!   [`boundary_wrappers::secret_wrapper`], and `IPairingCapability` operations from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError)` naming the exact slot, point, material, or coin refusal.
//! - `BRANCH-REISSUE-MATERIAL-INVALID-INPUT-CREDENTIAL`: Condition: inputs and `(A, B)` prime-subgroup checks pass, and
//!   `pairing_product_is_one` over `[(A, g2), (-g1, hpub), (-F_I, B)]` evaluates to `false` (including cross-entitlement
//!   conversion attempts `I' != I` under `EntitlementScope`, `CR-08`).
//!   Decision: zeroizes `s` and refuses rerandomizing a credential that fails the Boneh–Boyen validity equation for `F_I`.
//!   Dependency: `IPairingCapability::g1_neg` and `pairing_product_is_one` from [`pairing_capability::pairing_trait`].
//!   Outcome: zeroizes `s` and returns `Err(Bb1KemError::InvalidCredentialPairingEquation)`.
//! - `BRANCH-REISSUE-MATERIAL-DEGENERATE-CREDENTIAL-POINT`: Condition: input `(A, B)` satisfies the Boneh–Boyen validity
//!   equation, and `A' = A · F_I^s` or `B' = B · g2^s` satisfies `g1_is_identity(&A')` or `g2_is_identity(&B')`.
//!   Decision: zeroizes `s` and refuses degenerate identity-point credential emission (`CR-08`).
//!   Dependency: `IPairingCapability::g1_mul`, `g1_add`, `g1_is_identity`, `g2_mul`, `g2_add`, and `g2_is_identity` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: zeroizes `s` and returns `Err(Bb1KemError::DegenerateCredentialPoint { group })`.
//! - `BRANCH-REISSUE-MATERIAL-VALID`: Condition: `CD-08` scope check and input `(A, B)` validity hold, and
//!   `(A', B') = (A · F_I^s, B · g2^s)` are non-identity prime-subgroup points satisfying
//!   `e(A', g2) · e(-g1, hpub) · e(-F_I, B') == 1_GT`.
//!   Decision: wraps `A'` and `B'` (`EvmPrecompile`) into `SecretWrapper::try_new` under
//!   `SecretFormDescriptor::DecryptedCredential` (`MemoryOnly`), encodes `s` via `encode_secret_scalar` under
//!   `SecretFormDescriptor::ProtocolWitness` (`MemoryOnly`), and zeroizes `s` and staging buffers.
//!   Dependency: `SecretWrapper::try_new` and `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] and
//!   `IPairingCapability` operations from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1ReissuedMaterial)`.
//! - `BRANCH-REISSUE-HOLDER-GRANT-SCOPE-REFUSED-RECOVERED`: Condition: in `reissue`,
//!   `params.purpose == Bb1ReissuePurpose::HolderAssistedGrant` and either
//!   `!params.purpose.admits_identity_scope(params.parameter_set_form.identity_scope())` or
//!   `payload.credential.admit_holder_assisted_grant()` refuses `EntitlementScope` (`CD-08`).
//!   Decision: refuses holder-assisted grant authorship before decoding or committing `payload.credential`, returning
//!   `payload.credential` unconsumed by move inside `Bb1ReissueError`.
//!   Dependency: `Bb1ReissuePurpose::admits_identity_scope` and `SingleUseCredentialProduct::admit_holder_assisted_grant`
//!   from [`protocol_products::credential_forms`].
//!   Outcome: returns
//!   `Err(Bb1ReissueError { reason: Bb1KemError::HolderAssistedGrantRefusedForScope { scope }, unconsumed_credential: payload.credential })`.
//! - `BRANCH-REISSUE-PRE-COMMIT-REFUSAL-RECOVERED`: Condition: in `reissue`, `CD-08` scope gating passes, and
//!   `params.parameter_set_form` is not a standalone `BonehBoyen*` form, borrow-only `payload.credential.decode_receipt`
//!   fails, `credential`'s `parameter_set_digest` differs from `parameter_set`'s (`ParameterSetDigestMismatch`), or
//!   `self.reissue_material` fails.
//!   Decision: performs all receipt, cross-slot digest, and algebraic checks before committing `payload.credential`,
//!   returning `payload.credential` unconsumed by move inside `Bb1ReissueError`.
//!   Dependency: `SingleUseCredentialProduct::decode_receipt` from [`protocol_products::credential_forms`] and
//!   `IBb1KemCapability::reissue_material`.
//!   Outcome: returns `Err(Bb1ReissueError { reason, unconsumed_credential: payload.credential })`.
//! - `BRANCH-REISSUE-COMMIT-AND-EMIT-VALID`: Condition: `CD-08` scope check, borrow-only `decode_receipt`, cross-slot
//!   `parameter_set_digest`, and `reissue_material` all succeed, and fresh `SingleUseCredentialProduct::try_new` plus
//!   `ReissueWitnessProduct::try_new` (`WitnessOrigin::TransferReissue`) succeed.
//!   Decision: commits input `payload.credential` under `params.purpose.single_use_commit_mode()` (`OutputEmission` for
//!   `SaleTransfer`; `HolderAssistedGrantEmission` for `HolderAssistedGrant`) and emits the reissued credential, transfer
//!   witness, and commit receipt.
//!   Dependency: `SingleUseCredentialProduct::commit`, `SingleUseCredentialProduct::try_new`, and
//!   `ReissueWitnessProduct::try_new` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Ok(Bb1ReissueSuccessReturn { credential, reissue_witness, commit_receipt })`.
//!
//! Branches (`IBb1KemCapability::check_credential`):
//! - `BRANCH-CHECK-CREDENTIAL-SLOT-OR-POINT-REFUSAL`: Condition: `self.decode_parameter_set` fails,
//!   `payload.bound_identity` disagrees in `credential_form`, `curve`, or `u0 · u1^I == target_point_f_i`,
//!   `payload.credential` fails `decode_receipt`, `SecretMaterialKind::DecryptedCredential`, or cross-slot
//!   `parameter_set_digest` equality, or `(A, B)` fails `decode_g1`/`decode_g2` (`EvmPrecompile`, `RejectIdentity`).
//!   Decision: refuses malformed, mismatched, off-curve, wrong-subgroup, or identity-point credential inputs.
//!   Dependency: `IBb1KemCapability::decode_parameter_set`, `CredentialProduct::decode_receipt` and
//!   `SingleUseCredentialProduct::decode_receipt` from [`protocol_products::credential_forms`], and
//!   `IPairingCapability::decode_g1` / `decode_g2` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError)`.
//! - `BRANCH-CHECK-CREDENTIAL-EQUATION-VERDICT`: Condition: `parameter_set`, `bound_identity`, and prime-subgroup
//!   non-identity `(A, B)` all validate.
//!   Decision: evaluates `e(A, g2) · e(-g1, hpub) · e(-F_I, B) == 1_GT` via `IPairingCapability::pairing_product_is_one`.
//!   Dependency: `IPairingCapability::g1_neg` and `pairing_product_is_one` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1CheckCredentialSuccessReturn { is_valid })`.
//!
//! Branches (`IBb1KemCapability::encapsulate_material` and `IBb1KemCapability::encapsulate`):
//! - `BRANCH-ENCAPSULATE-PARAM-SET-OR-COIN-REFUSAL`: Condition: `self.decode_parameter_set` refuses `payload.parameter_set`
//!   (or `params.parameter_set_form` is not standalone `BonehBoyen*` in `encapsulate`), or `payload.encapsulation_coin_t`
//!   fails `{32, 64}`-byte `RequireNonZero` decoding or wide reduction.
//!   Decision: scrubs any transient `P::Scalar` and refuses invalid parameter-set or encapsulation coin inputs.
//!   Dependency: `IBb1KemCapability::decode_parameter_set`, `SecretWrapper::form_descriptor` from
//!   [`boundary_wrappers::secret_wrapper`], and `IPairingCapability::decode_secret_scalar` / `reduce_secret_wide_scalar`
//!   from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError)`.
//! - `BRANCH-ENCAPSULATE-MATERIAL-AND-PRODUCT-VALID`: Condition: `payload.parameter_set` validates and
//!   `payload.encapsulation_coin_t` yields nonzero `t`.
//!   Decision: computes `(U, V, W) = (g2^t, u0^t, u1^t)` and `g1_to_t = g1^t`, encodes `K = e(g1^t, hpub)` via
//!   `IPairingCapability::encode_pairing_product` under
//!   `SecretFormDescriptor::DerivedKeyMaterial { declared_byte_length: curve.target_group_byte_length() }`, serializes
//!   `(U, V, W)` in both `EvmPrecompile` and `Compressed` (`U || V || W`, `128` B on `BN254` / `192` B on `BLS12-381`)
//!   formats, zeroizes `t`, and in `encapsulate` constructs `CapsuleProduct` and `EncapsulatedKeyProduct` inheriting
//!   `parameter_set_digest`.
//!   Dependency: `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `CapsuleProduct::try_new` and
//!   `EncapsulatedKeyProduct::try_new` from [`protocol_products::capsule_and_key_forms`], and `IPairingCapability`
//!   operations from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1EncapsulatedMaterial)` in `encapsulate_material` and `Ok(Bb1EncapsulateSuccessReturn)` in
//!   `encapsulate`.
//!
//! Branches (`IBb1KemCapability::check_capsule`):
//! - `BRANCH-CHECK-CAPSULE-SLOT-OR-POINT-REFUSAL`: Condition: `self.decode_parameter_set` fails,
//!   `Bb1CapsuleRef::Product(capsule)` fails `CapsuleProduct::decode_receipt` or cross-slot `parameter_set_digest` equality,
//!   `Bb1CapsuleRef::CompressedBytes(bytes)` has length differing from `BN254_COMPRESSED_BB1_CAPSULE_BYTES` (`128`) or
//!   `BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES` (`192`), or `(U, V, W)` fails `decode_g2`/`decode_g1` under `RejectIdentity`.
//!   Decision: refuses malformed, wrong-digest, wrong-length, off-curve, wrong-subgroup, or identity capsule points.
//!   Dependency: `IBb1KemCapability::decode_parameter_set`, `CapsuleProduct::decode_receipt` from
//!   [`protocol_products::capsule_and_key_forms`], and `IPairingCapability::decode_g1` / `decode_g2` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(Bb1KemError)`.
//! - `BRANCH-CHECK-CAPSULE-EQUATION-VERDICT`: Condition: `parameter_set` and non-identity prime-subgroup `(U, V, W)`
//!   validate.
//!   Decision: evaluates `e(V, g2) · e(-u0, U) == 1_GT` and `e(W, g2) · e(-u1, U) == 1_GT` independently via two calls to
//!   `IPairingCapability::pairing_product_is_one` so cross-cancelling `(V, W)` corruptions cannot split holders (`CR-08`).
//!   Dependency: `IPairingCapability::g1_neg` and `pairing_product_is_one` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1CheckCapsuleSuccessReturn { is_valid })` with `is_valid == true` iff both equations hold.
//!
//! Branches (`IBb1KemCapability::decapsulate_material` and `IBb1KemCapability::decapsulate`):
//! - `BRANCH-DECAPSULATE-SLOT-CREDENTIAL-OR-CAPSULE-REFUSAL`: Condition: `self.decode_parameter_set` fails (or
//!   `params.parameter_set_form` is not standalone `BonehBoyen*` in `decapsulate`), `bound_identity`, `credential`, or
//!   `capsule` fails structural, subgroup, or cross-slot `parameter_set_digest` validation, `self.check_capsule` returns
//!   `is_valid == false` (`InvalidCapsulePairingEquation`), or `self.check_credential` returns `is_valid == false`
//!   (`InvalidCredentialPairingEquation`).
//!   Decision: enforces pre-decapsulation capsule well-formedness and credential validity (`CR-08`) ahead of target-group
//!   evaluation without consuming borrowed credential handles.
//!   Dependency: `IBb1KemCapability::decode_parameter_set`, `IBb1KemCapability::check_capsule`, and
//!   `IBb1KemCapability::check_credential`.
//!   Outcome: returns `Err(Bb1KemError)` naming the structural, `InvalidCapsulePairingEquation`, or
//!   `InvalidCredentialPairingEquation` refusal.
//! - `BRANCH-DECAPSULATE-MATERIAL-AND-PRODUCT-VALID`: Condition: `parameter_set`, `bound_identity`, `credential`
//!   (`check_credential`), and `capsule` (`check_capsule`) all validate.
//!   Decision: computes `D_I = V · W^I` in `G1`, encodes `K = e(A, U) · e(-D_I, B)` via a two-pair call to
//!   `IPairingCapability::encode_pairing_product` under
//!   `SecretFormDescriptor::DerivedKeyMaterial { declared_byte_length: curve.target_group_byte_length() }`, and in
//!   `decapsulate` constructs `EncapsulatedKeyProduct` inheriting `parameter_set_digest`.
//!   Dependency: `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `EncapsulatedKeyProduct::try_new` from
//!   [`protocol_products::capsule_and_key_forms`], and `IPairingCapability::g1_mul`, `g1_add`, `g1_neg`, and
//!   `encode_pairing_product` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(Bb1DecapsulatedMaterial)` in `decapsulate_material` and `Ok(Bb1DecapsulateSuccessReturn)` in
//!   `decapsulate`.
//!
//! Branches (`build_*`, `mock_run_bb1_kem_conformance`, and `run_bb1_kem_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-BUILDERS-AND-MOCK`: Condition: test or downstream contract caller invokes any `build_*` builder (including
//!   `build_bb1_kem_capability`), `Bb1KemConformanceCheck::name`, or `mock_run_bb1_kem_conformance`.
//!   Decision: constructs valid Boneh–Boyen capability, params, payload, output, recovery-error, or conformance values
//!   implementing manual `Default` on generic `Overrides` structs without `Default` bounds on `P`, `H`, or their associated
//!   types.
//!   Dependency: builders from [`boundary_wrappers::secret_wrapper`], [`protocol_products::credential_forms`],
//!   [`protocol_products::capsule_and_key_forms`], [`pairing_capability::pairing_trait`], and
//!   [`hash_to_scalar_capability::scalar_hash_trait`].
//!   Outcome: returns the valid built production value, distinct check `&'static str` spelling, or built conformance return.
//! - `BRANCH-CONFORMANCE-RUNNER-VIOLATION`: Condition: tested `P: IPairingCapability` and `H: IHashToScalarCapability`
//!   violate `CollaboratorAdmissionAndCurveGating`, `SetupAndIssuanceSecretSealing`,
//!   `IdentityScopeBindingAndIdentityPointRejection` (including synthetic `u0 = -(u1^I)` `IdentityTargetPointIsIdentity`
//!   rejection), `CrossHolderEncapsulationAgreement`, `UnboundedMultiHopReissueInvariance`,
//!   `HolderAssistedGrantScopeEnforcement` (`CD-08` `EntitlementScope` refusal with unconsumed credential move recovery), or
//!   `CrossEntitlementNonConvertibilityAndCapsuleRejection` (`CR-08`).
//!   Decision: halts at the violated `Bb1KemConformanceCheck` without leaking secret bytes.
//!   Dependency: `Bb1KemCapability::try_new` and `IBb1KemCapability` methods.
//!   Outcome: returns `Err(Bb1KemConformanceError)` naming the failed `Bb1KemConformanceCheck`.
//! - `BRANCH-CONFORMANCE-RUNNER-PASS`: Condition: tested `P` and `H` satisfy every check in `Bb1KemConformanceCheck::ALL`.
//!   Decision: completes the generic Boneh–Boyen `CR-08` and `CD-08` conformance suite cleanly.
//!   Dependency: `Bb1KemCapability::try_new` and `IBb1KemCapability` methods.
//!   Outcome: returns `Ok(Bb1KemConformanceSuccessReturn { checks_verified })`.
