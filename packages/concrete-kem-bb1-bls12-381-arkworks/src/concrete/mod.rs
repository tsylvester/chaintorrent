//! Thin pure-Rust `Send`-future `IKemPort` concrete implementation for `BLS12-381` `arkworks` depth-one Boneh–Boyen credential key encapsulation.
//!
//! Composes [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`], [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], [`hash_to_scalar_capability::scalar_hash_trait`], [`hash_to_scalar_capability::keccak256_scalar`], and [`pairing_protocol_capability::bb1_kem`].
//! Invokes injected inner [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], and [`entropy_port::call`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`], and [`kdf_port::declaration`], [`kdf_port::error`], [`kdf_port::port`], [`kdf_port::acceptance`], and [`kdf_port::call`] collaborators to implement [`kem_port::declaration`], [`kem_port::error`], [`kem_port::port`], [`kem_port::acceptance`], and [`kem_port::call`].
//!
//! This entry concrete folder of `concrete-kem-bb1-bls12-381-arkworks` implements `IKemPort` (`setup`, `issue`, `reissue`, `encapsulate`, and `decapsulate`) for `KemIdentifier::Bb1Bls12_381Arkworks` (`AssetAndEntitlement` across `IdentityScope::Asset` and `IdentityScope::Entitlement`, `ClassicalPairing { hash_to_scalar: Keccak256, target_group_encoding: Bls12_381CfrgEip2537 }`, supply-independent `O(1)` `833`-byte capsules per `R01`, unbounded-hop constant-size `reissue` without the issuance secret per `R09`, and mandatory public pairing credential and capsule verification ahead of emitting `576`-byte `Fp12` encapsulated keys per `EC-06`).
//! It carries zero `lattice-capability` dependency, zero sibling concrete-to-concrete production edges, zero `tracing` or `telemetry-capture` dependency or telemetry reporting (concretes report nothing), zero leaked `arkworks`, `tiny-keccak`, `crypto-bigint`, or algebraic-capability types on its public surface, and zero `unsafe` code or numeric `as` casts.
//! Every `IKemPort` operation validates pre-decode receipt forms via `accept_kem_forms` from [`kem_port::acceptance`], derives deterministic `IdempotencyScopeKind::InnerFamilyCall` child keys via `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`] for inner `call_entropy` ([`entropy_port::call`]), `call_hashing` ([`hashing_port::call`]), and `call_kdf` ([`kdf_port::call`]) invocations, preserves every inner `EntropyError`, `HashingError`, and `KdfError` unchanged inside `Bb1Bls12_381ArkworksError` from [`crate::error`], and returns unconsumed move-only single-use `IssuanceSecretProduct` or `SingleUseCredentialProduct` inputs intact by move on every pre-output `ValueRefusal` or `PreEffectFailure`.
//!
//! Requirements:
//! - `CR-08`
//! - `CD-08`
//! - `EC-06`
//! - `R01`
//! - `R09`
//! - `E93`
//!
//! Architectural surface and owned types (with zero leaked vendor or algebraic-capability types and zero production `Default` on collaborator or constructor structs):
//! - Injected inner family-call collaborator bundle `Bb1Bls12_381ArkworksConcreteDeps` (`Clone`, metadata-only `std::fmt::Debug` delegating to inner `CallDeps` `Debug` without exposing member internals, `Send + Sync + 'static`):
//!   - `pub entropy_call_deps: EntropyCallDeps` (from [`entropy_port::call`], carrying `EntropyIdentifier::Os` holder-scoped to `[32, 64]` bytes per [`crate::declaration`]).
//!   - `pub hashing_call_deps: HashingCallDeps` (from [`hashing_port::call`], carrying `HashingIdentifier::CtMerkle` with `HashingSecurityTier::PostQuantumCategory5` and `HashingCustomizationMode::DomainSeparated`).
//!   - `pub kdf_call_deps: KdfCallDeps` (from [`kdf_port::call`], carrying `KdfIdentifier::Kmac256` with `KdfOperationMode::DomainSeparatedDerivation` and `BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES`).
//!   - Rationale: holds only the three injected family-call collaborator maps invoked by `setup`, `issue`, `reissue`, and `encapsulate`, keeping OS entropy and inner cryptographic selections strictly behind family ports with zero concrete-to-concrete production coupling.
//! - Constructor parameter record `Bb1Bls12_381ArkworksConcreteConstructorParams` (`Clone`, `Debug`, `Send + Sync + 'static`; `{ pub settings: Bb1Bls12_381ArkworksSettings, pub declaration: Bb1Bls12_381ArkworksDeclaration, pub deps: Bb1Bls12_381ArkworksConcreteDeps }` over [`crate::settings`] and [`crate::declaration`]) and direct two-arm constructor return alias `Bb1Bls12_381ArkworksConcreteReturn = Result<Bb1Bls12_381ArkworksConcrete, Bb1Bls12_381ArkworksError>` over [`crate::error`].
//! - Single concrete implementation class `Bb1Bls12_381ArkworksConcrete` (`Send + Sync + 'static`, metadata-only `std::fmt::Debug` rendering `KemIdentifier::Bb1Bls12_381Arkworks`, `Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck`, and inner `CallDeps` metadata without touching secret or algebraic state):
//!   - Keeps all fields private (`declaration: Bb1Bls12_381ArkworksDeclaration`, `deps: Bb1Bls12_381ArkworksConcreteDeps`, and private `bb1_capability: Bb1KemCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher>` constructed internally over [`pairing_capability::bls12_381_arkworks`], [`hash_to_scalar_capability::keccak256_scalar`], and [`pairing_protocol_capability::bb1_kem`]) so external callers cannot observe or inject algebraic capability types.
//!   - Constructed exclusively via fallible `Bb1Bls12_381ArkworksConcrete::try_new(params: Bb1Bls12_381ArkworksConcreteConstructorParams) -> Bb1Bls12_381ArkworksConcreteReturn`.
//!   - Exposes read-only metadata accessors `pub const fn declaration(&self) -> &Bb1Bls12_381ArkworksDeclaration` and `pub const fn settings(&self) -> Bb1Bls12_381ArkworksSettings`.
//!   - Implements `IKemPort` from [`kem_port::port`] (`setup`, `issue`, `reissue`, `encapsulate`, and `decapsulate`) returning heap-allocated `Send` futures (`KemSetupCallFuture<'a>`, `KemIssueCallFuture<'a>`, `KemReissueCallFuture<'a>`, `KemEncapsulateCallFuture<'a>`, and `KemDecapsulateCallFuture<'a>`), computing `64`-byte `ParameterSetDigest` values via `call_hashing` (`DigestBytes64`, `DomainSeparated`) over canonical framed `(credential_form, identity_scope, g1, u0, u1, g2, hpub)`,
//!     and expanding short `< 16`-byte (`MIN_KDF_KEY_BYTES`) `PublisherDerivationSeed` inputs to `64` bytes via `call_hashing` (`HashingIdentifier::CtMerkle`, `DigestBytes64`, `DomainSeparated`, `SecretMaterial` -> `SecretDigest`, tag `b"chaintorrent.bb1-bls12-381-arkworks.short-seed-expand.v1"`) before `call_kdf` (`Kmac256`) in `setup` and `encapsulate` (passing `>= 16`-byte seeds straight through),
//!     deriving deterministic publisher setup and capsule coins via `call_kdf` (`Kmac256`) and fresh coins via `call_entropy` (`Os`, `64`-byte wide-reduction draws), and verifying `PublicPairingCredentialAndCapsuleCheck` (`EC-06`) before emitting `576`-byte `SingleUseEncapsulatedKeyProduct` outputs.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object builders `Bb1Bls12_381ArkworksConcreteDepsOverrides`, `build_bb1_bls12_381_arkworks_concrete_deps` (taking caller-handed `entropy_call_deps`, `hashing_call_deps`, and `kdf_call_deps` ahead of `overrides`), `Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides`, `build_bb1_bls12_381_arkworks_concrete_constructor_params`, and `build_bb1_bls12_381_arkworks_concrete`.
//!   - In-folder `#[cfg(test)]` contract tests wire `EntropyPortSubstitute` from `entropy_port::port_substitute`, real `concrete-hashing-ct-merkle`, and real `concrete-kdf-kmac256` strictly via `[dev-dependencies]`, executing `run_kem_producer_contract` and `run_kem_consumer_contract` from [`kem_port::call`] across both `IdentityScope::Asset` and `IdentityScope::Entitlement` (`CR-08`, `CD-08`, `EC-06`, `R01`, `R09`).
//! - External deterministic `criterion` microbenchmark target (`E93`): `src/concrete/bench.rs` is registered in `Cargo.toml` as an external `harness = false` `[[bench]]` target (`name = "concrete"`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs`), benchmarking `BLS12-381` `arkworks` Boneh–Boyen `setup`, `issue`, `reissue`, `encapsulate`, and `decapsulate` workloads strictly through the public and `test-support` surface.
//!
//! Branches (`Bb1Bls12_381ArkworksConcrete::try_new`):
//! - `BRANCH-TRY-NEW-COLLABORATOR-REFUSAL`:
//!   Condition: `params.deps.entropy_call_deps.members` lacks `EntropyIdentifier::Os`, `params.deps.hashing_call_deps.members` lacks `HashingIdentifier::CtMerkle` or its paired `HashingMemberDeclaration` fails `params.declaration.verify_inner_hashing_declaration`, or `params.deps.kdf_call_deps.members` lacks `KdfIdentifier::Kmac256`.
//!   Decision: refuses missing or incompatible inner family collaborators before constructing pairing or hash-to-scalar capabilities, mapping missing inner collaborators to typed `Bb1Bls12_381ArkworksErrorCause::{Entropy, Hashing, Kdf}` with the upstream unselected-identifier error or `Bb1Bls12_381ArkworksErrorCause::Declaration` when `verify_inner_hashing_declaration` fails.
//!   Dependency: `Bb1Bls12_381ArkworksDeclaration::verify_inner_hashing_declaration` from [`crate::declaration`], `EntropyError::from_refusal_detail` from [`entropy_port::error`], `HashingError::new` from [`hashing_port::error`], `KdfError::unselected_identifier` from [`kdf_port::error`], and `Bb1Bls12_381ArkworksError::new` from [`crate::error`].
//!   Outcome: returns `Err(Bb1Bls12_381ArkworksError)` with zero leaked algebraic types.
//! - `BRANCH-TRY-NEW-VALID`:
//!   Condition: all three declared inner family collaborators (`EntropyIdentifier::Os`, compatible `HashingIdentifier::CtMerkle`, and `KdfIdentifier::Kmac256`) are present alongside admitted `params.settings` (`params.settings == params.declaration.settings()` by construction), and `Bls12_381ArkworksCapability::try_new`, `Keccak256ScalarHasher::new`, and `Bb1KemCapability::try_new` (`PairingCurveIdentifier::Bls12_381`, `HashToScalarAlgorithmId::Keccak256`) succeed (defensive `Err` mappings into `Bb1Bls12_381ArkworksErrorCause::PairingVerification` are statically unreachable for these hardcoded curve and hash parameters).
//!   Decision: stores `declaration`, `deps`, and private `bb1_capability` inside `Bb1Bls12_381ArkworksConcrete`.
//!   Dependency: `Bls12_381ArkworksCapability::try_new` from [`pairing_capability::bls12_381_arkworks`], `Keccak256ScalarHasher::new` from [`hash_to_scalar_capability::keccak256_scalar`], and `Bb1KemCapability::try_new` from [`pairing_protocol_capability::bb1_kem`].
//!   Outcome: returns `Ok(Bb1Bls12_381ArkworksConcrete)`.
//!
//! Branches (`Bb1Bls12_381ArkworksConcrete::declaration`, `Bb1Bls12_381ArkworksConcrete::settings`, `Bb1Bls12_381ArkworksConcrete::fmt`, and `Bb1Bls12_381ArkworksConcreteDeps::fmt`):
//! - `BRANCH-CONCRETE-ACCESSORS-AND-METADATA-DEBUG`:
//!   Condition: caller queries `declaration(&self)` or `settings(&self)` on `Bb1Bls12_381ArkworksConcrete`, or formats `Bb1Bls12_381ArkworksConcrete` or `Bb1Bls12_381ArkworksConcreteDeps` via `std::fmt::Debug`.
//!   Decision: borrows `&self.declaration`, copies `self.declaration.settings()`, or formats only `KemIdentifier::Bb1Bls12_381Arkworks`, `Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck`, and inner `CallDeps` identifier-only diagnostics without reading private algebraic capability state or secret material.
//!   Dependency: `Bb1Bls12_381ArkworksDeclaration::{settings, verification_posture}` from [`crate::declaration`], `EntropyCallDeps::fmt` from [`entropy_port::call`], `HashingCallDeps::fmt` from [`hashing_port::call`], `KdfCallDeps::fmt` from [`kdf_port::call`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `&Bb1Bls12_381ArkworksDeclaration`, `Bb1Bls12_381ArkworksSettings`, or `std::fmt::Result`.
//!
//! Branches (`IKemPort::setup` on `Bb1Bls12_381ArkworksConcrete`):
//! - `BRANCH-SETUP-RECEIPT-ACCEPTANCE-REFUSAL`:
//!   Condition: `accept_kem_forms` over `(self.declaration.member_declaration().clone(), params.plan_params, KemInputSlotForms::Setup, single_use_input_form: None)` returns `Err(_)` (such as `params.plan_params.operation != KemOperation::Setup` or `params.plan_params.delivery_purpose.is_some()`).
//!   Decision: refuses invalid stage parameters ahead of any inner entropy, KDF, hashing, or pairing call.
//!   Dependency: `accept_kem_forms` from [`kem_port::acceptance`] and `KemError::from_receipt_form_refusal` from [`kem_port::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, `KemRefusalDetail::ReceiptFormRefusal { operation: KemOperation::Setup, expected_slot: None }`, `unconsumed_single_use: None`).
//! - `BRANCH-SETUP-PUBLISHER-SEED-MATERIAL-REFUSAL`:
//!   Condition: pre-decode acceptance passes, `payload.input.seed_source` is `KemSetupSeedSource::PublisherDerived(seed)`, and `seed.asset_derivation_seed.form_descriptor().material_kind() != SecretMaterialKind::PublisherDerivationSeed`.
//!   Decision: refuses a publisher setup seed carrying a foreign `SecretMaterialKind` ahead of KDF invocation (`CR-08`).
//!   Dependency: `SecretWrapper::form_descriptor` and `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, opaque member source `Bb1Bls12_381ArkworksError` with `Bb1Bls12_381ArkworksErrorCause::InputEncoding`, `unconsumed_single_use: None`).
//! - `BRANCH-SETUP-INNER-ENTROPY-OR-KDF-FAILURE`:
//!   Condition: pre-decode acceptance and seed-kind checks pass, and deriving child keys (`StageIdempotencyKey::derive_child`), normalizing a short `< 16`-byte (`MIN_KDF_KEY_BYTES`) `PublisherDerived` seed via `call_hashing` (`HashingIdentifier::CtMerkle`, `DigestBytes64`, `DomainSeparated`, `SecretMaterial` -> `SecretDigest`), or acquiring the three `64`-byte setup coins (`master_scalar_coin`, `u0_coin`, `u1_coin`) via `call_entropy` (`FreshEntropy`, `EntropyIdentifier::Os`, `64` bytes) or `call_kdf` (`PublisherDerived`, `KdfIdentifier::Kmac256`, `ParameterSetIssuanceSeed` and `ParameterSetPublicCoins`, `64` bytes) returns an error.
//!   Decision: preserves the inner `EntropyError`, `HashingError`, or `KdfError` unchanged inside `Bb1Bls12_381ArkworksErrorCause::Entropy`, `Bb1Bls12_381ArkworksErrorCause::Hashing`, or `Bb1Bls12_381ArkworksErrorCause::Kdf` and lifts via `into_kem_error` with `unconsumed_single_use: None`.
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `call_entropy` from [`entropy_port::call`], `EntropyDrawProduct::decode_receipt` from [`entropy_port::declaration`], `call_hashing` from [`hashing_port::call`], `call_kdf` from [`kdf_port::call`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` preserving `Bb1Bls12_381ArkworksError` and its inner `EntropyError`, `HashingError`, or `KdfError` intact (`ValueRefusal` or `PreEffectFailure`, `unconsumed_single_use: None`).
//! - `BRANCH-SETUP-INNER-HASHING-OR-CAPABILITY-FAILURE`:
//!   Condition: setup coins are acquired, and `IBb1KemCapability::setup`, `call_hashing` (`HashingIdentifier::CtMerkle`, `DigestBytes64`, `DomainSeparated` for `ParameterSetDigest`), `ParameterSetDigest::try_new`, `ParameterSetProduct::try_new`, or `IBb1KemCapability::seal_issuance_secret` returns an error.
//!   Decision: preserves any inner `HashingError` unchanged inside `Bb1Bls12_381ArkworksErrorCause::Hashing` and confines local scalar, pairing, or output-product encoding failures inside `Bb1Bls12_381ArkworksErrorCause::{ScalarArithmetic, PairingVerification, OutputEncoding}`, lifting via `into_kem_error`.
//!   Dependency: `IBb1KemCapability::{setup, seal_issuance_secret}` from [`pairing_protocol_capability::bb1_kem`], `call_hashing` from [`hashing_port::call`], `ParameterSetDigest::try_new` from [`protocol_products::deployment_identity`], `ParameterSetProduct::try_new` from [`protocol_products::credential_forms`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`ValueRefusal` or `PreEffectFailure`, opaque member source `Bb1Bls12_381ArkworksError`, `unconsumed_single_use: None`).
//! - `BRANCH-SETUP-SUCCESS`:
//!   Condition: pre-decode acceptance passes for `IdentityScope::Asset` (`BonehBoyenBls12_381Asset`) or `IdentityScope::Entitlement` (`BonehBoyenBls12_381Entitlement`), all three `64`-byte coins succeed, `IBb1KemCapability::setup` produces canonical `EIP-2537` `(g1, u0, u1, g2, hpub)` and `master_scalar_alpha`, `call_hashing` computes the non-zero `64`-byte `ParameterSetDigest`, and `ParameterSetProduct::try_new` plus `IBb1KemCapability::seal_issuance_secret` succeed.
//!   Decision: assembles `KemSetupOutput` binding the `1_345`-byte `ParameterSetProduct`, custody-protected move-only `161`-byte `IssuanceSecretProduct`, and `ParameterSetDigest` (`CR-08`).
//!   Dependency: `call_entropy` from [`entropy_port::call`], `call_kdf` from [`kdf_port::call`], `call_hashing` from [`hashing_port::call`], `IBb1KemCapability::{setup, seal_issuance_secret}` from [`pairing_protocol_capability::bb1_kem`], `ParameterSetDigest::try_new` from [`protocol_products::deployment_identity`], and `ParameterSetProduct::try_new` from [`protocol_products::credential_forms`].
//!   Outcome: resolves to `Ok(KemSetupOutput { parameter_set, issuance_secret, parameter_set_digest })`.
//!
//! Branches (`IKemPort::issue` on `Bb1Bls12_381ArkworksConcrete`):
//! - `BRANCH-ISSUE-RECEIPT-ACCEPTANCE-REFUSAL-RECOVERED`:
//!   Condition: `accept_kem_forms` over `(self.declaration.member_declaration().clone(), params.plan_params, KemInputSlotForms::Issue { .. }, single_use_input_form: Some(...))` returns `Err(refusal)` (including wrong operation, non-`Mint`/`Replacement` purpose, foreign `ParameterSetFormDescriptor` or `IssuanceSecretFormDescriptor`, cross-scope `KemIdentityBinding`, or `EntitlementIdFormDescriptor::ProtocolBytes64` on classical `BLS12-381`).
//!   Decision: refuses before decoding `issuance_secret` and moves `payload.input.issuance_secret` intact into `Some(KemUnconsumedInput::IssuanceSecret(...))`.
//!   Dependency: `accept_kem_forms` from [`kem_port::acceptance`] and `KemError::from_receipt_form_refusal` from [`kem_port::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, `KemRefusalDetail::ReceiptFormRefusal`, carrying `Some(KemUnconsumedInput::IssuanceSecret(issuance_secret))` intact by move).
//! - `BRANCH-ISSUE-PRE-COMMIT-DECODE-BIND-OR-ENTROPY-REFUSAL-RECOVERED`:
//!   Condition: pre-decode acceptance passes, and `IBb1KemCapability::decode_parameter_set`, `IBb1KemCapability::bind_identity`, `call_entropy` (`EntropyIdentifier::Os`, `64`-byte `issuance_coin_r`), borrow-only `IssuanceSecretProduct::decode_receipt`, cross-slot `ParameterSetDigest` comparison, or `IBb1KemCapability::seal_issuance_secret` (for the successor `retained_issuance_secret`) fails.
//!   Decision: classifies inner entropy failures into `Bb1Bls12_381ArkworksErrorCause::Entropy` (preserving `EntropyError` unchanged) and local codec, binding, scalar, or pairing failures into their closed `Bb1Bls12_381ArkworksErrorCause` variants without committing `payload.input.issuance_secret`, moving `payload.input.issuance_secret` into `Bb1Bls12_381ArkworksRecoveryParams`.
//!   Dependency: `IBb1KemCapability::{decode_parameter_set, bind_identity, seal_issuance_secret}` from [`pairing_protocol_capability::bb1_kem`], `call_entropy` from [`entropy_port::call`], `IssuanceSecretProduct::decode_receipt` from [`protocol_products::credential_forms`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`ValueRefusal` or `PreEffectFailure`, opaque member source `Bb1Bls12_381ArkworksError`, carrying `Some(KemUnconsumedInput::IssuanceSecret(issuance_secret))` intact by move).
//! - `BRANCH-ISSUE-CAPABILITY-OR-COMMIT-REFUSAL-RECOVERED`:
//!   Condition: `parameter_set`, `bound_identity`, `issuance_coin_r`, and successor `retained_issuance_secret` succeed, and `IBb1KemCapability::issue` returns `Err(Bb1IssueError)` (such as `IssuanceSecretPublicKeyMismatch`, `DegenerateCredentialPoint`, `InvalidCredentialPairingEquation`, or single-use commit failure).
//!   Decision: extracts `unconsumed_issuance_secret = issue_error.into_unconsumed_issuance_secret()` by move, maps `issue_error.reason()` onto the closed `Bb1Bls12_381ArkworksErrorCause` variant, and lifts via `into_kem_error`.
//!   Dependency: `IBb1KemCapability::issue` and `Bb1IssueError::into_unconsumed_issuance_secret` from [`pairing_protocol_capability::bb1_kem`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, opaque member source `Bb1Bls12_381ArkworksError`, carrying `Some(KemUnconsumedInput::IssuanceSecret(unconsumed_issuance_secret))` intact by move).
//! - `BRANCH-ISSUE-SUCCESS`:
//!   Condition: pre-decode acceptance (`DeliveryPurpose::Mint` or `DeliveryPurpose::Replacement` under `IdentityScope::Asset` or `IdentityScope::Entitlement`), `decode_parameter_set`, `bind_identity`, `64`-byte `issuance_coin_r` draw, successor `retained_issuance_secret` sealing, `IBb1KemCapability::issue` (committing incoming `issuance_secret` under `SingleUseCommitMode::OutputEmission` and emitting `SingleUseCredentialProduct` plus `ReissueWitnessProduct` under `WitnessOrigin::MintIssuance`), and multi-use memory-only `CredentialProduct::try_new` all succeed.
//!   Decision: emits `KemIssueOutput` preserving unbounded post-registration mint authority via move-only `retained_issuance_secret` alongside memory-only `issued_credential` (`641` bytes) and `reissue_witness` (`225` bytes) (`CR-08`, `CD-08`).
//!   Dependency: `call_entropy` from [`entropy_port::call`], `IBb1KemCapability::{decode_parameter_set, bind_identity, seal_issuance_secret, issue}` from [`pairing_protocol_capability::bb1_kem`], and `CredentialProduct::try_new` from [`protocol_products::credential_forms`].
//!   Outcome: resolves to `Ok(KemIssueOutput { issuance_secret_commit_receipt, retained_issuance_secret, issued_credential, reissue_witness })`.
//!
//! Branches (`IKemPort::reissue` on `Bb1Bls12_381ArkworksConcrete`):
//! - `BRANCH-REISSUE-RECEIPT-ACCEPTANCE-OR-CD08-GRANT-REFUSAL-RECOVERED`:
//!   Condition: `accept_kem_forms` over `(self.declaration.member_declaration().clone(), params.plan_params, KemInputSlotForms::Reissue { .. }, single_use_input_form: Some(...))` returns `Err(refusal)` — including `CD-08` holder-assisted `DeliveryPurpose::Grant` under `IdentityScope::Entitlement`, non-`Resale`/`Grant` purpose, cross-scope `SingleUseScope`, foreign slot descriptors, or `EntitlementIdFormDescriptor::ProtocolBytes64`.
//!   Decision: refuses before decoding or committing `payload.input.source_credential` and moves `payload.input.source_credential` intact into `Some(KemUnconsumedInput::Credential(...))` (`CD-08`).
//!   Dependency: `accept_kem_forms` from [`kem_port::acceptance`] and `KemError::from_receipt_form_refusal` from [`kem_port::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, `KemRefusalDetail::ReceiptFormRefusal`, carrying `Some(KemUnconsumedInput::Credential(source_credential))` intact by move).
//! - `BRANCH-REISSUE-DECODE-BIND-OR-ENTROPY-REFUSAL-RECOVERED`:
//!   Condition: pre-decode acceptance passes, and `IBb1KemCapability::decode_parameter_set`, `IBb1KemCapability::bind_identity`, or `call_entropy` (`EntropyIdentifier::Os`, `64`-byte `rerandomization_coin_s`) fails.
//!   Decision: preserves any inner `EntropyError` unchanged inside `Bb1Bls12_381ArkworksErrorCause::Entropy` and classifies local decode or binding failures into `Bb1Bls12_381ArkworksErrorCause::{InputEncoding, PairingVerification, ScalarArithmetic, CrossSlotBinding}` without committing `source_credential`, moving `source_credential` into `Bb1Bls12_381ArkworksRecoveryParams`.
//!   Dependency: `IBb1KemCapability::{decode_parameter_set, bind_identity}` from [`pairing_protocol_capability::bb1_kem`], `call_entropy` from [`entropy_port::call`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`ValueRefusal` or `PreEffectFailure`, opaque member source `Bb1Bls12_381ArkworksError`, carrying `Some(KemUnconsumedInput::Credential(source_credential))` intact by move).
//! - `BRANCH-REISSUE-INVALID-CREDENTIAL-OR-COMMIT-REFUSAL-RECOVERED`:
//!   Condition: `parameter_set`, `bound_identity`, and `rerandomization_coin_s` succeed, and `IBb1KemCapability::reissue` returns `Err(Bb1ReissueError)` (such as `ParameterSetDigestMismatch`, `HolderAssistedGrantRefusedForScope`, `InvalidCredentialPairingEquation` on a corrupted or cross-entitlement credential, `DegenerateCredentialPoint`, or commit refusal).
//!   Decision: extracts `unconsumed_credential = reissue_error.into_unconsumed_credential()` by move, maps `reissue_error.reason()` onto the closed `Bb1Bls12_381ArkworksErrorCause` variant (`HolderGrantForbidden`, `CrossSlotBinding`, `PairingVerification`, `ScalarArithmetic`, or `InputEncoding`), and lifts via `into_kem_error`.
//!   Dependency: `IBb1KemCapability::reissue` and `Bb1ReissueError::into_unconsumed_credential` from [`pairing_protocol_capability::bb1_kem`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, opaque member source `Bb1Bls12_381ArkworksError`, carrying `Some(KemUnconsumedInput::Credential(unconsumed_credential))` intact by move).
//! - `BRANCH-REISSUE-SUCCESS`:
//!   Condition: pre-decode acceptance (`DeliveryPurpose::Resale` under `Asset` or `Entitlement`, or `DeliveryPurpose::Grant` strictly under `Asset` per `CD-08`), `decode_parameter_set`, `bind_identity`, `64`-byte `rerandomization_coin_s` draw, `IBb1KemCapability::reissue` (verifying `e(A, g2) · e(-g1, hpub) · e(-F_I, B) == 1_GT` without the issuance secret, rerandomizing `(A', B') = (A · F_I^s, B · g2^s)` at constant `641`-byte size across unbounded hops per `R09`, committing `source_credential` under `OutputEmission` for `Resale` or `HolderAssistedGrantEmission` for `Asset` `Grant`, and emitting `ReissueWitnessProduct` under `WitnessOrigin::TransferReissue`), and multi-use memory-only `CredentialProduct::try_new` all succeed.
//!   Decision: emits `KemReissueOutput` with constant-size `reissued_credential` (`641` bytes) and `reissue_witness` (`193` bytes) (`CR-08`, `CD-08`, `R09`).
//!   Dependency: `call_entropy` from [`entropy_port::call`], `IBb1KemCapability::{decode_parameter_set, bind_identity, reissue}` from [`pairing_protocol_capability::bb1_kem`], and `CredentialProduct::try_new` from [`protocol_products::credential_forms`].
//!   Outcome: resolves to `Ok(KemReissueOutput { source_credential_commit_receipt, reissued_credential, reissue_witness })`.
//!
//! Branches (`IKemPort::encapsulate` on `Bb1Bls12_381ArkworksConcrete`):
//! - `BRANCH-ENCAPSULATE-RECEIPT-ACCEPTANCE-REFUSAL`:
//!   Condition: `accept_kem_forms` over `(self.declaration.member_declaration().clone(), params.plan_params, KemInputSlotForms::Encapsulate { .. }, single_use_input_form: None)` returns `Err(_)`.
//!   Decision: refuses mismatched operation, unexpected `DeliveryPurpose`, or foreign `ParameterSetFormDescriptor` ahead of decode or coin acquisition.
//!   Dependency: `accept_kem_forms` from [`kem_port::acceptance`] and `KemError::from_receipt_form_refusal` from [`kem_port::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, `KemRefusalDetail::ReceiptFormRefusal`, `unconsumed_single_use: None`).
//! - `BRANCH-ENCAPSULATE-PUBLISHER-SEED-MATERIAL-REFUSAL`:
//!   Condition: pre-decode acceptance passes, `payload.input.coin_source` is `KemEncapsulateCoinSource::PublisherDerived(seed)`, and `seed.asset_derivation_seed.form_descriptor().material_kind() != SecretMaterialKind::PublisherDerivationSeed`.
//!   Decision: refuses a publisher capsule seed carrying a foreign `SecretMaterialKind` ahead of KDF invocation (`CR-08`).
//!   Dependency: `SecretWrapper::form_descriptor` and `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, opaque member source `Bb1Bls12_381ArkworksError` with `Bb1Bls12_381ArkworksErrorCause::InputEncoding`, `unconsumed_single_use: None`).
//! - `BRANCH-ENCAPSULATE-DECODE-COIN-OR-CAPABILITY-FAILURE`:
//!   Condition: pre-decode acceptance and seed-kind checks pass, and `IBb1KemCapability::decode_parameter_set`, normalizing a short `< 16`-byte (`MIN_KDF_KEY_BYTES`) `PublisherDerived` seed via `call_hashing` (`HashingIdentifier::CtMerkle`, `DigestBytes64`, `DomainSeparated`, `SecretMaterial` -> `SecretDigest`), acquiring the `64`-byte `encapsulation_coin_t` via `call_entropy` (`FreshEntropy`, `EntropyIdentifier::Os`, `64` bytes) or `call_kdf` (`PublisherDerived`, `KdfIdentifier::Kmac256`, `KdfDomainProfile::PieceGroupCapsuleCoins` over `deployment_id` and `piece_group_index`), `IBb1KemCapability::encapsulate`, or `EncapsulatedKeyProduct::into_single_use` fails.
//!   Decision: preserves inner `EntropyError`, `HashingError`, or `KdfError` unchanged inside `Bb1Bls12_381ArkworksErrorCause::Entropy`, `Bb1Bls12_381ArkworksErrorCause::Hashing`, or `Bb1Bls12_381ArkworksErrorCause::Kdf` and confines local decode, scalar, pairing, or output-encoding failures inside their closed `Bb1Bls12_381ArkworksErrorCause` variants, lifting via `into_kem_error`.
//!   Dependency: `call_entropy` from [`entropy_port::call`], `call_hashing` from [`hashing_port::call`], `call_kdf` from [`kdf_port::call`], `IBb1KemCapability::{decode_parameter_set, encapsulate}` from [`pairing_protocol_capability::bb1_kem`], `EncapsulatedKeyProduct::into_single_use` from [`protocol_products::capsule_and_key_forms`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`ValueRefusal` or `PreEffectFailure`, opaque member source `Bb1Bls12_381ArkworksError`, `unconsumed_single_use: None`).
//! - `BRANCH-ENCAPSULATE-SUCCESS`:
//!   Condition: pre-decode acceptance, `decode_parameter_set`, `64`-byte `encapsulation_coin_t` acquisition (`FreshEntropy` or `PublisherDerived`), `IBb1KemCapability::encapsulate`, and `EncapsulatedKeyProduct::into_single_use` all succeed.
//!   Decision: emits one supply-independent `O(1)` `833`-byte `CapsuleProduct` (`BLS12_381_CAPSULE_ENCODED_BYTES`, `R01`) paired with one move-only memory-only `576`-byte `Bls12_381CfrgEip2537` `SingleUseEncapsulatedKeyProduct` (`BLS12_381_GT_ENCAPSULATED_KEY_BYTES`, `CR-08`, `EC-06`).
//!   Dependency: `call_entropy` from [`entropy_port::call`], `call_kdf` from [`kdf_port::call`], `IBb1KemCapability::{decode_parameter_set, encapsulate}` from [`pairing_protocol_capability::bb1_kem`], and `EncapsulatedKeyProduct::into_single_use` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: resolves to `Ok(KemEncapsulateOutput { capsule, encapsulated_key })`.
//!
//! Branches (`IKemPort::decapsulate` on `Bb1Bls12_381ArkworksConcrete`):
//! - `BRANCH-DECAPSULATE-RECEIPT-ACCEPTANCE-REFUSAL`:
//!   Condition: `accept_kem_forms` over `(self.declaration.member_declaration().clone(), params.plan_params, KemInputSlotForms::Decapsulate { .. }, single_use_input_form: None)` returns `Err(_)` (including mismatched operation, unexpected `DeliveryPurpose`, foreign `ParameterSet`, `Credential`, or `Capsule` form descriptors, cross-scope `KemIdentityBinding`, or `EntitlementIdFormDescriptor::ProtocolBytes64`).
//!   Decision: refuses ahead of decode or pairing evaluation without calling any inner port.
//!   Dependency: `accept_kem_forms` from [`kem_port::acceptance`] and `KemError::from_receipt_form_refusal` from [`kem_port::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, `KemRefusalDetail::ReceiptFormRefusal`, `unconsumed_single_use: None`).
//! - `BRANCH-DECAPSULATE-VERIFICATION-OR-DECODE-REFUSAL`:
//!   Condition: pre-decode acceptance passes, and `IBb1KemCapability::decode_parameter_set`, `IBb1KemCapability::bind_identity`, `IBb1KemCapability::decapsulate` (including cross-slot `ParameterSetDigestMismatch`, malformed or off-subgroup points, failed public pairing capsule well-formedness equations `e(V, g2) · e(-u0, U) == 1_GT` / `e(W, g2) · e(-u1, U) == 1_GT`, or failed credential pairing equation `e(A, g2) · e(-g1, hpub) · e(-F_I, B) == 1_GT` under `PublicPairingCredentialAndCapsuleCheck` per `EC-06`), or `EncapsulatedKeyProduct::into_single_use` fails.
//!   Decision: refuses decapsulation ahead of emitting any key material, mapping `Bb1KemError` onto `Bb1Bls12_381ArkworksErrorCause::{CrossSlotBinding, PairingVerification, ScalarArithmetic, InputEncoding, OutputEncoding}` with `Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck` on pairing checks, and lifts via `into_kem_error`.
//!   Dependency: `IBb1KemCapability::{decode_parameter_set, bind_identity, decapsulate}` from [`pairing_protocol_capability::bb1_kem`], `EncapsulatedKeyProduct::into_single_use` from [`protocol_products::capsule_and_key_forms`], and `Bb1Bls12_381ArkworksError::into_kem_error` from [`crate::error`].
//!   Outcome: resolves to `Err(KemError)` (`KemDisposition::ValueRefusal`, opaque member source `Bb1Bls12_381ArkworksError`, `unconsumed_single_use: None`).
//! - `BRANCH-DECAPSULATE-SUCCESS`:
//!   Condition: pre-decode acceptance, `decode_parameter_set`, `bind_identity`, `PublicPairingCredentialAndCapsuleCheck` capsule well-formedness and credential pairing checks (`EC-06`), exact-exponent `K = e(A, U) · e(-(V · W^I), B)` target-group encoding (`576` bytes), and `EncapsulatedKeyProduct::into_single_use` all succeed.
//!   Decision: emits move-only memory-only `SingleUseEncapsulatedKeyProduct` matching `encapsulate`'s `576`-byte `Bls12_381CfrgEip2537` `Fp12` key without consuming the caller's multi-use `CredentialProduct` (`CR-08`, `EC-06`, `R01`, `R09`).
//!   Dependency: `IBb1KemCapability::{decode_parameter_set, bind_identity, decapsulate}` from [`pairing_protocol_capability::bb1_kem`] and `EncapsulatedKeyProduct::into_single_use` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: resolves to `Ok(KemDecapsulateOutput { encapsulated_key })`.

#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "Test-support inner port substitute integration: [`entropy_port::port_substitute`]."
)]

mod error_map;
mod inner_calls;
mod inner_calls_digest;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod operations;
mod operations_issue;
mod operations_reissue_capsule;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_encap_decap;
#[cfg(test)]
mod test_lifecycle;
#[cfg(test)]
mod test_setup;

use std::fmt;

use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
};
use hash_to_scalar_capability::keccak256_scalar::{
    Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParams,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnselectedIdentifierErrorParams,
};
use kem_port::declaration::KemOperation;
use kem_port::port::{
    IKemPort, KemDecapsulateCallFuture, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateParams, KemEncapsulatePayload, KemIssueCallFuture,
    KemIssueParams, KemIssuePayload, KemReissueCallFuture, KemReissueParams, KemReissuePayload,
    KemSetupCallFuture, KemSetupParams, KemSetupPayload,
};
use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::pairing_trait::PairingCurveIdentifier;
use pairing_protocol_capability::bb1_kem::{Bb1KemCapability, Bb1KemCapabilityConstructorParams};

use crate::declaration::{
    BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES, Bb1Bls12_381ArkworksDeclaration,
};
use crate::error::{
    Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorParams,
    Bb1Bls12_381ArkworksPairingCheckFailure,
};
use crate::settings::Bb1Bls12_381ArkworksSettings;

pub use self::interface::{
    Bb1Bls12_381ArkworksConcrete, Bb1Bls12_381ArkworksConcreteConstructorParams,
    Bb1Bls12_381ArkworksConcreteDeps, Bb1Bls12_381ArkworksConcreteReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides,
    Bb1Bls12_381ArkworksConcreteDepsOverrides, build_bb1_bls12_381_arkworks_concrete,
    build_bb1_bls12_381_arkworks_concrete_constructor_params,
    build_bb1_bls12_381_arkworks_concrete_deps,
};

impl fmt::Debug for Bb1Bls12_381ArkworksConcreteDeps {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Bb1Bls12_381ArkworksConcreteDeps")
            .field("entropy_call_deps", &self.entropy_call_deps)
            .field("hashing_call_deps", &self.hashing_call_deps)
            .field("kdf_call_deps", &self.kdf_call_deps)
            .finish()
    }
}

impl fmt::Debug for Bb1Bls12_381ArkworksConcrete {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Bb1Bls12_381ArkworksConcrete")
            .field(
                "member",
                &self.declaration.member_declaration().identifier(),
            )
            .field(
                "verification_posture",
                &self.declaration.verification_posture(),
            )
            .field("deps", &self.deps)
            .finish()
    }
}

impl Bb1Bls12_381ArkworksConcrete {
    /// Constructs a validated `BLS12-381` `arkworks` depth-one Boneh–Boyen concrete `IKemPort` member (`CR-08`).
    pub fn try_new(
        params: Bb1Bls12_381ArkworksConcreteConstructorParams,
    ) -> Bb1Bls12_381ArkworksConcreteReturn {
        let Bb1Bls12_381ArkworksConcreteConstructorParams {
            settings: _settings,
            declaration,
            deps,
        } = params;

        if !deps
            .entropy_call_deps
            .members
            .contains_key(&EntropyIdentifier::Os)
        {
            return Err(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Setup,
                    cause: Bb1Bls12_381ArkworksErrorCause::Entropy {
                        member: EntropyIdentifier::Os,
                        requested_bytes: BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES,
                        source: EntropyError::from_refusal_detail(EntropyRefusalParams {
                            disposition: EntropyDisposition::ValueRefusal,
                            detail: EntropyRefusalDetail::UnselectedIdentifier {
                                identifier: EntropyIdentifier::Os,
                            },
                        }),
                    },
                },
            ));
        }

        let Some(hashing_member) = deps
            .hashing_call_deps
            .members
            .get(&HashingIdentifier::CtMerkle)
        else {
            return Err(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Setup,
                    cause: Bb1Bls12_381ArkworksErrorCause::Hashing {
                        member: HashingIdentifier::CtMerkle,
                        hashing_operation: HashingOperationKind::DigestBytes64,
                        source: HashingError::new(HashingErrorConstructorParams {
                            origin: HashingErrorOrigin::PreEffectRefusal {
                                disposition: HashingRecoverableDisposition::ValueRefusal,
                                detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                                    identifier: HashingIdentifier::CtMerkle,
                                },
                                unconsumed_single_use_inputs: Vec::new(),
                            },
                        }),
                    },
                },
            ));
        };
        declaration
            .verify_inner_hashing_declaration(&hashing_member.declaration)
            .map_err(|err| {
                Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Setup,
                    cause: Bb1Bls12_381ArkworksErrorCause::Declaration(err),
                })
            })?;

        if !deps
            .kdf_call_deps
            .members
            .contains_key(&KdfIdentifier::Kmac256)
        {
            return Err(Bb1Bls12_381ArkworksError::new(
                Bb1Bls12_381ArkworksErrorParams {
                    operation: KemOperation::Setup,
                    cause: Bb1Bls12_381ArkworksErrorCause::Kdf {
                        member: KdfIdentifier::Kmac256,
                        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                        domain_profile: KdfDomainProfile::ParameterSetIssuanceSeed,
                        source: KdfError::unselected_identifier(
                            KdfUnselectedIdentifierErrorParams {
                                disposition: KdfPreEffectDisposition::ValueRefusal,
                                identifier: KdfIdentifier::Kmac256,
                                domain_profile: Some(KdfDomainProfile::ParameterSetIssuanceSeed),
                                stage_key: None,
                                unconsumed_inputs: KdfUnconsumedInputs::empty(),
                            },
                        ),
                    },
                },
            ));
        }

        let posture = declaration.verification_posture();
        let pairing = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams {})
            .map_err(|_| {
            Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                operation: KemOperation::Setup,
                cause: Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                    posture,
                    reason: Bb1Bls12_381ArkworksPairingCheckFailure::MalformedGroupPoint,
                },
            })
        })?;
        let scalar_hash = Keccak256ScalarHasher::new(Keccak256ScalarHasherConstructorParams {});
        let bb1_capability = Bb1KemCapability::try_new(Bb1KemCapabilityConstructorParams {
            expected_curve: PairingCurveIdentifier::Bls12_381,
            expected_hash_algorithm: HashToScalarAlgorithmId::Keccak256,
            pairing,
            scalar_hash,
        })
        .map_err(|_| {
            Bb1Bls12_381ArkworksError::new(Bb1Bls12_381ArkworksErrorParams {
                operation: KemOperation::Setup,
                cause: Bb1Bls12_381ArkworksErrorCause::PairingVerification {
                    posture,
                    reason: Bb1Bls12_381ArkworksPairingCheckFailure::MalformedGroupPoint,
                },
            })
        })?;

        Ok(Self {
            declaration,
            deps,
            bb1_capability,
        })
    }

    /// Returns the static concrete declaration bound to this `BLS12-381` `arkworks` Boneh–Boyen member.
    #[must_use]
    pub const fn declaration(&self) -> &Bb1Bls12_381ArkworksDeclaration {
        &self.declaration
    }

    /// Returns the admitted zero-setting configuration bound to this `BLS12-381` `arkworks` Boneh–Boyen member.
    #[must_use]
    pub const fn settings(&self) -> Bb1Bls12_381ArkworksSettings {
        self.declaration.settings()
    }
}

impl IKemPort for Bb1Bls12_381ArkworksConcrete {
    fn setup<'a>(
        &'a self,
        params: KemSetupParams,
        payload: KemSetupPayload,
    ) -> KemSetupCallFuture<'a> {
        operations::execute_setup(self, params, payload)
    }

    fn issue<'a>(
        &'a self,
        params: KemIssueParams,
        payload: KemIssuePayload,
    ) -> KemIssueCallFuture<'a> {
        operations_issue::execute_issue(self, params, payload)
    }

    fn reissue<'a>(
        &'a self,
        params: KemReissueParams,
        payload: KemReissuePayload,
    ) -> KemReissueCallFuture<'a> {
        operations_reissue_capsule::execute_reissue(self, params, payload)
    }

    fn encapsulate<'a>(
        &'a self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        operations_reissue_capsule::execute_encapsulate(self, params, payload)
    }

    fn decapsulate<'a>(
        &'a self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        operations_reissue_capsule::execute_decapsulate(self, params, payload)
    }
}
