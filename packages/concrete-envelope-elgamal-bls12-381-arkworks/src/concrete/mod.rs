//! Thin pure-Rust `Send`-future `IEnvelopePort` concrete implementation for `BLS12-381` `arkworks` dual-secret pairing ElGamal and Schnorr proof-of-possession (zero `lattice-capability` and zero `kdf-port` dependency; external `criterion` microbenchmark target `bench.rs`).
//!
//! Composes [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::compatibility_suite`], [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], [`hash_to_scalar_capability::scalar_hash_trait`], [`hash_to_scalar_capability::keccak256_scalar`], and [`pairing_protocol_capability::elgamal_envelope`].
//! Invokes injected inner [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], and [`entropy_port::call`] alongside [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`] to implement [`envelope_port::declaration`], [`envelope_port::error`], [`envelope_port::port`], [`envelope_port::acceptance`], and [`envelope_port::call`].
//!
//! This terminal concrete folder of `concrete-envelope-elgamal-bls12-381-arkworks` binds the admitted zero-setting [`crate::declaration`] record and injected inner [`entropy_port::call`] (`EntropyIdentifier::Os` scoped to `[32, 64]` B) and [`hashing_port::call`] (`HashingIdentifier::CtMerkle`) collaborators to a private pure-Rust `ElGamalEnvelopeCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher>` instance over [`pairing_protocol_capability::elgamal_envelope`], [`pairing_capability::bls12_381_arkworks`], and [`hash_to_scalar_capability::keccak256_scalar`], implementing cohesive `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, and `unwrap`) from [`envelope_port::port`] with zero `lattice-capability` dependency, zero `kdf-port` dependency, and zero vendor or algebraic-capability types on its public surface.
//! Every operation executes inside a secret-free direct `tracing` span attached across the returned `Send` future via `tracing::Instrument::instrument` (holding zero lock guards or `!Send` span guards across `.await`), refuses `ResumeByKey` fail-closed, validates pre-decode receipt forms via `accept_envelope` from [`envelope_port::acceptance`], decodes every boundary product exclusively via `decode_receipt`, preserves inner `EntropyError`/`EntropyDeclarationError`/`HashingError`/`HashingDeclarationError` failures intact inside `ElgamalBls12_381ArkworksError` from [`crate::error`], and returns unconsumed move-only `WrapCoinsProduct` inputs by move on every pre-effect `wrap` refusal.
//!
//! Requirements:
//! - `CR-04`
//! - `CR-07`
//! - `LC-08`
//! - `E93`
//!
//! Architectural surface and owned types (zero shared prefix or suffix across closed enum variants, zero `Arc`/`Rc` on error types, zero raw secret bytes in diagnostics, and zero vendor or algebraic-capability types on the public surface):
//! - Instrumentation span, inner-hashing domain tags, child idempotency labels, and preimage-width constants:
//!   - `ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME: &str = "concrete_envelope_elgamal_bls12_381_arkworks.envelope"`.
//!   - Domain-separated inner `hashing-port` (`HashingCustomizationMode::DomainSeparated`, each within `1..=MAX_HASHING_DOMAIN_TAG_BYTES` = `256` B):
//!     - `ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_DOMAIN_TAG: &[u8] = b"chaintorrent.elgamal-bls12-381.keygen.scalar-x.v1"` (`49` B);
//!     - `ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_DOMAIN_TAG: &[u8] = b"chaintorrent.elgamal-bls12-381.keygen.scalar-y.v1"` (`49` B);
//!     - `ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG: &[u8] = b"chaintorrent.elgamal-bls12-381.public-key-digest.v1"` (`51` B).
//!   - Child `StageIdempotencyKey` derivation labels (for `StageIdempotencyKey::derive_child` under `IdempotencyScopeKind::InnerFamilyCall` from [`boundary_wrappers::idempotency_primitives`], preserving `parent.issued_at_unix_millis()` with zero clock reads):
//!     - `ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_CHILD_LABEL: &[u8] = b"elgamal-bls12-381.keygen.scalar-x"`;
//!     - `ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_CHILD_LABEL: &[u8] = b"elgamal-bls12-381.keygen.scalar-y"`;
//!     - `ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_CHILD_LABEL: &[u8] = b"elgamal-bls12-381.public-key-digest"`;
//!     - `ELGAMAL_BLS12_381_POP_NONCE_K1_CHILD_LABEL: &[u8] = b"elgamal-bls12-381.pop-nonce-k1"`;
//!     - `ELGAMAL_BLS12_381_POP_NONCE_K2_CHILD_LABEL: &[u8] = b"elgamal-bls12-381.pop-nonce-k2"`.
//!   - Exact fixed byte-width constants anchored to upstream constants (zero bare magic literals):
//!     - `ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES: usize = 64` (matching `ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES` from [`crate::declaration`], `BYTES64_IDENTIFIER_BYTES` from [`protocol_products::deployment_identity`], and `WIDE_SCALAR_REDUCTION_BYTES` from [`pairing_capability::pairing_trait`]);
//!     - `ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES: usize = 448` (`BYTES64_IDENTIFIER_BYTES + BLS12_381_EIP2537_G1_BYTES + BLS12_381_EIP2537_G2_BYTES` = `64 + 128 + 256` over `suite_id_bytes || pk1_g1 || pk2_g2`).
//! - Concrete initialization parameters, initialization error, return alias, and stateless `Send + Sync + 'static` concrete struct:
//!   - `ElgamalBls12_381ArkworksConcreteConstructorParams` (`Clone`, `Debug`, `Send + Sync + 'static`): `{ pub declaration: ElgamalBls12_381ArkworksDeclaration, pub entropy_deps: EntropyCallDeps, pub hashing_deps: HashingCallDeps }` over [`crate::declaration`], [`entropy_port::call`], and [`hashing_port::call`].
//!   - `ElgamalBls12_381ArkworksConcreteInitError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles, zero raw secret bytes, and zero leaked algebraic-capability or vendor error types): distinct post-fold construction refusal separate from `EnvelopeError` and `ElgamalBls12_381ArkworksError`, with closed variants `MissingEntropy { expected: EntropyIdentifier }`, `AbsentHashing { expected: HashingIdentifier }`, `IncompatibleHashingDeclaration { member: HashingIdentifier }`, and `BackendCapabilityInit`.
//!   - `ElgamalBls12_381ArkworksConcreteTryNewReturn = Result<ElgamalBls12_381ArkworksConcrete, ElgamalBls12_381ArkworksConcreteInitError>`.
//!   - `ElgamalBls12_381ArkworksConcrete` (`Send + Sync + 'static`, custom secret-free `std::fmt::Debug`, holding zero `Mutex`/`RwLock` and zero standalone exported production functions beside the struct):
//!     - Constructed exclusively via `ElgamalBls12_381ArkworksConcrete::try_new(params: ElgamalBls12_381ArkworksConcreteConstructorParams) -> ElgamalBls12_381ArkworksConcreteTryNewReturn`, retaining private `declaration`, `entropy_deps`, `hashing_deps`, and private `ElGamalEnvelopeCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher>` over [`pairing_protocol_capability::elgamal_envelope`], [`pairing_capability::bls12_381_arkworks`], and [`hash_to_scalar_capability::keccak256_scalar`].
//!     - Exposes read-only accessors `fn declaration(&self) -> &ElgamalBls12_381ArkworksDeclaration`, `fn member_declaration(&self) -> &EnvelopeMemberDeclaration`, `fn settings(&self) -> ElgamalBls12_381ArkworksSettings` (from [`crate::settings`]), and `const fn identifier(&self) -> EnvelopeIdentifier` (`EnvelopeIdentifier::ElgamalBls12_381Arkworks`).
//!     - Implements cohesive `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, and `unwrap`) from [`envelope_port::port`] with zero panics and zero unwraps.
//!   - Direct workspace `tracing` instrumentation rationale: each `IEnvelopePort` call executes its returned `Send` future inside `tracing::info_span!(ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME, run_key, stage_id, member_id, operation)` attached via `tracing::Instrument::instrument` (never holding a `!Send` entered span guard across `.await`), measuring write-only telemetry `duration_micros` via `#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant` (`0_u64` on `wasm32`) because this concrete holds zero `clock-port` dependency and duration never influences decisions, outputs, or errors.
//!     Every `Ok` emits a structured `tracing::info!` event carrying `duration_micros` and closed output form descriptors, and every `Err(EnvelopeError)` emits a structured `tracing::warn!` event carrying `duration_micros`, `disposition = error.disposition().name()`, `cause_kind = error.cause_kind().name()`, optional `refusal_kind = error.refusal_kind().map(EnvelopeRefusalKind::name)`, optional `concrete_error_kind` / `concrete_refusal_kind` canonical `.name()` spellings, and `unconsumed_single_use_count`, with zero raw secret bytes or `Debug`-formatted identifiers.
//!   - Pre-decode receipt-refusal mapping rationale: whenever `accept_envelope` from [`envelope_port::acceptance`] rejects a `Fresh` invocation ahead of `decode_receipt`, every variant of `EnvelopeCompositionRefusal` maps exhaustively into its exact `EnvelopeReceiptRefusalReason` from [`envelope_port::error`] and wraps into `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason }, unconsumed_single_use_inputs })` (moving `wrap_coins` unconsumed on `wrap`) so `envelope-port` consumer-contract checks observe `EnvelopeDisposition::ValueRefusal` with `EnvelopeRefusalKind::ReceiptFormRefusal`.
//!     Receipt-decode and algebraic refusals under accepted outer form descriptors lift `ElgamalBls12_381ArkworksError` from [`crate::error`] via `into_envelope_error` so callers and consumer-contract checks observe `EnvelopeCauseKind::MemberSource` with full `downcast_member_source_ref::<ElgamalBls12_381ArkworksError>()` and nested inner-error recovery.
//!   - Key-derivation and Schnorr PoP nonce separation rationale: `generate_keys` deterministically derives independent `64`-byte wide secret scalar seeds `(scalar_x_seed, scalar_y_seed)` from `(compatibility_suite, key_generation_seed)` through inner `hashing-port` (`HashingIdentifier::CtMerkle`, `ExpandXof`, `SecretMaterial`, distinct domain tags `ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_DOMAIN_TAG` and `ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_DOMAIN_TAG`) so caller-supplied `32..=64`-byte `DerivedKeyMaterial` or `EntropyDraw` seeds derive reproducible `BLS12-381` ElGamal keys with `< 2^-256` modular reduction bias, while drawing two fresh `64`-byte Schnorr PoP nonce seeds `(nonce_k1_seed, nonce_k2_seed)` asynchronously from inner `entropy-port` (`EntropyIdentifier::Os`, strictly within `[32, 64]` B) so distinct registrations of the same recipient key pair never reuse a Schnorr nonce (`CR-04`, `LC-08`).
//! - Test support, contract verification, telemetry capture, and external microbenchmark:
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides` (`#[derive(Default)]`, `{ pub declaration: Option<ElgamalBls12_381ArkworksDeclaration> }`), `build_elgamal_bls12_381_arkworks_concrete_constructor_params(entropy_deps: EntropyCallDeps, hashing_deps: HashingCallDeps, overrides: ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides) -> ElgamalBls12_381ArkworksConcreteConstructorParams`, and `build_elgamal_bls12_381_arkworks_concrete(entropy_deps: EntropyCallDeps, hashing_deps: HashingCallDeps, overrides: ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides) -> ElgamalBls12_381ArkworksConcrete` (taking injected collaborator bundles `entropy_deps` and `hashing_deps` as handed leading parameters in field order so `test-support` builds cleanly with zero concrete-to-concrete production edges).
//!   - Unit, swap/mutation, inner-error fidelity, single-use move-recovery, custody-class, and contract-runner tests (`#[cfg(test)]`): wire `EntropyPortSubstitute` from `entropy_port::port_substitute` (scoped to `declaration.inner_selections().entropy().handle_scope()`) alongside the real declared `HashingIdentifier::CtMerkle` concrete (`concrete-hashing-ct-merkle` in `[dev-dependencies]`), execute `run_envelope_producer_contract` and `run_envelope_consumer_contract` from [`envelope_port::call`], and assert direct `tracing` spans, structured outcome events, and zero secret leakage exclusively through `telemetry_capture::capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache`).
//!   - External microbenchmark (`E93`): `src/concrete/bench.rs` is registered in `Cargo.toml` as an external `harness = false` `[[bench]]` target (`required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs`), benchmarking deterministic `generate_keys`, `verify_pop`, `wrap`, and `unwrap` latency across `BonehBoyenBls12_381Asset` and `BonehBoyenBls12_381Entitlement` through the public and `test-support` surface alone.
//!
//! Branches (`ElgamalBls12_381ArkworksConcrete::try_new`):
//! - `BRANCH-CONCRETE-INIT-MISSING-ENTROPY`:
//!   Condition: `!params.entropy_deps.members.contains_key(&params.declaration.inner_selections().entropy().identifier())` (`EntropyIdentifier::Os` absent from `params.entropy_deps.members`).
//!   Decision: refuses concrete construction ahead of algebraic capability setup because `generate_keys` requires the declared inner `EntropyIdentifier::Os` collaborator (`CR-04`).
//!   Dependency: `ElgamalBls12_381ArkworksDeclaration::inner_selections` from [`crate::declaration`] and `BTreeMap::contains_key`.
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksConcreteInitError::MissingEntropy { expected: EntropyIdentifier::Os })`.
//! - `BRANCH-CONCRETE-INIT-ABSENT-HASHING`:
//!   Condition: `EntropyIdentifier::Os` is registered in `params.entropy_deps.members`, and `params.hashing_deps.members.get(&params.declaration.inner_selections().hashing().identifier())` returns `None` (`HashingIdentifier::CtMerkle` absent from `params.hashing_deps.members`).
//!   Decision: refuses concrete construction because key-seed expansion and public-key digests (`ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES` = `448` B) require the declared inner `HashingIdentifier::CtMerkle` collaborator (`CR-04`).
//!   Dependency: `ElgamalBls12_381ArkworksDeclaration::inner_selections` from [`crate::declaration`] and `BTreeMap::get`.
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksConcreteInitError::AbsentHashing { expected: HashingIdentifier::CtMerkle })`.
//! - `BRANCH-CONCRETE-INIT-INCOMPATIBLE-HASHING-DECLARATION`:
//!   Condition: `EntropyIdentifier::Os` and `HashingIdentifier::CtMerkle` are registered, and the registered `HashingCallMember`'s `HashingMemberDeclaration` disagrees with `params.declaration.inner_selections().hashing()` (`identifier() != CtMerkle`, `security_tier() != PostQuantumCategory5`, `!accepted_customization_modes().contains(&DomainSeparated)`, `!accepted_byte_input_roles().contains(&DomainMessage)`, `max_public_input_bytes() < ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES` (`448` B), `max_secret_input_bytes() < ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES`, `max_domain_tag_bytes() < ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG.len()`, or `max_secret_xof_output_bytes() < ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES`).
//!   Decision: refuses mismatched or under-bounded inner `hashing-port` member declarations ahead of runtime execution (`CR-04`).
//!   Dependency: `ElgamalBls12_381ArkworksDeclaration::inner_selections` from [`crate::declaration`] and `HashingMemberDeclaration` accessors from [`hashing_port::declaration`].
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksConcreteInitError::IncompatibleHashingDeclaration { member: HashingIdentifier::CtMerkle })`.
//! - `BRANCH-CONCRETE-INIT-BACKEND-CAPABILITY-FAILURE`:
//!   Condition: inner `entropy-port` and `hashing-port` registrations validate, and `Bls12_381ArkworksCapability::try_new` from [`pairing_capability::bls12_381_arkworks`] or `ElGamalEnvelopeCapability::try_new` from [`pairing_protocol_capability::elgamal_envelope`] returns `Err(_)`.
//!   Decision: fails closed with zero panics and zero algebraic-capability or vendor error-type leakage (`CR-04`).
//!   Dependency: `Bls12_381ArkworksCapability::try_new` from [`pairing_capability::bls12_381_arkworks`], `Keccak256ScalarHasher::new` from [`hash_to_scalar_capability::keccak256_scalar`], and `ElGamalEnvelopeCapability::try_new` from [`pairing_protocol_capability::elgamal_envelope`].
//!   Outcome: returns `Err(ElgamalBls12_381ArkworksConcreteInitError::BackendCapabilityInit)`.
//! - `BRANCH-CONCRETE-INIT-VALID`:
//!   Condition: `EntropyIdentifier::Os` is registered in `params.entropy_deps.members`, `HashingIdentifier::CtMerkle` is registered in `params.hashing_deps.members` with a compatible `HashingMemberDeclaration`, and private `ElGamalEnvelopeCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher>` initializes for `(PairingCurveIdentifier::Bls12_381, HashToScalarAlgorithmId::Keccak256)`.
//!   Decision: seals `declaration`, `entropy_deps`, `hashing_deps`, and the private algebraic capability into stateless `Send + Sync + 'static` `ElgamalBls12_381ArkworksConcrete` (`CR-04`, `LC-08`).
//!   Dependency: `Bls12_381ArkworksCapability::try_new` from [`pairing_capability::bls12_381_arkworks`], `Keccak256ScalarHasher::new` from [`hash_to_scalar_capability::keccak256_scalar`], and `ElGamalEnvelopeCapability::try_new` from [`pairing_protocol_capability::elgamal_envelope`].
//!   Outcome: returns `Ok(ElgamalBls12_381ArkworksConcrete)`.
//!
//! Branches (`ElgamalBls12_381ArkworksConcrete` accessors and `std::fmt::Debug`, plus `ElgamalBls12_381ArkworksConcreteInitError` `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-CONCRETE-ACCESSORS-AND-DEBUG-SECRET-FREE`:
//!   Condition: `ElgamalBls12_381ArkworksConcrete` is queried via `declaration(&self)`, `member_declaration(&self)`, `settings(&self)`, or `identifier(&self)`, or formatted via `std::fmt::Debug`.
//!   Decision: delegates `member_declaration` and `settings` through `self.declaration`, returns `EnvelopeIdentifier::ElgamalBls12_381Arkworks` for `identifier`, and formats secret-free `Debug` struct fields (`member`, `declaration`, `entropy_deps`, `hashing_deps`) without exposing private algebraic-capability or vendor types or any secrets (`CR-04`, `CR-07`).
//!   Dependency: `ElgamalBls12_381ArkworksDeclaration` accessors from [`crate::declaration`], `EntropyCallDeps::fmt` from [`entropy_port::call`], `HashingCallDeps::fmt` from [`hashing_port::call`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `&ElgamalBls12_381ArkworksDeclaration`, `&EnvelopeMemberDeclaration`, `ElgamalBls12_381ArkworksSettings`, `EnvelopeIdentifier::ElgamalBls12_381Arkworks`, or secret-free `std::fmt::Result`.
//! - `BRANCH-INIT-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any `ElgamalBls12_381ArkworksConcreteInitError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` writes secret-free canonical diagnostics rendering `EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()`, `EntropyIdentifier::name`, or `HashingIdentifier::name` without `Debug` text or vendor types, and `source()` returns `None` (`CR-04`, `CR-07`).
//!   Dependency: `EnvelopeIdentifier::name` from [`envelope_port::declaration`], `EntropyIdentifier::name` from [`entropy_port::declaration`], `HashingIdentifier::name` from [`hashing_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`, and `source` returns `None`.
//!
//! Branches (`IEnvelopePort::generate_keys` for `ElgamalBls12_381ArkworksConcrete`):
//! - `BRANCH-GENERATE-KEYS-REFUSE-RESUME-BY-KEY`:
//!   Condition: `payload.invocation` is `EnvelopeGenerateKeysInvocation::ResumeByKey`.
//!   Decision: inside the instrumented `ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME` span, refuses key-only resume on stateless in-process `ElgamalBls12_381Arkworks`, builds `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation: EnvelopeOperation::GenerateKeys } }, unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty() })`, and emits a secret-free structured `tracing::warn!` outcome event (`CR-04`).
//!   Dependency: `EnvelopeError::new` and `EnvelopeUnconsumedSingleUseInputs::empty` from [`envelope_port::error`], `tracing::info_span!`, `tracing::warn!`, `tracing::Instrument::instrument`, and `Box::pin`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalKind::ReceiptFormRefusal`).
//! - `BRANCH-GENERATE-KEYS-REFUSE-UNACCEPTED-FORM`:
//!   Condition: `payload.invocation` is `EnvelopeGenerateKeysInvocation::Fresh(input)`, and `accept_envelope` from [`envelope_port::acceptance`] rejects `(self.declaration.member_declaration(), plan_params, input_forms)` (including `PairwiseDevicePairing` role mismatch, `ChainPq` chain forms, `HolderSeed` or disallowed seed material, seed width outside `32..=64` B, non-`EvmBytes20` principal, or signer-commitment mismatch).
//!   Decision: maps `EnvelopeCompositionRefusal` exhaustively into `EnvelopeReceiptRefusalReason` ahead of receipt decoding, builds `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason }, unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty() })`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `LC-08`).
//!   Dependency: `accept_envelope` from [`envelope_port::acceptance`], `EnvelopeError::new` from [`envelope_port::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalKind::ReceiptFormRefusal`).
//! - `BRANCH-GENERATE-KEYS-REFUSE-INPUT-RECEIPT-OR-SEED-BOUNDS`:
//!   Condition: `accept_envelope` succeeds on `RecipientGenerateKeysInput`, and `compatibility_suite.decode_receipt`, `recipient_principal.decode_receipt`, or `signer_key_commitment.decode_receipt` fails, or `key_generation_seed.expose_secret_bytes().len()` falls outside `MIN_KEY_GENERATION_SEED_BYTES..=MAX_KEY_GENERATION_SEED_BYTES` (`32..=64`).
//!   Decision: builds `ElgamalBls12_381ArkworksError` (`ConcreteRefusal(InputReceiptDecode { slot })` naming the failing `EnvelopeInputSlot` or `ConcreteRefusal(SeedWidthOutOfBounds { actual_byte_length, min_byte_length, max_byte_length })`), lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `decode_receipt` across [`protocol_products::deployment_identity`] and [`protocol_products::key_commitment`], `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-GENERATE-KEYS-INNER-HASHING-FAILURE`:
//!   Condition: input receipts decode cleanly, and inner `hashing-port` `ExpandXof` (`scalar_x_seed` / `scalar_y_seed`) or `DigestBytes64` (`public_key_digest`) fails in `HashingDomainTag::try_new`, product encoding/decoding, or `call_hashing` from [`hashing_port::call`].
//!   Decision: preserves `HashingDeclarationError` in `ElgamalBls12_381ArkworksErrorCause::HashingDeclaration` or `HashingError` unchanged in `ElgamalBls12_381ArkworksErrorCause::Hashing`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], [`hashing_port::declaration`], `call_hashing` from [`hashing_port::call`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal` or `PreEffectFailure`, `EnvelopeCauseKind::MemberSource` preserving nested inner hashing error).
//! - `BRANCH-GENERATE-KEYS-DEGENERATE-KEY-MATERIAL`:
//!   Condition: `scalar_x_seed` and `scalar_y_seed` expand cleanly, and `ElGamalEnvelopeCapability::derive_recipient_keypair` refuses zero scalars, duplicate `scalar_x == scalar_y`, or an identity public-key element, or `public_key_digest` is all-zero or fails `ElGamalPopContext::try_new`.
//!   Decision: drops secret seed wrappers in place (zeroizing memory), maps the failure to `ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`, `LC-08`).
//!   Dependency: `IElGamalEnvelopeCapability::derive_recipient_keypair` and `ElGamalPopContext::try_new` from [`pairing_protocol_capability::elgamal_envelope`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-GENERATE-KEYS-INNER-ENTROPY-FAILURE`:
//!   Condition: keypair and `public_key_digest` succeed, and awaiting either `64`-byte Schnorr PoP nonce draw (`nonce_k1_seed` or `nonce_k2_seed`) fails in `EntropyRequestProduct::encode`, `EntropyDrawProduct::decode_receipt`, or `call_entropy` from [`entropy_port::call`].
//!   Decision: drops transient secret key and first nonce wrappers in place (zeroizing memory), preserves `EntropyDeclarationError` in `EntropyDeclaration` or `EntropyError` unchanged in `Entropy`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `EntropyRequestProduct::encode` and `EntropyDrawProduct::decode_receipt` from [`entropy_port::declaration`], `call_entropy` from [`entropy_port::call`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal` or `PreEffectFailure`, `EnvelopeCauseKind::MemberSource` preserving nested inner entropy error).
//! - `BRANCH-GENERATE-KEYS-POP-PROVE-OR-HASH-TO-SCALAR-FAILURE`:
//!   Condition: keypair, `ElGamalPopContext`, and fresh `64`-byte nonce draws `(nonce_k1_seed, nonce_k2_seed)` validate, and `ElGamalEnvelopeCapability::prove_schnorr_pop` fails with `ElGamalEnvelopeError::ScalarHash(_)` or any nonce/response degeneracy refusal (`DuplicatePopNonceScalars`, `IdentityPopCommitmentElement`, `ZeroSchnorrPopResponse`, or `PairingCapability(_)`).
//!   Decision: maps `ScalarHash(_)` to `ElgamalBls12_381RefusalDetail::HashToScalarFailed` and nonce/response degeneracy to `ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `LC-08`).
//!   Dependency: `IElGamalEnvelopeCapability::prove_schnorr_pop` from [`pairing_protocol_capability::elgamal_envelope`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-GENERATE-KEYS-OUTPUT-ENCODE-FAILURE`:
//!   Condition: keypair and Schnorr PoP material succeed, and `EnvelopePublicKeyProduct::try_new`, `EnvelopeSecretKeyProduct::try_new`, or `PopStatementProduct::try_new` from [`protocol_products::envelope_and_pop_forms`] returns `Err(_)`.
//!   Decision: records `ElgamalBls12_381RefusalDetail::OutputProductEncode { slot }` (`GeneratedPublicKey`, `GeneratedSecretKey`, or `RegistrationPop`), lifts via `into_envelope_error` (`PreEffectFailure`), and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `EnvelopePublicKeyProduct::try_new`, `EnvelopeSecretKeyProduct::try_new`, and `PopStatementProduct::try_new` from [`protocol_products::envelope_and_pop_forms`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::PreEffectFailure`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-GENERATE-KEYS-SUCCESS`:
//!   Condition: `accept_envelope`, input receipt decodes, inner `hashing-port` key-seed expansion and `public_key_digest`, `derive_recipient_keypair`, dual `64`-byte inner `entropy-port` nonce draws, `prove_schnorr_pop`, and all three output product encoders succeed.
//!   Decision: emits `EnvelopePublicKeyProduct` (`ElGamalBls12_381Recipient`), `CustodyProtected` `EnvelopeSecretKeyProduct` (`ElGamalBls12_381Recipient`, `RecipientEnvelopeSecret`), and `PopStatementProduct` (`SchnorrBls12_381Pop`) while dropping transient seeds and nonces for zeroization, and emits a secret-free structured `tracing::info!` outcome event carrying `duration_micros` and output form descriptors (`CR-04`, `CR-07`, `LC-08`, `E93`).
//!   Dependency: `accept_envelope` from [`envelope_port::acceptance`], `call_hashing` from [`hashing_port::call`], `call_entropy` from [`entropy_port::call`], `IElGamalEnvelopeCapability` (`derive_recipient_keypair`, `prove_schnorr_pop`) from [`pairing_protocol_capability::elgamal_envelope`], product `try_new` encoders from [`protocol_products::envelope_and_pop_forms`], and `tracing::info!`.
//!   Outcome: returns `EnvelopeGenerateKeysCallFuture` resolving to `Ok(EnvelopeGenerateKeysOutput::RecipientDelivery(RecipientGenerateKeysOutput { generated_public_key, generated_secret_key, registration_pop }))`.
//!
//! Branches (`IEnvelopePort::verify_pop` for `ElgamalBls12_381ArkworksConcrete`):
//! - `BRANCH-VERIFY-POP-REFUSE-RESUME-BY-KEY`:
//!   Condition: `payload.invocation` is `EnvelopeVerifyPopInvocation::ResumeByKey`.
//!   Decision: inside the instrumented `ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME` span, refuses key-only resume via `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation: EnvelopeOperation::VerifyPop } }, unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty() })` and emits a secret-free `tracing::warn!` outcome event (`CR-04`).
//!   Dependency: `EnvelopeError::new` from [`envelope_port::error`], `tracing::info_span!`, `tracing::warn!`, `tracing::Instrument::instrument`, and `Box::pin`.
//!   Outcome: returns `EnvelopeVerifyPopCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalKind::ReceiptFormRefusal`).
//! - `BRANCH-VERIFY-POP-REFUSE-UNACCEPTED-FORM`:
//!   Condition: `payload.invocation` is `EnvelopeVerifyPopInvocation::Fresh(input)`, and `accept_envelope` from [`envelope_port::acceptance`] rejects `(self.declaration.member_declaration(), plan_params, input_forms)`.
//!   Decision: maps `EnvelopeCompositionRefusal` exhaustively into `EnvelopeReceiptRefusalReason` ahead of receipt decoding, builds `EnvelopeError::new` (`ValueRefusal`, `ReceiptFormRefusal`), and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `LC-08`).
//!   Dependency: `accept_envelope` from [`envelope_port::acceptance`], `EnvelopeError::new` from [`envelope_port::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeVerifyPopCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalKind::ReceiptFormRefusal`).
//! - `BRANCH-VERIFY-POP-REFUSE-INPUT-RECEIPT`:
//!   Condition: `accept_envelope` succeeds on `RecipientVerifyPopInput`, and `decode_receipt` fails on `compatibility_suite`, `recipient_principal`, `signer_key_commitment`, `recipient_public_key`, or `pop_statement`.
//!   Decision: records `ElgamalBls12_381RefusalDetail::InputReceiptDecode { slot }` naming the failing `EnvelopeInputSlot`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `LC-08`).
//!   Dependency: `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeVerifyPopCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-VERIFY-POP-REFUSE-REGISTRATION-BINDING-MISMATCH`:
//!   Condition: all input receipts decode cleanly, and `pk_view.suite_id != compatibility_suite`, `pop_view.suite_id != compatibility_suite`, `pop_view.recipient_principal != recipient_principal`, or `pop_view.signer_key_commitment != signer_key_commitment`.
//!   Decision: refuses swapped or unbound registration suite, principal, or signer key-commitment fields with `ElgamalBls12_381RefusalDetail::InvalidSchnorrPop`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`LC-08`).
//!   Dependency: `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`] and `tracing::warn!`.
//!   Outcome: returns `EnvelopeVerifyPopCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-VERIFY-POP-INNER-HASHING-FAILURE`:
//!   Condition: registration bindings match, and recomputing deterministic `64`-byte `public_key_digest` via inner `hashing-port` (`HashingIdentifier::CtMerkle`, `DigestBytes64`, `ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG`) fails in `HashingDomainTag::try_new`, product encoding/decoding, or `call_hashing`.
//!   Decision: preserves `HashingDeclarationError` in `HashingDeclaration` or `HashingError` unchanged in `Hashing`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`).
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], [`hashing_port::declaration`], `call_hashing` from [`hashing_port::call`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeVerifyPopCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal` or `PreEffectFailure`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-VERIFY-POP-REFUSE-GROUP-ELEMENT-OR-IDENTITY`:
//!   Condition: `public_key_digest` computes cleanly, and `decode_public_key_product` or `decode_pop_proof_product` on private `ElGamalEnvelopeCapability` rejects an identity element (`IdentityPublicKeyElement` / `IdentityPopCommitmentElement`) or a malformed, off-curve, out-of-field, or non-prime-subgroup point (`PairingCapability(_)` on `RecipientPublicKey` or `PopStatement`).
//!   Decision: maps `IdentityPublicKeyElement` to `IdentityGroupElement { slot: RecipientPublicKey }`, `IdentityPopCommitmentElement` to `IdentityGroupElement { slot: PopStatement }`, and curve/subgroup decode errors to `MalformedGroupElement { slot }` naming `RecipientPublicKey` or `PopStatement`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `LC-08`).
//!   Dependency: `IElGamalEnvelopeCapability` (`decode_public_key_product`, `decode_pop_proof_product`) from [`pairing_protocol_capability::elgamal_envelope`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeVerifyPopCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-VERIFY-POP-REFUSE-INVALID-SCHNORR-OR-HASH-TO-SCALAR`:
//!   Condition: `pop_view.public_key_digest != computed_public_key_digest`, `computed_public_key_digest` fails `ElGamalPopContext::try_new`, `decode_pop_proof_product` reports `ZeroSchnorrPopResponse`, or `verify_schnorr_pop` fails with `SchnorrPopVerificationFailed`, `PublicKeyDigestDisagreementInPop`, `ScalarHash(_)`, or `PairingCapability(_)`.
//!   Decision: maps `ScalarHash(_)` to `HashToScalarFailed` and all Schnorr equation, zero-response, or digest-disagreement refusals to `InvalidSchnorrPop`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `LC-08`).
//!   Dependency: `ElGamalPopContext::try_new` and `IElGamalEnvelopeCapability::verify_schnorr_pop` from [`pairing_protocol_capability::elgamal_envelope`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeVerifyPopCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-VERIFY-POP-SUCCESS`:
//!   Condition: all receipts, registration bindings, `public_key_digest`, prime-subgroup non-identity `pk1`/`pk2`/`R1`/`R2`, and `BLS12-381` direct `G1`/`G2` MSM Schnorr PoP equations (`BothSourceGroupsMsm`, zero pairings) verify cleanly.
//!   Decision: emits a secret-free structured `tracing::info!` outcome event carrying `duration_micros` and `VerifiedPopFormDescriptor::RecipientRegistration { algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381, principal_form: PrincipalIdFormDescriptor::EvmBytes20, signer_commitment_form: plan.signer_commitment_form }` and returns the bound witness output without calling `entropy-port` (`CR-04`, `LC-08`, `E93`).
//!   Dependency: `accept_envelope` from [`envelope_port::acceptance`], `call_hashing` from [`hashing_port::call`], `IElGamalEnvelopeCapability` (`decode_public_key_product`, `decode_pop_proof_product`, `verify_schnorr_pop`) from [`pairing_protocol_capability::elgamal_envelope`], and `tracing::info!`.
//!   Outcome: returns `EnvelopeVerifyPopCallFuture` resolving to `Ok(EnvelopeVerifyPopOutput::RecipientDelivery(RecipientVerifyPopOutput { verified_pop_form, recipient_public_key, compatibility_suite, recipient_principal, signer_key_commitment }))`.
//!
//! Branches (`IEnvelopePort::wrap` for `ElgamalBls12_381ArkworksConcrete`):
//! - `BRANCH-WRAP-REFUSE-RESUME-BY-KEY`:
//!   Condition: `payload.invocation` is `EnvelopeWrapInvocation::ResumeByKey`.
//!   Decision: inside the instrumented `ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME` span, refuses key-only resume via `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation: EnvelopeOperation::Wrap } }, unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty() })` and emits a secret-free `tracing::warn!` outcome event (`CR-04`).
//!   Dependency: `EnvelopeError::new` from [`envelope_port::error`], `tracing::info_span!`, `tracing::warn!`, `tracing::Instrument::instrument`, and `Box::pin`.
//!   Outcome: returns `EnvelopeWrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalKind::ReceiptFormRefusal`).
//! - `BRANCH-WRAP-REFUSE-UNACCEPTED-FORM-RECOVER-COINS`:
//!   Condition: `payload.invocation` is `EnvelopeWrapInvocation::Fresh(input)`, and `accept_envelope` from [`envelope_port::acceptance`] rejects `(self.declaration.member_declaration(), plan_params, input_forms)` (including non-`BLS12-381` credentials, `HolderAssistedGrantEmission` on `BonehBoyenBls12_381Entitlement`, `DurableStoreCustody`, `PairwiseDevicePairing`, or mismatched key/credential/wrap-coins forms).
//!   Decision: maps `EnvelopeCompositionRefusal` exhaustively into `EnvelopeReceiptRefusalReason` without consuming `wrap_coins`, moves `wrap_coins` unconsumed into `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins`, builds `EnvelopeError::new` (`ValueRefusal`, `ReceiptFormRefusal`), and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `accept_envelope` from [`envelope_port::acceptance`], `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins` and `EnvelopeError::new` from [`envelope_port::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeWrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalKind::ReceiptFormRefusal`, carrying unconsumed `WrapCoinsProduct` by move).
//! - `BRANCH-WRAP-REFUSE-INPUT-RECEIPT-RECOVER-COINS`:
//!   Condition: `accept_envelope` succeeds on `RecipientWrapInput`, and receipt decoding fails on `parameter_set_digest`, `recipient_public_key` (including `pk_view.suite_id`), `credential_payload` (including `cred_view.parameter_set_digest != parameter_set_digest`), or borrow-only `wrap_coins.decode_receipt` (including `coins_view.parameter_set_digest != parameter_set_digest`).
//!   Decision: preserves `wrap_coins` unconsumed by move inside `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins`, records `ElgamalBls12_381RefusalDetail::InputReceiptDecode { slot }` naming the failing `EnvelopeInputSlot`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `decode_receipt` across [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`], `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins` from [`envelope_port::error`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeWrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`, carrying unconsumed `WrapCoinsProduct` by move).
//! - `BRANCH-WRAP-REFUSE-GROUP-OR-COIN-ALGEBRA-RECOVER-COINS`:
//!   Condition: all receipts decode cleanly, and `decode_public_key_product`, `decode_credential_material`, or non-consuming `decode_wrap_coins_product` rejects an identity public-key/credential element, a malformed/off-curve/non-subgroup element, or zero/non-canonical/duplicate (`rho == sigma`) wrap coins.
//!   Decision: preserves `wrap_coins` unconsumed by move inside `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins`, maps `IdentityPublicKeyElement` / `IdentityCredentialElement` to `IdentityGroupElement { slot }`, curve/subgroup decode errors to `MalformedGroupElement { slot }`, and coin refusals to `DegenerateWrapCoins`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`, `LC-08`).
//!   Dependency: `IElGamalEnvelopeCapability` (`decode_public_key_product`, `decode_credential_material`, `decode_wrap_coins_product`) from [`pairing_protocol_capability::elgamal_envelope`], `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins` from [`envelope_port::error`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeWrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`, carrying unconsumed `WrapCoinsProduct` by move).
//! - `BRANCH-WRAP-REFUSE-TRIVIAL-TARGET-RECOVER-COINS`:
//!   Condition: `wrap_credential_material` produces an identity ciphertext component (`IdentityEnvelopeCiphertextElement`, e.g., `A == pk1^{-rho}` or `B == pk2^{-sigma}`), or the computed `recipient_public_key_digest` (`ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG`) is all-zero.
//!   Decision: preserves `wrap_coins` unconsumed by move inside `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins`, records `ElgamalBls12_381RefusalDetail::TrivialTargetElement`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`, `LC-08`).
//!   Dependency: `IElGamalEnvelopeCapability::wrap_credential_material` from [`pairing_protocol_capability::elgamal_envelope`], `call_hashing` from [`hashing_port::call`], `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins` from [`envelope_port::error`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeWrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`, carrying unconsumed `WrapCoinsProduct` by move).
//! - `BRANCH-WRAP-INNER-HASHING-FAILURE-RECOVER-COINS`:
//!   Condition: ElGamal ciphertext `(C1, C2, D1, D2)` computes cleanly, and inner `hashing-port` `DigestBytes64` computing `recipient_public_key_digest` (`ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG`) fails in `HashingDomainTag::try_new`, product encoding/decoding, or `call_hashing`.
//!   Decision: preserves `wrap_coins` unconsumed by move inside `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins`, carries `HashingDeclarationError` in `HashingDeclaration` or `HashingError` unchanged in `Hashing`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], [`hashing_port::declaration`], `call_hashing` from [`hashing_port::call`], `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins` from [`envelope_port::error`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeWrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal` or `PreEffectFailure`, `EnvelopeCauseKind::MemberSource`, carrying unconsumed `WrapCoinsProduct` by move).
//! - `BRANCH-WRAP-OUTPUT-ENCODE-OR-COMMIT-FAILURE-RECOVER-COINS`:
//!   Condition: `EnvelopeProduct::try_new` from [`protocol_products::envelope_and_pop_forms`] returns `Err(_)`, or `wrap_coins.commit(SingleUseCommitParams { mode: plan.commit_mode })` returns `Err(commit_err)`.
//!   Decision: preserves `wrap_coins` unconsumed by move (via `commit_err.into_unconsumed()` on commit failure) inside `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins`, records `OutputProductEncode { slot: WrappedEnvelope }` (`PreEffectFailure`) or `DegenerateWrapCoins` (`ValueRefusal`), lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `EnvelopeProduct::try_new` and `WrapCoinsProduct::commit` from [`protocol_products::envelope_and_pop_forms`], `SingleUseCommitParams` from [`boundary_wrappers::single_use_wrapper`], `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins` from [`envelope_port::error`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeWrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::PreEffectFailure` or `ValueRefusal`, `EnvelopeCauseKind::MemberSource`, carrying unconsumed `WrapCoinsProduct` by move).
//! - `BRANCH-WRAP-SUCCESS-COMMIT-COINS`:
//!   Condition: all receipts, algebraic decodes, `(C1, C2, D1, D2) = (g1^rho, A * pk1^rho, g2^sigma, B * pk2^sigma)` encryption, non-zero `recipient_public_key_digest` (`ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG`), `EnvelopeProduct::try_new` over `ElGamalBls12_381EnvelopeView { credential_form, parameter_set_digest, recipient_public_key_digest, c1_g1, c2_g1, d1_g2, d2_g2 }`, and single-use `wrap_coins.commit(SingleUseCommitParams { mode: plan.commit_mode })` succeed.
//!   Decision: commits `wrap_coins` once after `EnvelopeProduct` construction (consuming and zeroizing single-use coins while returning `SingleUseCommitReceipt` whose `form_descriptor.scope()` matches `plan.credential_form.identity_scope().to_single_use_scope()`), emits a secret-free structured `tracing::info!` outcome event carrying `duration_micros` and output form descriptors, and returns `RecipientWrapOutput` without calling `entropy-port` (`CR-04`, `CR-07`, `E93`).
//!   Dependency: `accept_envelope` from [`envelope_port::acceptance`], `IElGamalEnvelopeCapability` (`decode_public_key_product`, `decode_credential_material`, `decode_wrap_coins_product`, `wrap_credential_material`) from [`pairing_protocol_capability::elgamal_envelope`], `call_hashing` from [`hashing_port::call`], `EnvelopeProduct::try_new` and `WrapCoinsProduct::commit` from [`protocol_products::envelope_and_pop_forms`], and `tracing::info!`.
//!   Outcome: returns `EnvelopeWrapCallFuture` resolving to `Ok(EnvelopeWrapOutput::RecipientDelivery(RecipientWrapOutput { wrapped_envelope, wrap_coins_commit_receipt }))`.
//!
//! Branches (`IEnvelopePort::unwrap` for `ElgamalBls12_381ArkworksConcrete`):
//! - `BRANCH-UNWRAP-REFUSE-RESUME-BY-KEY`:
//!   Condition: `payload.invocation` is `EnvelopeUnwrapInvocation::ResumeByKey`.
//!   Decision: inside the instrumented `ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME` span, refuses key-only resume via `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation: EnvelopeOperation::Unwrap } }, unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty() })` and emits a secret-free `tracing::warn!` outcome event (`CR-04`).
//!   Dependency: `EnvelopeError::new` from [`envelope_port::error`], `tracing::info_span!`, `tracing::warn!`, `tracing::Instrument::instrument`, and `Box::pin`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalKind::ReceiptFormRefusal`).
//! - `BRANCH-UNWRAP-REFUSE-UNACCEPTED-FORM`:
//!   Condition: `payload.invocation` is `EnvelopeUnwrapInvocation::Fresh(input)`, and `accept_envelope` from [`envelope_port::acceptance`] rejects `(self.declaration.member_declaration(), plan_params, input_forms)`.
//!   Decision: maps `EnvelopeCompositionRefusal` exhaustively into `EnvelopeReceiptRefusalReason` ahead of receipt decoding, builds `EnvelopeError::new` (`ValueRefusal`, `ReceiptFormRefusal`), and emits a secret-free `tracing::warn!` outcome event (`CR-04`).
//!   Dependency: `accept_envelope` from [`envelope_port::acceptance`], `EnvelopeError::new` from [`envelope_port::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalKind::ReceiptFormRefusal`).
//! - `BRANCH-UNWRAP-REFUSE-INPUT-RECEIPT`:
//!   Condition: `accept_envelope` succeeds on `RecipientUnwrapInput`, and `decode_receipt` fails on `parameter_set_digest`, `recipient_public_key` (including `pk_view.suite_id`), `recipient_secret_key`, or `wrapped_envelope`.
//!   Decision: records `ElgamalBls12_381RefusalDetail::InputReceiptDecode { slot }` naming the failing `EnvelopeInputSlot`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `decode_receipt` across [`protocol_products::deployment_identity`] and [`protocol_products::envelope_and_pop_forms`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-UNWRAP-REFUSE-KEYPAIR-OR-CIPHERTEXT-BINDING`:
//!   Condition: all receipts decode cleanly and `computed_recipient_pk_digest` recomputes via `ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG`, and `sk_view.suite_id != pk_view.suite_id`, `env_view.recipient_public_key_digest != computed_recipient_pk_digest`, or `env_view.parameter_set_digest != parameter_set_digest`.
//!   Decision: refuses cross-suite secret/public keypair mismatch (`sk_view.suite_id != pk_view.suite_id`) or wrong-recipient `recipient_public_key_digest` (`env_view.recipient_public_key_digest != computed_recipient_pk_digest`) with `KeyPairMismatch`, and refuses mismatched `parameter_set_digest` (`env_view.parameter_set_digest != parameter_set_digest`) with `MalformedCiphertext`, lifting via `into_envelope_error` and emitting a secret-free `tracing::warn!` outcome event (`CR-04`, `LC-08`).
//!   Dependency: `call_hashing` from [`hashing_port::call`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-UNWRAP-INNER-HASHING-FAILURE`:
//!   Condition: inner `hashing-port` `DigestBytes64` recomputing `recipient_public_key_digest` (`ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG`) fails in `HashingDomainTag::try_new`, product encoding/decoding, or `call_hashing`.
//!   Decision: preserves `HashingDeclarationError` in `HashingDeclaration` or `HashingError` unchanged in `Hashing`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`).
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], [`hashing_port::declaration`], `call_hashing` from [`hashing_port::call`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal` or `PreEffectFailure`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-UNWRAP-REFUSE-GROUP-ELEMENT-OR-KEY-ALGEBRA`:
//!   Condition: `decode_public_key_product`, `decode_secret_key_product` (checked against `expected_public_key: Some(&pk_material)`), or `decode_envelope_product` rejects an identity element (`IdentityPublicKeyElement` / `IdentityEnvelopeCiphertextElement`), a malformed/off-curve/non-subgroup point, a keypair mismatch (`g1^x != pk1` or `g2^y != pk2`), or degenerate/duplicate secret scalars (`x == 0`, `y == 0`, or `x == y`).
//!   Decision: maps `IdentityPublicKeyElement` / `IdentityEnvelopeCiphertextElement` to `IdentityGroupElement { slot }`, curve/subgroup decode errors to `MalformedGroupElement { slot }`, `SecretKeyPublicKeyMismatch` to `KeyPairMismatch`, and secret-scalar degeneracy to `DegenerateKeyMaterial`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`, `LC-08`).
//!   Dependency: `IElGamalEnvelopeCapability` (`decode_public_key_product`, `decode_secret_key_product`, `decode_envelope_product`) from [`pairing_protocol_capability::elgamal_envelope`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-UNWRAP-REFUSE-TRIVIAL-CREDENTIAL-OR-CIPHERTEXT`:
//!   Condition: `unwrap_envelope_material` decrypts `(A, B) = (C2 * C1^{-x}, D2 * D1^{-y})` into an identity element (`IdentityRecoveredCredentialElement`) or raises an algebraic ciphertext refusal (`PairingCapability(_)`).
//!   Decision: maps `IdentityRecoveredCredentialElement` to `TrivialTargetElement` and ciphertext algebraic refusal to `MalformedCiphertext`, lifts via `into_envelope_error`, and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`, `LC-08`).
//!   Dependency: `IElGamalEnvelopeCapability::unwrap_envelope_material` from [`pairing_protocol_capability::elgamal_envelope`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-UNWRAP-OUTPUT-ENCODE-FAILURE`:
//!   Condition: `unwrap_envelope_material` returns `SecretWrapper(_)` or `CredentialProduct::try_new` from [`protocol_products::credential_forms`] returns `Err(_)`.
//!   Decision: records `ElgamalBls12_381RefusalDetail::OutputProductEncode { slot: EnvelopeOutputSlot::DecryptedCredential }`, lifts via `into_envelope_error` (`PreEffectFailure`), and emits a secret-free `tracing::warn!` outcome event (`CR-04`, `CR-07`).
//!   Dependency: `CredentialProduct::try_new` from [`protocol_products::credential_forms`], `ElgamalBls12_381ArkworksError::new` and `into_envelope_error` from [`crate::error`], and `tracing::warn!`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Err(EnvelopeError)` (`EnvelopeDisposition::PreEffectFailure`, `EnvelopeCauseKind::MemberSource`).
//! - `BRANCH-UNWRAP-SUCCESS`:
//!   Condition: all receipts, keypair/suite/parameter-set-digest/`recipient_public_key_digest` bindings (`sk_view.suite_id == pk_view.suite_id`, `env_view.recipient_public_key_digest == computed_recipient_pk_digest` via `ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG`, and `env_view.parameter_set_digest == parameter_set_digest`), subgroup and `g1^x == pk1` / `g2^y == pk2` checks, `(A, B) = (C2 * C1^{-x}, D2 * D1^{-y})` decryption, and memory-only `CredentialProduct::try_new` (`BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement`, `SecretMaterialKind::DecryptedCredential` / `SecretCustodyClass::MemoryOnly`) succeed.
//!   Decision: drops transient secret-key scalars for zeroization, emits a secret-free structured `tracing::info!` outcome event carrying `duration_micros` and output `CredentialProductFormDescriptor`, and returns `RecipientUnwrapOutput` without calling `entropy-port` (`CR-04`, `CR-07`, `E93`).
//!   Dependency: `accept_envelope` from [`envelope_port::acceptance`], `call_hashing` from [`hashing_port::call`], `IElGamalEnvelopeCapability` (`decode_public_key_product`, `decode_secret_key_product`, `decode_envelope_product`, `unwrap_envelope_material`) from [`pairing_protocol_capability::elgamal_envelope`], `CredentialProduct::try_new` from [`protocol_products::credential_forms`], and `tracing::info!`.
//!   Outcome: returns `EnvelopeUnwrapCallFuture` resolving to `Ok(EnvelopeUnwrapOutput::RecipientDelivery(RecipientUnwrapOutput { decrypted_credential }))`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "Test-support inner port substitute integration: [`entropy_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "Test-only instrumentation capture integration: [`telemetry_capture::capture`]."
)]

mod acceptance_map;
mod inner_ports;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod op_keygen_and_pop;
mod op_unwrap;
mod op_verify_pop;
mod op_wrap_and_unwrap;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts_and_telemetry;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_keygen;
#[cfg(test)]
mod test_keygen_faults;
#[cfg(test)]
mod test_unwrap;
#[cfg(test)]
mod test_unwrap_faults;
#[cfg(test)]
mod test_verify_pop;
#[cfg(test)]
mod test_verify_pop_algebra;
#[cfg(test)]
mod test_wrap;
#[cfg(test)]
mod test_wrap_faults;

use std::error::Error;
use std::fmt;

use envelope_port::declaration::{
    EnvelopeIdentifier, EnvelopeMemberDeclaration, EnvelopeOperation,
};
use envelope_port::port::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
    EnvelopeUnwrapCallFuture, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
    EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
    EnvelopeWrapCallFuture, EnvelopeWrapParams, EnvelopeWrapPayload, IEnvelopePort,
};
use hash_to_scalar_capability::keccak256_scalar::{
    Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParams,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::pairing_trait::PairingCurveIdentifier;
use pairing_protocol_capability::elgamal_envelope::{
    ElGamalEnvelopeCapability, ElGamalEnvelopeCapabilityConstructorParams,
};
use tracing::Instrument;

use crate::declaration::ElgamalBls12_381ArkworksDeclaration;
use crate::settings::ElgamalBls12_381ArkworksSettings;

use self::acceptance_map::is_hashing_member_compatible;
use self::telemetry::{
    TelemetryTimer, build_concrete_span, emit_generate_keys_outcome, emit_unwrap_outcome,
    emit_verify_pop_outcome, emit_wrap_outcome,
};

pub use self::interface::{
    ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME, ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_CHILD_LABEL,
    ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_DOMAIN_TAG, ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_CHILD_LABEL,
    ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_DOMAIN_TAG, ELGAMAL_BLS12_381_POP_NONCE_K1_CHILD_LABEL,
    ELGAMAL_BLS12_381_POP_NONCE_K2_CHILD_LABEL, ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_CHILD_LABEL,
    ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG, ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES,
    ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES, ElgamalBls12_381ArkworksConcrete,
    ElgamalBls12_381ArkworksConcreteConstructorParams, ElgamalBls12_381ArkworksConcreteInitError,
    ElgamalBls12_381ArkworksConcreteTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
    build_elgamal_bls12_381_arkworks_concrete_constructor_params,
};

impl fmt::Display for ElgamalBls12_381ArkworksConcreteInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = EnvelopeIdentifier::ElgamalBls12_381Arkworks.name();
        match self {
            Self::MissingEntropy { expected } => write!(
                f,
                "envelope concrete `{member}` requires registered inner entropy member `{}`",
                expected.name()
            ),
            Self::AbsentHashing { expected } => write!(
                f,
                "envelope concrete `{member}` requires registered inner hashing member `{}`",
                expected.name()
            ),
            Self::IncompatibleHashingDeclaration { member: hashing } => write!(
                f,
                "envelope concrete `{member}` rejected incompatible inner hashing declaration for `{}`",
                hashing.name()
            ),
            Self::BackendCapabilityInit => write!(
                f,
                "envelope concrete `{member}` algebraic backend capability initialization failed"
            ),
        }
    }
}

impl Error for ElgamalBls12_381ArkworksConcreteInitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl ElgamalBls12_381ArkworksConcrete {
    /// Validates inner `entropy-port` and `hashing-port` collaborator registrations and constructs a stateless `Send + Sync + 'static` [`ElgamalBls12_381ArkworksConcrete`] (`CR-04`, `LC-08`).
    pub fn try_new(
        params: ElgamalBls12_381ArkworksConcreteConstructorParams,
    ) -> ElgamalBls12_381ArkworksConcreteTryNewReturn {
        Self::try_init_with_expected_suite(
            params,
            PairingCurveIdentifier::Bls12_381,
            HashToScalarAlgorithmId::Keccak256,
        )
    }

    pub(super) fn try_init_with_expected_suite(
        params: ElgamalBls12_381ArkworksConcreteConstructorParams,
        expected_curve: PairingCurveIdentifier,
        expected_scalar_hash_algorithm: HashToScalarAlgorithmId,
    ) -> ElgamalBls12_381ArkworksConcreteTryNewReturn {
        let expected_entropy = params.declaration.inner_selections().entropy().identifier();
        if !params.entropy_deps.members.contains_key(&expected_entropy) {
            return Err(ElgamalBls12_381ArkworksConcreteInitError::MissingEntropy {
                expected: expected_entropy,
            });
        }
        let expected_hashing = params.declaration.inner_selections().hashing();
        let Some(hashing_member) = params
            .hashing_deps
            .members
            .get(&expected_hashing.identifier())
        else {
            return Err(ElgamalBls12_381ArkworksConcreteInitError::AbsentHashing {
                expected: expected_hashing.identifier(),
            });
        };
        if !is_hashing_member_compatible(expected_hashing, &hashing_member.declaration) {
            return Err(
                ElgamalBls12_381ArkworksConcreteInitError::IncompatibleHashingDeclaration {
                    member: expected_hashing.identifier(),
                },
            );
        }
        let pairing = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)
            .map_err(|_| ElgamalBls12_381ArkworksConcreteInitError::BackendCapabilityInit)?;
        let scalar_hash = Keccak256ScalarHasher::new(Keccak256ScalarHasherConstructorParams);
        let capability =
            ElGamalEnvelopeCapability::try_new(ElGamalEnvelopeCapabilityConstructorParams {
                expected_curve,
                expected_scalar_hash_algorithm,
                pairing,
                scalar_hash,
            })
            .map_err(|_| ElgamalBls12_381ArkworksConcreteInitError::BackendCapabilityInit)?;
        Ok(Self {
            declaration: params.declaration,
            entropy_deps: params.entropy_deps,
            hashing_deps: params.hashing_deps,
            capability,
        })
    }

    /// Borrows the bound static [`ElgamalBls12_381ArkworksDeclaration`] (`CR-04`).
    #[must_use]
    pub const fn declaration(&self) -> &ElgamalBls12_381ArkworksDeclaration {
        &self.declaration
    }

    /// Borrows the embedded [`EnvelopeMemberDeclaration`] (`CR-04`).
    #[must_use]
    pub const fn member_declaration(&self) -> &EnvelopeMemberDeclaration {
        self.declaration.member_declaration()
    }

    /// Returns the admitted zero-setting [`ElgamalBls12_381ArkworksSettings`] (`CR-04`).
    #[must_use]
    pub const fn settings(&self) -> ElgamalBls12_381ArkworksSettings {
        self.declaration.settings()
    }

    /// Returns the fixed [`EnvelopeIdentifier::ElgamalBls12_381Arkworks`] member identifier (`CR-04`).
    #[must_use]
    pub const fn identifier(&self) -> EnvelopeIdentifier {
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    }
}

impl fmt::Debug for ElgamalBls12_381ArkworksConcrete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElgamalBls12_381ArkworksConcrete")
            .field("member", &self.identifier())
            .field("declaration", &self.declaration)
            .field("entropy_deps", &self.entropy_deps)
            .field("hashing_deps", &self.hashing_deps)
            .finish()
    }
}

impl IEnvelopePort for ElgamalBls12_381ArkworksConcrete {
    fn generate_keys<'a>(
        &'a self,
        params: EnvelopeGenerateKeysParams,
        payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        let span = build_concrete_span(payload.idempotency_key, EnvelopeOperation::GenerateKeys);
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self
                    .execute_generate_keys(params, payload)
                    .await
                    .map_err(|boxed| *boxed);
                emit_generate_keys_outcome(timer.elapsed_micros(), &outcome);
                outcome
            }
            .instrument(span),
        )
    }

    fn verify_pop<'a>(
        &'a self,
        params: EnvelopeVerifyPopParams,
        payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        let span = build_concrete_span(payload.idempotency_key, EnvelopeOperation::VerifyPop);
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self
                    .execute_verify_pop(params, payload)
                    .await
                    .map_err(|boxed| *boxed);
                emit_verify_pop_outcome(timer.elapsed_micros(), &outcome);
                outcome
            }
            .instrument(span),
        )
    }

    fn wrap<'a>(
        &'a self,
        params: EnvelopeWrapParams,
        payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        let span = build_concrete_span(payload.idempotency_key, EnvelopeOperation::Wrap);
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self
                    .execute_wrap(params, payload)
                    .await
                    .map_err(|boxed| *boxed);
                emit_wrap_outcome(timer.elapsed_micros(), &outcome);
                outcome
            }
            .instrument(span),
        )
    }

    fn unwrap<'a>(
        &'a self,
        params: EnvelopeUnwrapParams,
        payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        let span = build_concrete_span(payload.idempotency_key, EnvelopeOperation::Unwrap);
        Box::pin(
            async move {
                let timer = TelemetryTimer::start();
                let outcome = self
                    .execute_unwrap(params, payload)
                    .await
                    .map_err(|boxed| *boxed);
                emit_unwrap_outcome(timer.elapsed_micros(), &outcome);
                outcome
            }
            .instrument(span),
        )
    }
}
