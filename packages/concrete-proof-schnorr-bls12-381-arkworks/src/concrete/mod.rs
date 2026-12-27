//! Thin pure-Rust `Send`-future `IDeliveryProofPort` concrete implementation for `BLS12-381` `arkworks` `E_o`-chained `G2DirectMsm` Schnorr verifiable delivery proofs over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`].
//! Composes [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`], [`pairing_capability::pairing_trait`], [`pairing_capability::bls12_381_arkworks`], [`hash_to_scalar_capability::scalar_hash_trait`], [`hash_to_scalar_capability::keccak256_scalar`], [`pairing_protocol_capability::elgamal_envelope`], [`pairing_protocol_capability::schnorr_prover`], and [`pairing_protocol_capability::schnorr_verifier`].
//!
//! Invokes injected inner [`entropy_port::declaration`], [`entropy_port::error`], [`entropy_port::port`], [`entropy_port::acceptance`], and [`entropy_port::call`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], and [`chain_forms_port::call`], [`kem_port::declaration`], [`kem_port::error`], [`kem_port::port`], [`kem_port::acceptance`], and [`kem_port::call`], and [`envelope_port::declaration`], [`envelope_port::error`], [`envelope_port::port`], [`envelope_port::acceptance`], and [`envelope_port::call`] collaborators to implement [`proof_port::declaration`], [`proof_port::error`], [`proof_port::port`], [`proof_port::acceptance`], and [`proof_port::call`].
//!
//! This entry concrete folder sits at the top of `concrete-proof-schnorr-bls12-381-arkworks` above [`crate::settings`], [`crate::declaration`], and [`crate::error`] with zero `lattice-capability` dependency, zero production edges to sibling concrete or adapter packages, zero `tracing` or `telemetry-capture` reporting, and zero leaked vendor (`arkworks`) or algebraic-capability types across its public surface.
//! Composition roots construct `SchnorrBls12_381ArkworksConcrete` after pre-fold declaration admission and register it in `proof-port/call` under `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` (`PreviousEnvelopeEoChainedTransfer`, `VerifierForm::SchnorrG2Direct`, `Keccak256` scalar hashing, `Bls12_381CfrgEip2537` target-group encoding, `SuiteChainFormsIdentifier::Evm`, and `DeliveryProofFinalityPosture::NoIrreversibleEffect`).
//! Every port method checks pre-decode receipt acceptance via `accept_delivery_proof_forms` from [`proof_port::acceptance`], decodes products exclusively via `decode_receipt`, preserves all inner collaborator errors unchanged inside `SchnorrBls12_381ArkworksError`, and lifts pre-effect refusals into concrete-independent `DeliveryProofError` via `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`] while returning unconsumed move-only `ReissueWitnessProduct` and `WrapCoinsProduct` inputs intact by move.
//!
//! Requirements:
//! - `CD-01`
//! - `CD-02`
//! - `CD-03`
//! - `CD-08`
//! - `CR-09`
//! - `E93`
//!
//! Architectural surface and owned types (with zero vendor, `lattice-capability`, or algebraic-capability types on the public surface):
//! - Prover masking-entropy draw constants (reusing `WIDE_SCALAR_REDUCTION_BYTES` = `64` from [`pairing_capability::pairing_trait`] and `MINT_NONCE_COUNT` = `4` and `TRANSFER_NONCE_COUNT` = `5` from [`pairing_protocol_capability::schnorr_prover`]):
//!   - `PROVER_MASKING_NONCE_DRAW_BYTES: usize = WIDE_SCALAR_REDUCTION_BYTES` (`64`, providing uniform wide-reduction masking draws modulo `r` within `[MIN_PROVER_MASKING_ENTROPY_BYTES, MAX_PROVER_MASKING_ENTROPY_BYTES]` = `[32, 384]` from [`crate::declaration`]).
//!   - Distinct per-nonce child-key labels for `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`] (`MINT_NONCE_LABELS: [&[u8]; MINT_NONCE_COUNT]` covering `alpha`, `r`, `rho`, `sigma`, and `TRANSFER_NONCE_LABELS: [&[u8]; TRANSFER_NONCE_COUNT]` covering `x_s`, `y_s`, `s`, `rho`, `sigma`).
//!     - Rationale: drawing one `64`-byte `WIDE_SCALAR_REDUCTION_BYTES` `SecretWrapper` per blinding nonce through `call_entropy` yields zero-copy `SecretScalarMaterialInput::WideSecret` feeds into `SchnorrMintNonceSeeds` and `SchnorrTransferNonceSeeds` without slicing raw secret bytes and stays compatible with narrowed least-authority `EntropyHandleScope` sub-intervals enclosing `64` bytes (such as `[64, 64]`).
//! - Collaborator-injection and construction types (omitting `Default` in production):
//!   - `SchnorrBls12_381ArkworksConcreteDeps` (`Clone`, custom secret-free `std::fmt::Debug`, `Send + Sync + 'static`):
//!     - `pub entropy_call_deps: EntropyCallDeps` from [`entropy_port::call`];
//!     - `pub hashing_call_deps: HashingCallDeps` from [`hashing_port::call`];
//!     - `pub chain_forms_call_deps: ChainFormsCallDeps` from [`chain_forms_port::call`];
//!     - `pub kem_call_deps: KemCallDeps` from [`kem_port::call`];
//!     - `pub envelope_call_deps: EnvelopeCallDeps` from [`envelope_port::call`].
//!     - Rationale: injects all five declared inner family call collaborator maps from `SchnorrBls12_381ArkworksInnerSelections` in [`crate::declaration`] so composition roots wire only the declared inner family selections without exposing concrete packages or leaking `Debug` supertrait bounds onto trait objects.
//!   - `SchnorrBls12_381ArkworksConcreteParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `pub declaration: SchnorrBls12_381ArkworksDeclaration` from [`crate::declaration`].
//!     - Rationale: accepts the already-validated `SchnorrBls12_381ArkworksDeclaration` (which carries the admitted singleton `SchnorrBls12_381ArkworksSettings` witness from [`crate::settings`], validated `DeliveryProofMemberDeclaration`, and optionally narrowed `EntropyHandleScope`) so construction cannot bypass zero-setting configuration admission or static declaration validation.
//!   - `SchnorrBls12_381ArkworksConcreteReturn`: `Result<SchnorrBls12_381ArkworksConcrete, SchnorrBls12_381ArkworksError>`.
//!   - `SchnorrBls12_381ArkworksConcrete` (`Send + Sync + 'static`, custom secret-free `std::fmt::Debug`, implementing `IDeliveryProofPort` from [`proof_port::port`]):
//!     - Privately holds `deps: SchnorrBls12_381ArkworksConcreteDeps`, `declaration: SchnorrBls12_381ArkworksDeclaration`, and `verifier: SchnorrVerifierCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher>` from [`pairing_protocol_capability::schnorr_verifier`] (wrapping `SchnorrProverCapability` from [`pairing_protocol_capability::schnorr_prover`], `ElGamalEnvelopeCapability` from [`pairing_protocol_capability::elgamal_envelope`], `Bls12_381ArkworksCapability` from [`pairing_capability::bls12_381_arkworks`], and `Keccak256ScalarHasher` from [`hash_to_scalar_capability::keccak256_scalar`] with zero `Clone` requirement on algebraic capabilities).
//!     - Exposes fallible constructor `SchnorrBls12_381ArkworksConcrete::try_new(deps: SchnorrBls12_381ArkworksConcreteDeps, params: SchnorrBls12_381ArkworksConcreteParams) -> SchnorrBls12_381ArkworksConcreteReturn`, read-only getters `declaration(&self) -> &SchnorrBls12_381ArkworksDeclaration`, `member_declaration(&self) -> &DeliveryProofMemberDeclaration`, `admitted_settings(&self) -> SchnorrBls12_381ArkworksSettings`, and `inner_selections(&self) -> SchnorrBls12_381ArkworksInnerSelections`, and consuming `into_port_box(self) -> DeliveryProofPortBox`.
//! - Cohesive `IDeliveryProofPort` implementation for `SchnorrBls12_381ArkworksConcrete`:
//!   - `prove_mint<'a>(&'a self, params: ProveMintParams, payload: ProveMintPayload) -> ProveMintPortFuture<'a>` (`CD-01`, `CR-09`);
//!   - `prove_transfer<'a>(&'a self, params: ProveTransferParams, payload: ProveTransferPayload) -> ProveTransferPortFuture<'a>` (`CD-02`, `CD-08`, `CR-09`);
//!   - `verify<'a>(&'a self, params: VerifyDeliveryParams, payload: VerifyDeliveryPayload) -> VerifyDeliveryPortFuture<'a>` (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
//! - External `criterion` microbenchmark target (`E93`):
//!   - `src/concrete/bench.rs` is registered in `Cargo.toml` as `[[bench]] name = "concrete" path = "src/concrete/bench.rs" harness = false required-features = ["test-support"]` (never declared via `mod bench;` in `src/concrete/mod.rs`), benchmarking `prove_mint`, `prove_transfer`, and `verify` through `call_delivery_proof` from [`proof_port::call`] over the package's public and `test-support` surface alone.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and builders `SchnorrBls12_381ArkworksConcreteDepsOverrides`, `build_schnorr_bls12_381_arkworks_concrete_deps`, `SchnorrBls12_381ArkworksConcreteParamsOverrides`, `build_schnorr_bls12_381_arkworks_concrete_params`, and `build_schnorr_bls12_381_arkworks_concrete`.
//!   - Algebraically valid `IDeliveryProofValidSampleSource` implementation (`SchnorrBls12_381ArkworksValidSampleSource`) generating genuine `BLS12-381` `arkworks` `ParameterSetProduct`, `DeliveryStatementProduct`, `ReissueWitnessProduct`, `WrapCoinsProduct`, `EnvelopeSecretKeyProduct`, and `DeliveryProofProduct` tuples for `run_delivery_proof_producer_contract` and `run_delivery_proof_consumer_contract` in [`proof_port::call`], pairing `EntropyPortSubstitute` with declared real inner in-process concretes in `#[cfg(test)]` and `bench.rs`.
//!
//! Branches (`SchnorrBls12_381ArkworksConcrete::try_new`):
//! - `BRANCH-CONCRETE-TRY-NEW-ENTROPY-SCOPE-EXCLUDES-NONCE-WIDTH`:
//!   Condition: `params.declaration.inner_selections().entropy_handle_scope().allowed_draw_bounds()` does not enclose `PROVER_MASKING_NONCE_DRAW_BYTES` (`64` bytes, i.e., `min_draw_byte_length() > 64` or `max_draw_byte_length() < 64`).
//!   Decision: refuses construction fail-closed before wiring inner collaborators or algebraic capabilities so `prove_mint` and `prove_transfer` cannot be constructed with an unusable narrowed entropy scope (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `SchnorrBls12_381ArkworksDeclaration::inner_selections` from [`crate::declaration`] and `EntropyHandleScope::allowed_draw_bounds` from [`entropy_port::declaration`].
//!   Outcome: returns `Err(SchnorrBls12_381ArkworksError::MaskingEntropyWidth { operation: DeliveryProofOperationKind::ProveMint, expected_byte_length: PROVER_MASKING_NONCE_DRAW_BYTES, actual_byte_length })` reporting the violating bound width.
//! - `BRANCH-CONCRETE-TRY-NEW-MISSING-INNER-COLLABORATOR`:
//!   Condition: `entropy_handle_scope` encloses `64` bytes, and any of the five declared inner collaborators in `params.declaration.inner_selections()` is absent from `deps` (`EntropyIdentifier::Os` in `entropy_call_deps.members`, `HashingIdentifier::CtMerkle` in `hashing_call_deps.members` with matching declaration identifier, `ChainFormsIdentifier::Evm` in `chain_forms_call_deps.members`, `KemIdentifier::Bb1Bls12_381Arkworks` in `kem_call_deps.members`, or `EnvelopeIdentifier::ElgamalBls12_381Arkworks` in `envelope_call_deps.members`).
//!   Decision: checks all five declared inner family collaborator maps in deterministic `DeliveryProofCollaboratorRole` order (`ProverMaskingEntropy`, `TranscriptDigestAndXof`, `CanonicalChainForms`, `CredentialKemSlot`, `RecipientEnvelopeSlot`) and fails closed on the first missing registration (`CR-09`).
//!   Dependency: `BTreeMap::contains_key` / `BTreeMap::get`, `SchnorrBls12_381ArkworksInnerSelections` from [`crate::declaration`], and collaborator identifiers from [`entropy_port::declaration`], [`hashing_port::declaration`], [`chain_forms_port::declaration`], [`kem_port::declaration`], and [`envelope_port::declaration`].
//!   Outcome: returns `Err(SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch { operation: DeliveryProofOperationKind::Verify, role })`.
//! - `BRANCH-CONCRETE-TRY-NEW-VALID`:
//!   Condition: `entropy_handle_scope` encloses `PROVER_MASKING_NONCE_DRAW_BYTES` (`64`) and all five declared inner family collaborators are registered in `deps`.
//!   Decision: constructs private `Bls12_381ArkworksCapability::try_new`, `Keccak256ScalarHasher::new`, `SchnorrProverCapability::try_new` (`PairingCurveIdentifier::Bls12_381`, `HashToScalarAlgorithmId::Keccak256`), and `SchnorrVerifierCapability::from_prover`, confining all vendor and algebraic-capability types privately inside `SchnorrBls12_381ArkworksConcrete` (`CR-09`, `CD-01`, `CD-02`, `CD-03`, `CD-08`).
//!   Dependency: `Bls12_381ArkworksCapability::try_new` from [`pairing_capability::bls12_381_arkworks`], `Keccak256ScalarHasher::new` from [`hash_to_scalar_capability::keccak256_scalar`], `SchnorrProverCapability::try_new` from [`pairing_protocol_capability::schnorr_prover`], and `SchnorrVerifierCapability::from_prover` from [`pairing_protocol_capability::schnorr_verifier`].
//!   Outcome: returns `Ok(SchnorrBls12_381ArkworksConcrete)` ready to be boxed into `DeliveryProofPortBox` and registered in [`proof_port::call`].
//!
//! Branches (`SchnorrBls12_381ArkworksConcrete` getters, `into_port_box`, and secret-free `std::fmt::Debug` on `SchnorrBls12_381ArkworksConcreteDeps` and `SchnorrBls12_381ArkworksConcrete`):
//! - `BRANCH-CONCRETE-PROJECTIONS-AND-SECRET-FREE-DEBUG`:
//!   Condition: `declaration`, `member_declaration`, `admitted_settings`, `inner_selections`, or `into_port_box` is called on `SchnorrBls12_381ArkworksConcrete`, or `SchnorrBls12_381ArkworksConcreteDeps` / `SchnorrBls12_381ArkworksConcrete` is formatted via `std::fmt::Debug`.
//!   Decision: projects the stored `SchnorrBls12_381ArkworksDeclaration`, `DeliveryProofMemberDeclaration`, `SchnorrBls12_381ArkworksSettings`, or `SchnorrBls12_381ArkworksInnerSelections`, boxes `self` as `DeliveryProofPortBox` (`Box<dyn IDeliveryProofPort>`), or renders secret-free identifier and declaration summaries without exposing algebraic or vendor internals (`CR-09`).
//!   Dependency: `SchnorrBls12_381ArkworksDeclaration` getters from [`crate::declaration`], `DeliveryProofPortBox` from [`proof_port::port`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns the projected reference, value, `DeliveryProofPortBox`, or `std::fmt::Result`.
//!
//! Branches (`IDeliveryProofPort::prove_mint` on `SchnorrBls12_381ArkworksConcrete`):
//! - `BRANCH-PROVE-MINT-PRE-DECODE-ACCEPTANCE-REFUSAL`:
//!   Condition: `!params.matches_expected_operation()` (`params.plan_params.operation != DeliveryProofOperationKind::ProveMint`), or `accept_delivery_proof_forms(&DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams { declaration: self.declaration.member_declaration().clone(), plan_params: params.plan_params }, DeliveryProofAcceptancePayload { input_forms: payload.input_form_set(), companion_forms: None })` returns `Err(composition_refusal)`.
//!   Decision: refuses invalid operation or unaccepted input form descriptors before decoding any payload bytes, drawing masking entropy, or committing single-use wrappers, preserving `DeliveryProofDeclarationError` inside `SchnorrBls12_381ArkworksError::ProofDeclaration` on `StageDeclaration` and mapping slot-descriptor refusals onto `SchnorrBls12_381ArkworksError::SlotEncoding { operation: ProveMint, slot, reason: UnexpectedFormDescriptor }`, while moving unconsumed `witness` and `wrap_coins` intact via `payload.into_unconsumed_inputs()` (`CD-01`, `CR-09`).
//!   Dependency: `ProveMintParams::matches_expected_operation`, `ProveMintPayload::input_form_set`, and `ProveMintPayload::into_unconsumed_inputs` from [`proof_port::port`], `accept_delivery_proof_forms` from [`proof_port::acceptance`], and `SchnorrBls12_381ArkworksFailure::new` and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, `member_identifier == Some(SchnorrBls12_381Arkworks)`, recoverable `SchnorrBls12_381ArkworksError`, and unconsumed `ReissueWitnessProduct` and `WrapCoinsProduct` recovered by move.
//! - `BRANCH-PROVE-MINT-ANCHOR-OR-STATEMENT-REFUSAL`:
//!   Condition: pre-decode acceptance succeeds, and `ParameterSetProduct::decode_receipt`, `ISchnorrProverCapability::resolve_verification_anchor`, or `ISchnorrProverCapability::decode_mint_statement_product` rejects malformed encodings, off-curve/non-prime-subgroup/identity points, `ParameterSetDigestEquality` violations, or invalid `Mint`/`Replacement` statement invariants.
//!   Decision: classifies every upstream decoding, cross-slot, or hygiene refusal into `SchnorrBls12_381ArkworksError::{SlotEncoding, CrossSlotInvariant, ProvingArithmetic}` ahead of entropy draws and single-use commitment, recovering unconsumed `witness` and `wrap_coins` intact by move (`CD-01`, `CR-09`).
//!   Dependency: `ParameterSetProduct::decode_receipt` from [`protocol_products::credential_forms`], `ISchnorrProverCapability::resolve_verification_anchor` and `ISchnorrProverCapability::decode_mint_statement_product` from [`pairing_protocol_capability::schnorr_prover`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, recoverable `SchnorrBls12_381ArkworksError`, and unconsumed `witness` and `wrap_coins` recovered by move.
//! - `BRANCH-PROVE-MINT-ENTROPY-COLLABORATOR-FAILURE`:
//!   Condition: anchor and statement decode cleanly, and any of the `MINT_NONCE_COUNT` (`4`) `PROVER_MASKING_NONCE_DRAW_BYTES` (`64`-byte) masking draws through `call_entropy` (`EntropyIdentifier::Os`, per-nonce child `StageIdempotencyKey` via `StageIdempotencyKey::derive_child`) returns `Err(entropy_error)`, fails `EntropyDrawProduct::decode_receipt`, or yields a secret slice whose length disagrees with `PROVER_MASKING_NONCE_DRAW_BYTES` (`64`).
//!   Decision: drops any already-drawn entropy views (zeroizing their `SecretWrapper` bytes), preserves `entropy_error` unchanged inside `SchnorrBls12_381ArkworksError::Entropy` (or maps receipt/width mismatches onto `EntropyDeclaration` / `MaskingEntropyWidth`), and moves unconsumed `witness` and `wrap_coins` intact into `DeliveryProofError` without committing single-use inputs (`CD-01`, `CR-09`).
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `EntropyRequestProduct::encode` and `EntropyDrawProduct::decode_receipt` from [`entropy_port::declaration`], `call_entropy` from [`entropy_port::call`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` preserving `ValueRefusal` or `PreEffectFailure` disposition, recoverable `SchnorrBls12_381ArkworksError` (with intact `EntropyError`), and unconsumed `witness` and `wrap_coins` recovered by move.
//! - `BRANCH-PROVE-MINT-WITNESS-OR-ARITHMETIC-REFUSAL`:
//!   Condition: all four masking entropy draws succeed, and `ISchnorrProverCapability::prove_classical_mint` returns `Err(prove_err)` due to malformed `ReissueWitnessProduct` or `WrapCoinsProduct` receipts, zero or duplicate blinding nonces, violated `R_M` witness equations (`MasterPublicKeyHpub`, `CiphertextC1`, `CiphertextC2`, `CiphertextD1`, `CiphertextD2`), identity first-message commitment, or zero Schnorr response scalar.
//!   Decision: drops the four entropy draw views (zeroizing their `SecretWrapper` bytes), extracts `SchnorrUnconsumedSingleUseInputs` via `prove_err.into_unconsumed_inputs()`, classifies `prove_err.reason()` into `SchnorrBls12_381ArkworksError::{SlotEncoding, CrossSlotInvariant, ProvingArithmetic}` (never leaking `SchnorrProverError` or `arkworks` types), and lifts via `lift_schnorr_bls12_381_arkworks_error` (`CD-01`, `CR-09`).
//!   Dependency: `ISchnorrProverCapability::prove_classical_mint` and `SchnorrClassicalProveError::into_unconsumed_inputs` from [`pairing_protocol_capability::schnorr_prover`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, recoverable `SchnorrBls12_381ArkworksError`, and unconsumed `ReissueWitnessProduct` and `WrapCoinsProduct` recovered by move.
//! - `BRANCH-PROVE-MINT-SUCCESS`:
//!   Condition: pre-decode acceptance, anchor/statement decode, all four `64`-byte masking entropy draws, and `ISchnorrProverCapability::prove_classical_mint` succeed (`Mint` or `Replacement` across `BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement`).
//!   Decision: drops the four temporary entropy draw views (zeroizing their `SecretWrapper` bytes) and assembles `ProveMintOutput` pairing the emitted `SchnorrG2DirectMint` `DeliveryProofProduct`, `accepted_forms.statement_form()`, `accepted_forms.credential_form()`, and both `SingleUseCommitMode::OutputEmission` commit receipts (`witness_commit_receipt` and `wrap_coins_commit_receipt`) (`CD-01`, `CR-09`).
//!   Dependency: `ISchnorrProverCapability::prove_classical_mint` from [`pairing_protocol_capability::schnorr_prover`], and `ProveMintOutput` from [`proof_port::port`].
//!   Outcome: resolves to `Ok(ProveMintOutput)` satisfying `proof_port::call` producer and consumer contract checks.
//!
//! Branches (`IDeliveryProofPort::prove_transfer` on `SchnorrBls12_381ArkworksConcrete`):
//! - `BRANCH-PROVE-TRANSFER-PRE-DECODE-ACCEPTANCE-OR-GRANT-SCOPE-REFUSAL`:
//!   Condition: `!params.matches_expected_operation()` (`params.plan_params.operation != DeliveryProofOperationKind::ProveTransfer`), or `accept_delivery_proof_forms` returns `Err(composition_refusal)` (including `CD-08` refusal of `DeliveryPurpose::Grant` under `BonehBoyenBls12_381Entitlement` / `IdentityScope::Entitlement`, missing `AuthorEnvelopeSecretKey`, wrong `ElGamalBls12_381Recipient` descriptor, `Q17g` pairwise envelope algebra, or wrapper custody/byte-bound violations).
//!   Decision: refuses invalid operation, `CD-08` entitlement-scope grant authorship, or unaccepted slot forms before decoding payload bytes or drawing entropy, drops and zeroizes any `author_envelope_secret_key`, and moves unconsumed `witness` and `wrap_coins` intact via `payload.into_unconsumed_inputs()` (`CD-02`, `CD-08`, `CR-09`).
//!   Dependency: `ProveTransferParams::matches_expected_operation`, `ProveTransferPayload::input_form_set`, and `ProveTransferPayload::into_unconsumed_inputs` from [`proof_port::port`], `accept_delivery_proof_forms` from [`proof_port::acceptance`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, recoverable `SchnorrBls12_381ArkworksError`, and unconsumed `ReissueWitnessProduct` and `WrapCoinsProduct` recovered by move.
//! - `BRANCH-PROVE-TRANSFER-ANCHOR-OR-STATEMENT-REFUSAL`:
//!   Condition: pre-decode acceptance succeeds, and `ParameterSetProduct::decode_receipt`, `ISchnorrProverCapability::resolve_verification_anchor`, or `ISchnorrProverCapability::decode_transfer_statement_product` rejects malformed encodings, off-curve/non-prime-subgroup/identity points, `ParameterSetDigestEquality` violations, unchanged `E_o == E_n`, or invalid `Resale`/`Grant` statement invariants.
//!   Decision: drops and zeroizes `author_envelope_secret_key`, classifies the failure into `SchnorrBls12_381ArkworksError::{SlotEncoding, CrossSlotInvariant, ProvingArithmetic}`, and recovers unconsumed `witness` and `wrap_coins` intact by move ahead of entropy draws (`CD-02`, `CR-09`).
//!   Dependency: `ParameterSetProduct::decode_receipt` from [`protocol_products::credential_forms`], `ISchnorrProverCapability::resolve_verification_anchor` and `ISchnorrProverCapability::decode_transfer_statement_product` from [`pairing_protocol_capability::schnorr_prover`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, recoverable `SchnorrBls12_381ArkworksError`, and unconsumed `witness` and `wrap_coins` recovered by move.
//! - `BRANCH-PROVE-TRANSFER-ENTROPY-COLLABORATOR-FAILURE`:
//!   Condition: anchor and transfer statement decode cleanly, and any of the `TRANSFER_NONCE_COUNT` (`5`) `PROVER_MASKING_NONCE_DRAW_BYTES` (`64`-byte) masking draws through `call_entropy` (`EntropyIdentifier::Os`, per-nonce child `StageIdempotencyKey`) returns `Err(entropy_error)`, fails `EntropyDrawProduct::decode_receipt`, or yields a secret slice whose length disagrees with `PROVER_MASKING_NONCE_DRAW_BYTES` (`64`).
//!   Decision: drops and zeroizes `author_envelope_secret_key` and any drawn entropy views, preserves `entropy_error` unchanged inside `SchnorrBls12_381ArkworksError::Entropy` (or maps receipt/width mismatches onto `EntropyDeclaration` / `MaskingEntropyWidth`), and moves unconsumed `witness` and `wrap_coins` intact into `DeliveryProofError` (`CD-02`, `CR-09`).
//!   Dependency: `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`], `EntropyRequestProduct::encode` and `EntropyDrawProduct::decode_receipt` from [`entropy_port::declaration`], `call_entropy` from [`entropy_port::call`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` preserving `ValueRefusal` or `PreEffectFailure` disposition, recoverable `SchnorrBls12_381ArkworksError` (with intact `EntropyError`), and unconsumed `witness` and `wrap_coins` recovered by move.
//! - `BRANCH-PROVE-TRANSFER-WITNESS-AUTHOR-SECRET-OR-ARITHMETIC-REFUSAL`:
//!   Condition: all five masking entropy draws succeed, and `ISchnorrProverCapability::prove_classical_transfer` returns `Err(prove_err)` due to malformed `ReissueWitnessProduct`, `WrapCoinsProduct`, or `EnvelopeSecretKeyProduct` receipts, `AuthorSecretPreviousEnvelopeConsistency` failure (`g1^{x_s} != pk1_s` or `g2^{y_s} != pk2_s`), violated `E_o`-chained `R_T` witness equations (`AuthorPublicKeyG1`, `CiphertextC1`, `ChainedCiphertextC2`, `AuthorPublicKeyG2`, `CiphertextD1`, `ChainedCiphertextD2`), zero/duplicate nonces, identity first-message commitment, or zero Schnorr response scalar.
//!   Decision: drops and zeroizes `author_envelope_secret_key` and all five entropy draw views, extracts `SchnorrUnconsumedSingleUseInputs` via `prove_err.into_unconsumed_inputs()`, classifies `prove_err.reason()` into `SchnorrBls12_381ArkworksError::{SlotEncoding, CrossSlotInvariant, ProvingArithmetic}` without vendor or algebraic-capability type leakage, and lifts via `lift_schnorr_bls12_381_arkworks_error` (`CD-02`, `CR-09`).
//!   Dependency: `ISchnorrProverCapability::prove_classical_transfer` and `SchnorrClassicalProveError::into_unconsumed_inputs` from [`pairing_protocol_capability::schnorr_prover`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, recoverable `SchnorrBls12_381ArkworksError`, and unconsumed `ReissueWitnessProduct` and `WrapCoinsProduct` recovered by move.
//! - `BRANCH-PROVE-TRANSFER-SUCCESS`:
//!   Condition: pre-decode acceptance, anchor/statement decode, all five `64`-byte masking entropy draws, and `ISchnorrProverCapability::prove_classical_transfer` succeed (`Resale` across `BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement`, or `Grant` strictly under `BonehBoyenBls12_381Asset`).
//!   Decision: drops and zeroizes `author_envelope_secret_key` and all five temporary entropy draw views, and assembles `ProveTransferOutput` pairing the emitted `SchnorrG2DirectTransfer` `DeliveryProofProduct`, `accepted_forms.statement_form()`, `accepted_forms.credential_form()`, both `SingleUseCommitMode::OutputEmission` commit receipts, and `used_author_envelope_secret_key: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient)` (`CD-02`, `CD-08`, `CR-09`).
//!   Dependency: `ISchnorrProverCapability::prove_classical_transfer` from [`pairing_protocol_capability::schnorr_prover`], and `ProveTransferOutput` from [`proof_port::port`].
//!   Outcome: resolves to `Ok(ProveTransferOutput)` satisfying `proof_port::call` producer and consumer contract checks.
//!
//! Branches (`IDeliveryProofPort::verify` on `SchnorrBls12_381ArkworksConcrete`):
//! - `BRANCH-VERIFY-PRE-DECODE-ACCEPTANCE-OR-GRANT-SCOPE-REFUSAL`:
//!   Condition: `!params.matches_expected_operation()` (`params.plan_params.operation != DeliveryProofOperationKind::Verify`), or `accept_delivery_proof_forms` returns `Err(composition_refusal)` (including `CD-08` refusal of `DeliveryPurpose::Grant` verification under `BonehBoyenBls12_381Entitlement`, non-`SchnorrG2Direct` verifier forms, non-`Evm` chain forms, or mismatched statement/proof form descriptors).
//!   Decision: fails closed ahead of receipt decoding and curve arithmetic with zero entropy draws and empty `DeliveryProofUnconsumedInputs::none()` (`CD-03`, `CD-08`, `CR-09`).
//!   Dependency: `VerifyDeliveryParams::matches_expected_operation` and `VerifyDeliveryPayload::input_form_set` from [`proof_port::port`], `accept_delivery_proof_forms` from [`proof_port::acceptance`], and `SchnorrBls12_381ArkworksFailure::without_unconsumed_inputs` and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, recoverable `SchnorrBls12_381ArkworksError`, and empty `DeliveryProofUnconsumedInputs`.
//! - `BRANCH-VERIFY-ANCHOR-OR-STATEMENT-REFUSAL`:
//!   Condition: pre-decode acceptance succeeds, and `ParameterSetProduct::decode_receipt`, `ISchnorrProverCapability::resolve_verification_anchor`, or `DeliveryStatementProduct::decode_receipt` fails on malformed encodings, off-curve/non-prime-subgroup/identity anchor elements, or `ParameterSetDigestEquality` violations.
//!   Decision: classifies the failure into `SchnorrBls12_381ArkworksError::{SlotEncoding, CrossSlotInvariant}` and lifts via `lift_schnorr_bls12_381_arkworks_error` with `DeliveryProofUnconsumedInputs::none()` (`CD-03`, `CR-09`).
//!   Dependency: `ParameterSetProduct::decode_receipt` from [`protocol_products::credential_forms`], `DeliveryStatementProduct::decode_receipt` from [`protocol_products::delivery_statements`], `ISchnorrProverCapability::resolve_verification_anchor` from [`pairing_protocol_capability::schnorr_prover`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, recoverable `SchnorrBls12_381ArkworksError`, and empty `DeliveryProofUnconsumedInputs`.
//! - `BRANCH-VERIFY-PROOF-DECODE-OR-EQUATION-REFUSAL`:
//!   Condition: anchor and statement decode cleanly, and `ISchnorrVerifierCapability::verify_delivery_products` returns `Err(verify_err)` due to malformed `DeliveryProofProduct` receipts, `StatementAndProofBinding` mismatches, non-canonical or zero scalars, reconstructed identity first messages, failed `G2DirectMsm` equations (`5` MSMs / `13` scalar multiplications on `R_M`, `6` MSMs / `16` scalar multiplications on `E_o`-chained `R_T`), or `Keccak256` Fiat–Shamir `ChallengeScalarMismatch`.
//!   Decision: classifies `verify_err` into `SchnorrBls12_381ArkworksError::{SlotEncoding, CrossSlotInvariant, VerificationFailed}` (mapping proof decode failures to `ProofPointDecode`, challenge mismatches to `ChallengeRecomputation`, `G2DirectMsm` commitment failures to `G2DirectMsmEquation`, and `E_o` chaining failures to `PreviousEnvelopeChainCheck`) without leaking vendor or algebraic-capability types, and lifts via `lift_schnorr_bls12_381_arkworks_error` (`CD-03`, `CR-09`).
//!   Dependency: `ISchnorrVerifierCapability::verify_delivery_products` from [`pairing_protocol_capability::schnorr_verifier`], and `lift_schnorr_bls12_381_arkworks_error` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, recoverable `SchnorrBls12_381ArkworksError`, and empty `DeliveryProofUnconsumedInputs`.
//! - `BRANCH-VERIFY-SUCCESS`:
//!   Condition: pre-decode acceptance, anchor and statement decode, and `ISchnorrVerifierCapability::verify_delivery_products` (`G2DirectMsm`, `0` pairings) all succeed across `Mint`, `Replacement`, `Resale`, or `IdentityScope::Asset` `Grant`.
//!   Decision: projects the verified `DeliveryStatementView` through `VerifiedDeliveryBinding::from_statement_view` and returns `VerifyDeliveryOutput` binding `statement_form`, `proof_form`, and `Box<VerifiedDeliveryBinding>` deterministically with zero entropy draws (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
//!   Dependency: `ISchnorrVerifierCapability::verify_delivery_products` from [`pairing_protocol_capability::schnorr_verifier`], and `VerifiedDeliveryBinding::from_statement_view` and `VerifyDeliveryOutput` from [`proof_port::port`].
//!   Outcome: resolves to `Ok(VerifyDeliveryOutput)` satisfying `proof_port::call` producer and consumer contract checks.

#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "Test-support inner port substitute integration: [`entropy_port::port_substitute`] (`EntropyPortSubstitute`)."
)]

mod classify;
mod context_and_entropy;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_sample_helpers;
#[cfg(any(test, feature = "test-support"))]
mod mock_sample_source;
#[cfg(any(test, feature = "test-support"))]
mod mock_sample_transfer;
mod operations;
mod prove_transfer;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_prove_and_verify;
#[cfg(test)]
mod test_prove_mint;

use std::fmt;

use hash_to_scalar_capability::keccak256_scalar::{
    Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParams,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::pairing_trait::PairingCurveIdentifier;
use pairing_protocol_capability::schnorr_prover::{
    SchnorrProverCapability, SchnorrProverCapabilityConstructorParams,
};
use pairing_protocol_capability::schnorr_verifier::{
    SchnorrVerifierCapability, SchnorrVerifierCapabilityFromProverParams,
};
use proof_port::declaration::{
    DeliveryProofCollaboratorRole, DeliveryProofMemberDeclaration, DeliveryProofOperationKind,
};
use proof_port::port::{
    DeliveryProofPortBox, IDeliveryProofPort, ProveMintParams, ProveMintPayload,
    ProveMintPortFuture, ProveTransferParams, ProveTransferPayload, ProveTransferPortFuture,
    VerifyDeliveryParams, VerifyDeliveryPayload, VerifyDeliveryPortFuture,
};

use crate::declaration::{
    SchnorrBls12_381ArkworksDeclaration, SchnorrBls12_381ArkworksInnerSelections,
};
use crate::error::{SchnorrBls12_381ArkworksArithmeticStage, SchnorrBls12_381ArkworksError};
use crate::settings::SchnorrBls12_381ArkworksSettings;

pub use self::interface::{
    MINT_NONCE_LABELS, PROVER_MASKING_NONCE_DRAW_BYTES, SchnorrBls12_381ArkworksConcrete,
    SchnorrBls12_381ArkworksConcreteDeps, SchnorrBls12_381ArkworksConcreteParams,
    SchnorrBls12_381ArkworksConcreteReturn, TRANSFER_NONCE_LABELS,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SchnorrBls12_381ArkworksConcreteDepsOverrides, SchnorrBls12_381ArkworksConcreteParamsOverrides,
    build_schnorr_bls12_381_arkworks_concrete, build_schnorr_bls12_381_arkworks_concrete_deps,
    build_schnorr_bls12_381_arkworks_concrete_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_sample_source::SchnorrBls12_381ArkworksValidSampleSource;

impl fmt::Debug for SchnorrBls12_381ArkworksConcreteDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchnorrBls12_381ArkworksConcreteDeps")
            .field("entropy_call_deps", &self.entropy_call_deps)
            .field("hashing_call_deps", &self.hashing_call_deps)
            .field("chain_forms_call_deps", &self.chain_forms_call_deps)
            .field("kem_call_deps", &self.kem_call_deps)
            .field("envelope_call_deps", &self.envelope_call_deps)
            .finish()
    }
}

impl fmt::Debug for SchnorrBls12_381ArkworksConcrete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchnorrBls12_381ArkworksConcrete")
            .field("declaration", &self.declaration)
            .field("deps", &self.deps)
            .finish()
    }
}

impl SchnorrBls12_381ArkworksConcrete {
    /// Constructs a validated `BLS12-381` `arkworks` `E_o`-chained `G2DirectMsm` Schnorr [`IDeliveryProofPort`] concrete after checking `entropy_handle_scope` encloses [`PROVER_MASKING_NONCE_DRAW_BYTES`] (`64`) and all five declared inner family collaborators are registered (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
    pub fn try_new(
        deps: SchnorrBls12_381ArkworksConcreteDeps,
        params: SchnorrBls12_381ArkworksConcreteParams,
    ) -> SchnorrBls12_381ArkworksConcreteReturn {
        let inner = params.declaration.inner_selections();
        let bounds = inner.entropy_handle_scope().allowed_draw_bounds();
        if bounds.min_draw_byte_length() > PROVER_MASKING_NONCE_DRAW_BYTES {
            return Err(SchnorrBls12_381ArkworksError::MaskingEntropyWidth {
                operation: DeliveryProofOperationKind::ProveMint,
                expected_byte_length: PROVER_MASKING_NONCE_DRAW_BYTES,
                actual_byte_length: bounds.min_draw_byte_length(),
            });
        }
        if bounds.max_draw_byte_length() < PROVER_MASKING_NONCE_DRAW_BYTES {
            return Err(SchnorrBls12_381ArkworksError::MaskingEntropyWidth {
                operation: DeliveryProofOperationKind::ProveMint,
                expected_byte_length: PROVER_MASKING_NONCE_DRAW_BYTES,
                actual_byte_length: bounds.max_draw_byte_length(),
            });
        }

        if !deps
            .entropy_call_deps
            .members
            .contains_key(&inner.entropy_identifier())
        {
            return Err(SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
                operation: DeliveryProofOperationKind::Verify,
                role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
            });
        }
        let hashing_valid = deps
            .hashing_call_deps
            .members
            .get(&inner.hashing_identifier())
            .is_some_and(|member| member.declaration.identifier() == inner.hashing_identifier());
        if !hashing_valid {
            return Err(SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
                operation: DeliveryProofOperationKind::Verify,
                role: DeliveryProofCollaboratorRole::TranscriptDigestAndXof,
            });
        }
        if !deps
            .chain_forms_call_deps
            .members
            .contains_key(&inner.chain_forms_identifier())
        {
            return Err(SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
                operation: DeliveryProofOperationKind::Verify,
                role: DeliveryProofCollaboratorRole::CanonicalChainForms,
            });
        }
        if !deps
            .kem_call_deps
            .members
            .contains_key(&inner.kem_identifier())
        {
            return Err(SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
                operation: DeliveryProofOperationKind::Verify,
                role: DeliveryProofCollaboratorRole::CredentialKemSlot,
            });
        }
        if !deps
            .envelope_call_deps
            .members
            .contains_key(&inner.envelope_identifier())
        {
            return Err(SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
                operation: DeliveryProofOperationKind::Verify,
                role: DeliveryProofCollaboratorRole::RecipientEnvelopeSlot,
            });
        }

        let pairing = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)
            .map_err(|_| SchnorrBls12_381ArkworksError::ProvingArithmetic {
                operation: DeliveryProofOperationKind::Verify,
                stage: SchnorrBls12_381ArkworksArithmeticStage::GroupCommitmentEvaluation,
            })?;
        let scalar_hash = Keccak256ScalarHasher::new(Keccak256ScalarHasherConstructorParams);
        let prover = SchnorrProverCapability::try_new(SchnorrProverCapabilityConstructorParams {
            expected_curve: PairingCurveIdentifier::Bls12_381,
            expected_scalar_hash_algorithm: HashToScalarAlgorithmId::Keccak256,
            pairing,
            scalar_hash,
        })
        .map_err(|_| SchnorrBls12_381ArkworksError::ProvingArithmetic {
            operation: DeliveryProofOperationKind::Verify,
            stage: SchnorrBls12_381ArkworksArithmeticStage::GroupCommitmentEvaluation,
        })?;
        let verifier =
            SchnorrVerifierCapability::from_prover(SchnorrVerifierCapabilityFromProverParams {
                prover,
            });

        Ok(Self {
            deps,
            declaration: params.declaration,
            verifier,
        })
    }

    /// Borrows the validated [`SchnorrBls12_381ArkworksDeclaration`] bound to this concrete.
    #[must_use]
    pub const fn declaration(&self) -> &SchnorrBls12_381ArkworksDeclaration {
        &self.declaration
    }

    /// Borrows the validated [`DeliveryProofMemberDeclaration`] for registration in `proof-port/call`.
    #[must_use]
    pub const fn member_declaration(&self) -> &DeliveryProofMemberDeclaration {
        self.declaration.member_declaration()
    }

    /// Projects the admitted zero-setting witness [`SchnorrBls12_381ArkworksSettings`].
    #[must_use]
    pub const fn admitted_settings(&self) -> SchnorrBls12_381ArkworksSettings {
        self.declaration.admitted_settings()
    }

    /// Projects the five fixed inner family selections and least-authority `EntropyHandleScope`.
    #[must_use]
    pub const fn inner_selections(&self) -> SchnorrBls12_381ArkworksInnerSelections {
        self.declaration.inner_selections()
    }

    /// Consumes `self` and boxes it as a dynamically dispatchable [`DeliveryProofPortBox`].
    #[must_use]
    pub fn into_port_box(self) -> DeliveryProofPortBox {
        Box::new(self)
    }
}

impl IDeliveryProofPort for SchnorrBls12_381ArkworksConcrete {
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        self.execute_prove_mint(params, payload)
    }

    fn prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        self.execute_prove_transfer(params, payload)
    }

    fn verify<'a>(
        &'a self,
        params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        self.execute_verify(params, payload)
    }
}
