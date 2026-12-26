//! Static member declaration for `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` (`PreviousEnvelopeEoChainedTransfer`, `VerifierForm::SchnorrG2Direct`, `Keccak256` scalar hashing, `Bls12_381CfrgEip2537` target-group encoding, `SuiteChainFormsIdentifier::Evm`, fixed inner `entropy-port`, `hashing-port`, `chain-forms-port`, `kem-port`, and `envelope-port` selections, and zero `lattice-capability` dependency) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::compatibility_suite`], [`entropy_port::declaration`], [`hashing_port::declaration`], [`chain_forms_port::declaration`], [`kem_port::declaration`], [`envelope_port::declaration`], and [`proof_port::declaration`].
//!
//! This concrete declaration folder sits directly above [`crate::settings`] inside `concrete-proof-schnorr-bls12-381-arkworks` with zero process-boundary, vendor, or algebraic-capability dependencies (zero `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, or `pairing-protocol-capability` imports).
//! Composition roots and `plan-orchestrator` invoke it after zero-setting configuration admission in [`crate::settings`] and before the pre-fold declaration DAG walk so every classical `BLS12-381` `arkworks` `E_o`-chained Schnorr delivery-proof form, single-use custody rule, `CD-08` entitlement-scope grant refusal, non-irreversible finality posture, and fixed inner family selection is verified statically from declarations and stage plan parameters alone without reading runtime payload bytes.
//!
//! Requirements:
//! - `CD-01`
//! - `CD-02`
//! - `CD-03`
//! - `CD-08`
//! - `CR-09`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Prover masking-entropy bounds reused from upstream width and scalar-arity constants (`PAIRING_SCALAR_BYTES` = `32` from [`protocol_products::credential_forms`], `BYTES64_IDENTIFIER_BYTES` = `64` from [`protocol_products::deployment_identity`], `SCHNORR_MINT_SCALAR_COUNT` = `5` and `SCHNORR_TRANSFER_SCALAR_COUNT` = `6` from [`protocol_products::delivery_statements`], strictly inside `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` from [`entropy_port::declaration`]):
//!   - `MIN_PROVER_MASKING_ENTROPY_BYTES: usize = PAIRING_SCALAR_BYTES` (`32`, refusing sub-`256`-bit masking draws on `ProveMint` and `ProveTransfer`).
//!   - `MAX_PROVER_MASKING_ENTROPY_BYTES: usize = 384` (`SCHNORR_TRANSFER_SCALAR_COUNT` (`6`) multiplied by `BYTES64_IDENTIFIER_BYTES` (`64`), enclosing single `32`-byte and `64`-byte scalar draws as well as single-call `5`-scalar `160`/`320`-byte mint and `6`-scalar `192`/`384`-byte transfer masking draws).
//!     - Rationale: binds holder-scoped `EntropyHandleScope` strictly to the classical `E_o`-chained Schnorr masking width envelope so no holder can draw sub-`256`-bit masking bytes or exceed one wide transfer masking batch.
//! - Primary standalone four-slot function and named aliases:
//!   - `AssembleSchnorrBls12_381ArkworksDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless dependency struct.
//!     - Rationale: preserves the four-slot standalone signature while holding zero collaborator handles because assembling the static `BLS12-381` `arkworks` Schnorr declaration performs no I/O and invokes no runtime family port.
//!   - `AssembleSchnorrBls12_381ArkworksDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless parameter struct.
//!     - Rationale: fixes member identity (`DeliveryProofIdentifier::SchnorrBls12_381Arkworks`), classical `PreviousEnvelopeEoChainedTransfer` / `SchnorrG2Direct` / `Keccak256` / `Bls12_381CfrgEip2537` / `Evm` properties, and all five inner family selections inside this concrete package so no caller can substitute an incompatible member or inner selection.
//!   - `AssembleSchnorrBls12_381ArkworksDeclarationPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub admitted_settings: SchnorrBls12_381ArkworksSettings }` over [`crate::settings`].
//!     - Rationale: requires the admitted zero-setting witness from [`crate::settings`] so composition roots cannot construct the concrete's declaration without first passing strict zero-setting configuration admission (`CR-09`).
//!   - `AssembleSchnorrBls12_381ArkworksDeclarationReturn`: `Result<SchnorrBls12_381ArkworksDeclaration, SchnorrBls12_381ArkworksDeclarationError>`.
//!   - `AssembleSchnorrBls12_381ArkworksDeclarationFn`: `fn(&AssembleSchnorrBls12_381ArkworksDeclarationDeps, AssembleSchnorrBls12_381ArkworksDeclarationParams, AssembleSchnorrBls12_381ArkworksDeclarationPayload) -> AssembleSchnorrBls12_381ArkworksDeclarationReturn`.
//!   - `assemble_schnorr_bls12_381_arkworks_declaration(deps: &AssembleSchnorrBls12_381ArkworksDeclarationDeps, params: AssembleSchnorrBls12_381ArkworksDeclarationParams, payload: AssembleSchnorrBls12_381ArkworksDeclarationPayload) -> AssembleSchnorrBls12_381ArkworksDeclarationReturn`: delegates directly to `SchnorrBls12_381ArkworksDeclaration::try_new(SchnorrBls12_381ArkworksDeclarationParams { admitted_settings: payload.admitted_settings })`.
//! - Fixed inner family selections record (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields):
//!   - `SchnorrBls12_381ArkworksInnerSelections`:
//!     - Holds the five fixed inner collaborator selections and least-authority entropy handle scope consumed by `plan-orchestrator` declaration-graph cycle detection and composition-root wiring:
//!       - `entropy_identifier: EntropyIdentifier` (`EntropyIdentifier::Os` from [`entropy_port::declaration`]) and `entropy_handle_scope: EntropyHandleScope` (initially `[MIN_PROVER_MASKING_ENTROPY_BYTES, MAX_PROVER_MASKING_ENTROPY_BYTES]` = `[32, 384]`, narrowable without widening via `SchnorrBls12_381ArkworksDeclaration::try_narrow_entropy_scope`);
//!       - `hashing_identifier: HashingIdentifier` (`HashingIdentifier::CtMerkle`) and `hashing_security_tier: HashingSecurityTier` (`HashingSecurityTier::PostQuantumCategory5` from [`hashing_port::declaration`]);
//!       - `chain_forms_identifier: ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`), `chain_word_layout: ChainWordLayout` (`ChainWordLayout::EvmWords256`), and `delivery_transcript_form: ChainDeliveryTranscriptFormDescriptor` (`ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr` from [`chain_forms_port::declaration`]);
//!       - `kem_identifier: KemIdentifier` (`KemIdentifier::Bb1Bls12_381Arkworks`) and `kem_supported_scopes: KemSupportedScopes` (`KemSupportedScopes::AssetAndEntitlement` from [`kem_port::declaration`]);
//!       - `envelope_identifier: EnvelopeIdentifier` (`EnvelopeIdentifier::ElgamalBls12_381Arkworks`) and `envelope_channel_role: EnvelopeChannelRole` (`EnvelopeChannelRole::RecipientDelivery` from [`envelope_port::declaration`]).
//!     - Exposes `const fn` getters `entropy_identifier(self)`, `entropy_handle_scope(self)`, `hashing_identifier(self)`, `hashing_security_tier(self)`, `chain_forms_identifier(self)`, `chain_word_layout(self)`, `delivery_transcript_form(self)`, `kem_identifier(self)`, `kem_supported_scopes(self)`, `envelope_identifier(self)`, and `envelope_channel_role(self)`.
//! - Validated concrete member declaration (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields) and named aliases:
//!   - `SchnorrBls12_381ArkworksDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub admitted_settings: SchnorrBls12_381ArkworksSettings }`.
//!   - `SchnorrBls12_381ArkworksDeclarationReturn`: `Result<SchnorrBls12_381ArkworksDeclaration, SchnorrBls12_381ArkworksDeclarationError>`.
//!   - `SchnorrBls12_381ArkworksSlotProfileReturn`: `Result<DeliveryProofSlotProfile, SchnorrBls12_381ArkworksDeclarationError>`.
//!   - `SchnorrBls12_381ArkworksDeclaration`:
//!     - Constructed exclusively via `SchnorrBls12_381ArkworksDeclaration::try_new(params: SchnorrBls12_381ArkworksDeclarationParams) -> SchnorrBls12_381ArkworksDeclarationReturn`, storing private `admitted_settings: SchnorrBls12_381ArkworksSettings`, private validated `member_declaration: DeliveryProofMemberDeclaration` from [`proof_port::declaration`], private `inner_selections: SchnorrBls12_381ArkworksInnerSelections`, and private `admitted_single_use_scopes: BTreeSet<SingleUseScope>` (`{SingleUseScope::AssetScope, SingleUseScope::EntitlementScope}` from [`boundary_wrappers::single_use_wrapper`]).
//!     - Identity, capability, and suite-construction getters: `admitted_settings(&self) -> SchnorrBls12_381ArkworksSettings`, `member_declaration(&self) -> &DeliveryProofMemberDeclaration`, `inner_selections(&self) -> SchnorrBls12_381ArkworksInnerSelections`, `identifier(&self) -> DeliveryProofIdentifier` (`SchnorrBls12_381Arkworks`), `capability_choice(&self) -> AlgebraicCapabilityChoice` (`Bls12_381`), `envelope_algebra(&self) -> EnvelopeAlgebraIdentifier` (`ElGamalBls12_381`), `statement_version(&self) -> DeliveryStatementVersion` (`ChainedSchnorr`), `kem_construction(&self) -> SuiteKemConstructionIdentifier` (`Bb1DepthOne`), `envelope_construction(&self) -> SuiteEnvelopeConstructionIdentifier` (`PairingElGamal`), `proof_construction(&self) -> SuiteProofConstructionIdentifier` (`SchnorrFs`), and `compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor` (`ClassicalPairingLaunch`).
//!     - Chaining, soundness, and pairing-collaborator getters: `chaining_mode(&self) -> DeliveryProofChainingMode` (`PreviousEnvelopeEoChainedTransfer`), `soundness_mode(&self) -> DeliveryProofSoundnessMode` (`ClassicalRomPairingSchnorr`), `lnp22_soundness_profile(&self) -> Option<Lnp22QromSoundnessProfile>` (`None`), `hash_to_scalar(&self) -> SuiteHashToScalarIdentifier` (`Keccak256`), and `target_group_encoding(&self) -> SuiteTargetGroupEncodingIdentifier` (`Bls12_381CfrgEip2537`).
//!     - Form and admitted-set getters: `verifier_form(&self) -> VerifierForm` (`SchnorrG2Direct`), `chain_forms(&self) -> SuiteChainFormsIdentifier` (`Evm`), `principal_form(&self) -> PrincipalIdFormDescriptor` (`EvmBytes20`), `entitlement_form(&self) -> EntitlementIdFormDescriptor` (`EvmUint256`), `author_secret_key_form_on_transfer(&self) -> EnvelopeSecretKeyFormDescriptor` (`ElGamalBls12_381Recipient`), `admitted_credential_forms(&self) -> &BTreeSet<CredentialForm>` (`{BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement}`), `admitted_statement_forms(&self) -> &BTreeSet<DeliveryStatementFormDescriptor>`, and `admitted_proof_forms(&self) -> &BTreeSet<DeliveryProofFormDescriptor>` (`{SchnorrG2DirectMint, SchnorrG2DirectTransfer}`).
//!     - Secret and single-use custody getters: `author_secret_material_kind(&self) -> SecretMaterialKind` (`RecipientEnvelopeSecret` from [`boundary_wrappers::secret_wrapper`]), `author_secret_custody_class(&self) -> SecretCustodyClass` (`CustodyProtected`), `single_use_witness_material_kind(&self) -> SecretMaterialKind` (`ProtocolWitness`), `single_use_witness_custody_class(&self) -> SecretCustodyClass` (`MemoryOnly`), `single_use_payload_kind(&self) -> SingleUsePayloadKind` (`Secret`), `single_use_commit_mode(&self) -> SingleUseCommitMode` (`OutputEmission`), and `admitted_single_use_scopes(&self) -> &BTreeSet<SingleUseScope>`.
//!     - Execution-posture getters: `finality_posture(&self) -> DeliveryProofFinalityPosture` (`NoIrreversibleEffect`), `performs_irreversible_effect(&self) -> bool` (`false`), `can_raise_post_admission_refusal(&self) -> bool` (`true`), `refusal_can_follow_own_effect(&self) -> bool` (`false`), `uses_lattice_capability(&self) -> bool` (`false`), and `uses_pairing_capability(&self) -> bool` (`true`).
//!       - Rationale: narrows `hash_to_scalar`, `target_group_encoding`, `verifier_form`, `chain_forms`, `principal_form`, `entitlement_form`, and `author_secret_key_form_on_transfer` directly to their concrete non-`Option` identifiers because `SchnorrBls12_381Arkworks` fixes each of them unconditionally without sentinel absence.
//!     - Scope-narrowing and stage-resolution methods: `try_narrow_entropy_scope(&self, narrower_draw_bounds: EntropyDrawBounds) -> SchnorrBls12_381ArkworksDeclarationReturn` and `resolve_slot_profile(&self, plan_params: DeliveryProofStagePlanParams) -> SchnorrBls12_381ArkworksSlotProfileReturn`.
//! - Uniquely owned secret-free thread-safe error (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secret bytes):
//!   - `SchnorrBls12_381ArkworksDeclarationError`:
//!     - `ProofDeclaration(DeliveryProofDeclarationError)` (surfaces the upstream [`proof_port::declaration`] error unchanged via `std::error::Error::source`);
//!     - `EntropyScope(EntropyDeclarationError)` (surfaces the upstream [`entropy_port::declaration`] error unchanged via `std::error::Error::source`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and builders `build_assemble_schnorr_bls12_381_arkworks_declaration_deps`, `build_assemble_schnorr_bls12_381_arkworks_declaration_params`, `build_assemble_schnorr_bls12_381_arkworks_declaration_payload`, `build_schnorr_bls12_381_arkworks_declaration_params`, `build_schnorr_bls12_381_arkworks_inner_selections`, and `build_schnorr_bls12_381_arkworks_declaration`.
//!
//! Branches (`assemble_schnorr_bls12_381_arkworks_declaration` and `SchnorrBls12_381ArkworksDeclaration::try_new`):
//! - `BRANCH-DECLARATION-ASSEMBLE-STATIC-VALID`:
//!   Condition: `assemble_schnorr_bls12_381_arkworks_declaration` or `SchnorrBls12_381ArkworksDeclaration::try_new` is invoked with an admitted `SchnorrBls12_381ArkworksSettings` from [`crate::settings`].
//!   Decision: builds canonical `DeliveryProofMemberDeclarationParams` for `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` and validates `DeliveryProofMemberDeclaration::try_new` (`PreviousEnvelopeEoChainedTransfer`, `ClassicalRomPairingSchnorr`, `VerifierForm::SchnorrG2Direct`, `Keccak256`, `Bls12_381CfrgEip2537`, `SuiteChainFormsIdentifier::Evm`, `BonehBoyenBls12_381{Asset,Entitlement}`, `lnp22_soundness_profile == None`, `DeliveryProofFinalityPosture::NoIrreversibleEffect`).
//!   Constructs the holder-scoped `EntropyHandleScope` over `EntropyDrawBounds` `[MIN_PROVER_MASKING_ENTROPY_BYTES, MAX_PROVER_MASKING_ENTROPY_BYTES]` (`[32, 384]`) enclosed in `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`, populates `admitted_single_use_scopes` (`{AssetScope, EntitlementScope}`), and binds the five fixed inner family selections (`EntropyIdentifier::Os`, `HashingIdentifier::CtMerkle`, `ChainFormsIdentifier::Evm`, `KemIdentifier::Bb1Bls12_381Arkworks`, `EnvelopeIdentifier::ElgamalBls12_381Arkworks`) with zero `lattice-capability` dependency (`CR-09`, `CD-01`, `CD-02`, `CD-03`, `CD-08`).
//!   Dependency: `DeliveryProofIdentifier::declaration_params` and `DeliveryProofMemberDeclaration::try_new` from [`proof_port::declaration`], and `EntropyDrawBounds::try_new` and `EntropyHandleScope::try_new` from [`entropy_port::declaration`].
//!   Outcome: returns `Ok(SchnorrBls12_381ArkworksDeclaration)` carrying the validated `DeliveryProofMemberDeclaration`, admitted `SchnorrBls12_381ArkworksSettings`, `SchnorrBls12_381ArkworksInnerSelections`, and `admitted_single_use_scopes` (preserving any upstream `DeliveryProofDeclarationError` or `EntropyDeclarationError` unchanged inside `Err(SchnorrBls12_381ArkworksDeclarationError::{ProofDeclaration, EntropyScope})`).
//!
//! Branches (`SchnorrBls12_381ArkworksDeclaration` and `SchnorrBls12_381ArkworksInnerSelections` projections and closed-set ordering):
//! - `BRANCH-DECLARATION-STATIC-PROJECTIONS`:
//!   Condition: any getter on `SchnorrBls12_381ArkworksDeclaration` or `SchnorrBls12_381ArkworksInnerSelections` is queried.
//!   Decision: projects `DeliveryProofIdentifier::SchnorrBls12_381Arkworks`, `AlgebraicCapabilityChoice::Bls12_381`, `EnvelopeAlgebraIdentifier::ElGamalBls12_381`, `DeliveryStatementVersion::ChainedSchnorr`, `SuiteKemConstructionIdentifier::Bb1DepthOne`, `SuiteEnvelopeConstructionIdentifier::PairingElGamal`, `SuiteProofConstructionIdentifier::SchnorrFs`, `CompatibilityStatementFormDescriptor::ClassicalPairingLaunch`, `DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer`, `DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr`, and `None` for `lnp22_soundness_profile`.
//!   Also projects `SuiteHashToScalarIdentifier::Keccak256`, `SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537`, `VerifierForm::SchnorrG2Direct`, `SuiteChainFormsIdentifier::Evm`, `PrincipalIdFormDescriptor::EvmBytes20`, `EntitlementIdFormDescriptor::EvmUint256`, `EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient`, secret and single-use custody descriptors, `NoIrreversibleEffect` posture flags (`performs_irreversible_effect == false`, `can_raise_post_admission_refusal == true`, `refusal_can_follow_own_effect == false`, `uses_lattice_capability == false`, `uses_pairing_capability == true`), and the five fixed inner family selections without text comparison (`CR-09`, `CD-01`, `CD-02`, `CD-03`, `CD-08`).
//!   Dependency: `DeliveryProofMemberDeclaration` getters from [`proof_port::declaration`].
//!   Outcome: returns the exact projected typed identifier, form descriptor, `&BTreeSet<...>`, `EntropyHandleScope`, `SchnorrBls12_381ArkworksSettings`, or `bool`.
//! - `BRANCH-DECLARATION-CLOSED-SET-ORDER`:
//!   Condition: `AssembleSchnorrBls12_381ArkworksDeclarationDeps`, `AssembleSchnorrBls12_381ArkworksDeclarationParams`, `AssembleSchnorrBls12_381ArkworksDeclarationPayload`, `SchnorrBls12_381ArkworksDeclarationParams`, `SchnorrBls12_381ArkworksInnerSelections`, or `SchnorrBls12_381ArkworksDeclaration` values (including declarations narrowed to distinct `EntropyHandleScope` sub-intervals) are compared via `PartialOrd` / `Ord` or collected into a `BTreeSet`.
//!   Decision: derived total `Ord` ranks structs lexicographically by declared field order and orders every admitted `BTreeSet` canonically without hash iteration (`CR-09`).
//!   Dependency: none.
//!   Outcome: returns deterministic `std::cmp::Ordering` matching derived field order.
//!
//! Branches (`SchnorrBls12_381ArkworksDeclaration::try_narrow_entropy_scope`):
//! - `BRANCH-ENTROPY-SCOPE-NARROW-VALID`:
//!   Condition: `narrower_draw_bounds` is enclosed by `self.inner_selections().entropy_handle_scope().allowed_draw_bounds()` (a sub-interval within `[32, 384]` or within an already-narrowed handle scope).
//!   Decision: narrows the concrete's least-authority `EntropyHandleScope` strictly inside its current bounds via `EntropyHandleScope::try_narrow` without widening (`CR-09`, `CD-01`, `CD-02`).
//!   Dependency: `EntropyHandleScope::try_narrow` from [`entropy_port::declaration`].
//!   Outcome: returns `Ok(SchnorrBls12_381ArkworksDeclaration)` carrying the narrowed `EntropyHandleScope` while preserving all other declaration fields unchanged.
//! - `BRANCH-ENTROPY-SCOPE-NARROW-WIDENING-REFUSED`:
//!   Condition: `narrower_draw_bounds` widens below the current minimum or above the current maximum of `self.inner_selections().entropy_handle_scope().allowed_draw_bounds()`.
//!   Decision: `EntropyHandleScope::try_narrow` fails closed with `EntropyDeclarationError::HandleScopeExceedsBounds`, which is preserved unchanged inside `SchnorrBls12_381ArkworksDeclarationError::EntropyScope` (`CR-09`).
//!   Dependency: `EntropyHandleScope::try_narrow` from [`entropy_port::declaration`].
//!   Outcome: returns `Err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds, requested_bounds }))`.
//!
//! Branches (`SchnorrBls12_381ArkworksDeclaration::resolve_slot_profile`):
//! - `BRANCH-SLOT-PROFILE-ADMIT-PROVE-MINT`:
//!   Condition: `plan_params` selects `DeliveryProofOperationKind::ProveMint`, `purpose` is `DeliveryPurpose::Mint` or `DeliveryPurpose::Replacement`, `verifier_form == VerifierForm::SchnorrG2Direct`, `credential_form` is `BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement`, and `chain_forms == SuiteChainFormsIdentifier::Evm`.
//!   Decision: delegates to `DeliveryProofMemberDeclaration::resolve_slot_profile`, resolving `ChainedSchnorrBls12_381{Asset,Entitlement}Mint`, `SchnorrG2DirectMint`, memory-only single-use `ReissueWitness` (`225` B) and `WrapCoins` (`193` B) slots, `author_secret_key_slot == None`, `ProverMaskingEntropy` required, `FreshSingleUseInputsAfterCrash`, and `DeliveryProofOutputForm::EmittedDeliveryProof` (`CR-09`, `CD-01`, `CD-03`).
//!   Dependency: `DeliveryProofMemberDeclaration::resolve_slot_profile` from [`proof_port::declaration`].
//!   Outcome: returns `Ok(DeliveryProofSlotProfile)` with `chains_previous_envelope == false` and `author_secret_key_slot == None`.
//! - `BRANCH-SLOT-PROFILE-ADMIT-PROVE-TRANSFER`:
//!   Condition: `plan_params` selects `DeliveryProofOperationKind::ProveTransfer`, `verifier_form == VerifierForm::SchnorrG2Direct`, `chain_forms == SuiteChainFormsIdentifier::Evm`, and either (`purpose == DeliveryPurpose::Resale` with `BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement`) or (`purpose == DeliveryPurpose::Grant` with `BonehBoyenBls12_381Asset` under `IdentityScope::Asset`).
//!   Decision: delegates to `DeliveryProofMemberDeclaration::resolve_slot_profile`, resolving `E_o`-chained `ChainedSchnorrBls12_381{Asset,Entitlement}Transfer`, `SchnorrG2DirectTransfer`, memory-only single-use `ReissueWitness` (`193` B) and `WrapCoins` (`193` B) slots, custody-protected `author_secret_key_slot == Some(ElGamalBls12_381Recipient)` (`161` B) paired with `AuthorSecretPreviousEnvelopeConsistency`, `ProverMaskingEntropy` required, `FreshSingleUseInputsAfterCrash`, and `DeliveryProofOutputForm::EmittedDeliveryProof` (`CR-09`, `CD-02`, `CD-03`, `CD-08`).
//!   Dependency: `DeliveryProofMemberDeclaration::resolve_slot_profile` from [`proof_port::declaration`].
//!   Outcome: returns `Ok(DeliveryProofSlotProfile)` with `chains_previous_envelope == true` and `author_secret_key_slot.is_some()`.
//! - `BRANCH-SLOT-PROFILE-ADMIT-VERIFY`:
//!   Condition: `plan_params` selects `DeliveryProofOperationKind::Verify`, `verifier_form == VerifierForm::SchnorrG2Direct`, `chain_forms == SuiteChainFormsIdentifier::Evm`, and either (`purpose` is `Mint`, `Resale`, or `Replacement` with `BonehBoyenBls12_381Asset` or `BonehBoyenBls12_381Entitlement`) or (`purpose == DeliveryPurpose::Grant` with `BonehBoyenBls12_381Asset`).
//!   Decision: delegates to `DeliveryProofMemberDeclaration::resolve_slot_profile`, resolving `witness_slot == None`, `wrap_coins_slot == None`, `author_secret_key_slot == None`, `delivery_proof_input_form == Some(SchnorrG2Direct{Mint,Transfer})`, `StatementAndProofBinding`, `ProverMaskingEntropy` not required, `SafeStatelessReplay`, and `DeliveryProofOutputForm::VerifiedDelivery` (`CR-09`, `CD-01`, `CD-02`, `CD-03`, `CD-08`).
//!   Dependency: `DeliveryProofMemberDeclaration::resolve_slot_profile` from [`proof_port::declaration`].
//!   Outcome: returns `Ok(DeliveryProofSlotProfile)` carrying `DeliveryProofOutputForm::VerifiedDelivery`.
//! - `BRANCH-SLOT-PROFILE-REFUSE-ENTITLEMENT-GRANT`:
//!   Condition: `plan_params` selects `ProveTransfer` or `Verify` with `purpose == DeliveryPurpose::Grant`, `verifier_form == VerifierForm::SchnorrG2Direct`, `credential_form == CredentialForm::BonehBoyenBls12_381Entitlement` (`IdentityScope::Entitlement`), and `chain_forms == SuiteChainFormsIdentifier::Evm`.
//!   Decision: `DeliveryProofMemberDeclaration::resolve_slot_profile` refuses holder-assisted grant authorship and verification under `IdentityScope::Entitlement` and preserves `HolderAssistedGrantRefusedForEntitlementScope` unchanged inside `ProofDeclaration` (`CD-08`).
//!   Dependency: `DeliveryProofMemberDeclaration::resolve_slot_profile` from [`proof_port::declaration`].
//!   Outcome: returns `Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope { credential_form: CredentialForm::BonehBoyenBls12_381Entitlement, identity_scope: IdentityScope::Entitlement }))`.
//! - `BRANCH-SLOT-PROFILE-REFUSE-UNADMITTED-FORM-OR-PURPOSE`:
//!   Condition: `plan_params` names an unadmitted `VerifierForm` (anything other than `SchnorrG2Direct`), an unadmitted `CredentialForm` (anything other than `BonehBoyenBls12_381{Asset,Entitlement}`), an unadmitted `SuiteChainFormsIdentifier` (`ChainPq`), or a disallowed `(operation, purpose)` pair (`Resale` or `Grant` on `ProveMint`; `Mint` or `Replacement` on `ProveTransfer`).
//!   Decision: `DeliveryProofMemberDeclaration::resolve_slot_profile` fails closed and preserves the exact `DeliveryProofDeclarationError` (`UnadmittedVerifierForm`, `UnadmittedCredentialForm`, `UnadmittedChainForms`, or `DisallowedPurposeForOperation`) unchanged inside `ProofDeclaration` (`CR-09`, `CD-01`, `CD-02`, `CD-03`).
//!   Dependency: `DeliveryProofMemberDeclaration::resolve_slot_profile` from [`proof_port::declaration`].
//!   Outcome: returns `Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(err))`.
//!
//! Branches (`SchnorrBls12_381ArkworksDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any `SchnorrBls12_381ArkworksDeclarationError` variant (`ProofDeclaration` or `EntropyScope`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic prefix naming `DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()` (`"schnorr_bls12_381_arkworks"`) followed by the inner `DeliveryProofDeclarationError` or `EntropyDeclarationError` `Display` output, and returns `Some(inner)` from `std::error::Error::source` across both variants (`CR-09`).
//!   Dependency: `DeliveryProofIdentifier::name` and `DeliveryProofDeclarationError::fmt` from [`proof_port::declaration`], `EntropyDeclarationError::fmt` from [`entropy_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message returning `std::fmt::Result`, or returns `Some(inner)` from `Error::source`.

use std::collections::BTreeSet;
use std::fmt;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainWordLayout,
};
use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyHandleScope,
    EntropyHandleScopeConstructorParams, EntropyIdentifier, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    MIN_ENTROPY_DRAW_BYTE_LENGTH,
};
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use hashing_port::declaration::{HashingIdentifier, HashingSecurityTier};
use kem_port::declaration::{KemIdentifier, KemSupportedScopes};
use proof_port::declaration::{
    DeliveryProofChainingMode, DeliveryProofFinalityPosture, DeliveryProofIdentifier,
    DeliveryProofMemberDeclaration, DeliveryProofSoundnessMode, DeliveryProofStagePlanParams,
    Lnp22QromSoundnessProfile,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, DeliveryStatementVersion,
    VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor,
};

use crate::settings::SchnorrBls12_381ArkworksSettings;

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_slot_profile;

pub use interface::{
    AssembleSchnorrBls12_381ArkworksDeclarationDeps, AssembleSchnorrBls12_381ArkworksDeclarationFn,
    AssembleSchnorrBls12_381ArkworksDeclarationParams,
    AssembleSchnorrBls12_381ArkworksDeclarationPayload,
    AssembleSchnorrBls12_381ArkworksDeclarationReturn, MAX_PROVER_MASKING_ENTROPY_BYTES,
    MIN_PROVER_MASKING_ENTROPY_BYTES, SchnorrBls12_381ArkworksDeclaration,
    SchnorrBls12_381ArkworksDeclarationError, SchnorrBls12_381ArkworksDeclarationParams,
    SchnorrBls12_381ArkworksDeclarationReturn, SchnorrBls12_381ArkworksInnerSelections,
    SchnorrBls12_381ArkworksSlotProfileReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AssembleSchnorrBls12_381ArkworksDeclarationDepsOverrides,
    AssembleSchnorrBls12_381ArkworksDeclarationParamsOverrides,
    AssembleSchnorrBls12_381ArkworksDeclarationPayloadOverrides,
    SchnorrBls12_381ArkworksDeclarationOverrides,
    SchnorrBls12_381ArkworksDeclarationParamsOverrides,
    SchnorrBls12_381ArkworksInnerSelectionsOverrides,
    build_assemble_schnorr_bls12_381_arkworks_declaration_deps,
    build_assemble_schnorr_bls12_381_arkworks_declaration_params,
    build_assemble_schnorr_bls12_381_arkworks_declaration_payload,
    build_schnorr_bls12_381_arkworks_declaration,
    build_schnorr_bls12_381_arkworks_declaration_params,
    build_schnorr_bls12_381_arkworks_inner_selections,
    mock_assemble_schnorr_bls12_381_arkworks_declaration,
};

impl SchnorrBls12_381ArkworksInnerSelections {
    /// Returns the fixed `entropy-port` collaborator identifier ([`EntropyIdentifier::Os`]).
    #[must_use]
    pub const fn entropy_identifier(self) -> EntropyIdentifier {
        self.entropy_identifier
    }

    /// Returns the holder-scoped least-authority [`EntropyHandleScope`] (initially `[32, 384]`, narrowable without widening).
    #[must_use]
    pub const fn entropy_handle_scope(self) -> EntropyHandleScope {
        self.entropy_handle_scope
    }

    /// Returns the fixed `hashing-port` collaborator identifier ([`HashingIdentifier::CtMerkle`]).
    #[must_use]
    pub const fn hashing_identifier(self) -> HashingIdentifier {
        self.hashing_identifier
    }

    /// Returns the fixed `hashing-port` security tier ([`HashingSecurityTier::PostQuantumCategory5`]).
    #[must_use]
    pub const fn hashing_security_tier(self) -> HashingSecurityTier {
        self.hashing_security_tier
    }

    /// Returns the fixed `chain-forms-port` collaborator identifier ([`ChainFormsIdentifier::Evm`]).
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        self.chain_forms_identifier
    }

    /// Returns the fixed `chain-forms-port` word layout ([`ChainWordLayout::EvmWords256`]).
    #[must_use]
    pub const fn chain_word_layout(self) -> ChainWordLayout {
        self.chain_word_layout
    }

    /// Returns the fixed `chain-forms-port` delivery transcript form ([`ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr`]).
    #[must_use]
    pub const fn delivery_transcript_form(self) -> ChainDeliveryTranscriptFormDescriptor {
        self.delivery_transcript_form
    }

    /// Returns the fixed `kem-port` collaborator identifier ([`KemIdentifier::Bb1Bls12_381Arkworks`]).
    #[must_use]
    pub const fn kem_identifier(self) -> KemIdentifier {
        self.kem_identifier
    }

    /// Returns the fixed `kem-port` supported scopes ([`KemSupportedScopes::AssetAndEntitlement`]).
    #[must_use]
    pub const fn kem_supported_scopes(self) -> KemSupportedScopes {
        self.kem_supported_scopes
    }

    /// Returns the fixed `envelope-port` collaborator identifier ([`EnvelopeIdentifier::ElgamalBls12_381Arkworks`]).
    #[must_use]
    pub const fn envelope_identifier(self) -> EnvelopeIdentifier {
        self.envelope_identifier
    }

    /// Returns the fixed `envelope-port` channel role ([`EnvelopeChannelRole::RecipientDelivery`]).
    #[must_use]
    pub const fn envelope_channel_role(self) -> EnvelopeChannelRole {
        self.envelope_channel_role
    }
}

impl SchnorrBls12_381ArkworksDeclaration {
    /// Constructs the validated static member declaration for [`DeliveryProofIdentifier::SchnorrBls12_381Arkworks`] from an admitted zero-setting witness (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
    pub fn try_new(
        params: SchnorrBls12_381ArkworksDeclarationParams,
    ) -> SchnorrBls12_381ArkworksDeclarationReturn {
        let member_params = DeliveryProofIdentifier::SchnorrBls12_381Arkworks
            .declaration_params()
            .map_err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration)?;
        let member_declaration = DeliveryProofMemberDeclaration::try_new(member_params)
            .map_err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration)?;
        let member_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: MIN_ENTROPY_DRAW_BYTE_LENGTH,
            max_draw_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
        })
        .map_err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope)?;
        let holder_draw_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: MIN_PROVER_MASKING_ENTROPY_BYTES,
            max_draw_byte_length: MAX_PROVER_MASKING_ENTROPY_BYTES,
        })
        .map_err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope)?;
        let entropy_handle_scope =
            EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
                member_draw_bounds,
                holder_draw_bounds,
            })
            .map_err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope)?;
        let inner_selections = SchnorrBls12_381ArkworksInnerSelections {
            entropy_identifier: EntropyIdentifier::Os,
            entropy_handle_scope,
            hashing_identifier: HashingIdentifier::CtMerkle,
            hashing_security_tier: HashingSecurityTier::PostQuantumCategory5,
            chain_forms_identifier: ChainFormsIdentifier::Evm,
            chain_word_layout: ChainWordLayout::EvmWords256,
            delivery_transcript_form: ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            kem_identifier: KemIdentifier::Bb1Bls12_381Arkworks,
            kem_supported_scopes: KemSupportedScopes::AssetAndEntitlement,
            envelope_identifier: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
            envelope_channel_role: EnvelopeChannelRole::RecipientDelivery,
        };
        let admitted_single_use_scopes =
            BTreeSet::from([SingleUseScope::AssetScope, SingleUseScope::EntitlementScope]);
        Ok(Self {
            admitted_settings: params.admitted_settings,
            member_declaration,
            inner_selections,
            admitted_single_use_scopes,
        })
    }

    /// Returns the admitted zero-setting configuration witness bound to this declaration (`CR-09`).
    #[must_use]
    pub const fn admitted_settings(&self) -> SchnorrBls12_381ArkworksSettings {
        self.admitted_settings
    }

    /// Returns the validated [`proof_port::declaration::DeliveryProofMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &DeliveryProofMemberDeclaration {
        &self.member_declaration
    }

    /// Returns the five fixed inner family collaborator selections and least-authority entropy handle scope.
    #[must_use]
    pub const fn inner_selections(&self) -> SchnorrBls12_381ArkworksInnerSelections {
        self.inner_selections
    }

    /// Returns the fixed member identifier ([`DeliveryProofIdentifier::SchnorrBls12_381Arkworks`]).
    #[must_use]
    pub const fn identifier(&self) -> DeliveryProofIdentifier {
        self.member_declaration.identifier()
    }

    /// Returns the fixed algebraic capability choice ([`AlgebraicCapabilityChoice::Bls12_381`]).
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.member_declaration.capability_choice()
    }

    /// Returns the fixed recipient envelope algebra ([`EnvelopeAlgebraIdentifier::ElGamalBls12_381`]).
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.member_declaration.envelope_algebra()
    }

    /// Returns the fixed delivery statement version ([`DeliveryStatementVersion::ChainedSchnorr`]).
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.member_declaration.statement_version()
    }

    /// Returns the fixed suite KEM construction ([`SuiteKemConstructionIdentifier::Bb1DepthOne`]).
    #[must_use]
    pub const fn kem_construction(&self) -> SuiteKemConstructionIdentifier {
        self.member_declaration.kem_construction()
    }

    /// Returns the fixed suite envelope construction ([`SuiteEnvelopeConstructionIdentifier::PairingElGamal`]).
    #[must_use]
    pub const fn envelope_construction(&self) -> SuiteEnvelopeConstructionIdentifier {
        self.member_declaration.envelope_construction()
    }

    /// Returns the fixed suite proof construction ([`SuiteProofConstructionIdentifier::SchnorrFs`]).
    #[must_use]
    pub const fn proof_construction(&self) -> SuiteProofConstructionIdentifier {
        self.member_declaration.proof_construction()
    }

    /// Returns the fixed compatibility statement form ([`CompatibilityStatementFormDescriptor::ClassicalPairingLaunch`]).
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.member_declaration.compatibility_statement_form()
    }

    /// Returns the fixed transfer chaining mode ([`DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer`]).
    #[must_use]
    pub const fn chaining_mode(&self) -> DeliveryProofChainingMode {
        self.member_declaration.chaining_mode()
    }

    /// Returns the fixed proof soundness mode ([`DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr`]).
    #[must_use]
    pub const fn soundness_mode(&self) -> DeliveryProofSoundnessMode {
        self.member_declaration.soundness_mode()
    }

    /// Returns `None` because this classical pairing Schnorr member carries no `LNP22` QROM soundness profile.
    #[must_use]
    pub const fn lnp22_soundness_profile(&self) -> Option<Lnp22QromSoundnessProfile> {
        self.member_declaration.lnp22_soundness_profile()
    }

    /// Returns the fixed pairing scalar-hash collaborator ([`SuiteHashToScalarIdentifier::Keccak256`]).
    #[must_use]
    pub const fn hash_to_scalar(&self) -> SuiteHashToScalarIdentifier {
        SuiteHashToScalarIdentifier::Keccak256
    }

    /// Returns the fixed pairing target-group encoding collaborator ([`SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537`]).
    #[must_use]
    pub const fn target_group_encoding(&self) -> SuiteTargetGroupEncodingIdentifier {
        SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537
    }

    /// Returns the fixed verifier form ([`VerifierForm::SchnorrG2Direct`]).
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        VerifierForm::SchnorrG2Direct
    }

    /// Returns the fixed chain-forms profile ([`SuiteChainFormsIdentifier::Evm`]).
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        SuiteChainFormsIdentifier::Evm
    }

    /// Returns the fixed principal identifier form ([`PrincipalIdFormDescriptor::EvmBytes20`]).
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        PrincipalIdFormDescriptor::EvmBytes20
    }

    /// Returns the fixed entitlement identifier form ([`EntitlementIdFormDescriptor::EvmUint256`]).
    #[must_use]
    pub const fn entitlement_form(&self) -> EntitlementIdFormDescriptor {
        EntitlementIdFormDescriptor::EvmUint256
    }

    /// Returns the fixed author envelope secret-key form required on chained transfer proofs ([`EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient`]).
    #[must_use]
    pub const fn author_secret_key_form_on_transfer(&self) -> EnvelopeSecretKeyFormDescriptor {
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
    }

    /// Returns the admitted credential forms (`{BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement}`).
    #[must_use]
    pub const fn admitted_credential_forms(&self) -> &BTreeSet<CredentialForm> {
        self.member_declaration.admitted_credential_forms()
    }

    /// Returns the admitted delivery statement forms for classical `BLS12-381` `E_o`-chained Schnorr stages.
    #[must_use]
    pub const fn admitted_statement_forms(&self) -> &BTreeSet<DeliveryStatementFormDescriptor> {
        self.member_declaration.admitted_statement_forms()
    }

    /// Returns the admitted delivery proof forms (`{SchnorrG2DirectMint, SchnorrG2DirectTransfer}`).
    #[must_use]
    pub const fn admitted_proof_forms(&self) -> &BTreeSet<DeliveryProofFormDescriptor> {
        self.member_declaration.admitted_proof_forms()
    }

    /// Returns the secret material kind for the author envelope secret key ([`SecretMaterialKind::RecipientEnvelopeSecret`]).
    #[must_use]
    pub const fn author_secret_material_kind(&self) -> SecretMaterialKind {
        SecretMaterialKind::RecipientEnvelopeSecret
    }

    /// Returns the secret custody class for the author envelope secret key ([`SecretCustodyClass::CustodyProtected`]).
    #[must_use]
    pub const fn author_secret_custody_class(&self) -> SecretCustodyClass {
        SecretCustodyClass::CustodyProtected
    }

    /// Returns the secret material kind for single-use reissue-witness and wrap-coins inputs ([`SecretMaterialKind::ProtocolWitness`]).
    #[must_use]
    pub const fn single_use_witness_material_kind(&self) -> SecretMaterialKind {
        SecretMaterialKind::ProtocolWitness
    }

    /// Returns the secret custody class for single-use reissue-witness and wrap-coins inputs ([`SecretCustodyClass::MemoryOnly`]).
    #[must_use]
    pub const fn single_use_witness_custody_class(&self) -> SecretCustodyClass {
        SecretCustodyClass::MemoryOnly
    }

    /// Returns the single-use wrapper payload kind ([`SingleUsePayloadKind::Secret`]).
    #[must_use]
    pub const fn single_use_payload_kind(&self) -> SingleUsePayloadKind {
        SingleUsePayloadKind::Secret
    }

    /// Returns the single-use wrapper commit mode ([`SingleUseCommitMode::OutputEmission`]).
    #[must_use]
    pub const fn single_use_commit_mode(&self) -> SingleUseCommitMode {
        SingleUseCommitMode::OutputEmission
    }

    /// Returns the admitted single-use scopes (`{SingleUseScope::AssetScope, SingleUseScope::EntitlementScope}`).
    #[must_use]
    pub const fn admitted_single_use_scopes(&self) -> &BTreeSet<SingleUseScope> {
        &self.admitted_single_use_scopes
    }

    /// Returns the non-irreversible finality posture ([`DeliveryProofFinalityPosture::NoIrreversibleEffect`]).
    #[must_use]
    pub const fn finality_posture(&self) -> DeliveryProofFinalityPosture {
        self.member_declaration.finality_posture()
    }

    /// Returns `false` because this pure in-process cryptographic concrete performs zero irreversible side effects.
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.member_declaration.performs_irreversible_effect()
    }

    /// Returns `true` because proving and verification can fail closed on post-admission receipt or collaborator refusals.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.member_declaration.can_raise_post_admission_refusal()
    }

    /// Returns `false` because this concrete performs no irreversible effect that a refusal could follow.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.member_declaration.refusal_can_follow_own_effect()
    }

    /// Returns `false` because this classical `BLS12-381` concrete carries zero `lattice-capability` dependency.
    #[must_use]
    pub const fn uses_lattice_capability(&self) -> bool {
        self.member_declaration.identifier().uses_lattice_prover()
    }

    /// Returns `true` because this classical `BLS12-381` concrete delegates curve arithmetic to `pairing-capability`.
    #[must_use]
    pub const fn uses_pairing_capability(&self) -> bool {
        self.member_declaration.identifier().uses_pairing_prover()
    }

    /// Narrows the least-authority [`EntropyHandleScope`] strictly within its current bounds without widening (`CD-01`, `CD-02`, `CR-09`).
    pub fn try_narrow_entropy_scope(
        &self,
        narrower_draw_bounds: EntropyDrawBounds,
    ) -> SchnorrBls12_381ArkworksDeclarationReturn {
        let narrowed_scope = self
            .inner_selections
            .entropy_handle_scope
            .try_narrow(narrower_draw_bounds)
            .map_err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope)?;
        Ok(Self {
            admitted_settings: self.admitted_settings,
            member_declaration: self.member_declaration.clone(),
            inner_selections: SchnorrBls12_381ArkworksInnerSelections {
                entropy_handle_scope: narrowed_scope,
                ..self.inner_selections
            },
            admitted_single_use_scopes: self.admitted_single_use_scopes.clone(),
        })
    }

    /// Resolves the static [`proof_port::declaration::DeliveryProofSlotProfile`] for `plan_params` by delegating to [`DeliveryProofMemberDeclaration::resolve_slot_profile`] (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
    pub fn resolve_slot_profile(
        &self,
        plan_params: DeliveryProofStagePlanParams,
    ) -> SchnorrBls12_381ArkworksSlotProfileReturn {
        self.member_declaration
            .resolve_slot_profile(plan_params)
            .map_err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration)
    }
}

impl fmt::Display for SchnorrBls12_381ArkworksDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProofDeclaration(inner) => write!(
                f,
                "delivery proof member `{}` declaration error: {inner}",
                DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name(),
            ),
            Self::EntropyScope(inner) => write!(
                f,
                "delivery proof member `{}` entropy scope error: {inner}",
                DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name(),
            ),
        }
    }
}

impl std::error::Error for SchnorrBls12_381ArkworksDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ProofDeclaration(inner) => Some(inner),
            Self::EntropyScope(inner) => Some(inner),
        }
    }
}

/// Standalone four-slot assembly function constructing [`SchnorrBls12_381ArkworksDeclaration`] from an admitted zero-setting witness (`CD-01`, `CD-02`, `CD-03`, `CD-08`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CD-03, CD-08, CR-09, BRANCH-DECLARATION-ASSEMBLE-STATIC-VALID, BRANCH-DECLARATION-CLOSED-SET-ORDER, BRANCH-SLOT-PROFILE-ADMIT-PROVE-MINT, BRANCH-SLOT-PROFILE-ADMIT-PROVE-TRANSFER, BRANCH-SLOT-PROFILE-ADMIT-VERIFY, BRANCH-SLOT-PROFILE-REFUSE-UNADMITTED-FORM-OR-PURPOSE
/// // Contract: assemble_schnorr_bls12_381_arkworks_declaration produces a deterministically ordered declaration that resolves ProveMint, E_o-chained ProveTransfer, and stateless Verify slot profiles while refusing unadmitted forms such as ChainPq.
/// // Arrange: fieldless deps/params, admitted zero-setting payload, and four stage plans (ProveMint, ProveTransfer, Verify, and unadmitted ChainPq).
/// // Act: invoke assemble_schnorr_bls12_381_arkworks_declaration via AssembleSchnorrBls12_381ArkworksDeclarationFn and resolve all four stage plans.
/// // Assert: ProveMint omits author_secret_key_slot, ProveTransfer chains E_o with author_secret_key_slot, Verify yields VerifiedDelivery, ChainPq returns UnadmittedChainForms, and BTreeSet ordering is deterministic.
/// use std::collections::BTreeSet;
///
/// use concrete_proof_schnorr_bls12_381_arkworks::declaration::{
///     AssembleSchnorrBls12_381ArkworksDeclarationDeps,
///     AssembleSchnorrBls12_381ArkworksDeclarationFn,
///     AssembleSchnorrBls12_381ArkworksDeclarationParams,
///     AssembleSchnorrBls12_381ArkworksDeclarationPayload, SchnorrBls12_381ArkworksDeclarationError,
///     assemble_schnorr_bls12_381_arkworks_declaration,
/// };
/// use concrete_proof_schnorr_bls12_381_arkworks::settings::{
///     AdmitSchnorrBls12_381ArkworksSettingsDeps, AdmitSchnorrBls12_381ArkworksSettingsParams,
///     admit_schnorr_bls12_381_arkworks_settings,
/// };
/// use proof_port::declaration::{
///     DeliveryProofDeclarationError, DeliveryProofIdentifier, DeliveryProofOperationKind,
///     DeliveryProofOutputForm, DeliveryProofStagePlanParams,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
/// };
///
/// // Arrange
/// let admitted_settings = admit_schnorr_bls12_381_arkworks_settings(
///     &AdmitSchnorrBls12_381ArkworksSettingsDeps {},
///     AdmitSchnorrBls12_381ArkworksSettingsParams {},
///     serde_json::Value::Object(serde_json::Map::new()),
/// )
/// .expect("empty JSON object admits zero-setting configuration");
/// let assemble: AssembleSchnorrBls12_381ArkworksDeclarationFn =
///     assemble_schnorr_bls12_381_arkworks_declaration;
///
/// // Act
/// let declaration = assemble(
///     &AssembleSchnorrBls12_381ArkworksDeclarationDeps {},
///     AssembleSchnorrBls12_381ArkworksDeclarationParams {},
///     AssembleSchnorrBls12_381ArkworksDeclarationPayload { admitted_settings },
/// )?;
/// let mint_profile = declaration.resolve_slot_profile(DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::ProveMint,
///     purpose: DeliveryPurpose::Mint,
///     verifier_form: VerifierForm::SchnorrG2Direct,
///     credential_form: CredentialForm::BonehBoyenBls12_381Asset,
///     chain_forms: SuiteChainFormsIdentifier::Evm,
/// })?;
/// let transfer_profile = declaration.resolve_slot_profile(DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::ProveTransfer,
///     purpose: DeliveryPurpose::Resale,
///     verifier_form: VerifierForm::SchnorrG2Direct,
///     credential_form: CredentialForm::BonehBoyenBls12_381Asset,
///     chain_forms: SuiteChainFormsIdentifier::Evm,
/// })?;
/// let verify_profile = declaration.resolve_slot_profile(DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::Verify,
///     purpose: DeliveryPurpose::Resale,
///     verifier_form: VerifierForm::SchnorrG2Direct,
///     credential_form: CredentialForm::BonehBoyenBls12_381Asset,
///     chain_forms: SuiteChainFormsIdentifier::Evm,
/// })?;
/// let pq_err = declaration.resolve_slot_profile(DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::ProveMint,
///     purpose: DeliveryPurpose::Mint,
///     verifier_form: VerifierForm::SchnorrG2Direct,
///     credential_form: CredentialForm::BonehBoyenBls12_381Asset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
/// });
/// let set = BTreeSet::from([declaration.clone()]);
///
/// // Assert
/// assert!(!mint_profile.chains_previous_envelope);
/// assert!(mint_profile.author_secret_key_slot.is_none());
/// assert!(transfer_profile.chains_previous_envelope);
/// assert!(transfer_profile.author_secret_key_slot.is_some());
/// assert_eq!(
///     verify_profile.output_form,
///     DeliveryProofOutputForm::VerifiedDelivery {
///         statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
///         proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
///         credential_form: CredentialForm::BonehBoyenBls12_381Asset,
///         chain_forms: SuiteChainFormsIdentifier::Evm,
///     }
/// );
/// assert_eq!(
///     pq_err,
///     Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(
///         DeliveryProofDeclarationError::UnadmittedChainForms {
///             identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         }
///     ))
/// );
/// assert_eq!(set.len(), 1);
/// # Ok::<(), SchnorrBls12_381ArkworksDeclarationError>(())
/// ```
pub fn assemble_schnorr_bls12_381_arkworks_declaration(
    deps: &AssembleSchnorrBls12_381ArkworksDeclarationDeps,
    params: AssembleSchnorrBls12_381ArkworksDeclarationParams,
    payload: AssembleSchnorrBls12_381ArkworksDeclarationPayload,
) -> AssembleSchnorrBls12_381ArkworksDeclarationReturn {
    let AssembleSchnorrBls12_381ArkworksDeclarationDeps {} = *deps;
    let AssembleSchnorrBls12_381ArkworksDeclarationParams {} = params;
    SchnorrBls12_381ArkworksDeclaration::try_new(SchnorrBls12_381ArkworksDeclarationParams {
        admitted_settings: payload.admitted_settings,
    })
}

const _: AssembleSchnorrBls12_381ArkworksDeclarationFn =
    assemble_schnorr_bls12_381_arkworks_declaration;
