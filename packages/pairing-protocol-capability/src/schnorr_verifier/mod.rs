//! Generic dual-form Schnorr delivery-proof reference verifier algebraic capability over [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`pairing_capability::pairing_trait`], [`hash_to_scalar_capability::scalar_hash_trait`], and [`crate::schnorr_prover`].
//!
//! This folder sits in the upstream pure-Rust algebraic-capability package `pairing-protocol-capability` strictly below classical `concrete-proof-schnorr-*` concretes, the `Alternative D` `concrete-proof-dual-lnp22-schnorr-bls12-381` conjunctive delivery-proof concrete, and chain-verifier parity suites, with zero process-boundary dependencies, zero family-port coupling, and zero `Arc`/`Rc` reference-shared state.
//! It operates deterministically over owned algebraic and boundary-product value types generic over `P: IPairingCapability` from [`pairing_capability::pairing_trait`] and `H: IHashToScalarCapability + 'static` from [`hash_to_scalar_capability::scalar_hash_trait`], delegating collaborator admission, verification-anchor decoding, statement receipt decoding, and injective Fiat–Shamir challenge transcript serialization to `SchnorrProverCapability<P, H>` from [`crate::schnorr_prover`] while enforcing contract-state public-key and envelope bindings over [`protocol_products::envelope_and_pop_forms`] and [`protocol_products::delivery_statements`].
//! No pairing group element or scalar crosses a family boundary outside an owning product wrapper's additive-versioned canonical encoding, every production transcript length prefix and buffer-sizing calculation uses checked integer arithmetic (`u32::try_from`, `usize::checked_add` with zero bare integer operators and zero numeric `as`), and verification dispatches deterministically by `PairingVerifierFormIdentifier` between `G2`-direct multi-scalar multiplication (`0` pairings; `5` MSMs / `13` scalar multiplications on `R_M`, `6` MSMs / `16` scalar multiplications on `E_o`-chained `R_T`) and `BN254` `G1`-arithmetic plus single-call hash-weighted pairing-product verification (`0` `G2` arithmetic operations; `8` pairing pairs on `R_M`, `10` pairing pairs on `E_o`-chained `R_T`).
//!
//! Requirements:
//! - `CR-09`
//! - `CD-03`
//!
//! Architectural surface — constants, closed identifiers, suite declaration, and contract-state expectations:
//! - Domain-separation, digest-width, and exact dual-form operation-count constants (reusing `SCALAR_CANONICAL_BYTES` and `BN254_G2_EVM_BYTES` from [`pairing_capability::pairing_trait`], `MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` from [`hash_to_scalar_capability::scalar_hash_trait`], and `SCHNORR_MINT_SCALAR_COUNT`, `SCHNORR_TRANSFER_SCALAR_COUNT`, and `BN254_G2_FIRST_MESSAGE_COUNT` from [`protocol_products::delivery_statements`]):
//!   - `SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG` (`"chaintorrent.schnorr-delivery.bn254-weight.v1"`), visible printable-ASCII domain-separation label (`0x21..=0x7E`) within `1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` isolating `BN254` `G2`-equation batching weights `(eta_1, eta_2)` from `SCHNORR_MINT_DELIVERY_CHALLENGE_DOMAIN_TAG` and `SCHNORR_TRANSFER_DELIVERY_CHALLENGE_DOMAIN_TAG` in [`crate::schnorr_prover`], and `SHARED_T3_CONTEXT_DIGEST_BYTES` (`64_usize`, `Alternative D` `T3` shared settlement context-digest byte width).
//!   - Exact dual-form operation-count constants: `G2_DIRECT_MINT_MSM_COUNT` (`5_usize`) and `G2_DIRECT_MINT_SCALAR_MUL_COUNT` (`13_usize`), `G2_DIRECT_TRANSFER_MSM_COUNT` (`6_usize`) and `G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT` (`16_usize`), `BN254_WEIGHTED_MINT_G1_MSM_COUNT` (`2_usize`) and `BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT` (`8_usize`), and `BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT` (`3_usize`) and `BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT` (`10_usize`).
//! - Closed typed identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), never carried or compared as text between boundaries and carrying zero shared prefix or suffix across variants of any enum, each exposing `ALL` in strictly ascending `Ord` and `tag` order, total lowercase snake-case `const fn name(self) -> &'static str`, distinct nonzero `const fn tag(self) -> u8` (`0_u8` reserved so zero-initialized memory never aliases a valid tag), and boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`) returning its named two-arm `*AdmissionReturn` (`Result<Self, SchnorrVerifierError>`):
//!   - `SchnorrVerifierIdentifierDomain` (`Domain`, `VerificationForm`, `Bn254WeightSlot`, `FirstMessageSlot`, `ContractStateSlot`, `ConformanceCheck`; spellings `"domain"`, `"verification_form"`, `"bn254_weight_slot"`, `"first_message_slot"`, `"contract_state_slot"`, `"conformance_check"`; tags `1_u8..=6_u8`; admission return `SchnorrVerifierIdentifierDomainAdmissionReturn`).
//!   - `SchnorrVerificationForm` (`G2DirectMsm` `"g2_direct_msm"` tag `1_u8`, `Bn254HashWeightedPairing` `"bn254_hash_weighted_pairing"` tag `2_u8`; admission return `SchnorrVerificationFormAdmissionReturn`), exposing `const fn from_pairing_verifier_form(pairing_form: PairingVerifierFormIdentifier) -> Self`, `const fn pairing_verifier_form(self) -> PairingVerifierFormIdentifier`, `const fn uses_pairing_product(self) -> bool`, `const fn expected_msm_count(self, is_chained_transfer: bool) -> usize`, and `const fn expected_pairing_term_count(self, is_chained_transfer: bool) -> usize`.
//!   - `SchnorrBn254WeightSlot` (`SecondG2EquationEta1` `"second_g2_equation_eta1"` tag `1_u8`, `ThirdG2EquationEta2` `"third_g2_equation_eta2"` tag `2_u8`; admission return `SchnorrBn254WeightSlotAdmissionReturn`).
//!     - Rationale: fixing the leading `G2` equation's linear-combination weight to `1` (`IPairingCapability::scalar_one`) eliminates two `G1` scalar multiplications while detecting any single failure in the leading `G2` equation unconditionally, and deriving `(eta_1, eta_2) in (Fr \ {0})^2` from `[slot.tag()] || u32be(transcript_bytes.len()) || transcript_bytes || flattened(scalars_be_bytes)` under `SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG` commits both the three `BN254` `G2` first messages (inside `transcript_bytes`) and every response scalar (`scalars_be_bytes`) before either batching weight is sampled, preventing an adversary from choosing post-challenge responses `s_*` that cancel across weighted `G2` equations while merging `g2` across all three `G2` equations into one pairing pair (`8` pairs on `R_M`, `10` pairs on `R_T`).
//!   - `SchnorrFirstMessageSlot` (`MintCiphertextC1G1`, `MintCiphertextC2G1`, `MintMasterHpubG2`, `MintCiphertextD1G2`, `MintCiphertextD2G2`, `TransferAuthorPk1G1`, `TransferCiphertextC1G1`, `TransferChainedC2G1`, `TransferAuthorPk2G2`, `TransferCiphertextD1G2`, `TransferChainedD2G2`; spellings `"mint_ciphertext_c1_g1"`..=`"transfer_chained_d2_g2"`; tags `1_u8..=11_u8`; admission return `SchnorrFirstMessageSlotAdmissionReturn`), exposing `const fn group(self) -> PairingGroupIdentifier`.
//!   - `SchnorrContractStateSlot` (`StatementContext`, `AuthorPublicKey`, `RecipientPublicKey`, `PreviousSettledEnvelope`, `NewDeliveredEnvelope`; spellings `"statement_context"`, `"author_public_key"`, `"recipient_public_key"`, `"previous_settled_envelope"`, `"new_delivered_envelope"`; tags `1_u8..=5_u8`; admission return `SchnorrContractStateSlotAdmissionReturn`).
//! - Parameter-free validated capability descriptor `SchnorrVerifierSuiteDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) exposing `curve(&self) -> PairingCurveIdentifier`, `pairing_verifier_form(&self) -> PairingVerifierFormIdentifier`, `verification_form(&self) -> SchnorrVerificationForm`, `target_group_encoding(&self) -> TargetGroupEncodingIdentifier`, `scalar_modulus_id(&self) -> ScalarFieldModulusId`, `scalar_hash_algorithm(&self) -> HashToScalarAlgorithmId`, `prover_declaration(&self) -> SchnorrProverSuiteDeclaration`, `admits_verifier_form(&self, verifier_form: VerifierForm) -> bool` (`SchnorrG2Direct`, `AlternativeDConjunctiveRegimeB`, and `AlternativeDConjunctiveRegimeA` on `Bls12_381`; `SchnorrBn254G2FirstMessage` on `Bn254`; `false` on `Lnp22Ve*` and cross-curve pairing verifiers), and `admits_statement_context(&self, context: &SchnorrStatementContext) -> bool`.
//! - Optional contract-state binding bundle `SchnorrExpectedContractState<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, omitting `Default` in production) holding `expected_context: Option<SchnorrStatementContext>` from [`crate::schnorr_prover`], `expected_author_public_key: Option<&'a EnvelopePublicKeyProduct>`, `expected_recipient_public_key: Option<&'a EnvelopePublicKeyProduct>`, `expected_previous_envelope: Option<&'a EnvelopeProduct>`, and `expected_new_envelope: Option<&'a EnvelopeProduct>` from [`protocol_products::envelope_and_pop_forms`], allowing standalone reference verification when all fields are `None` and enforcing exact contract-record equality across context, registered author/recipient keys, and settled `E_o`/`E_n` envelopes when populated (`CD-03`).
//!
//! Architectural surface — decoded proofs, dual-form verification receipts, cohesive verifier trait, error contract, and `test-support` runners:
//! - Decoded proof and dual-form verification-receipt value types (carrying only the type parameters their fields depend on, so decoded proofs omit `G1` and mode receipts omit `G1` and `G2`):
//!   - `SchnorrDecodedMintProof<G2, S>` (`Clone`, `Debug`, `PartialEq`, `Eq`): `curve: PairingCurveIdentifier`, `verifier_form: VerifierForm`, `purpose: DeliveryPurpose`, `shared_t3_context_digest: Option<[u8; SHARED_T3_CONTEXT_DIGEST_BYTES]>`, `challenge_c: S`, `response_s_alpha: S`, `response_s_r: S`, `response_s_rho: S`, `response_s_sigma: S`, `scalars_be_bytes: [[u8; SCALAR_CANONICAL_BYTES]; SCHNORR_MINT_SCALAR_COUNT]` ordered `[c, s_alpha, s_r, s_rho, s_sigma]`, `bn254_g2_first_messages: Option<[G2; BN254_G2_FIRST_MESSAGE_COUNT]>` ordered `[r_hpub_g2, r_d1_g2, r_d2_g2]`, and `bn254_g2_first_messages_evm_bytes: Option<[[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>`.
//!   - `SchnorrDecodedTransferProof<G2, S>` (`Clone`, `Debug`, `PartialEq`, `Eq`): `curve: PairingCurveIdentifier`, `verifier_form: VerifierForm`, `purpose: DeliveryPurpose`, `shared_t3_context_digest: Option<[u8; SHARED_T3_CONTEXT_DIGEST_BYTES]>`, `challenge_c: S`, `response_s_x_s: S`, `response_s_y_s: S`, `response_s_s: S`, `response_s_rho: S`, `response_s_sigma: S`, `scalars_be_bytes: [[u8; SCALAR_CANONICAL_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT]` ordered `[c, s_x_s, s_y_s, s_s, s_rho, s_sigma]`, `bn254_g2_first_messages: Option<[G2; BN254_G2_FIRST_MESSAGE_COUNT]>` ordered `[r_pk2_g2, r_d1_g2, r_d2_g2]`, and `bn254_g2_first_messages_evm_bytes: Option<[[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>`.
//!   - Closed sum `SchnorrDecodedProof<G2, S>` (`Clone`, `Debug`, `PartialEq`, `Eq`: `MintRelation(SchnorrDecodedMintProof<G2, S>)`, `ChainedTransfer(SchnorrDecodedTransferProof<G2, S>)`).
//!   - `SchnorrBn254WeightedPairingReceipt<S>` (`Clone`, `Debug`, `PartialEq`, `Eq`: `weight_eta1: S`, `weight_eta1_be_bytes: [u8; SCALAR_CANONICAL_BYTES]`, `weight_eta2: S`, `weight_eta2_be_bytes: [u8; SCALAR_CANONICAL_BYTES]`, `g1_msm_count: usize`, `pairing_term_count: usize`) and closed mode receipt `SchnorrVerificationModeReceipt<S>` (`Clone`, `Debug`, `PartialEq`, `Eq`: `G2DirectMsm { msm_count: usize, scalar_mul_count: usize }`, `Bn254HashWeightedPairing(SchnorrBn254WeightedPairingReceipt<S>)`).
//!   - `SchnorrMintVerificationReceipt<G1, G2, S>` (`Clone`, `Debug`, `PartialEq`, `Eq`: `curve`, `verifier_form`, `verification_form`, `purpose`, `context: SchnorrStatementContext`, `reconstructed_first_messages: SchnorrMintFirstMessages<G1, G2>`, `challenge_transcript: SchnorrChallengeTranscriptOutput<S>`, `mode_receipt: SchnorrVerificationModeReceipt<S>`) and `SchnorrTransferVerificationReceipt<G1, G2, S>` (`Clone`, `Debug`, `PartialEq`, `Eq`: `curve`, `verifier_form`, `verification_form`, `purpose`, `context: SchnorrStatementContext`, `reconstructed_first_messages: SchnorrTransferFirstMessages<G1, G2>`, `challenge_transcript: SchnorrChallengeTranscriptOutput<S>`, `mode_receipt: SchnorrVerificationModeReceipt<S>`).
//!   - Closed sum `SchnorrDeliveryVerificationReceipt<G1, G2, S>` (`Clone`, `Debug`, `PartialEq`, `Eq`: `MintRelation(SchnorrMintVerificationReceipt<G1, G2, S>)`, `ChainedTransfer(SchnorrTransferVerificationReceipt<G1, G2, S>)`).
//! - Cohesive generic algebraic-capability trait `ISchnorrVerifierCapability: Send + Sync + 'static` with associated types `Scalar: Clone + Debug + PartialEq + Eq + subtle::ConstantTimeEq + zeroize::Zeroize + Send + Sync + 'static`, `G1Element: Clone + Debug + PartialEq + Eq + Send + Sync + 'static`, and `G2Element: Clone + Debug + PartialEq + Eq + Send + Sync + 'static`:
//!   - Implemented whole on both `BLS12-381` and `BN254` by `SchnorrVerifierCapability<P: IPairingCapability, H: IHashToScalarCapability + 'static>`, constructed via `SchnorrVerifierCapability::try_new(params: SchnorrVerifierCapabilityConstructorParams<P, H>) -> SchnorrVerifierCapabilityTryNewReturn<P, H>` over `{ expected_curve, expected_scalar_hash_algorithm, pairing, scalar_hash }` (delegating collaborator admission to `SchnorrProverCapability::try_new` from [`crate::schnorr_prover`] so zero `Clone` bound is required on `P` or `H`) or infallibly via `SchnorrVerifierCapability::from_prover(params: SchnorrVerifierCapabilityFromProverParams<P, H>) -> Self` over `{ prover }`, and exposing `pairing(&self) -> &P`, `scalar_hash(&self) -> &H`, and `prover(&self) -> &SchnorrProverCapability<P, H>`.
//!   - Fixed 3-arity `(&self, params, payload)` methods returning named two-arm `Result` aliases (or `SchnorrVerifierSuiteDeclaration` on infallible declaration inspection):
//!     - Suite declaration and anchor decoding: `suite_declaration` (`VerifierSuiteDeclarationParams`, `VerifierSuiteDeclarationPayload` -> `SchnorrVerifierSuiteDeclaration`) and `decode_verification_anchor` (`VerifierDecodeAnchorParams`, `VerifierDecodeAnchorPayload<'_>` -> `VerifierDecodeAnchorReturn<Self::G1Element, Self::G2Element>`).
//!     - Proof receipt decoding (supporting classical `SchnorrG2Direct*`, classical `SchnorrBn254G2FirstMessage*`, and the `BLS12-381` `C11a` pairing half of `Alternative D` `AlternativeDConjunctive*`): `decode_proof_product` (`DecodeSchnorrProofProductParams { accepted_form: Option<DeliveryProofFormDescriptor> }`, `DecodeSchnorrProofProductPayload<'_> { proof_product, expected_statement }` -> `DecodeSchnorrProofProductReturn<Self::G2Element, Self::Scalar>`).
//!     - Algebraic material verification: `verify_mint_material` (`VerifyMintMaterialParams { expected_context: Option<SchnorrStatementContext> }`, `VerifyMintMaterialPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar> { anchor, statement, proof }` -> `VerifyMintReturn<Self::G1Element, Self::G2Element, Self::Scalar>`) and `verify_transfer_material` (`VerifyTransferMaterialParams { expected_context: Option<SchnorrStatementContext> }`, `VerifyTransferMaterialPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar> { anchor, statement, proof }` -> `VerifyTransferReturn<Self::G1Element, Self::G2Element, Self::Scalar>`).
//!     - Boundary-product and contract-state verification: `verify_mint_products` (`VerifyMintProductsParams`, `VerifyMintProductsPayload<'_, Self::G1Element, Self::G2Element> { anchor, statement_product, proof_product, expected_contract_state }` -> `VerifyMintReturn<Self::G1Element, Self::G2Element, Self::Scalar>`), `verify_transfer_products` (`VerifyTransferProductsParams`, `VerifyTransferProductsPayload<'_, Self::G1Element, Self::G2Element> { anchor, statement_product, proof_product, expected_contract_state }` -> `VerifyTransferReturn<Self::G1Element, Self::G2Element, Self::Scalar>`), and unified dispatcher `verify_delivery_products` (`VerifyDeliveryProductsParams`, `VerifyDeliveryProductsPayload<'_, Self::G1Element, Self::G2Element> { anchor, statement_product, proof_product, expected_contract_state }` -> `VerifyDeliveryReturn<Self::G1Element, Self::G2Element, Self::Scalar>`).
//! - Uniquely owned secret-free thread-safe error `SchnorrVerifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error variants: `EnvelopeForms(EnvelopeFormsError)`, `DeliveryStatements(DeliveryStatementsError)`, `PairingCapability(PairingCapabilityError)`, `ScalarHash(ScalarHashError)`, and `SchnorrProver(SchnorrProverError)`.
//!   - Identifier, suite, relation, and scope variants: `UnknownIdentifierName { domain: SchnorrVerifierIdentifierDomain, unrecognized_name: String }`, `NonPairingVerifierForm { verifier_form: VerifierForm }`, `VerifierFormIncompatibleWithCurve { curve: PairingCurveIdentifier, verifier_form: VerifierForm }`, `StatementFormDisagreesWithRelation { expected_chained_transfer: bool, statement_form: DeliveryStatementFormDescriptor }`, `ProofFormDisagreesWithExpected { expected_form: DeliveryProofFormDescriptor, actual_form: DeliveryProofFormDescriptor }`, `RelationModeDisagreesWithPurpose { expected_chained_transfer: bool, purpose: DeliveryPurpose }`, and `HolderAssistedGrantRefusedForScope { identity_scope: SchnorrIdentityScope }`.
//!   - Cross-slot agreement, material hygiene, and contract-state contradiction variants: `CurveDisagreement { expected_curve: PairingCurveIdentifier, actual_curve: PairingCurveIdentifier }`, `VerifierFormDisagreement { expected_form: VerifierForm, actual_form: VerifierForm }`, `PurposeDisagreement { expected_purpose: DeliveryPurpose, actual_purpose: DeliveryPurpose }`, `SharedT3ContextDigestDisagreement`, `Bn254G2FirstMessagesPresenceMismatch { verifier_form: VerifierForm }`, `IdentityProofFirstMessage { slot: SchnorrFirstMessageSlot }`, `InconsistentProofMaterialEncoding`, `WeightTranscriptLengthOverflow { component_byte_length: usize }`, `UnexpectedChainedContractStateOnMint { slot: SchnorrContractStateSlot }`, and `ContractStateMismatch { slot: SchnorrContractStateSlot }`.
//!   - Cryptographic equation and challenge rejection variants: `ReconstructedFirstMessageIsIdentity { slot: SchnorrFirstMessageSlot }`, `ChallengeScalarMismatch`, and `Bn254WeightedPairingEquationFailed`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders across all constructor-params (`SchnorrVerifierCapabilityConstructorParamsOverrides` / `build_schnorr_verifier_capability_constructor_params`, `SchnorrVerifierCapabilityFromProverParamsOverrides` / `build_schnorr_verifier_capability_from_prover_params`, and `build_schnorr_verifier_capability`), trait-method `Params`/`Payload`, `SchnorrExpectedContractState`, decoded-proof, verification-receipt, and conformance structs (implementing manual `Default` on generic `Overrides` without `Default` bounds on `P`, `H`, or their associated types, handing borrows and generic capability instances ahead of `overrides`, and consuming `build_valid_schnorr_mint_fixture` and `build_valid_schnorr_transfer_fixture` from [`crate::schnorr_prover`]).
//!   - Closed conformance-check identifier `SchnorrVerifierConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `CollaboratorAndSuiteAdmission`, `ValidMintAndReplacementAcceptance`, `ValidChainedResaleAndAssetGrantAcceptance`, `AlternativeDConjunctivePairingHalfAcceptance`, `EntitlementScopeGrantRefusal`, `StatementAndTranscriptMutationRejection`, `FirstMessageAndResponseMutationRejection`, `ContractStateContradictionRejection`; `ALL`, `const fn name(self) -> &'static str`, `const fn tag(self) -> u8` `1_u8..=8_u8`, `try_from_name(name: &str) -> SchnorrVerifierConformanceCheckAdmissionReturn` delegated by `TryFrom<&str>`).
//!   - Reusable single-backend four-slot conformance runner `run_schnorr_verifier_conformance` (`SchnorrVerifierConformanceFn<P, H>`, `mock_run_schnorr_verifier_conformance`) with persisted `SchnorrVerifierRegressionCase` replay, and cross-library byte- and verdict-parity four-slot runner `run_cross_library_schnorr_verifier_parity` (`CrossLibrarySchnorrVerifierParityFn<PL, HL, PR, HR>`, `mock_run_cross_library_schnorr_verifier_parity`).
//!
//! Branches (`SchnorrVerifierIdentifierDomain`, `SchnorrVerificationForm`, `SchnorrBn254WeightSlot`, `SchnorrFirstMessageSlot`, and `SchnorrContractStateSlot` methods):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: `self` is any closed variant of `SchnorrVerifierIdentifierDomain`, `SchnorrVerificationForm`, `SchnorrBn254WeightSlot`, `SchnorrFirstMessageSlot`, or `SchnorrContractStateSlot` queried via `name(self)` or `tag(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` tag (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or nonzero `u8` tag.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one canonical spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique closed variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)` for the matched enum member.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: boundary admission fails closed on unrecognized text tagged with the target `SchnorrVerifierIdentifierDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(SchnorrVerifierError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-VERIFICATION-FORM-AND-SLOT-PROJECTIONS`: Condition: caller evaluates `from_pairing_verifier_form`, `pairing_verifier_form`, `uses_pairing_product`, `expected_msm_count`, or `expected_pairing_term_count` on `SchnorrVerificationForm`, or `group` on `SchnorrFirstMessageSlot`.
//!   Decision: maps `PairingVerifierFormIdentifier::BothSourceGroupsMsm` <-> `SchnorrVerificationForm::G2DirectMsm` (`uses_pairing_product == false`, `5`/`6` MSMs, `0` pairing terms) and `PairingVerifierFormIdentifier::G1ArithmeticOnly` <-> `SchnorrVerificationForm::Bn254HashWeightedPairing` (`uses_pairing_product == true`, `2`/`3` `G1` MSMs, `8`/`10` pairing terms), and maps each `SchnorrFirstMessageSlot` variant to `PairingGroupIdentifier::G1` or `PairingGroupIdentifier::G2`.
//!   Dependency: `PairingVerifierFormIdentifier` and `PairingGroupIdentifier` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `SchnorrVerificationForm`, `PairingVerifierFormIdentifier`, `bool`, `usize`, or `PairingGroupIdentifier`.
//!
//! Branches (`SchnorrVerifierSuiteDeclaration` methods):
//! - `BRANCH-SUITE-DECLARATION-INSPECT-AND-ADMISSION`: Condition: caller inspects `curve`, `pairing_verifier_form`, `verification_form`, `target_group_encoding`, `scalar_modulus_id`, `scalar_hash_algorithm`, `prover_declaration`, `admits_verifier_form`, or `admits_statement_context` on `SchnorrVerifierSuiteDeclaration`.
//!   Decision: projects the validated capability metadata, resolves `SchnorrVerificationForm::from_pairing_verifier_form`, and delegates `admits_verifier_form` and `admits_statement_context` to `SchnorrProverSuiteDeclaration` (`(Bls12_381, SchnorrG2Direct | AlternativeDConjunctiveRegimeB | AlternativeDConjunctiveRegimeA)` and `(Bn254, SchnorrBn254G2FirstMessage)`, refusing `Lnp22Ve*` and cross-curve pairing verifiers).
//!   Dependency: `SchnorrProverSuiteDeclaration::admits_verifier_form` and `SchnorrProverSuiteDeclaration::admits_statement_context` from [`crate::schnorr_prover`].
//!   Outcome: returns the exact typed identifier, `SchnorrProverSuiteDeclaration`, or `bool` suite compatibility verdict.
//!
//! Branches (`SchnorrVerifierError::fmt` for `std::fmt::Display` and `SchnorrVerifierError::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `SchnorrVerifierError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`name()`), non-secret byte counts, or secret-free callee error text across [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`pairing_capability::pairing_trait`], [`hash_to_scalar_capability::scalar_hash_trait`], and [`crate::schnorr_prover`].
//!   Dependency: identifier `name` methods and callee error `Display` implementations.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `std::error::Error::source` is queried on `EnvelopeForms`, `DeliveryStatements`, `PairingCapability`, `ScalarHash`, or `SchnorrProver`.
//!   Decision: exhaustive `match` surfaces the carried callee error reference intact for typed error-chain inspection.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` as `&dyn std::error::Error`.
//! - `BRANCH-ERROR-SOURCE-LEAF`: Condition: `std::error::Error::source` is queried on any direct identifier, suite, cross-slot, contract-state contradiction, identity-commitment, challenge-mismatch, or weighted-pairing rejection `SchnorrVerifierError` variant.
//!   Decision: classifies the error as originating directly in `schnorr_verifier` with zero lower error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`SchnorrVerifierCapability::try_new`, `SchnorrVerifierCapability::from_prover`, collaborator accessors, `ISchnorrVerifierCapability::suite_declaration`, and `ISchnorrVerifierCapability::decode_verification_anchor`):
//! - `BRANCH-CAPABILITY-TRY-NEW-COLLABORATOR-REFUSAL`: Condition: `SchnorrProverCapability::try_new` refuses `params.pairing` or `params.scalar_hash` against `params.expected_curve` and `params.expected_scalar_hash_algorithm` (curve, pairing verifier-form, target-group encoding, prime scalar-modulus, or scalar-hash algorithm mismatch).
//!   Decision: fails closed ahead of constructing `SchnorrVerifierCapability<P, H>` and surfaces the typed `SchnorrProverError` unchanged without requiring `Clone` on `P` or `H`.
//!   Dependency: `SchnorrProverCapability::try_new` from [`crate::schnorr_prover`].
//!   Outcome: returns `Err(SchnorrVerifierError::SchnorrProver(error))` unchanged.
//! - `BRANCH-CAPABILITY-CONSTRUCT-AND-INSPECT`: Condition: `SchnorrProverCapability::try_new` admits `params.pairing` and `params.scalar_hash`, or caller supplies `SchnorrVerifierCapabilityFromProverParams { prover }` carrying an already-admitted `SchnorrProverCapability<P, H>` to `SchnorrVerifierCapability::from_prover`.
//!   Decision: constructs `SchnorrVerifierCapability<P, H>` wrapping `SchnorrProverCapability<P, H>` and its derived `SchnorrVerifierSuiteDeclaration`, exposing `pairing(&self) -> &P`, `scalar_hash(&self) -> &H`, `prover(&self) -> &SchnorrProverCapability<P, H>`, and `ISchnorrVerifierCapability::suite_declaration`.
//!   Dependency: `SchnorrProverCapability::try_new`, `SchnorrProverCapability::pairing`, `SchnorrProverCapability::scalar_hash`, and `ISchnorrProverCapability::suite_declaration` from [`crate::schnorr_prover`].
//!   Outcome: `try_new` returns `Ok(SchnorrVerifierCapability)`, `from_prover` returns `SchnorrVerifierCapability`, and `suite_declaration` returns `SchnorrVerifierSuiteDeclaration`.
//! - `BRANCH-DECODE-ANCHOR-REFUSAL`: Condition: `ISchnorrProverCapability::decode_verification_anchor` refuses non-pairing or cross-curve `verifier_form`, asset-scoped `Alternative D`, zero `parameter_set_digest_bytes`, or malformed, off-curve, non-prime-subgroup, or identity `(hpub_g2_evm_bytes, target_point_f_i_g1_evm_bytes)`.
//!   Decision: delegates public verification-anchor decoding and prime-subgroup non-identity hygiene to `self.prover.decode_verification_anchor`.
//!   Dependency: `ISchnorrProverCapability::decode_verification_anchor` from [`crate::schnorr_prover`].
//!   Outcome: returns `Err(SchnorrVerifierError::SchnorrProver(error))` unchanged.
//! - `BRANCH-DECODE-ANCHOR-VALID`: Condition: `self.prover.decode_verification_anchor` validates `(verifier_form, identity_scope, parameter_set_digest_bytes, hpub_g2_evm_bytes, target_point_f_i_g1_evm_bytes)`.
//!   Decision: returns the canonical `SchnorrVerificationAnchor` holding `(g1, g2, hpub_g2, target_point_f_i_g1)` and their `EvmPrecompile` byte encodings.
//!   Dependency: `ISchnorrProverCapability::decode_verification_anchor` from [`crate::schnorr_prover`].
//!   Outcome: returns `Ok(SchnorrVerificationAnchor)`.
//!
//! Branches (`ISchnorrVerifierCapability::decode_proof_product`):
//! - `BRANCH-DECODE-PROOF-SUITE-OR-FORM-REFUSAL`: Condition: `params.accepted_form` is `Some(expected_form)` with `payload.proof_product.form_descriptor() != expected_form`, `!payload.proof_product.form_descriptor().verifier_form().uses_pairing_verifier()`, or `!self.suite_declaration(...).admits_verifier_form(payload.proof_product.form_descriptor().verifier_form())`.
//!   Decision: refuses form-descriptor mismatches, pure-lattice `Lnp22Ve*` proof products, and cross-curve pairing proof forms ahead of wire decoding.
//!   Dependency: `DeliveryProofProduct::form_descriptor`, `DeliveryProofFormDescriptor::verifier_form`, and `VerifierForm::uses_pairing_verifier` from [`protocol_products::delivery_statements`], and `SchnorrVerifierSuiteDeclaration::admits_verifier_form`.
//!   Outcome: returns `Err(SchnorrVerifierError::ProofFormDisagreesWithExpected { expected_form, actual_form })`, `Err(SchnorrVerifierError::NonPairingVerifierForm { verifier_form })`, or `Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve { curve, verifier_form })`.
//! - `BRANCH-DECODE-PROOF-RECEIPT-OR-SCALAR-REFUSAL`: Condition: proof form is admitted by the suite, and `payload.proof_product.decode_receipt(DeliveryProofReceiptParams { accepted_form, expected_statement: payload.expected_statement })` fails, or `IPairingCapability::decode_scalar` under `ScalarZeroPolicy::Reject` rejects any `32`-byte Schnorr challenge or response scalar in `[c, s_alpha, s_r, s_rho, s_sigma]` or `[c, s_x_s, s_y_s, s_s, s_rho, s_sigma]`.
//!   Decision: delegates versioned ABI, domain-invariant, `CD-08` grant-scope, and optional `(statement, proof)` relational conformance to `DeliveryProofProduct::decode_receipt`, and enforces non-zero prime-field scalar decoding (`CR-09`, `CD-03`).
//!   Dependency: `DeliveryProofProduct::decode_receipt` from [`protocol_products::delivery_statements`] and `IPairingCapability::decode_scalar` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(SchnorrVerifierError::DeliveryStatements(error))` or `Err(SchnorrVerifierError::PairingCapability(error))`.
//! - `BRANCH-DECODE-PROOF-BN254-G2-FIRST-MESSAGE-REFUSAL`: Condition: proof receipt and scalars decode cleanly on `VerifierForm::SchnorrBn254G2FirstMessage`, and any of the `3` `128`-byte `EIP-197` `G2` first-message slices fails `IPairingCapability::decode_g2` under `(SourceGroupEncodingFormat::EvmPrecompile, IdentityPointPolicy::Reject)` (identity `O_G2`, coordinate `>= p`, off-twist, or outside the prime-order `r`-torsion subgroup).
//!   Decision: maps `PairingCapabilityError::IdentityPointDisallowed` to `SchnorrVerifierError::IdentityProofFirstMessage { slot }` (`MintMasterHpubG2`..=`MintCiphertextD2G2` or `TransferAuthorPk2G2`..=`TransferChainedD2G2`) and surfaces off-twist or wrong-subgroup errors intact (`CR-09`, `CD-03`).
//!   Dependency: `IPairingCapability::decode_g2` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(SchnorrVerifierError::IdentityProofFirstMessage { slot })` or `Err(SchnorrVerifierError::PairingCapability(error))`.
//! - `BRANCH-DECODE-PROOF-VALID`: Condition: proof receipt, all `5` (`Mint`/`Replacement`) or `6` (`Resale`/`Grant`) nonzero canonical scalars, and (on `SchnorrBn254G2FirstMessage`) all `3` prime-subgroup non-identity `G2` first messages validate.
//!   Decision: assembles `SchnorrDecodedProof::MintRelation(SchnorrDecodedMintProof)` or `SchnorrDecodedProof::ChainedTransfer(SchnorrDecodedTransferProof)` preserving any `Alternative D` `shared_t3_context_digest`.
//!   Dependency: `DeliveryProofProduct::decode_receipt` from [`protocol_products::delivery_statements`] and `IPairingCapability` (`decode_scalar`, `decode_g2`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(SchnorrDecodedProof)`.
//!
//! Branches (`ISchnorrVerifierCapability::verify_mint_material`):
//! - `BRANCH-VERIFY-MINT-MATERIAL-METADATA-OR-HYGIENE-REFUSAL`: Condition: `!payload.statement.context.verifier_form().uses_pairing_verifier()`, `!self.suite_declaration(...).admits_statement_context(&payload.statement.context)`, `payload.statement.context.purpose().chains_previous_envelope_in_schnorr()` is `true`, or when `params.expected_context` is `Some(expected_ctx)`, `!expected_ctx.verifier_form().uses_pairing_verifier()`, `!self.suite_declaration(...).admits_statement_context(&expected_ctx)`, `expected_ctx.purpose().chains_previous_envelope_in_schnorr()` is `true`, or `payload.statement.context != expected_ctx`.
//!   Also triggers when `payload.proof` disagrees with `self.suite_declaration(...).curve()`, `payload.statement.context.verifier_form()`, `payload.statement.context.purpose()`, or `payload.statement.context.shared_t3_context_digest()`, or when `payload.proof.bn254_g2_first_messages.is_some()` or `payload.proof.bn254_g2_first_messages_evm_bytes.is_some()` differs from `payload.statement.context.verifier_form().requires_g2_first_messages()`.
//!   Also triggers when any scalar in `payload.proof.scalars_be_bytes` fails `decode_scalar` (`ScalarZeroPolicy::Reject`) or disagrees with `encode_scalar` on `payload.proof`'s scalar fields, any `BN254` `G2` slice fails `decode_g2` (`SourceGroupEncodingFormat::EvmPrecompile`, `IdentityPointPolicy::Reject`) or disagrees with `encode_g2` on `payload.proof.bn254_g2_first_messages`, or `payload.anchor` / `payload.statement` fails curve, verifier-form, scope, digest, canonical-generator, non-identity-point, or `*_evm_bytes` hygiene.
//!   Decision: enforces suite admission, mint relation mode, `CD-03` `expected_context` and `shared_t3_context_digest` equality, non-zero canonical scalar and `BN254` `G2` subgroup/non-identity/encoding consistency, and `anchor`/`statement` point hygiene ahead of group equation evaluation (`CR-09`, `CD-03`).
//!   Dependency: `VerifierForm::uses_pairing_verifier`, `VerifierForm::requires_g2_first_messages`, and `DeliveryPurpose::chains_previous_envelope_in_schnorr` from [`protocol_products::delivery_statements`], `SchnorrVerifierSuiteDeclaration::admits_statement_context`, and `IPairingCapability` (`decode_scalar`, `encode_scalar`, `decode_g2`, `g1_generator`, `g2_generator`, `g1_is_identity`, `g2_is_identity`, `encode_g1`, `encode_g2`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(SchnorrVerifierError)` (`NonPairingVerifierForm`, `VerifierFormIncompatibleWithCurve`, `RelationModeDisagreesWithPurpose`, `ContractStateMismatch { slot: SchnorrContractStateSlot::StatementContext }`, `CurveDisagreement`, `VerifierFormDisagreement`, `PurposeDisagreement`, `SharedT3ContextDigestDisagreement`, `Bn254G2FirstMessagesPresenceMismatch`, `PairingCapability`, `InconsistentProofMaterialEncoding`, `IdentityProofFirstMessage`, or `SchnorrProver` anchor/statement hygiene error).
//! - `BRANCH-VERIFY-MINT-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL`: Condition: metadata and element hygiene pass, `G1` commitments `R'_c1_g1 = g1^{s_rho} · C1_n^{-c}` (`2`-term `g1_msm`) and `R'_c2_g1 = g1^{s_alpha} · F_I^{s_r} · pk1_b^{s_rho} · C2_n^{-c}` (`4`-term `g1_msm`) and (under `G2DirectMsm`) `G2` commitments `R'_hpub_g2 = g2^{s_alpha} · hpub^{-c}` (`2`-term `g2_msm`), `R'_d1_g2 = g2^{s_sigma} · D1_n^{-c}` (`2`-term `g2_msm`), and `R'_d2_g2 = g2^{s_r} · pk2_b^{s_sigma} · D2_n^{-c}` (`3`-term `g2_msm`) are reconstructed, and any reconstructed commitment is identity, `self.prover.build_mint_challenge_transcript` fails, or `bool::from(recomputed.challenge_c.ct_eq(&c))` is `false`.
//!   Decision: rejects degenerate identity first messages, surfaces transcript failures, and rejects any proof whose recomputed Fiat–Shamir challenge `c'` disagrees with `c` ahead of any `BN254` pairing evaluation (`CR-09`, `CD-03`).
//!   Dependency: `IPairingCapability` (`scalar_neg`, `g1_msm`, `g1_is_identity`, `g2_msm`, `g2_is_identity`, `encode_g1`, `encode_g2`) from [`pairing_capability::pairing_trait`], `ISchnorrProverCapability::build_mint_challenge_transcript` from [`crate::schnorr_prover`], and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity { slot })`, `Err(SchnorrVerifierError::PairingCapability(error))`, `Err(SchnorrVerifierError::SchnorrProver(error))`, or `Err(SchnorrVerifierError::ChallengeScalarMismatch)`.
//! - `BRANCH-VERIFY-MINT-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL`: Condition: `self.suite_declaration(...).verification_form()` is `SchnorrVerificationForm::Bn254HashWeightedPairing`, `recomputed.challenge_c == c` holds, and checked `[slot.tag()] || u32be(transcript_bytes.len()) || transcript_bytes || flattened(scalars_be_bytes)` framing overflows `u32`/`usize`, `IHashToScalarCapability::hash_bytes_to_scalar` under `SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG` or `IPairingCapability::decode_scalar` (`ScalarZeroPolicy::Reject`) fails for `SecondG2EquationEta1` or `ThirdG2EquationEta2`, or single-call `8`-pair `IPairingCapability::pairing_product_is_one` over `[(g1^{s_alpha + eta_1 · s_sigma + eta_2 · s_r}, g2), (-g1, R_hpub_g2), (g1^{-c}, hpub), (g1^{-eta_1}, R_d1_g2), (g1^{-eta_1 · c}, D1_n), (g1^{eta_2 · s_sigma}, pk2_b), (g1^{-eta_2}, R_d2_g2), (g1^{-eta_2 · c}, D2_n)]` fails or returns `false`.
//!   Decision: derives deterministic post-response batching weights `(1, eta_1, eta_2)` with zero `G2` arithmetic and fails closed when the single `8`-pair weighted pairing product does not equal `1_GT` (`CR-09`, `CD-03`).
//!   Dependency: `u32::try_from`, `usize::checked_add`, `ScalarHashDomainTag::try_new` and `IHashToScalarCapability::hash_bytes_to_scalar` from [`hash_to_scalar_capability::scalar_hash_trait`], and `IPairingCapability` (`decode_scalar`, `scalar_neg`, `scalar_mul`, `scalar_add`, `g1_neg`, `g1_mul`, `pairing_product_is_one`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(SchnorrVerifierError::WeightTranscriptLengthOverflow { component_byte_length })`, `Err(SchnorrVerifierError::ScalarHash(error))`, `Err(SchnorrVerifierError::PairingCapability(error))`, or `Err(SchnorrVerifierError::Bn254WeightedPairingEquationFailed)`.
//! - `BRANCH-VERIFY-MINT-MATERIAL-ACCEPTED`: Condition: all five `R_M` equations hold via `G2DirectMsm` (`5` MSMs / `13` scalar multiplications, `0` pairings, and `recomputed.challenge_c == c`) or `Bn254HashWeightedPairing` (`2` `G1` MSMs, `recomputed.challenge_c == c`, and `8`-pair `pairing_product_is_one == true`).
//!   Decision: records the reconstructed `SchnorrMintFirstMessages`, `SchnorrChallengeTranscriptOutput`, and `SchnorrVerificationModeReceipt` inside `SchnorrMintVerificationReceipt`.
//!   Dependency: `ISchnorrProverCapability::build_mint_challenge_transcript` from [`crate::schnorr_prover`] and `IPairingCapability` operations from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(SchnorrMintVerificationReceipt)`.
//!
//! Branches (`ISchnorrVerifierCapability::verify_transfer_material`):
//! - `BRANCH-VERIFY-TRANSFER-MATERIAL-SCOPE-METADATA-OR-HYGIENE-REFUSAL`: Condition: `!payload.statement.context.verifier_form().uses_pairing_verifier()`, `payload.statement.context.purpose() == DeliveryPurpose::Grant && !payload.statement.context.identity_scope().admits_holder_assisted_grant()`, `!self.suite_declaration(...).admits_statement_context(&payload.statement.context)`, `!payload.statement.context.purpose().chains_previous_envelope_in_schnorr()`, or when `params.expected_context` is `Some(expected_ctx)`, `!expected_ctx.verifier_form().uses_pairing_verifier()`, `!self.suite_declaration(...).admits_statement_context(&expected_ctx)`, `!expected_ctx.purpose().chains_previous_envelope_in_schnorr()`, or `payload.statement.context != expected_ctx`.
//!   Also triggers when `payload.statement.previous_envelope == payload.statement.new_envelope`, `payload.proof` disagrees with `self.suite_declaration(...).curve()`, `payload.statement.context.verifier_form()`, `payload.statement.context.purpose()`, or `payload.statement.context.shared_t3_context_digest()`, or when `payload.proof.bn254_g2_first_messages.is_some()` or `payload.proof.bn254_g2_first_messages_evm_bytes.is_some()` differs from `payload.statement.context.verifier_form().requires_g2_first_messages()`.
//!   Also triggers when any scalar in `payload.proof.scalars_be_bytes` fails `decode_scalar` (`ScalarZeroPolicy::Reject`) or disagrees with `encode_scalar` on `payload.proof`'s scalar fields, any `BN254` `G2` slice fails `decode_g2` (`SourceGroupEncodingFormat::EvmPrecompile`, `IdentityPointPolicy::Reject`) or disagrees with `encode_g2` on `payload.proof.bn254_g2_first_messages`, or `payload.anchor` / `payload.statement` fails metadata, canonical-generator, non-identity-point, or `*_evm_bytes` hygiene.
//!   Decision: enforces `CD-08` grant-scope gating, `CD-03` `expected_context` and `shared_t3_context_digest` equality, chained transfer relation mode, distinct `E_o != E_n`, non-zero canonical scalar and `BN254` `G2` subgroup/non-identity/encoding consistency, and `anchor`/`statement` hygiene ahead of group equation evaluation (`CR-09`, `CD-03`).
//!   Dependency: `VerifierForm::uses_pairing_verifier`, `VerifierForm::requires_g2_first_messages`, `DeliveryPurpose`, and `DeliveryPurpose::chains_previous_envelope_in_schnorr` from [`protocol_products::delivery_statements`], `SchnorrIdentityScope::admits_holder_assisted_grant` from [`crate::schnorr_prover`], `SchnorrVerifierSuiteDeclaration::admits_statement_context`, and `IPairingCapability` (`decode_scalar`, `encode_scalar`, `decode_g2`, `g1_generator`, `g2_generator`, `g1_is_identity`, `g2_is_identity`, `encode_g1`, `encode_g2`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(SchnorrVerifierError)` (`NonPairingVerifierForm`, `HolderAssistedGrantRefusedForScope`, `VerifierFormIncompatibleWithCurve`, `RelationModeDisagreesWithPurpose`, `ContractStateMismatch { slot: SchnorrContractStateSlot::StatementContext }`, `CurveDisagreement`, `VerifierFormDisagreement`, `PurposeDisagreement`, `SharedT3ContextDigestDisagreement`, `Bn254G2FirstMessagesPresenceMismatch`, `PairingCapability`, `InconsistentProofMaterialEncoding`, `IdentityProofFirstMessage`, or `SchnorrProver` anchor/statement hygiene error).
//! - `BRANCH-VERIFY-TRANSFER-MATERIAL-RECONSTRUCTED-COMMITMENT-OR-TRANSCRIPT-REFUSAL`: Condition: metadata and element hygiene pass, `G1` commitments `R'_pk1_g1 = g1^{s_x_s} · pk1_s^{-c}` (`2`-term `g1_msm`), `R'_c1_g1 = g1^{s_rho} · C1_n^{-c}` (`2`-term `g1_msm`), and `R'_c2_g1 = (-C1_o)^{s_x_s} · F_I^{s_s} · pk1_b^{s_rho} · (C2_n · C2_o^{-1})^{-c}` (`4`-term `g1_msm`) and (under `G2DirectMsm`) `G2` commitments `R'_pk2_g2 = g2^{s_y_s} · pk2_s^{-c}` (`2`-term `g2_msm`), `R'_d1_g2 = g2^{s_sigma} · D1_n^{-c}` (`2`-term `g2_msm`), and `R'_d2_g2 = (-D1_o)^{s_y_s} · g2^{s_s} · pk2_b^{s_sigma} · (D2_n · D2_o^{-1})^{-c}` (`4`-term `g2_msm`) are reconstructed, and any reconstructed commitment is identity, `self.prover.build_transfer_challenge_transcript` fails, or `bool::from(recomputed.challenge_c.ct_eq(&c))` is `false`.
//!   Decision: rejects degenerate identity first messages, surfaces transcript failures, and rejects any chained proof whose recomputed Fiat–Shamir challenge `c'` disagrees with `c` ahead of any `BN254` pairing evaluation (`CR-09`, `CD-03`).
//!   Dependency: `IPairingCapability` (`scalar_neg`, `g1_neg`, `g1_add`, `g1_msm`, `g1_is_identity`, `g2_neg`, `g2_add`, `g2_msm`, `g2_is_identity`, `encode_g1`, `encode_g2`) from [`pairing_capability::pairing_trait`], `ISchnorrProverCapability::build_transfer_challenge_transcript` from [`crate::schnorr_prover`], and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(SchnorrVerifierError::ReconstructedFirstMessageIsIdentity { slot })`, `Err(SchnorrVerifierError::PairingCapability(error))`, `Err(SchnorrVerifierError::SchnorrProver(error))`, or `Err(SchnorrVerifierError::ChallengeScalarMismatch)`.
//! - `BRANCH-VERIFY-TRANSFER-MATERIAL-BN254-WEIGHT-OR-PAIRING-REFUSAL`: Condition: `self.suite_declaration(...).verification_form()` is `SchnorrVerificationForm::Bn254HashWeightedPairing`, `recomputed.challenge_c == c` holds, and checked `[slot.tag()] || u32be(transcript_bytes.len()) || transcript_bytes || flattened(scalars_be_bytes)` framing overflows `u32`/`usize`, `IHashToScalarCapability::hash_bytes_to_scalar` under `SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG` or `IPairingCapability::decode_scalar` (`ScalarZeroPolicy::Reject`) fails for `SecondG2EquationEta1` or `ThirdG2EquationEta2`, or single-call `10`-pair `IPairingCapability::pairing_product_is_one` over `[(g1^{s_y_s + eta_1 · s_sigma + eta_2 · s_s}, g2), (-g1, R_pk2_g2), (g1^{-c}, pk2_s), (g1^{-eta_1}, R_d1_g2), (g1^{-eta_1 · c}, D1_n), (g1^{-eta_2 · s_y_s}, D1_o), (g1^{eta_2 · s_sigma}, pk2_b), (g1^{-eta_2}, R_d2_g2), (g1^{-eta_2 · c}, D2_n), (g1^{eta_2 · c}, D2_o)]` fails or returns `false`.
//!   Decision: derives deterministic post-response batching weights `(1, eta_1, eta_2)` with zero `G2` arithmetic and fails closed when the single `10`-pair weighted pairing product does not equal `1_GT` (`CR-09`, `CD-03`).
//!   Dependency: `u32::try_from`, `usize::checked_add`, `ScalarHashDomainTag::try_new` and `IHashToScalarCapability::hash_bytes_to_scalar` from [`hash_to_scalar_capability::scalar_hash_trait`], and `IPairingCapability` (`decode_scalar`, `scalar_neg`, `scalar_mul`, `scalar_add`, `g1_neg`, `g1_mul`, `pairing_product_is_one`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(SchnorrVerifierError::WeightTranscriptLengthOverflow { component_byte_length })`, `Err(SchnorrVerifierError::ScalarHash(error))`, `Err(SchnorrVerifierError::PairingCapability(error))`, or `Err(SchnorrVerifierError::Bn254WeightedPairingEquationFailed)`.
//! - `BRANCH-VERIFY-TRANSFER-MATERIAL-ACCEPTED`: Condition: all six `E_o`-chained `R_T` equations hold via `G2DirectMsm` (`6` MSMs / `16` scalar multiplications, `0` pairings, and `recomputed.challenge_c == c`) or `Bn254HashWeightedPairing` (`3` `G1` MSMs, `recomputed.challenge_c == c`, and `10`-pair `pairing_product_is_one == true`).
//!   Decision: records the reconstructed `SchnorrTransferFirstMessages`, `SchnorrChallengeTranscriptOutput`, and `SchnorrVerificationModeReceipt` inside `SchnorrTransferVerificationReceipt`.
//!   Dependency: `ISchnorrProverCapability::build_transfer_challenge_transcript` from [`crate::schnorr_prover`] and `IPairingCapability` operations from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(SchnorrTransferVerificationReceipt)`.
//!
//! Branches (`ISchnorrVerifierCapability::verify_mint_products`, `verify_transfer_products`, and `verify_delivery_products`):
//! - `BRANCH-VERIFY-PRODUCTS-SUITE-RELATION-OR-UNEXPECTED-STATE-REFUSAL`: Condition: `!payload.statement_product.form_descriptor().verifier_form().uses_pairing_verifier()`, `!self.suite_declaration(...).admits_verifier_form(payload.statement_product.form_descriptor().verifier_form())`, `payload.statement_product.form_descriptor().chains_previous_envelope()` is `true` in `verify_mint_products` or `false` in `verify_transfer_products`, `payload.proof_product.form_descriptor() != payload.statement_product.form_descriptor().expected_proof_form()`, or on an unchained mint statement `payload.expected_contract_state.expected_author_public_key.is_some()` or `payload.expected_contract_state.expected_previous_envelope.is_some()`.
//!   Decision: refuses non-pairing `Lnp22Ve*` and cross-curve statement/proof forms, relation-mode mismatches, mismatched `(statement, proof)` descriptors, and transfer-only contract-state expectations supplied on mint statements ahead of wire decoding.
//!   Dependency: `DeliveryStatementProduct::form_descriptor`, `DeliveryProofProduct::form_descriptor`, `DeliveryStatementFormDescriptor::verifier_form`, `DeliveryStatementFormDescriptor::chains_previous_envelope`, `DeliveryStatementFormDescriptor::expected_proof_form`, and `VerifierForm::uses_pairing_verifier` from [`protocol_products::delivery_statements`], and `SchnorrVerifierSuiteDeclaration::admits_verifier_form`.
//!   Outcome: returns `Err(SchnorrVerifierError::NonPairingVerifierForm { verifier_form })`, `Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve { curve, verifier_form })`, `Err(SchnorrVerifierError::StatementFormDisagreesWithRelation { expected_chained_transfer, statement_form })`, `Err(SchnorrVerifierError::ProofFormDisagreesWithExpected { expected_form, actual_form })`, or `Err(SchnorrVerifierError::UnexpectedChainedContractStateOnMint { slot })`.
//! - `BRANCH-VERIFY-PRODUCTS-STATEMENT-OR-PROOF-DECODE-REFUSAL`: Condition: pre-decode descriptor checks pass, and `self.prover.decode_mint_statement_product` / `decode_transfer_statement_product` (with `expected_context: None`), `payload.statement_product.decode_receipt`, or `self.decode_proof_product` (with `accepted_form: Some(statement_form.expected_proof_form())` and `expected_statement: Some(payload.statement_product)`) fails, or `decoded_proof` disagrees with `decoded_statement.context` in `purpose` or `Alternative D` `shared_t3_context_digest`.
//!   Decision: delegates full versioned statement, embedded public-key/envelope, anchor-binding, and proof-receipt conformance to `self.prover`, `DeliveryStatementProduct::decode_receipt`, and `self.decode_proof_product`, and enforces exact `purpose` and `shared_t3_context_digest` agreement (`CR-09`, `CD-03`).
//!   Dependency: `ISchnorrProverCapability::decode_mint_statement_product` and `decode_transfer_statement_product` from [`crate::schnorr_prover`], `DeliveryStatementProduct::decode_receipt` from [`protocol_products::delivery_statements`], and `ISchnorrVerifierCapability::decode_proof_product`.
//!   Outcome: returns `Err(SchnorrVerifierError::SchnorrProver(error))`, `Err(SchnorrVerifierError::DeliveryStatements(error))`, any `decode_proof_product` `SchnorrVerifierError`, `Err(SchnorrVerifierError::PurposeDisagreement { expected_purpose, actual_purpose })`, or `Err(SchnorrVerifierError::SharedT3ContextDigestDisagreement)`.
//! - `BRANCH-VERIFY-PRODUCTS-CONTRACT-STATE-CONTRADICTION-REFUSAL`: Condition: statement and proof receipts decode cleanly, and `payload.expected_contract_state` supplies `expected_context: Some(expected_ctx)` failing suite/relation admission or `decoded_statement.context != expected_ctx`, or supplies `expected_author_public_key`, `expected_recipient_public_key`, `expected_previous_envelope`, or `expected_new_envelope` whose product fails `EnvelopePublicKeyProduct::decode_receipt` / `EnvelopeProduct::decode_receipt` under `statement_form.recipient_public_key_form()` / `statement_form.envelope_form()` or differs from the statement view's embedded product.
//!   Decision: validates every caller-supplied contract-state product receipt and rejects any statement field, registered author/buyer key, or settled `E_o`/`E_n` envelope contradicting contract state (`CD-03`).
//!   Dependency: `EnvelopePublicKeyProduct::decode_receipt` and `EnvelopeProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`], `DeliveryStatementFormDescriptor::recipient_public_key_form`, `DeliveryStatementFormDescriptor::envelope_form`, and `DeliveryPurpose::chains_previous_envelope_in_schnorr` from [`protocol_products::delivery_statements`], and `SchnorrVerifierSuiteDeclaration::admits_statement_context`.
//!   Outcome: returns `Err(SchnorrVerifierError::NonPairingVerifierForm { verifier_form })`, `Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve { curve, verifier_form })`, `Err(SchnorrVerifierError::RelationModeDisagreesWithPurpose { expected_chained_transfer, purpose })`, `Err(SchnorrVerifierError::EnvelopeForms(error))`, or `Err(SchnorrVerifierError::ContractStateMismatch { slot })`.
//! - `BRANCH-VERIFY-PRODUCTS-EQUATION-REJECTION-OR-ACCEPTANCE`: Condition: statement receipt, proof receipt, and all populated `SchnorrExpectedContractState` bindings hold across classical `ChainedSchnorr` (`SchnorrG2Direct`, `SchnorrBn254G2FirstMessage`) or the `BLS12-381` `C11a` pairing half of `AlternativeDConjunctive` (`AlternativeDConjunctiveRegimeB`, `AlternativeDConjunctiveRegimeA`).
//!   Decision: evaluates the dual-form `R_M` (`Mint`, `Replacement`) or `E_o`-chained `R_T` (`Resale`, `Asset`-scoped `Grant`) algebraic verification check (`G2DirectMsm` on `BLS12-381`; `Bn254HashWeightedPairing` on `BN254`), propagating any identity-commitment, challenge-mismatch, or weighted-pairing rejection and wrapping accepted receipts into `SchnorrDeliveryVerificationReceipt::{MintRelation, ChainedTransfer}` in `verify_delivery_products`.
//!   Dependency: `ISchnorrProverCapability::build_mint_challenge_transcript` and `build_transfer_challenge_transcript` from [`crate::schnorr_prover`], `ScalarHashDomainTag::try_new` and `IHashToScalarCapability::hash_bytes_to_scalar` from [`hash_to_scalar_capability::scalar_hash_trait`], and `IPairingCapability` operations from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(SchnorrVerifierError)` (`HolderAssistedGrantRefusedForScope`, `ReconstructedFirstMessageIsIdentity`, `ChallengeScalarMismatch`, `WeightTranscriptLengthOverflow`, `ScalarHash`, `PairingCapability`, `SchnorrProver`, or `Bn254WeightedPairingEquationFailed`) or `Ok(SchnorrMintVerificationReceipt)` / `Ok(SchnorrTransferVerificationReceipt)` / `Ok(SchnorrDeliveryVerificationReceipt)`.
//!
//! Branches (`build_*`, `SchnorrVerifierConformanceCheck`, `run_schnorr_verifier_conformance`, and `run_cross_library_schnorr_verifier_parity`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-BUILDERS-AND-CHECK-IDENTIFIER`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, caller invokes any `build_*` builder across constructor-params, `Params`/`Payload`, `SchnorrExpectedContractState`, decoded-proof, verification-receipt, or conformance structs, or queries `SchnorrVerifierConformanceCheck::name` / `tag` / `try_from_name`.
//!   Decision: builds cryptographically valid verifier capability, anchor, statement, proof, contract-state, and receipt fixtures without `Default` bounds on `P`, `H`, or associated types by consuming `build_valid_schnorr_mint_fixture` and `build_valid_schnorr_transfer_fixture` from [`crate::schnorr_prover`], and maps every `SchnorrVerifierConformanceCheck::ALL` variant to its unique static snake-case spelling and distinct nonzero `u8` tag (`1_u8..=8_u8`).
//!   Dependency: `build_valid_schnorr_mint_fixture` and `build_valid_schnorr_transfer_fixture` from [`crate::schnorr_prover`], `build_envelope_public_key_product` and `build_envelope_product` from [`protocol_products::envelope_and_pop_forms`], `build_delivery_statement_product` and `build_delivery_proof_product` from [`protocol_products::delivery_statements`], and `build_pairing_scalar`, `build_g1_element`, and `build_g2_element` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns valid built production or fixture values, canonical `&'static str` check spellings, nonzero `u8` check tags, `Ok(SchnorrVerifierConformanceCheck)`, or `Err(SchnorrVerifierError::UnknownIdentifierName { domain: SchnorrVerifierIdentifierDomain::ConformanceCheck, unrecognized_name })`.
//! - `BRANCH-CONFORMANCE-RUNNER-VIOLATION`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, tested `(P, H)` capability pair violates collaborator/suite admission, rejects a valid `Mint`/`Replacement` (`R_M`), `Resale`/asset-`Grant` (`R_T`), or `BLS12-381` `Alternative D` pairing-half proof, accepts an `Entitlement`-scoped `Grant` (`CD-08`), or accepts a mutated statement field, mutated anchor, mutated `G1`/`G2` first message, mutated challenge or response scalar (`s_sigma`/`s_y_s` exercising `Bn254WeightedPairingEquationFailed` on `BN254` and `ChallengeScalarMismatch` on `BLS12-381`), or contradicting `SchnorrExpectedContractState` field (`CD-03`) across persisted `payload.regression_cases` and seeded `proptest` samples.
//!   Decision: halts at the violated `SchnorrVerifierConformanceCheck` and records secret-free diagnostic context in `SchnorrVerifierConformanceError`.
//!   Dependency: `SchnorrVerifierCapability::try_new` and `ISchnorrVerifierCapability` methods.
//!   Outcome: returns `Err(SchnorrVerifierConformanceError)`.
//! - `BRANCH-CONFORMANCE-RUNNER-PASS`: Condition: tested `(P, H)` capability pair satisfies all `SchnorrVerifierConformanceCheck::ALL` obligations across persisted `payload.regression_cases`, boundary fixtures, and seeded `proptest` samples.
//!   Decision: completes the single-backend `CR-09` and `CD-03` dual-form Schnorr reference-verifier conformance suite cleanly.
//!   Dependency: `SchnorrVerifierCapability::try_new` and `ISchnorrVerifierCapability` methods.
//!   Outcome: returns `Ok(SchnorrVerifierConformanceSuccessReturn { cases_verified })`.
//! - `BRANCH-CROSS-LIBRARY-PARITY-MISMATCH-OR-PASS`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two curve backends `(PL, HL)` and `(PR, HR)` for the same `PairingCurveIdentifier` are compared across identical valid and mutated `Mint`, `Replacement`, `Resale`, `Grant`, and (on `Bls12_381`) `AlternativeDConjunctive*` fixtures in `run_cross_library_schnorr_verifier_parity`.
//!   Decision: compares `SchnorrVerifierSuiteDeclaration`, reconstructed `SchnorrMintFirstMessages` and `SchnorrTransferFirstMessages` `EvmPrecompile` bytes, `SchnorrChallengeTranscriptOutput` (`transcript_bytes` and `challenge_c_be_bytes`), `SchnorrVerificationModeReceipt` (`G2DirectMsm` operation counts on `Bls12_381`; `weight_eta1_be_bytes`, `weight_eta2_be_bytes`, `g1_msm_count`, and `pairing_term_count` on `Bn254`), and acceptance/rejection `SchnorrVerifierError` parity across both backends, returning `Err(SchnorrVerifierConformanceError)` on any divergence and `Ok(CrossLibrarySchnorrVerifierParitySuccessReturn { cases_verified })` when identical.
//!   Dependency: `ISchnorrVerifierCapability` methods and `ISchnorrProverCapability` fixture generation from [`crate::schnorr_prover`].
//!   Outcome: returns `Ok(CrossLibrarySchnorrVerifierParitySuccessReturn)` or `Err(SchnorrVerifierConformanceError)`.
//!
//! Branches (canonical closed-set ordering across `SchnorrVerifierIdentifierDomain`, `SchnorrVerificationForm`, `SchnorrBn254WeightSlot`, `SchnorrFirstMessageSlot`, `SchnorrContractStateSlot`, and `#[cfg(any(test, feature = "test-support"))]` `SchnorrVerifierConformanceCheck` deriving `PartialOrd, Ord`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `SchnorrVerifierIdentifierDomain`, `SchnorrVerificationForm`, `SchnorrBn254WeightSlot`, `SchnorrFirstMessageSlot`, `SchnorrContractStateSlot`, or `SchnorrVerifierConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration and `tag` order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and `tag`, and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod bn254_weighted_pairing;
mod capability_and_decode;
mod error_fmt;
mod identifiers_and_suite;
mod interface;
mod interface_capability;
mod interface_error;
mod interface_material;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_checks;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_parity_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_payloads;
#[cfg(any(test, feature = "test-support"))]
mod mock_receipts;
mod proof_decode;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_builders_and_conformance;
#[cfg(test)]
mod test_capability_and_decode;
#[cfg(test)]
mod test_support_fault_proxy;
#[cfg(test)]
mod test_support_field_math;
#[cfg(test)]
mod test_support_hash_model;
#[cfg(test)]
mod test_support_models;
#[cfg(test)]
mod test_verify_mint;
#[cfg(test)]
mod test_verify_products;
#[cfg(test)]
mod test_verify_transfer;
mod verify_mint;
mod verify_products;
mod verify_transfer;

pub use self::interface::{
    BN254_WEIGHTED_MINT_G1_MSM_COUNT, BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
    BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT, BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
    G2_DIRECT_MINT_MSM_COUNT, G2_DIRECT_MINT_SCALAR_MUL_COUNT, G2_DIRECT_TRANSFER_MSM_COUNT,
    G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT, SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG,
    SHARED_T3_CONTEXT_DIGEST_BYTES, SchnorrBn254WeightSlot, SchnorrBn254WeightSlotAdmissionReturn,
    SchnorrContractStateSlot, SchnorrContractStateSlotAdmissionReturn,
    SchnorrExpectedContractState, SchnorrFirstMessageSlot, SchnorrFirstMessageSlotAdmissionReturn,
    SchnorrVerificationForm, SchnorrVerificationFormAdmissionReturn,
    SchnorrVerifierIdentifierDomain, SchnorrVerifierIdentifierDomainAdmissionReturn,
    SchnorrVerifierSuiteDeclaration,
};
pub use self::interface_capability::{
    DecodeSchnorrProofProductParams, DecodeSchnorrProofProductPayload,
    DecodeSchnorrProofProductReturn, ISchnorrVerifierCapability, VerifierDecodeAnchorParams,
    VerifierDecodeAnchorPayload, VerifierDecodeAnchorReturn, VerifierSuiteDeclarationParams,
    VerifierSuiteDeclarationPayload, VerifyDeliveryProductsParams, VerifyDeliveryProductsPayload,
    VerifyDeliveryReturn, VerifyMintMaterialParams, VerifyMintMaterialPayload,
    VerifyMintProductsParams, VerifyMintProductsPayload, VerifyMintReturn,
    VerifyTransferMaterialParams, VerifyTransferMaterialPayload, VerifyTransferProductsParams,
    VerifyTransferProductsPayload, VerifyTransferReturn,
};
pub use self::interface_error::SchnorrVerifierError;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_error::{
    CrossLibrarySchnorrVerifierParityDeps, CrossLibrarySchnorrVerifierParityFn,
    CrossLibrarySchnorrVerifierParityParams, CrossLibrarySchnorrVerifierParityPayload,
    CrossLibrarySchnorrVerifierParityReturn, CrossLibrarySchnorrVerifierParitySuccessReturn,
    SchnorrVerifierConformanceCheck, SchnorrVerifierConformanceCheckAdmissionReturn,
    SchnorrVerifierConformanceDeps, SchnorrVerifierConformanceError, SchnorrVerifierConformanceFn,
    SchnorrVerifierConformanceParams, SchnorrVerifierConformancePayload,
    SchnorrVerifierConformanceReturn, SchnorrVerifierConformanceSuccessReturn,
    SchnorrVerifierRegressionCase,
};
pub use self::interface_material::{
    SchnorrBn254WeightedPairingReceipt, SchnorrDecodedMintProof, SchnorrDecodedProof,
    SchnorrDecodedTransferProof, SchnorrDeliveryVerificationReceipt,
    SchnorrMintVerificationReceipt, SchnorrTransferVerificationReceipt,
    SchnorrVerificationModeReceipt, SchnorrVerifierCapability,
    SchnorrVerifierCapabilityConstructorParams, SchnorrVerifierCapabilityFromProverParams,
    SchnorrVerifierCapabilityTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DecodeSchnorrProofProductParamsOverrides, SchnorrExpectedContractStateOverrides,
    SchnorrVerifierCapabilityConstructorParamsOverrides,
    SchnorrVerifierCapabilityFromProverParamsOverrides, SchnorrVerifierSuiteDeclarationOverrides,
    VerifierDecodeAnchorParamsOverrides, VerifierSuiteDeclarationParamsOverrides,
    VerifyDeliveryProductsParamsOverrides, VerifyMintMaterialParamsOverrides,
    VerifyMintProductsParamsOverrides, VerifyTransferMaterialParamsOverrides,
    VerifyTransferProductsParamsOverrides, build_decode_schnorr_proof_product_params,
    build_schnorr_expected_contract_state, build_schnorr_verifier_capability,
    build_schnorr_verifier_capability_constructor_params,
    build_schnorr_verifier_capability_from_prover_params, build_schnorr_verifier_suite_declaration,
    build_verifier_decode_anchor_params, build_verifier_suite_declaration_params,
    build_verify_delivery_products_params, build_verify_mint_material_params,
    build_verify_mint_products_params, build_verify_transfer_material_params,
    build_verify_transfer_products_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    CrossLibrarySchnorrVerifierParityDepsOverrides,
    CrossLibrarySchnorrVerifierParityParamsOverrides,
    CrossLibrarySchnorrVerifierParityPayloadOverrides,
    CrossLibrarySchnorrVerifierParitySuccessReturnOverrides,
    SchnorrVerifierConformanceDepsOverrides, SchnorrVerifierConformanceErrorOverrides,
    SchnorrVerifierConformanceParamsOverrides, SchnorrVerifierConformancePayloadOverrides,
    SchnorrVerifierConformanceSuccessReturnOverrides, SchnorrVerifierRegressionCaseOverrides,
    build_cross_library_schnorr_verifier_parity_deps,
    build_cross_library_schnorr_verifier_parity_params,
    build_cross_library_schnorr_verifier_parity_payload,
    build_cross_library_schnorr_verifier_parity_success_return,
    build_schnorr_verifier_conformance_deps, build_schnorr_verifier_conformance_error,
    build_schnorr_verifier_conformance_params, build_schnorr_verifier_conformance_payload,
    build_schnorr_verifier_conformance_success_return, build_schnorr_verifier_regression_case,
    mock_run_cross_library_schnorr_verifier_parity, mock_run_schnorr_verifier_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_runner::run_schnorr_verifier_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_parity_runner::run_cross_library_schnorr_verifier_parity;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_payloads::{
    DecodeSchnorrProofProductPayloadOverrides, VerifierDecodeAnchorPayloadOverrides,
    VerifierSuiteDeclarationPayloadOverrides, VerifyDeliveryProductsPayloadOverrides,
    VerifyMintMaterialPayloadOverrides, VerifyMintProductsPayloadOverrides,
    VerifyTransferMaterialPayloadOverrides, VerifyTransferProductsPayloadOverrides,
    build_decode_schnorr_proof_product_payload, build_verifier_decode_anchor_payload,
    build_verifier_suite_declaration_payload, build_verify_delivery_products_payload,
    build_verify_mint_material_payload, build_verify_mint_products_payload,
    build_verify_transfer_material_payload, build_verify_transfer_products_payload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_receipts::{
    SchnorrBn254WeightedPairingReceiptOverrides, SchnorrDecodedMintProofOverrides,
    SchnorrDecodedTransferProofOverrides, SchnorrMintVerificationReceiptOverrides,
    SchnorrTransferVerificationReceiptOverrides, build_schnorr_bn254_weighted_pairing_receipt,
    build_schnorr_decoded_mint_proof, build_schnorr_decoded_transfer_proof,
    build_schnorr_mint_verification_receipt, build_schnorr_transfer_verification_receipt,
};
