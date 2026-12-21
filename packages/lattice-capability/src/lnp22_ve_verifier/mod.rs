//! Unchained `LNP22` exact linear verifiable-encryption reference verifier algebraic capability over [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`crate::ntt_ring`], [`crate::abdlop_commitment`], and [`crate::lnp22_ve_prover`].
//!
//! This algebraic-capability folder sits inside `lattice-capability` strictly below post-quantum (`concrete-proof-lnp22-ve-cat5`, `concrete-proof-lnp22-ve-cat3`) and `Alternative D` (`concrete-proof-dual-lnp22-schnorr-bls12-381`) delivery-proof concrete packages and `adapter-chain-pq` (excluded from shared-product, `*-port`, and workflow-orchestrator packages), carrying zero `pairing-capability`, sampler, or process-boundary port dependency and never sending raw algebraic values across a family boundary outside an owning product wrapper's canonical encoding.
//!
//! Algebraic, QROM, and determinism rationales:
//! - Single `1`-step unchained `R_p`-linear reference verification over `E_n` across `Mint`, `Resale`, `Grant`, and `Replacement` (`CD-03`, `CR-09`): because `C12-MP` `A_0 = [I_ν | A'_bar | A_{gad}]` fixes `a_head` linearly from `u - A_{rest} · e_{rest} mod p` and `E81` `Module-LWE` stream encryption `E_n = (u_{kem}, v_{kem}, ct_{pay})` is purely `R_p`-linear in `(e_{rest}, s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`, the reference verifier checks one standalone linear relation against public `C12-MP` parameters and recipient `(seed_B, t_B)` with zero `E_o` previous-envelope chaining across pure-PQ deliveries and binds the identical lattice relation to `shared_t3_context_digest` on `Alternative D` conjunctive deliveries (`S32`).
//! - Exact (`c_bar = 1, α_slack = 1`) wrap-free integer norm lifting across `CompressingRegimeB` and `StatisticallyBindingRegimeA` (`X29`): relaxed `E60` verifiable encryption (`c_bar != 1`) strands multi-hop `C12-MP` resales because non-unit relaxation factors cannot be inverted or reduced along `span(Z)^⊥` without the master trapdoor (`X29`).
//!   Verifying `‖z^{(e)}‖_2^2 <= max_projection_l2_squared` alongside `3 * max_i(β_i^2) + max_projection_l2_squared < q` over `p | q` composite CRT (`p, q_2 ≡ 5 mod 8`, `CyclotomicDegree::Primary256`) lifts constant-coefficient binary-decomposition equations `[T(x', x' - 1_d)]_0 = 0 mod q` and `[T(w_i, w_i) + T(p_i, x_i) - β_i^2]_0 = 0 mod q` (`E77` Lemma 5.2, Theorem 5.3) identically from `Z_q` to `Z` across all `7` (`ErasedRzLinear`) or `5` (`PlantedBezoutOrthogonal`) active norm claims, while checking half-open `(-m/2, m/2]` `UseGHint_q` high bits `w_1` under `CompressingRegimeB` or reconstructing full `w = A_1 z_1 + A'_2 z_{2,1} + z_{2,2} - c · t_A mod q` under `StatisticallyBindingRegimeA`.
//! - Enforced-order `E84` (`[DFM20]`) `4`-round `512`-bit `cSHAKE256-512` QROM Fiat–Shamir chain replay and pure-integer `0x0A` precompile parity with zero outer parallel repetition (`CD-03`, `CR-09`, `X31`): outer `t`-fold parallel repetition `FS[Π^t]` (`t >= 4`) suffers `E83` Theorems 5–6's `Ω(Q^4 · κ^t)` round-splitting attack, so `execution_count != 1` is refused closed while QROM soundness holds inside one execution (`ProjectionStage` → `AggregationStage` → `BatchingStage` → `ChallengeStage`).
//!   Reconstructing `(v_{quad}, u_{mask}, w_{high_or_full})` from the committed BDLOP polynomials, `ABDLOP` opening vectors, `RO2` aggregation scalars `Γ`, and `RO3` batching weights `μ` and authenticating `(h_1, h_2, h_3, h_4, c)` in checked pure-integer arithmetic with zero IEEE-754 floating-point operations guarantees bit-for-bit agreement with `Chain_PQ` native `0x0A` `ctMlweDeliverVerify` and refuses any mutated statement field, round-chain digest, hint, norm bound, or algebraic relation (`CD-03`, `CR-09`).
//!
//! Requirements:
//! - `CD-03`
//! - `CR-09`
//! - `X29`
//! - `X31`
//!
//! Architectural surface and owned types:
//! - Bounds, equation arities, and reused protocol constants (`E77`, `E81`, `E84`, `CD-03`, `CR-09`, `X29`, `X31`):
//!   `MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES` (`65_536`, capping outside-fed `transcript_context` ahead of sponge absorption) and `LNP22_VE_LINEAR_EQUATION_COUNT` (`4`, the four `1`-step unchained `R_p`-linear credential-syndrome and `E_n` verifiable-encryption equations verified modulo `p`),
//!   alongside `MIN_LNP22_REGIME_B_PROOF_BYTES` (`16_384`), `MAX_LNP22_REGIME_B_PROOF_BYTES` (`524_288`), `MIN_LNP22_REGIME_A_PROOF_BYTES` (`32_768`), `MAX_LNP22_REGIME_A_PROOF_BYTES` (`1_048_576`), and `LNP22_FIAT_SHAMIR_ROUND_COUNT` (`4`) from [`protocol_products::delivery_statements`],
//!   `SINGLE_PROTOCOL_EXECUTION_COUNT` (`1`), `E84_QROM_STAGE_COUNT` (`4`), and `CSHAKE256_512_DIGEST_BYTES` (`64`) from [`crate::abdlop_commitment`],
//!   and `ERASED_RZ_EXACT_NORM_CLAIM_COUNT` (`7`), `PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT` (`5`), `BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT` (`255`), and `LNP22_VE_QROM_CONTEXT_TAG` (`b"CT-LNP22-VE-DELIVER-0X0A-V1"`) from [`crate::lnp22_ve_prover`].
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across variants, each exposing `ALL` in strictly ascending `Ord` and nonzero `tag` order `1_u8..=N_u8`, `const fn name(self) -> &'static str`, `const fn tag(self) -> u8`, `try_from_name(name: &str)`, and `TryFrom<&str>`):
//!   - `Lnp22VeLinearRelationKind` (`HeadSyndromeReconstruction`, `KemFirstComponentU`, `KemSecondComponentV`, `PayloadStreamCiphertext`, spellings `"head_syndrome_reconstruction"`, `"kem_first_component_u"`, `"kem_second_component_v"`, `"payload_stream_ciphertext"`, tags `1_u8..=4_u8`, admission return `Lnp22VeLinearRelationKindTryFromNameReturn` = `Result<Lnp22VeLinearRelationKind, Lnp22VeVerifierError>`) identifying each `1`-step unchained `R_p`-linear relation without holding closed-set names as text.
//!   - `Lnp22VeVerificationStage` (`StatementAndReceipt`, `TranscriptWireAndChallenge`, `AbdlopOpeningAndBounds`, `UnchainedLinearEnvelope`, `QromRoundChainAndExactNorms`, spellings `"statement_and_receipt"`, `"transcript_wire_and_challenge"`, `"abdlop_opening_and_bounds"`, `"unchained_linear_envelope"`, `"qrom_round_chain_and_exact_norms"`, tags `1_u8..=5_u8`, admission return `Lnp22VeVerificationStageTryFromNameReturn` = `Result<Lnp22VeVerificationStage, Lnp22VeVerifierError>`) identifying each deterministic verification stage in receipts and diagnostics.
//! - Validated public verification receipt value object:
//!   - `Lnp22VeVerifiedDeliveryReceipt` (`Clone`, `Debug`, `PartialEq`, `Eq`, private fields constructed exclusively via `Lnp22VeVerifiedDeliveryReceipt::try_new(params: Lnp22VeVerifiedDeliveryReceiptConstructorParams) -> Lnp22VeVerifiedDeliveryReceiptTryNewReturn`, where `Lnp22VeVerifiedDeliveryReceiptTryNewReturn = Result<Lnp22VeVerifiedDeliveryReceipt, Lnp22VeVerifierError>`):
//!     Exposes `statement_form`, `verifier_form`, `binding_regime`, `hint_invariant_kind`, `purpose`, `parameter_set_digest`, `shared_t3_context_digest`, `round_challenge_digests`, `verified_linear_equations`, `verified_exact_norm_claims`, `verified_proof_byte_length`, and `final_stage`.
//! - Cohesive algebraic-capability trait `ILnp22VeVerifierCapability: Send + Sync` (implemented by stateless `Lnp22VeVerifierEngine<R = LatticeRingEngine, A = AbdlopCommitmentEngine>`, constructed via `Lnp22VeVerifierEngine::new(params: Lnp22VeVerifierEngineConstructorParams<R, A>) -> Lnp22VeVerifierEngine<R, A>` for `R: ILatticeRingCapability, A: IAbdlopCommitmentCapability`) exposing fixed 3-arity methods `(&self, params, payload) -> <Method>Return` (`Result<<Method>SuccessReturn, Lnp22VeVerifierError>`) with checked integer arithmetic, zero IEEE-754 floating-point operations, and zero numeric `as` casts:
//!   - Public `1`-step unchained statement receipt validation and transcript framing: `prepare_delivery_statement` (`VerifierPrepareStatementParams`, `VerifierPrepareStatementPayload<'_>`, `VerifierPrepareStatementReturn = Result<VerifierPrepareStatementSuccessReturn, Lnp22VeVerifierError>`);
//!   - Fixed-width `Lnp22VeProofTranscript` wire unpacking and symmetric-challenge admission: `decode_proof_transcript` (`VerifierDecodeTranscriptParams`, `VerifierDecodeTranscriptPayload<'_>`, `VerifierDecodeTranscriptReturn = Result<VerifierDecodeTranscriptSuccessReturn, Lnp22VeVerifierError>`);
//!   - Core `E77`+`E84` `1`-step unchained `ABDLOP`, exact (`c_bar = 1, α_slack = 1`) integer norm, `R_p`-linear `E_n`, and `4`-round `cSHAKE256-512` QROM Fiat–Shamir transcript verification (`CompressingRegimeB`, `StatisticallyBindingRegimeA`, and `Alternative D`): `verify_unchained_transcript` (`VerifyUnchainedTranscriptParams`, `VerifyUnchainedTranscriptPayload<'_>`, `VerifyUnchainedTranscriptReturn = Result<VerifyUnchainedTranscriptSuccessReturn, Lnp22VeVerifierError>`);
//!   - End-to-end boundary `(DeliveryStatementProduct, DeliveryProofProduct)` relational receipt and `E77`+`E84` reference verification: `verify_delivery_proof_product` (`VerifyDeliveryProofProductParams`, `VerifyDeliveryProofProductPayload<'_>`, `VerifyDeliveryProofProductReturn = Result<VerifyDeliveryProofProductSuccessReturn, Lnp22VeVerifierError>`).
//! - Secret-free uniquely owned thread-safe error `Lnp22VeVerifierError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, holding zero `Arc`/`Rc` handles and carrying collaborator errors intact under noun-named variants with zero shared prefix or suffix):
//!   - Local closed-set, receipt, parameter, statement/proof relation, linear-equation, and QROM variants: `UnknownLinearRelationKindName`, `UnknownVerificationStageName`, `ParallelRepetitionForbidden`, `TranscriptContextExceedsMaximum`, `ParameterSetMismatch`, `ZeroParameterSetDigest`, `ParameterSetDigestMismatch`, `UnsupportedVerifierForm`, `BindingRegimeMismatch`, `PurposeMismatch`, `PurposeDisallowedForStatement`, `HolderAssistedGrantRefusedForEntitlement`,
//!     `MissingSharedT3ContextDigest`, `UnexpectedSharedT3ContextDigest`, `SharedT3ContextDigestMismatch`, `RoundChallengeDigestZero`, `DuplicateRoundChallengeDigest`, `RoundChallengeStageOrderInvalid`, `ProofWireWidthOutOfBounds`, `NonCanonicalTranscriptWireBytes`, `MissingRegimeBHighBitsVector`, `UnexpectedRegimeAHighBitsVector`, `VerifiedEquationCountInvalid`, `VerifiedExactClaimCountInvalid`, `QromRoundDigestMismatch`, and `SymmetricChallengeTranscriptMismatch`;
//!   - Intact collaborator variants: `EnvelopeForms(EnvelopeFormsError)`, `DeliveryStatements(DeliveryStatementsError)`, `LatticeRing(LatticeRingError)`, `AbdlopCommitment(AbdlopCommitmentError)`, and `Lnp22VeProver(Lnp22VeProverError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`Default`, hand-implemented without `T: Default` on generic structs) and `build_*` builders for every owned struct, value object, constructor-params, method `Params`, method `Payload`, and `SuccessReturn` type (handing borrowed references and generic capability handles ahead of `overrides` in field order), reusing deterministic `SHAKE256`-seeded Category 3 and Category 5 (`CompressingRegimeB` and `StatisticallyBindingRegimeA`, pure-PQ and `Alternative D`) delivery fixtures (`Lnp22VeSeededDeliveryFixture`, `build_seeded_lnp22_ve_delivery_fixture`) from [`crate::lnp22_ve_prover`].
//!   - Reusable four-slot algebraic conformance runner `run_lnp22_ve_verifier_conformance` generic over `C: ILnp22VeVerifierCapability` (`Lnp22VeVerifierConformanceReturn = Result<Lnp22VeVerifierConformanceSuccessReturn, Lnp22VeVerifierConformanceError>`) over `Lnp22VeVerifierConformanceDeps<'_, C>`, `Lnp22VeVerifierConformanceParams`, `Lnp22VeVerifierConformancePayload`, `Lnp22VeVerifierConformanceRegressionCase`, and closed `Lnp22VeVerifierConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`: `RegimeBPurePqAllPurposesAcceptance`, `RegimeAStatisticallyBindingAcceptance`, `AlternativeDSharedT3ConjunctiveAcceptanceAndTamperRefusal`, `StatementFieldAndCrossCategoryMutationRefusal`, `E84RoundChainOrderAndChallengeMutationRefusal`, `ExactZeroSlackNormAndLinearRelationTamperRefusal`, `DeterministicPureIntegerRepeatability`).
//!
//! Branches (`Lnp22VeLinearRelationKind` and `Lnp22VeVerificationStage` metadata and boundary text admission):
//! - `BRANCH-CLOSED-IDENTIFIER-METADATA`: Condition: any closed variant of `Lnp22VeLinearRelationKind` (`HeadSyndromeReconstruction`, `KemFirstComponentU`, `KemSecondComponentV`, `PayloadStreamCiphertext`) or `Lnp22VeVerificationStage` (`StatementAndReceipt`, `TranscriptWireAndChallenge`, `AbdlopOpeningAndBounds`, `UnchainedLinearEnvelope`, `QromRoundChainAndExactNorms`) is queried via `name` or `tag`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and nonzero `u8` tag (`1_u8..=4_u8` or `1_u8..=5_u8`).
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str` spelling or nonzero `u8` tag.
//! - `BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN`: Condition: boundary `name` matches one canonical spelling in `Lnp22VeLinearRelationKind::ALL` or `Lnp22VeVerificationStage::ALL`.
//!   Decision: total spelling scan matches the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)` for `name`.
//! - `BRANCH-CLOSED-IDENTIFIER-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed with the identifier's typed refusal variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(Lnp22VeVerifierError::UnknownLinearRelationKindName { unrecognized_name })` or `Err(Lnp22VeVerifierError::UnknownVerificationStageName { unrecognized_name })`.
//!
//! Branches (`Lnp22VeVerifiedDeliveryReceipt::try_new` and `Lnp22VeVerifierError::fmt` / `source`):
//! - `BRANCH-VERIFIED-RECEIPT-CONSTRUCTOR-REFUSAL`: Condition: `Lnp22VeVerifiedDeliveryReceipt::try_new` receives an all-zero `parameter_set_digest`, `!verifier_form.uses_lattice_verifier()` or `statement_form.verifier_form() != verifier_form`, `verifier_form.is_statistically_binding_regime_a() != (binding_regime == AbdlopBindingRegime::StatisticallyBindingRegimeA)`, `!statement_form.admits_purpose(purpose)` or `purpose == DeliveryPurpose::Grant` under `verifier_form.is_conjunctive_hybrid()`, missing or all-zero `shared_t3_context_digest` when `statement_form.carries_shared_t3_context_digest()` or unexpected `Some(_)` otherwise, any all-zero, duplicated, or out-of-stage-order `round_challenge_digests`, `verified_linear_equations != LNP22_VE_LINEAR_EQUATION_COUNT` (`4`), `verified_exact_norm_claims != hint_invariant_kind.exact_norm_claim_count()`, or `verified_proof_byte_length` outside `16_384..=524_288` (`CompressingRegimeB`) or `32_768..=1_048_576` (`StatisticallyBindingRegimeA`).
//!   Decision: validates non-zero `parameter_set_digest`, lattice `VerifierForm` and `AbdlopBindingRegime` alignment, `CD-08` `DeliveryPurpose` admission, `Alternative D` `shared_t3_context_digest` rules, `FiatShamirStage::ALL` ordering and pairwise digest uniqueness across all `4` `E84` rounds, exact linear-equation and norm-claim counts, and regime-specific proof byte bounds in order.
//!   Dependency: `VerifierForm::uses_lattice_verifier`, `VerifierForm::is_conjunctive_hybrid`, `VerifierForm::is_statistically_binding_regime_a`, `DeliveryStatementFormDescriptor::verifier_form`, `DeliveryStatementFormDescriptor::admits_purpose`, `DeliveryStatementFormDescriptor::carries_shared_t3_context_digest`, `Lnp22VeHintInvariantKind::exact_norm_claim_count`, `QromChainingDigest::stage`.
//!   Outcome: returns `Err(Lnp22VeVerifierError)` (`ZeroParameterSetDigest`, `UnsupportedVerifierForm`, `BindingRegimeMismatch`, `HolderAssistedGrantRefusedForEntitlement`, `PurposeDisallowedForStatement`, `MissingSharedT3ContextDigest`, `UnexpectedSharedT3ContextDigest`, `RoundChallengeStageOrderInvalid`, `RoundChallengeDigestZero`, `DuplicateRoundChallengeDigest`, `VerifiedEquationCountInvalid`, `VerifiedExactClaimCountInvalid`, or `ProofWireWidthOutOfBounds`).
//! - `BRANCH-VERIFIED-RECEIPT-CONSTRUCTOR-VALID`: Condition: all digest, form, regime, `DeliveryPurpose`, `shared_t3_context_digest`, `4`-stage `E84` digest, equation/claim arity, and proof byte-width invariants hold.
//!   Decision: moves validated public verification facts into private fields of `Lnp22VeVerifiedDeliveryReceipt` with `final_stage` fixed to `Lnp22VeVerificationStage::QromRoundChainAndExactNorms`.
//!   Dependency: none.
//!   Outcome: returns `Ok(Lnp22VeVerifiedDeliveryReceipt)`.
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE`: Condition: any `Lnp22VeVerifierError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free structural counts, stage indices, byte lengths, or canonical identifier spellings (or delegates intact to inner error `Display`) and returns `Some(inner)` across all `5` collaborator error variants (`EnvelopeForms`, `DeliveryStatements`, `LatticeRing`, `AbdlopCommitment`, `Lnp22VeProver`) and `None` on local variants.
//!   Dependency: `Lnp22VeVerificationStage::name`, `VerifierForm::name`, `AbdlopBindingRegime::name`, `FiatShamirStage::name`, `DeliveryStatementFormDescriptor::name`, `DeliveryPurpose::name`.
//!   Outcome: writes a secret-free diagnostic message or returns the intact optional error source.
//!
//! Branches (`Lnp22VeVerifierEngine::new`, `prepare_delivery_statement`, and `decode_proof_transcript`):
//! - `BRANCH-ENGINE-NEW`: Condition: caller supplies `Lnp22VeVerifierEngineConstructorParams { lattice_ring, abdlop_commitment }`.
//!   Decision: constructs stateless deterministic `Lnp22VeVerifierEngine<R, A>` holding only the injected `ILatticeRingCapability` and `IAbdlopCommitmentCapability` engines its methods call.
//!   Dependency: none.
//!   Outcome: returns `Lnp22VeVerifierEngine<R, A>`.
//! - `BRANCH-PREPARE-STATEMENT-REFUSAL`: Condition: on `ILnp22VeVerifierCapability::prepare_delivery_statement`, `*payload.public_parameters.parameter_set() != params.parameters`, or `Lnp22VePublicParameters::prepare_delivery_statement` refuses `payload.statement_product` (non-lattice `ChainedSchnorr*` form, `VerifierForm` refused by `params.parameters.admits_verifier_form`, `DeliveryStatementProduct::decode_receipt` failure, `parameter_set_digest` mismatch against `payload.public_parameters`, `CD-08` `DeliveryPurpose::Grant` under `IdentityScope::Entitlement`, missing or unexpected `shared_t3_context_digest`, or embedded `EnvelopePublicKeyProduct` / `EnvelopeProduct` receipt or polynomial unpacking failure).
//!   Decision: enforces `Lnp22VeParameterSet` equality ahead of delegating public statement receipt decoding, `CD-08` grant scope gating, `shared_t3_context_digest` validation, and `1`-step unchained `E_n` statement framing to `Lnp22VePublicParameters::prepare_delivery_statement` (`CD-03`, `CR-09`), surfacing any `Lnp22VeProverError` intact.
//!   Dependency: `Lnp22VePublicParameters::parameter_set`, `Lnp22VePublicParameters::prepare_delivery_statement`.
//!   Outcome: returns `Err(Lnp22VeVerifierError::ParameterSetMismatch)` or `Err(Lnp22VeVerifierError::Lnp22VeProver(err))`.
//! - `BRANCH-PREPARE-STATEMENT-SUCCESS`: Condition: `*payload.public_parameters.parameter_set() == params.parameters` and `Lnp22VePublicParameters::prepare_delivery_statement` admits `payload.statement_product` across `UnchainedLnp22Cat{5,3}Regime{B,A}Asset` (`Mint`, `Resale`, `Grant`, or `Replacement`) or Category 5 `AlternativeDConjunctiveRegime{B,A}{Mint,Transfer}`.
//!   Decision: delegates `B_0`, `B_0^T`, and `A_{str}` expansion, embedded `(matrix_seed_b, t_B)` and `E_n = (u_{kem}, v_{kem}, ct_{pay})` unpacking, and injective `transcript_statement_bytes` framing to `Lnp22VePublicParameters::prepare_delivery_statement` over `&self.lattice_ring`.
//!   Dependency: `Lnp22VePublicParameters::prepare_delivery_statement`.
//!   Outcome: returns `Ok(VerifierPrepareStatementSuccessReturn { prepared_statement })`.
//! - `BRANCH-DECODE-TRANSCRIPT-REFUSAL`: Condition: on `ILnp22VeVerifierCapability::decode_proof_transcript`, `!params.parameters.admits_verifier_form(params.verifier_form)`, `params.purpose == DeliveryPurpose::Grant` under `params.verifier_form.is_conjunctive_hybrid()`, `payload.commitment_and_opening_bytes.len() != params.parameters.encoded_proof_byte_length()`, any of the `4` `payload.round_challenge_digests` is all-zero, duplicated, or out of `FiatShamirStage::ALL` order, or `Lnp22VeParameterSet::decode_proof_transcript` fails header-magic, `Lnp22VeWireSection` unpacking, or `validate_symmetric_challenge` checks.
//!   Decision: enforces `VerifierForm` and `CD-08` `DeliveryPurpose` admission, exact secret-independent `encoded_proof_byte_length()`, and `4`-stage `E84` digest invariants ahead of delegating wire-section unpacking and `E77` Lemma 2.6 / Lemma 2.15 challenge verification to `Lnp22VeParameterSet::decode_proof_transcript`, surfacing any `Lnp22VeProverError` intact.
//!   Dependency: `Lnp22VeParameterSet::admits_verifier_form`, `Lnp22VeParameterSet::encoded_proof_byte_length`, `VerifierForm::is_conjunctive_hybrid`, `QromChainingDigest::stage`, `Lnp22VeParameterSet::decode_proof_transcript`.
//!   Outcome: returns `Err(Lnp22VeVerifierError)` (`UnsupportedVerifierForm`, `HolderAssistedGrantRefusedForEntitlement`, `ProofWireWidthOutOfBounds`, `RoundChallengeStageOrderInvalid`, `RoundChallengeDigestZero`, `DuplicateRoundChallengeDigest`, or `Lnp22VeProver`).
//! - `BRANCH-DECODE-TRANSCRIPT-SUCCESS`: Condition: `params.verifier_form` and `params.purpose` are admitted by `params.parameters`, all `4` `round_challenge_digests` are non-zero, pairwise distinct, and ordered across `FiatShamirStage::ALL`, and `payload.commitment_and_opening_bytes` unpacks cleanly via `Lnp22VeParameterSet::decode_proof_transcript`.
//!   Decision: unpacks fixed-width `Lnp22VeProofTranscript` over `(&self.lattice_ring, &self.abdlop_commitment)` ready for `E77`+`E84` reference verification.
//!   Dependency: `Lnp22VeParameterSet::decode_proof_transcript`.
//!   Outcome: returns `Ok(VerifierDecodeTranscriptSuccessReturn { transcript })`.
//!
//! Branches (`verify_unchained_transcript` and `verify_delivery_proof_product`):
//! - `BRANCH-VERIFY-PARALLEL-REPETITION-FORBIDDEN`: Condition: on `verify_unchained_transcript` or `verify_delivery_proof_product`, `params.execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT` (`1`).
//!   Decision: refuses outer `t`-fold parallel repetition `FS[Π^t]` (`E83` Theorems 5–6, `X31`) ahead of receipt decoding, ring arithmetic, or sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(Lnp22VeVerifierError::ParallelRepetitionForbidden { requested_executions: params.execution_count })`.
//! - `BRANCH-VERIFY-TRANSCRIPT-ALIGNMENT-OR-WIRE-REFUSAL`:
//!   Condition: `params.execution_count == 1`, and `payload.transcript_context.len() > MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES` (`65_536`), `payload.public_parameters.parameter_set()`, `payload.prepared_statement.parameter_set()`, or `payload.transcript.parameter_set()` differs from `&params.parameters`, `payload.prepared_statement.parameter_set_digest() != payload.public_parameters.parameter_set_digest()`,
//!   or `!params.parameters.admits_verifier_form(payload.prepared_statement.verifier_form())`, `payload.transcript.verifier_form() != payload.prepared_statement.verifier_form()`, `payload.transcript.purpose() != payload.prepared_statement.purpose()`, `payload.prepared_statement.purpose() == DeliveryPurpose::Grant` violates `CD-08` `IdentityScope::Asset` or conjunctive hybrid rules, `payload.transcript.w_high_in_regime_b()` is `None` under `CompressingRegimeB` or `Some(_)` under `StatisticallyBindingRegimeA`, `payload.transcript.commitment_and_opening_bytes().len() != params.parameters.encoded_proof_byte_length()`, or canonical re-serialization of `payload.transcript`'s unpacked sections differs from `payload.transcript.commitment_and_opening_bytes()`.
//!   Decision: enforces `transcript_context` ceiling, parameter-set and `parameter_set_digest` equality, `VerifierForm` and `DeliveryPurpose` alignment, `CD-08` grant gating, regime-specific `w_1` presence, and non-malleable fixed-width wire canonicality ahead of opening checks (`CD-03`, `CR-09`).
//!   Dependency: `Lnp22VeParameterSet::admits_verifier_form`, `Lnp22VeParameterSet::encoded_proof_byte_length`, `IAbdlopCommitmentCapability::encode_commitment_frame`, `ILatticeRingCapability::pack_signed_bit_packed_polynomial`, `ILatticeRingCapability::pack_u64le_coeffs`.
//!   Outcome: returns `Err(Lnp22VeVerifierError)` (`TranscriptContextExceedsMaximum`, `ParameterSetMismatch`, `ParameterSetDigestMismatch`, `UnsupportedVerifierForm`, `PurposeMismatch`, `HolderAssistedGrantRefusedForEntitlement`, `MissingRegimeBHighBitsVector`, `UnexpectedRegimeAHighBitsVector`, `ProofWireWidthOutOfBounds`, `NonCanonicalTranscriptWireBytes`, `AbdlopCommitment`, or `LatticeRing`).
//! - `BRANCH-VERIFY-ABDLOP-OPENING-RANGE-OR-GARBAGE-REFUSAL`:
//!   Condition: transcript alignment and canonical wire checks pass, and `IAbdlopCommitmentCapability::validate_symmetric_challenge` rejects `payload.transcript.challenge()`, `IAbdlopCommitmentCapability::verify_opening_relation` rejects `(commitment, w_high_or_full, opening_response, challenge)` (using `w_1` under `CompressingRegimeB` or deterministically reconstructed `w = A_1 z_1 + A'_2 z_{2,1} + z_{2,2} - c · t_A mod q` under `StatisticallyBindingRegimeA`), `IAbdlopCommitmentCapability::verify_approximate_range_bound` rejects `projected_response` (`‖z^{(e)}‖_2^2 > max_projection_l2_squared`), or `IAbdlopCommitmentCapability::verify_trace_garbage_vanishing` rejects `trace_garbage_evaluations`.
//!   Decision: verifies `E77` Lemma 2.6 / Lemma 2.15 symmetric challenge norms, `ABDLOP` opening `L2` bounds and half-open `(-m/2, m/2]` `UseGHint_q` or tall `Module-LWE` linear relation, `E77` Theorem 5.3 wrap-free `3 * β_i^2 + max_projection_l2_squared < q` projection bound (`X29`), and `E77` Lemma 4.7 `2`-for-`1` `σ_{-1}`-trace garbage vanishing in order, surfacing any `AbdlopCommitmentError` or `LatticeRingError` intact.
//!   Dependency: `IAbdlopCommitmentCapability::validate_symmetric_challenge`, `IAbdlopCommitmentCapability::verify_opening_relation`, `IAbdlopCommitmentCapability::verify_approximate_range_bound`, `IAbdlopCommitmentCapability::verify_trace_garbage_vanishing`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::sub_mod`.
//!   Outcome: returns `Err(Lnp22VeVerifierError::AbdlopCommitment(err))` or `Err(Lnp22VeVerifierError::LatticeRing(err))`.
//! - `BRANCH-VERIFY-QROM-ROUND-CHAIN-OR-EXACT-NORM-REFUSAL`:
//!   Condition: `ABDLOP` opening, approximate range, and trace-garbage checks pass, and slicing `z_1` into `(z_{a_head}, z_{e_rest}, z_{b_pos}, z_{b_neg}, z_{r_kem_0}, z_{e_kem_0}, z_{e_kem_1}, z_{e_str}, z_{x, 0..K})` with `z_{s_eph} = z_{b_pos} - z_{b_neg}` to reconstruct `u_{mask}` in `Lnp22VeLinearRelationKind::ALL` order modulo `p` (`u_{mask, head} = z_{a_head} + A_{rest} · z_{e_rest} - c · u`, `u_{mask, kem_u} = B_0 · z_{r_kem_0} + z_{e_kem_0} - c · u_{kem}`, `u_{mask, kem_v} = ⟨t_B, z_{r_kem_0}⟩ + z_{e_kem_1} + kem_message_scale · pack_base3(z_{s_eph}) - c · v_{kem}`, and `u_{mask, pay} = A_{str} · z_{s_eph} + z_{e_str} + 8 · z_{e_rest} - c · ct_{pay}`)
//!   while replaying the ordered `4`-stage `E84` `cSHAKE256-512` QROM Fiat–Shamir chain (`LNP22_VE_QROM_CONTEXT_TAG`, `transcript_statement_bytes`, `transcript_context`) across `ProjectionStage` (`a_1` → `(h_1, R^{(e)})`), `AggregationStage` (`(h_1, a_2)` → `(h_2, Γ)`), `BatchingStage` (`(h_2, a_3)` → `(h_3, μ)`), and `ChallengeStage`
//!   (also reconstructing batched quadratic `v_{quad}` over `Bin_1` range rows, `255` non-constant bimodal `b^{(e)}` rows, bimodal `b^{(e)} * (b^{(e)} - c)`, `[T(x', x' - 1_d)]_0 = 0`, and all `7` `ErasedRzLinear` or `5` `PlantedBezoutOrthogonal` exact `[T(w_i, w_i) + T(p_i, x_i) - β_i^2]_0 = 0` claims in `Lnp22VePublicHintRelation`, then hashing `(h_3, a_4)` → `(h_4, c_derived)`) encounters a `LatticeRingError` / `AbdlopCommitmentError` or yields a `QromChainingDigest` mismatch against `payload.transcript.round_challenge_digests()[round_index]` at the lowest offending `round_index`.
//!   Decision: reconstructs all four `1`-step unchained `R_p`-linear mask vectors in `Lnp22VeLinearRelationKind::ALL` order alongside full `E77` Fig. 10 / Theorem 5.3 exact (`c_bar = 1, α_slack = 1`) integer-lifted norm and BDLOP quadratic masks (`v_{quad}`) and enforces sequential `E84` digest chaining across all four stages, failing closed on any mutated statement field, violated `R_p`-linear `C12-MP` / `E_n` relation, violated exact norm claim, or tampered `E84` stage digest (`CD-03`, `CR-09`, `X29`, `X31`).
//!   Dependency: `ILatticeRingCapability::signed_sub`, `ILatticeRingCapability::embed_signed`, `ILatticeRingCapability::crt_embed_signed`, `ILatticeRingCapability::crt_multiply`, `ILatticeRingCapability::ntt_forward`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::ntt_inverse`, `ILatticeRingCapability::add_mod`, `ILatticeRingCapability::sub_mod`, `ILatticeRingCapability::scale_mod`, `ILatticeRingCapability::pack_u64le_coeffs`, `IAbdlopCommitmentCapability::derive_projection_stage_challenge`, `IAbdlopCommitmentCapability::derive_aggregation_stage_challenge`, `IAbdlopCommitmentCapability::derive_batching_stage_challenge`, `IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`.
//!   Outcome: returns `Err(Lnp22VeVerifierError::QromRoundDigestMismatch { stage, round_index })`, `Err(Lnp22VeVerifierError::AbdlopCommitment(err))`, or `Err(Lnp22VeVerifierError::LatticeRing(err))`.
//! - `BRANCH-VERIFY-SYMMETRIC-CHALLENGE-MISMATCH`:
//!   Condition: all `4` `E84` `cSHAKE256-512` stage digests `(h_1, h_2, h_3, h_4)` match `payload.transcript.round_challenge_digests()`, and the `ChallengeStage`-derived `AbdlopSymmetricChallenge` `c_derived` expanded from `(h_3, a_4)` differs from `payload.transcript.challenge()`.
//!   Decision: compares the deterministically re-derived `RO4` `σ_{-1}`-symmetric challenge polynomial against `payload.transcript.challenge()` and fails closed when a transcript pairs a matching `h_4` digest with a non-matching challenge (`CD-03`, `CR-09`, `X31`).
//!   Dependency: `IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`.
//!   Outcome: returns `Err(Lnp22VeVerifierError::SymmetricChallengeTranscriptMismatch)`.
//! - `BRANCH-VERIFY-UNCHAINED-TRANSCRIPT-SUCCESS`: Condition: `params.execution_count == 1`, structural/wire canonicality, `ABDLOP` opening, wrap-free projection, `σ_{-1}`-trace garbage, all `4` `R_p`-linear `C12-MP` and `E_n` equations, and all `4` `E84` `cSHAKE256-512` round-chained QROM digests `(h_1, h_2, h_3, h_4)` plus symmetric challenge `c` over the exact (`c_bar = 1, α_slack = 1`) binary-slack norm claims verify without discrepancy (`CD-03`, `CR-09`, `X29`, `X31`).
//!   Decision: constructs `Lnp22VeVerifiedDeliveryReceipt` recording the verified `statement_form`, `verifier_form`, `binding_regime`, `hint_invariant_kind`, `purpose`, `parameter_set_digest`, optional `shared_t3_context_digest`, `round_challenge_digests`, `LNP22_VE_LINEAR_EQUATION_COUNT` (`4`), `exact_norm_claim_count()`, and `encoded_proof_byte_length()`.
//!   Dependency: `Lnp22VeVerifiedDeliveryReceipt::try_new`.
//!   Outcome: returns `Ok(VerifyUnchainedTranscriptSuccessReturn { verified_receipt })`.
//! - `BRANCH-VERIFY-PROOF-PRODUCT-RECEIPT-OR-RELATION-REFUSAL`:
//!   Condition: on `verify_delivery_proof_product` with `params.execution_count == 1`, `payload.transcript_context.len() > MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES`, `prepare_delivery_statement` rejects `payload.statement_product`, relational `payload.proof_product.decode_receipt(DeliveryProofReceiptParams { accepted_form: payload.statement_product.form_descriptor().expected_proof_form(), expected_statement: Some(payload.statement_product) })` fails, `proof_view.shared_t3_context_digest() != prepared_statement.shared_t3_context_digest()`, or `decode_proof_transcript` / `verify_unchained_transcript` rejects the extracted lattice proof components.
//!   Decision: checks `transcript_context` bounds, prepares `payload.statement_product`, enforces cross-product `(DeliveryStatementProduct, DeliveryProofProduct)` receipt conformance (refusing malformed ABI frames, cross-category or wrong-regime forms, mismatched `DeliveryPurpose`, `Entitlement`-scope `Grant`, and mismatched `Alternative D` `shared_t3_context_digest`), and surfaces any `DeliveryStatementsError` or inner verification error intact (`CD-03`, `CR-09`).
//!   Dependency: `Lnp22VeVerifierEngine::prepare_delivery_statement`, `DeliveryStatementProduct::form_descriptor`, `DeliveryStatementFormDescriptor::expected_proof_form`, `DeliveryProofProduct::decode_receipt`, `Lnp22VeVerifierEngine::decode_proof_transcript`, `Lnp22VeVerifierEngine::verify_unchained_transcript`.
//!   Outcome: returns `Err(Lnp22VeVerifierError)` (`TranscriptContextExceedsMaximum`, `DeliveryStatements`, `SharedT3ContextDigestMismatch`, `MissingSharedT3ContextDigest`, `UnexpectedSharedT3ContextDigest`, or the propagated statement/transcript verification error).
//! - `BRANCH-VERIFY-PROOF-PRODUCT-SUCCESS`: Condition: `params.execution_count == 1`, `payload.statement_product` prepares cleanly, relational `payload.proof_product.decode_receipt` succeeds across pure-PQ `Lnp22VeCat{5,3}Regime{B,A}` (`Mint`, `Resale`, `Grant`, or `Replacement`) or Category 5 `AlternativeDConjunctiveRegime{B,A}{Mint,Transfer}`, and the unpacked `Lnp22VeProofTranscript` passes `verify_unchained_transcript`.
//!   Decision: extracts the `4` `E84` `cSHAKE256-512` round digests and fixed-width `ABDLOP` commitment/opening bytes from the validated `DeliveryProofView`, unpacks `Lnp22VeProofTranscript`, and completes `verify_unchained_transcript`.
//!   Dependency: `Lnp22VeVerifierEngine::prepare_delivery_statement`, `DeliveryProofProduct::decode_receipt`, `Lnp22VeVerifierEngine::decode_proof_transcript`, `Lnp22VeVerifierEngine::verify_unchained_transcript`.
//!   Outcome: returns `Ok(VerifyDeliveryProofProductSuccessReturn { verified_receipt, prepared_statement })`.
//!
//! Branches (`run_lnp22_ve_verifier_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: ILnp22VeVerifierCapability` violates any `Lnp22VeVerifierConformanceCheck` law (`RegimeBPurePqAllPurposesAcceptance`, `RegimeAStatisticallyBindingAcceptance`, `AlternativeDSharedT3ConjunctiveAcceptanceAndTamperRefusal`, `StatementFieldAndCrossCategoryMutationRefusal`, `E84RoundChainOrderAndChallengeMutationRefusal`, `ExactZeroSlackNormAndLinearRelationTamperRefusal`, or `DeterministicPureIntegerRepeatability`) across persisted regression cases, boundary extremes, or deterministic `SHAKE256`-seeded Category 3 and Category 5 fixtures from [`crate::lnp22_ve_prover`].
//!   Decision: conformance runner halts at the violated law and records the offending check, preset, purpose, and sample index in `Lnp22VeVerifierConformanceError`.
//!   Dependency: `ILnp22VeVerifierCapability` methods, `build_seeded_lnp22_ve_delivery_fixture`.
//!   Outcome: returns `Err(Lnp22VeVerifierConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: ILnp22VeVerifierCapability` satisfies all `7` `Lnp22VeVerifierConformanceCheck` laws across persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded Category 3 and Category 5 fixtures (`CompressingRegimeB` and `StatisticallyBindingRegimeA`, across `Mint`, `Resale`, `Grant`, `Replacement`, and `Alternative D`).
//!   Decision: all `Regime B` and `Regime A` `1`-step unchained acceptance across all four purposes (`CD-03`, `CR-09`), `Alternative D` `shared_t3_context_digest` conjunctive binding and `Grant` refusal, per-field statement and cross-category mutation refusals (`CD-03`), `E84` `4`-round `cSHAKE256-512` chain order and `execution_count != 1` outer-parallel-repetition refusals (`CR-09`, `X31`), exact (`c_bar = 1, α_slack = 1`) zero-slack norm and `R_p`-linear `E_n` tamper refusals (`X29`), and pure-integer repeatability checks complete without discrepancy.
//!   Dependency: `ILnp22VeVerifierCapability` methods, `build_seeded_lnp22_ve_delivery_fixture`.
//!   Outcome: returns `Ok(Lnp22VeVerifierConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `Lnp22VeLinearRelationKind`, `Lnp22VeVerificationStage`, and `#[cfg(any(test, feature = "test-support"))]` `Lnp22VeVerifierConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `Lnp22VeLinearRelationKind`, `Lnp22VeVerificationStage`, or `Lnp22VeVerifierConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`, and `Lnp22VeVerifierConformanceCheck::name` is queried on any variant.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration and `tag` order matching its `ALL` slice, and exhaustive `match` maps each `Lnp22VeVerifierConformanceCheck` variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` is strictly ascending under `Ord` with strictly ascending tags, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and every `Lnp22VeVerifierConformanceCheck` spelling is distinct.

mod capability_impl;
mod containers;
mod crt_algebra;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_error;
mod interface_ops;
mod linear_ops;
mod quadratic_eval_ops;
mod quadratic_ops;
mod verify_ops;
mod wire_ops;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_refusal_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_ops;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_prepare_and_decode;
#[cfg(test)]
mod test_verify_tampers_and_product;
#[cfg(test)]
mod test_verify_transcript_and_product;

pub use self::interface::{
    LNP22_VE_LINEAR_EQUATION_COUNT, Lnp22VeLinearRelationKind,
    Lnp22VeLinearRelationKindTryFromNameReturn, Lnp22VeVerificationStage,
    Lnp22VeVerificationStageTryFromNameReturn, Lnp22VeVerifiedDeliveryReceipt,
    Lnp22VeVerifiedDeliveryReceiptConstructorParams, Lnp22VeVerifiedDeliveryReceiptTryNewReturn,
    Lnp22VeVerifierEngine, Lnp22VeVerifierEngineConstructorParams,
    MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES,
};
pub use self::interface_error::Lnp22VeVerifierError;
pub use self::interface_ops::{
    ILnp22VeVerifierCapability, VerifierDecodeTranscriptParams, VerifierDecodeTranscriptPayload,
    VerifierDecodeTranscriptReturn, VerifierDecodeTranscriptSuccessReturn,
    VerifierPrepareStatementParams, VerifierPrepareStatementPayload,
    VerifierPrepareStatementReturn, VerifierPrepareStatementSuccessReturn,
    VerifyDeliveryProofProductParams, VerifyDeliveryProofProductPayload,
    VerifyDeliveryProofProductReturn, VerifyDeliveryProofProductSuccessReturn,
    VerifyUnchainedTranscriptParams, VerifyUnchainedTranscriptPayload,
    VerifyUnchainedTranscriptReturn, VerifyUnchainedTranscriptSuccessReturn,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Lnp22VeVerifiedDeliveryReceiptConstructorParamsOverrides,
    Lnp22VeVerifierEngineConstructorParamsOverrides, Lnp22VeVerifierErrorOverrides,
    build_lnp22_ve_verified_delivery_receipt,
    build_lnp22_ve_verified_delivery_receipt_constructor_params, build_lnp22_ve_verifier_engine,
    build_lnp22_ve_verifier_engine_constructor_params, build_lnp22_ve_verifier_error,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    Lnp22VeVerifierConformanceCheck, Lnp22VeVerifierConformanceDeps,
    Lnp22VeVerifierConformanceDepsOverrides, Lnp22VeVerifierConformanceError,
    Lnp22VeVerifierConformanceErrorOverrides, Lnp22VeVerifierConformanceParams,
    Lnp22VeVerifierConformanceParamsOverrides, Lnp22VeVerifierConformancePayload,
    Lnp22VeVerifierConformancePayloadOverrides, Lnp22VeVerifierConformanceRegressionCase,
    Lnp22VeVerifierConformanceRegressionCaseOverrides, Lnp22VeVerifierConformanceReturn,
    Lnp22VeVerifierConformanceSuccessReturn, Lnp22VeVerifierConformanceSuccessReturnOverrides,
    build_lnp22_ve_verifier_conformance_deps, build_lnp22_ve_verifier_conformance_error,
    build_lnp22_ve_verifier_conformance_params, build_lnp22_ve_verifier_conformance_payload,
    build_lnp22_ve_verifier_conformance_regression_case,
    build_lnp22_ve_verifier_conformance_success_return, run_lnp22_ve_verifier_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_ops::{
    VerifierDecodeTranscriptParamsOverrides, VerifierDecodeTranscriptPayloadOverrides,
    VerifierDecodeTranscriptSuccessReturnOverrides, VerifierPrepareStatementParamsOverrides,
    VerifierPrepareStatementPayloadOverrides, VerifierPrepareStatementSuccessReturnOverrides,
    VerifyDeliveryProofProductParamsOverrides, VerifyDeliveryProofProductPayloadOverrides,
    VerifyDeliveryProofProductSuccessReturnOverrides, VerifyUnchainedTranscriptParamsOverrides,
    VerifyUnchainedTranscriptPayloadOverrides, VerifyUnchainedTranscriptSuccessReturnOverrides,
    build_verifier_decode_transcript_params, build_verifier_decode_transcript_payload,
    build_verifier_decode_transcript_success_return, build_verifier_prepare_statement_params,
    build_verifier_prepare_statement_payload, build_verifier_prepare_statement_success_return,
    build_verify_delivery_proof_product_params, build_verify_delivery_proof_product_payload,
    build_verify_delivery_proof_product_success_return, build_verify_unchained_transcript_params,
    build_verify_unchained_transcript_payload, build_verify_unchained_transcript_success_return,
};
