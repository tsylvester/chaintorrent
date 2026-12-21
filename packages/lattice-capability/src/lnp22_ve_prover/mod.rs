//! Unchained `LNP22` exact linear verifiable-encryption prover and round-chained QROM Fiat–Shamir transcript algebraic capability over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`crate::ntt_ring`], [`crate::discrete_gaussian`], [`crate::mp12_trapdoor`], [`crate::c12_mp_kem`], [`crate::abdlop_commitment`], and [`crate::mlwe_envelope_pop`].
//!
//! This algebraic-capability folder sits inside `lattice-capability` strictly below post-quantum (`concrete-proof-lnp22-ve-cat5`, `concrete-proof-lnp22-ve-cat3`) and `Alternative D` (`concrete-proof-dual-lnp22-schnorr-bls12-381`) delivery-proof concrete packages, sibling reference-verifier `lnp22_ve_verifier`, and `adapter-chain-pq` (excluded from shared-product, `*-port`, and workflow-orchestrator packages), carrying zero `pairing-capability` or process-boundary port dependency and never sending raw algebraic values across a family boundary outside an owning product wrapper's canonical encoding.
//!
//! Algebraic, QROM, and custody rationales:
//! - Unified `1`-step unchained linear verifiable-encryption relation over `E_n` across `Mint`, `Resale`, `Grant`, and `Replacement` (`CD-01`, `CD-02`, `CR-09`): because `C12-MP` `A_0 = [I_ν | A'_bar | A_{gad}]` fixes `a_head = center_lift(u - A_{rest} · e_{rest} mod p)` linearly and `E81` `Module-LWE` stream masking `ct_{kem} = (u_{kem}, v_{kem})`, `ct_{pay} = A_{str} · s_{eph} + e_{str} + 8 · e_{rest} mod p` is purely `R_p`-linear in `(e_{rest}, s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`, mint, resale, holder-assisted grant, and replacement prove one identical standalone relation against public `C12-MP` parameters and recipient `(seed_B, t_B)` with zero `E_o` previous-envelope chaining and zero persisted seller offsets, while `Alternative D` (`S32`) binds the same unchained lattice proof to the conjunctive statement and `shared_t3_context_digest`.
//! - Exact (`c_bar = 1, α_slack = 1`) integer-lifted `ABDLOP` binary-slack norm proofs over `p | q` composite CRT (`R09`, `X29`): relaxed `E60` verifiable encryption (`c_bar != 1`) cannot divide out `c_bar` or reduce along `span(Z)^⊥` without the master trapdoor, stranding multi-hop `C12-MP` resales (`X29`).
//!   Setting `q = p * q_2` (`p, q_2 ≡ 5 mod 8`, `CyclotomicDegree::Primary256`) embeds all four `R_p`-linear syndrome and envelope equations directly into the primary CRT factor (`approximate_norm_proof = 0`), decomposes `s_{eph} = b^+_{eph} - b^-_{eph}` over binary `{0, 1}^{256}` polynomials so balanced base-`3` KEM message coefficients stay exact ternary `{-1, 0, 1}`, and enforces `E77` Lemma 5.2 and Theorem 5.3 wrap-free binary-slack `L2` bounds (`3 * max_i(β_i^2) + max_projection_l2_squared < q`) across `a_head` (`<= ((p - 1) / 2)^2`), full `e = (a_head, e_{rest})` (`<= ((p - 5) / 16)^2`), `∞`-hop hint invariants (`(b_1, Φ_1, Φ_2)` or `w_⊥`), and `(r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`, guaranteeing `1`-step deterministic buyer decryption and un-degraded `∞`-hop resalability under both `CompressingRegimeB` and `StatisticallyBindingRegimeA`.
//! - Enforced-order `E84` (`[DFM20]`) `4`-round `512`-bit `cSHAKE256-512` QROM Fiat–Shamir chain and fixed-width transcript compression with zero outer parallel repetition (`CR-09`, `X31`): outer `t`-fold parallel repetition `FS[Π^t]` (`t >= 4`) suffers `E83` Theorems 5–6's `Ω(Q^4 · κ^t)` round-splitting attack, so `execution_count != 1` is refused closed while soundness scales strictly inside one execution (`κ_c`, even `λ` `2`-for-`1` `σ_{-1}`-trace-packed garbage polynomials, and `N_{proj}` projection rows).
//!   Absorbing `(w_{high_or_full}, d_1, v_{quad}, u_{mask})` into Round `4` digest `h_4 = H(3_u8, h_3, a_4)` lets verifiers deterministically reconstruct `v_{quad}`, `u_{mask}`, and (under `StatisticallyBindingRegimeA` where `gamma_cut == 0`) full `w = A_1 z_1 + A'_2 z_{2, 1} + z_{2, 2} - c · t_A mod q` and authenticate `a_4` against `h_4`, keeping secret-independent fixed-width proofs inside `MIN_LNP22_REGIME_B_PROOF_BYTES..=MAX_LNP22_REGIME_B_PROOF_BYTES` (`16_384..=524_288`) and `MIN_LNP22_REGIME_A_PROOF_BYTES..=MAX_LNP22_REGIME_A_PROOF_BYTES` (`32_768..=1_048_576`).
//! - Scope-gated holder-grant admission and pre-effect single-use move recovery (`CD-01`, `CD-02`): `prove_single_use_delivery` borrow-inspects `ReissueWitnessProduct` and `WrapCoinsProduct`, enforces `DeliveryPurpose::Grant` `IdentityScope::Asset` gating ahead of secret consumption, verifies witness-to-ciphertext consistency, and completes `4`-round QROM proving and `DeliveryProofProduct::try_new` before calling `commit`, returning all three unconsumed move-only inputs (`witness_product`, `wrap_coins_product`, `proving_coin`) by move inside `Lnp22VeSingleUseProvingError` on any pre-commit failure while exposing non-consuming `prove_unchained_delivery` so `Alternative D` conjunctive provers run both lattice and pairing halves before committing shared single-use wrappers.
//!
//! Requirements:
//! - `CD-01`
//! - `CD-02`
//! - `CR-09`
//! - `X29`
//! - `X31`
//!
//! Architectural surface and owned types:
//! - Bounds, exact-claim arities, wire magic, and domain-customization constants (`E77`, `E81`, `E84`, `E93`, `E94`, `CR-09`, `X29`, `X31`):
//!   `MIN_LNP22_VE_MODULE_RANK` (`3`, matching `MIN_C12_MP_RANK` to exclude rank-1/rank-2 NTRU collapse `X30`), `MAX_LNP22_VE_MODULE_RANK` (`63`), `MIN_LNP22_VE_E_REST_LEN` (`3`), `MAX_LNP22_VE_E_REST_LEN` (`96`),
//!   `MAX_LNP22_VE_REJECTION_TRIALS` (`256`), `ERASED_RZ_EXACT_NORM_CLAIM_COUNT` (`7`), `PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT` (`5`), `BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT` (`255`),
//!   `PROOF_TRANSCRIPT_HEADER_MAGIC` (`*b"CTLNP221"`), `LNP22_VE_ABDLOP_MATRIX_DOMAIN_TAG` (`b"CT-LNP22-VE-ABDLOP-MATRIX-V1"`), `LNP22_VE_PROVING_MASKS_DOMAIN_TAG` (`b"CT-LNP22-VE-PROVING-MASKS-V1"`),
//!   `LNP22_VE_REJECTION_DOMAIN_TAG` (`b"CT-LNP22-VE-REJECTION-V1"`), `LNP22_VE_STATEMENT_FRAME_TAG` (`b"CT-LNP22-VE-STATEMENT-V1"`), and `LNP22_VE_QROM_CONTEXT_TAG` (`b"CT-LNP22-VE-DELIVER-0X0A-V1"`).
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across variants, each exposing `ALL` in strictly ascending `Ord` and nonzero `tag` order `1_u8..=N_u8`, `const fn name(self) -> &'static str`, `const fn tag(self) -> u8`, `try_from_name(name: &str)`, and `TryFrom<&str>`):
//!   - `Lnp22VeParameterPreset` (`SubgaussianCat3RegimeB`, `SubgaussianCat3RegimeA`, `CauchySchwarzCat3RegimeB`, `CauchySchwarzCat3RegimeA`, `SubgaussianCat5RegimeB`, `SubgaussianCat5RegimeA`, `CauchySchwarzCat5RegimeB`, `CauchySchwarzCat5RegimeA`, spellings `"subgaussian_cat3_regime_b"`..=`"cauchy_schwarz_cat5_regime_a"`, tags `1_u8..=8_u8`, admission return `Lnp22VeParameterPresetTryFromNameReturn`):
//!     Exposes `const fn c12_preset_profile(self) -> C12MpPresetProfile`, `const fn mlwe_parameter_preset(self) -> MlweParameterPreset`, `const fn binding_regime(self) -> AbdlopBindingRegime`, `const fn primary_verifier_form(self) -> VerifierForm`, and `const fn admits_verifier_form(self, verifier_form: VerifierForm) -> bool` (admitting the preset's pure-PQ `Lnp22VeCat{3,5}Regime{B,A}` form plus `AlternativeDConjunctiveRegime{B,A}` on the matching Category 5 `Regime B` or `Regime A` presets).
//!   - `Lnp22VeHintInvariantKind` (`ErasedRzLinear`, `PlantedBezoutOrthogonal`, spellings `"erased_rz_linear"` and `"planted_bezout_orthogonal"`, tags `1_u8` and `2_u8`, admission return `Lnp22VeHintInvariantKindTryFromNameReturn`) with `const fn exact_norm_claim_count(self) -> usize` (`7`, `5`) and `const fn claim_kinds(self) -> &'static [Lnp22VeExactNormClaimKind]`.
//!   - `Lnp22VeExactNormClaimKind` (`HeadSyndromeAHead`, `FullCredentialVector`, `ScalarHintB1`, `LinearInvariantPhi1`, `LinearInvariantPhi2`, `OrthogonalInvariantWPerp`, `EnvelopeKemCoins`, `StreamMaskNoise`, spellings `"head_syndrome_a_head"`..=`"stream_mask_noise"`, tags `1_u8..=8_u8`, admission return `Lnp22VeExactNormClaimKindTryFromNameReturn`).
//!   - `Lnp22VeWireSection` (`CommitmentFrame`, `ProjectedRangeResponse`, `TraceGarbageEvaluations`, `QuadraticMaskDifference`, `HighBitsMaskedRound`, `OpeningVectorZ1`, `OpeningVectorZ2`, `CompressionHints`, `SymmetricChallenge`, spellings `"commitment_frame"`..=`"symmetric_challenge"`, tags `1_u8..=9_u8`, admission return `Lnp22VeWireSectionTryFromNameReturn`) typing wire-section byte-length and unpacking refusals without holding closed-set names as text.
//! - Validated parameter, public-relation, prepared-statement, secret-witness, proof-transcript, and pre-effect recovery value objects:
//!   - `Lnp22VeExactNormBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, constructed exclusively via `Lnp22VeExactNormBounds::try_new(params: Lnp22VeExactNormBoundsConstructorParams) -> Lnp22VeExactNormBoundsTryNewReturn`, exposing `max_a_head_linf`, `max_credential_linf`, `max_coset_r_linf`, `max_a_head_l2_squared`, `max_credential_l2_squared`, `max_b1_l2_squared`, `max_phi1_l2_squared`, `max_phi2_l2_squared`, `max_w_perp_l2_squared`, `max_kem_coins_l2_squared`, and `max_stream_noise_l2_squared`).
//!   - `Lnp22VeParameterSet` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed exclusively via `Lnp22VeParameterSet::try_new(params: Lnp22VeParameterSetConstructorParams) -> Lnp22VeParameterSetTryNewReturn` or `Lnp22VeParameterSet::from_preset(preset: Lnp22VeParameterPreset) -> Lnp22VeParameterSetTryNewReturn`):
//!     Exposes `capability_choice`, `primary_verifier_form`, `binding_regime`, `hint_invariant_kind`, `payload_ring`, `abdlop`, `module_rank`, `e_rest_len`, `nu_env`, `kem_message_scale`, `max_kem_noise`, `norm_bounds`, `max_rejection_trials`, `z1_signed_pack_bits`, `z2_signed_pack_bits`, `projection_signed_pack_bits`, `hint_signed_pack_bits`, `challenge_signed_pack_bits`, `encoded_proof_byte_length`, `admits_verifier_form`,
//!     and associated four-slot `decode_proof_transcript` generic over `R: ILatticeRingCapability, A: IAbdlopCommitmentCapability` over `(&DecodeProofTranscriptDeps<'_, R, A>, DecodeProofTranscriptParams, DecodeProofTranscriptPayload<'_>) -> DecodeProofTranscriptReturn` so sibling `lnp22_ve_verifier` unpacks fixed-width transcripts using only [`crate::ntt_ring`] and [`crate::abdlop_commitment`].
//!   - `Lnp22VePublicHintRelation` (`Clone`, `Debug`, `PartialEq`, `Eq`, enumerating `ErasedRzLinear { z_top: Vec<SignedPolynomial>, m2_hint: SignedPolynomial }` and `PlantedBezoutOrthogonal { d_pub: Vec<SignedPolynomial>, self_adjoint_gd: SignedPolynomial }`, constructed exclusively via `Lnp22VePublicHintRelation::try_new(params: Lnp22VePublicHintRelationConstructorParams) -> Lnp22VePublicHintRelationTryNewReturn`, exposing `kind(&self) -> Lnp22VeHintInvariantKind` and polynomial slices over [`crate::ntt_ring`] types alone).
//!   - `Lnp22VePublicParameters` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed exclusively via `Lnp22VePublicParameters::try_new(params: Lnp22VePublicParametersConstructorParams) -> Lnp22VePublicParametersTryNewReturn`):
//!     Exposes `parameter_set`, `parameter_set_digest`, `abdlop_matrix_seed`, `abdlop_matrix`, `a_rest_rows`, `target_syndrome_u`, `public_hint_relation`, and associated four-slot `prepare_delivery_statement` generic over `R: ILatticeRingCapability` over `(&PrepareStatementWithRingDeps<'_, R>, PrepareDeliveryStatementParams, PrepareDeliveryStatementPayload<'_>) -> PrepareDeliveryStatementReturn` so sibling `lnp22_ve_verifier` prepares and validates public delivery statements without importing `c12_mp_kem`, `mlwe_envelope_pop`, or `credential_forms`.
//!   - `Lnp22VePreparedStatement` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed exclusively via `Lnp22VePreparedStatement::try_new(params: Lnp22VePreparedStatementConstructorParams) -> Lnp22VePreparedStatementTryNewReturn`, exposing `parameter_set`, `statement_form`, `statement_version`, `verifier_form`, `credential_form`, `identity_scope`, `purpose`, `parameter_set_digest`, `shared_t3_context_digest`, `matrix_seed_b`, `matrix_b0_rows`, `matrix_b0_transpose_rows`, `public_vector_tb`, `stream_matrix_rows`, `u_kem`, `v_kem`, `ct_pay`, and `transcript_statement_bytes`).
//!   - Zeroize-on-drop secret witness `Lnp22VeDeliveryWitness` (`!Copy`, `Clone`, constructed exclusively via `Lnp22VeDeliveryWitness::try_new(params: Lnp22VeDeliveryWitnessConstructorParams) -> Lnp22VeDeliveryWitnessTryNewReturn`, holding `parameter_set`, `witness_origin`, `a_head`, `e_rest`, `coset_perturbation_r: Option<SignedPolynomial>`, `b_eph_pos`, `b_eph_neg`, `s_eph`, `r_kem_0`, `e_kem_0`, `e_kem_1`, and `e_str`, redacting all secret polynomial coefficients in `Debug`/`Display`, scrubbing private buffers via `zeroize::Zeroize` on `Drop`, and implementing `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`).
//!   - Behind `#[cfg(test)]`, private thread-local `Drop` observers for `Lnp22VeDeliveryWitness` are gated by thread-local `ARMED: std::cell::Cell<bool>` initialized to `false` and bounded at `MAX_SCRUBBED_OBSERVATIONS` (`64`): `clear_scrubbed_observations` sets `ARMED` to `true`, clears the snapshot store, and returns a `#[must_use]` `ScrubbedObservationGuard` whose `Drop` resets `ARMED` to `false` and empties the store on scope exit or panic unwind, each `observe_*` hook returns immediately without copying or retaining dropped witness polynomial buffers when `ARMED` is `false`, and `take_*` resets `ARMED` to `false` and drains the store so non-zeroization test workloads retain zero dropped-buffer snapshots outside armed assertion windows.
//!   - Public verified-structure transcript `Lnp22VeProofTranscript` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed exclusively via `Lnp22VeProofTranscript::try_new(params: Lnp22VeProofTranscriptConstructorParams) -> Lnp22VeProofTranscriptTryNewReturn`, exposing `parameter_set`, `verifier_form`, `purpose`, `round_challenge_digests`, `commitment`, `projected_response`, `trace_garbage_evaluations`, `quadratic_mask_difference`, `w_high_in_regime_b`, `opening_response`, `challenge`, `commitment_and_opening_bytes`, and `to_proof_view(&self) -> Lnp22VeProofView`).
//!   - Move-only `!Clone`, `!Copy` pre-effect recovery carrier `RecoveredLnp22VeProvingInputs` (`{ witness_product: ReissueWitnessProduct, wrap_coins_product: WrapCoinsProduct, proving_coin: SingleUseWrapper }`, form-descriptor-only `Debug`/`Display`, `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, `Eq`) and recovery error `Lnp22VeSingleUseProvingError` (`Send + Sync + 'static`, holding `reason: Lnp22VeProverError` and `unconsumed: RecoveredLnp22VeProvingInputs`, exposing `reason(&self) -> &Lnp22VeProverError`, `into_unconsumed(self) -> RecoveredLnp22VeProvingInputs`, form-descriptor-only `Debug`/`Display`, `std::error::Error::source`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, `Eq`).
//! - Cohesive algebraic-capability trait `ILnp22VeProverCapability: Send + Sync` (implemented by stateless `Lnp22VeProverEngine<R = LatticeRingEngine, A = AbdlopCommitmentEngine<R, DiscreteGaussianEngine>, E = MlweEnvelopePopEngine<R, DiscreteGaussianEngine, A>>`, constructed via `Lnp22VeProverEngine::new(params: Lnp22VeProverEngineConstructorParams<R, A, E>) -> Lnp22VeProverEngine<R, A, E>` for `R: ILatticeRingCapability, A: IAbdlopCommitmentCapability, E: IMlweEnvelopePopCapability`) exposing fixed 3-arity methods `(&self, params, payload) -> <Method>Return` with checked integer arithmetic, zero IEEE-754 floating-point operations, zeroized working buffers, and zero numeric `as` casts:
//!   - Public parameter-set and `1`-step unchained statement preparation: `prepare_public_parameters` and `prepare_delivery_statement`;
//!   - Non-consuming witness extraction and `4`-round `E84` QROM Fiat–Shamir proving (`Regime B`, `Regime A`, and `Alternative D`): `extract_delivery_witness` and `prove_unchained_delivery`;
//!   - Pure-PQ single-use end-to-end delivery proving with `CD-08` grant gating and pre-effect move recovery: `prove_single_use_delivery`;
//!   - Fixed-width transcript serialization and boundary product assembly: `encode_proof_transcript`, `decode_proof_transcript`, and `assemble_delivery_proof_product`.
//! - Secret-free uniquely owned thread-safe error `Lnp22VeProverError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, omitting raw secret bytes, witness coefficients, and secret witness `L2` norms while carrying collaborator errors intact under noun-named variants with zero shared prefix or suffix):
//!   - Local closed-set, parameter, statement, witness, and QROM variants: `UnknownParameterPresetName`, `UnknownHintInvariantKindName`, `UnknownExactNormClaimKindName`, `UnknownWireSectionName`, `PrimaryDegreeRequired`, `ModulusSplittingNotFiveModEight`, `UnsupportedVerifierForm`, `UnsupportedCredentialForm`, `CategoryVerifierMismatch`, `BindingRegimeMismatch`, `HintInvariantKindMismatch`,
//!     `ModuleRankOutOfBounds`, `CredentialTailDimensionOutOfBounds`, `RecipientRankOutOfBounds`, `AbdlopConfigurationInvalid`, `ExactNormThresholdInvalid`, `WrapFreeModulusTooSmall`, `RejectionBudgetOutOfBounds`, `ProofWireWidthOutsideProductBounds`,
//!     `ZeroParameterSetDigest`, `ParameterSetMismatch`, `ParameterSetDigestMismatch`, `IdentityScopeMismatch`, `HolderAssistedGrantRefusedForEntitlement`, `PurposeDisallowedForStatement`, `WitnessOriginMismatch`, `MissingSharedT3ContextDigest`, `UnexpectedSharedT3ContextDigest`,
//!     `SeedByteLengthOutOfBounds`, `SingleUseCoinNotSecret`, `TranscriptContextExceedsMaximum`, `VectorLengthMismatch`, `PolynomialDegreeMismatch`,
//!     `DegenerateZeroPublicComponent`, `DegenerateZeroWitnessMaterial`, `CosetPerturbationOutOfBounds`, `AHeadInfinityBoundExceeded`, `CredentialSyndromeMismatch`, `CredentialNormBoundExceeded`, `HintInvariantNormExceeded`, `EnvelopeCiphertextWitnessMismatch`,
//!     `ParallelRepetitionForbidden`, `ProvingRejectionBudgetExhausted`, `RoundChallengeDigestZero`, `DuplicateRoundChallengeDigest`, `InvalidProofTranscriptEncoding`, and `ProofChallengeMismatch`;
//!   - Intact collaborator variants: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `CredentialForms(CredentialFormsError)`, `EnvelopeForms(EnvelopeFormsError)`, `DeliveryStatements(DeliveryStatementsError)`, `LatticeRing(LatticeRingError)`, `DiscreteGaussian(DiscreteGaussianError)`, `C12MpKem(C12MpKemError)`, `AbdlopCommitment(AbdlopCommitmentError)`, and `MlweEnvelopePop(MlweEnvelopePopError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`Default`, hand-implemented without `T: Default` on generic structs), `build_*` builders for every owned struct, value object, params, payload, recovery carrier, error, and success-return type (handing borrowed references, move-only single-use products and wrappers, and generic capability handles ahead of `overrides` in field order), and deterministic `SHAKE256`-seeded Category 3 and Category 5 (`CompressingRegimeB` and `StatisticallyBindingRegimeA`, pure-PQ and `Alternative D`, `ErasedRzLinear` and `PlantedBezoutOrthogonal`) statement-and-proof fixture builders (`Lnp22VeSeededDeliveryFixture`, `Lnp22VeSeededDeliveryWithSingleUse`, `build_seeded_lnp22_ve_delivery_fixture`, `build_seeded_lnp22_ve_delivery_fixture_with_single_use`, `build_seeded_planted_bezout_delivery_fixture`).
//!   - Reusable four-slot algebraic conformance runner `run_lnp22_ve_prover_conformance` generic over `C: ILnp22VeProverCapability` (`Lnp22VeProverConformanceReturn = Result<Lnp22VeProverConformanceSuccessReturn, Lnp22VeProverConformanceError>`) over `Lnp22VeProverConformanceDeps<'_, C>`, `Lnp22VeProverConformanceParams`, `Lnp22VeProverConformancePayload`, `Lnp22VeProverConformanceRegressionCase`, and closed `Lnp22VeConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`: `PublicParametersAndStatementDeterminism`, `RegimeBUnchainedAllPurposesCompleteness`, `RegimeAStatisticallyBindingCompleteness`, `AlternativeDSharedT3TranscriptBinding`, `ExactZeroSlackNormAndTamperRefusal`, `ZeroOuterParallelRepetitionAndStageOrder`, `SingleUsePreEffectMoveRecoveryAndGrantGate`, `SecretRedactionAndZeroization`).
//! - External deterministic `criterion` microbenchmark `src/lnp22_ve_prover/bench.rs` (`[[bench]] name = "lnp22_ve_prover"`, `harness = false`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs` and exercising only the public and `test-support` surface) measuring synchronous CPU and throughput of `prove_unchained_delivery` across Category 3 `CompressingRegimeB` `ErasedRzLinear` and `PlantedBezoutOrthogonal`.
//!
//! Branches (`Lnp22VeParameterPreset`, `Lnp22VeHintInvariantKind`, `Lnp22VeExactNormClaimKind`, and `Lnp22VeWireSection` metadata, projections, and boundary admission):
//! - `BRANCH-CLOSED-IDENTIFIER-METADATA`: Condition: any closed variant of `Lnp22VeParameterPreset`, `Lnp22VeHintInvariantKind`, `Lnp22VeExactNormClaimKind`, or `Lnp22VeWireSection` is queried via `name`, `tag`, `c12_preset_profile`, `mlwe_parameter_preset`, `binding_regime`, `primary_verifier_form`, `admits_verifier_form`, `exact_norm_claim_count`, or `claim_kinds`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling, nonzero `u8` tag (`1_u8..=N_u8`), paired `C12MpPresetProfile` and `MlweParameterPreset`, `AbdlopBindingRegime`, `VerifierForm` admission (`Lnp22VeCat{3,5}Regime{B,A}`, plus `AlternativeDConjunctiveRegime{B,A}` on Category 5 presets of matching regime), or ordered exact-norm claim slice (`7` on `ErasedRzLinear`; `5` on `PlantedBezoutOrthogonal`).
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str` spelling, nonzero `u8` tag, `bool`, `usize`, closed identifier, or `&'static [Lnp22VeExactNormClaimKind]`.
//! - `BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN`: Condition: boundary `name` matches one canonical spelling in `ALL` of `Lnp22VeParameterPreset`, `Lnp22VeHintInvariantKind`, `Lnp22VeExactNormClaimKind`, or `Lnp22VeWireSection`.
//!   Decision: total spelling scan matches the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)` for `name`.
//! - `BRANCH-CLOSED-IDENTIFIER-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed with the identifier's typed refusal variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`UnknownParameterPresetName`, `UnknownHintInvariantKindName`, `UnknownExactNormClaimKindName`, or `UnknownWireSectionName`).
//!
//! Branches (`Lnp22VeExactNormBounds::try_new`, `Lnp22VeParameterSet::try_new`, and `Lnp22VeParameterSet::from_preset`):
//! - `BRANCH-NORM-BOUNDS-INVALID`: Condition: `Lnp22VeExactNormBounds::try_new` receives `max_a_head_linf == 0`, `max_a_head_linf > (params.modulus - 1) / 2`, `max_credential_linf < max_a_head_linf`, `max_credential_linf > (params.modulus - 5) / 16`, `max_coset_r_linf == 0`, `max_coset_r_linf > MAX_SECRET_PACKED_BOUND`, any zero `u128` squared `L2` bound, `max_a_head_l2_squared > ((params.modulus - 1) / 2)^2`, or `max_credential_l2_squared > ((params.modulus - 5) / 16)^2`.
//!   Decision: checked `u128` threshold guards refuse zero, unordered, or wraparound-prone `a_head` and `8 * e_{rest}` amplitude or squared `L2` bounds (`X29`).
//!   Dependency: none.
//!   Outcome: returns `Err(Lnp22VeProverError::ExactNormThresholdInvalid)`.
//! - `BRANCH-NORM-BOUNDS-VALID`: Condition: all `L_∞` and squared `L_2` thresholds in `Lnp22VeExactNormBounds::try_new` are positive, ordered, and within `mod^± p` `a_head` and `8 * e_{rest} + e_{str}` wrap-free ceilings.
//!   Decision: admits the exact integer (`c_bar = 1, α_slack = 1`) norm-bound bundle.
//!   Dependency: none.
//!   Outcome: returns `Ok(Lnp22VeExactNormBounds)`.
//! - `BRANCH-PARAMETER-SET-RING-FORM-OR-DIMENSION-INVALID`: Condition: `params.payload_ring.degree() != CyclotomicDegree::Primary256`, `params.payload_ring.splitting_kind() != ModulusSplittingKind::FiveModEight`, `!params.primary_verifier_form.uses_lattice_verifier()` or `params.primary_verifier_form.is_conjunctive_hybrid()`, `params.primary_verifier_form.capability_choice() != params.capability_choice`, `params.primary_verifier_form.is_statistically_binding_regime_a() != (params.abdlop.regime() == AbdlopBindingRegime::StatisticallyBindingRegimeA)`, `params.module_rank` lies outside `3..=63`, `params.e_rest_len` lies outside `3..=96`, or `params.nu_env` lies outside `3..=8`.
//!   Decision: validates `Primary256` `FiveModEight` prime ring structure, pure-PQ `Lnp22Ve` primary `VerifierForm`, category and `AbdlopBindingRegime` alignment, and `C12-MP` / `Module-LWE` rank and tail dimensions in order.
//!   Dependency: `PrimeRingDescriptor::degree`, `PrimeRingDescriptor::splitting_kind`, `VerifierForm::uses_lattice_verifier`, `VerifierForm::is_conjunctive_hybrid`, `VerifierForm::capability_choice`, `VerifierForm::is_statistically_binding_regime_a`, `AbdlopParameterSet::regime`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`PrimaryDegreeRequired`, `ModulusSplittingNotFiveModEight`, `UnsupportedVerifierForm`, `CategoryVerifierMismatch`, `BindingRegimeMismatch`, `ModuleRankOutOfBounds`, `CredentialTailDimensionOutOfBounds`, or `RecipientRankOutOfBounds`).
//! - `BRANCH-PARAMETER-SET-ABDLOP-SCALE-OR-WIRE-INVALID`: Condition: ring, form, and dimensions validate, and checked base-`3` `kem_message_scale = p / 3^{nu_env}` fails `2 * (8 * nu_env * 256 + 2) < kem_message_scale`, `params.abdlop` is not `Primary256` `CompositeCrt` with primary factor equal to `params.payload_ring`, `ajtai_cols_m1() != module_rank + 2 * e_rest_len + 4 * nu_env + 1 + hint_invariant_kind.exact_norm_claim_count()`, `bdlop_rows_ell() != projection_rows() / 256 + garbage_boost_lambda() / 2 + 2`, `projection_rows() + 256 + exact_norm_claim_count() > MAX_EVALUATION_RELATIONS`, `StatisticallyBindingRegimeA` `stat_binding_b_bar` is `< max_credential_linf`, any active claim violates `3 * bound_squared + max_projection_l2_squared < q` (`X29`), `max_rejection_trials` lies outside `1..=256`, or precomputed `encoded_proof_byte_length` falls outside `16_384..=524_288` (`CompressingRegimeB`) or `32_768..=1_048_576` (`StatisticallyBindingRegimeA`).
//!   Decision: enforces zero-error KEM scale, `p | q` composite CRT embedding, exact Ajtai/BDLOP witness and `RO2` evaluation arities, `Regime A` `B_bar` witness dominance, `E77` Theorem 5.3 wrap-free integer lifting across every active claim, bounded rejection budget, and fixed-width [`protocol_products::delivery_statements`] proof byte bounds.
//!   Dependency: `PrimeRingDescriptor::modulus`, `AbdlopParameterSet::modulus_ring`, `AbdlopModulusRing::is_composite_crt`, `AbdlopModulusRing::modulus`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`AbdlopConfigurationInvalid`, `WrapFreeModulusTooSmall`, `RejectionBudgetOutOfBounds`, or `ProofWireWidthOutsideProductBounds`).
//! - `BRANCH-PARAMETER-SET-VALID-AND-PRESETS`: Condition: `Lnp22VeParameterSet::try_new` receives parameters satisfying all ring, form, dimension, `p | q` `ABDLOP`, wrap-free exact-norm, trial-budget, and fixed-width proof byte bounds, or `Lnp22VeParameterSet::from_preset` is called on any closed `Lnp22VeParameterPreset` variant.
//!   Decision: `from_preset` instantiates the verified `E93` `PrimeRingDescriptor`, `CompositeCrtRingDescriptor` (`q = p * q_2`), `Lnp22VeExactNormBounds`, and `CompressingRegimeB` or `StatisticallyBindingRegimeA` `AbdlopParameterSet` and delegates to `try_new`, caching exact bit-packing widths and secret-independent `encoded_proof_byte_length`.
//!   Dependency: `PrimeRingDescriptor::try_new`, `CompositeCrtRingDescriptor::try_new`, `GaussianWidth::try_new`, `AbdlopModulusRing::try_new`, `AbdlopParameterSet::try_new`, `Lnp22VeExactNormBounds::try_new`.
//!   Outcome: returns `Ok(Lnp22VeParameterSet)`.
//!
//! Branches (`Lnp22VePublicHintRelation::try_new`, `Lnp22VePublicParameters::try_new`, `Lnp22VePreparedStatement::try_new`, `Lnp22VeDeliveryWitness::try_new`, `Lnp22VeProofTranscript::try_new`, `to_proof_view`, secret redaction/zeroization, recovery error, and `Lnp22VeProverError::fmt`):
//! - `BRANCH-VALUE-OBJECT-CONSTRUCTOR-REFUSAL`: Condition: `Lnp22VePublicHintRelation::try_new`, `Lnp22VePublicParameters::try_new`, `Lnp22VePreparedStatement::try_new`, `Lnp22VeDeliveryWitness::try_new`, or `Lnp22VeProofTranscript::try_new` receives a mismatched parameter set or `Lnp22VeHintInvariantKind`, all-zero `parameter_set_digest` / `abdlop_matrix_seed` / `matrix_seed_b`, wrong vector arity or degree/modulus descriptor, missing or unexpected `shared_t3_context_digest` or `coset_perturbation_r`, out-of-bounds witness coefficients (`|a_head| > max_a_head_linf`, `|e_rest| > max_credential_linf`, `|r| > max_coset_r_linf`, `b_eph_{pos,neg} ∉ {0, 1}`, `s_eph != b_eph_pos - b_eph_neg`, or `|(r_kem_0, e_kem_0, e_kem_1, e_str)| > 2`), all-zero public or witness material, zero or duplicate or mis-ordered `round_challenge_digests`, `w_high_in_regime_b` presence disagreeing with `CompressingRegimeB`, or `commitment_and_opening_bytes.len() != encoded_proof_byte_length()`.
//!   Decision: validates structural arities, descriptors, non-zero digests, `WitnessOrigin` and `shared_t3_context_digest` rules, constant-time secret amplitude bounds, `4`-stage `E84` digest order and uniqueness, and exact fixed-width proof byte length, zeroizing rejected secret witness vectors in place before returning.
//!   Dependency: `RingPolynomial::ring`, `SignedPolynomial::degree`, `AbdlopRingElement::modulus_ring`, `QromChainingDigest::stage`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes any rejected secret buffers and returns `Err(Lnp22VeProverError)`.
//! - `BRANCH-VALUE-OBJECT-CONSTRUCTOR-VALID`: Condition: constructor inputs satisfy all parameter-set, digest, dimension, ring/degree, `WitnessOrigin`, constant-time amplitude, `4`-stage `E84` digest, and fixed-width transcript invariants.
//!   Decision: moves validated polynomials, matrices, digests, and canonical byte buffers into private custody (`zeroize`-on-drop for `Lnp22VeDeliveryWitness`), with `Lnp22VeProofTranscript::to_proof_view` projecting `Lnp22VeProofView` (`verifier_form`, `purpose`, `round_challenge_digests`, `abdlop_commitment_and_opening_bytes`).
//!   Dependency: none.
//!   Outcome: returns `Ok` holding the constructed `Lnp22VePublicHintRelation`, `Lnp22VePublicParameters`, `Lnp22VePreparedStatement`, `Lnp22VeDeliveryWitness`, or `Lnp22VeProofTranscript` (or `Lnp22VeProofView` on `to_proof_view`).
//! - `BRANCH-SECRET-WITNESS-AND-RECOVERY-REDACTED-ZEROIZED-CT-EQ`: Condition: `Lnp22VeDeliveryWitness`, `RecoveredLnp22VeProvingInputs`, or `Lnp22VeSingleUseProvingError` is formatted via `Debug`/`Display`, drops (inside or outside an armed `#[cfg(test)]` `clear_*`..`take_*` zeroization assertion window), is queried via `reason` / `std::error::Error::source` / `into_unconsumed`, or is compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug`/`Display` emit non-secret `WitnessOrigin`, dimensions, form descriptors, or `reason` alone without reading secret coefficients or bytes; `Drop` scrubs all private `SignedPolynomial` buffers via `zeroize::Zeroize` alongside single-use product and wrapper drop clearing while `#[cfg(test)]` `observe_*` hooks check thread-local `ARMED: std::cell::Cell<bool>` (`false` by default, armed with a `#[must_use]` `ScrubbedObservationGuard` by `clear_*` whose `Drop` disarms and empties the `MAX_SCRUBBED_OBSERVATIONS`-bounded store on scope exit or unwind, and reset `false` with store drain by `take_*`) and return immediately without copying when `ARMED` is `false`; `reason` and `source` borrow `&self.reason` while `into_unconsumed` recovers `RecoveredLnp22VeProvingInputs` by move; and test-only `ct_eq`/`eq` compare metadata and secret fields in constant time without early branching.
//!   Dependency: `zeroize::Zeroize::zeroize`, `subtle::ConstantTimeEq::ct_eq`, `SingleUseWrapper::fmt`.
//!   Outcome: writes secret-free diagnostics, zeroes released memory on drop (recording post-scrub snapshots during armed `#[cfg(test)]` `clear_*`..`take_*` assertion windows and retaining zero dropped-buffer snapshots when `ARMED` is `false`), recovers all three unconsumed single-use inputs by move, or returns constant-time equality result.
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE`: Condition: any `Lnp22VeProverError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free bounds, dimensions, wire sections, or canonical identifier spellings (or delegates intact to inner error `Display`) and returns `Some(inner)` across all `10` collaborator error variants (`SecretWrapper`, `SingleUseWrapper`, `CredentialForms`, `EnvelopeForms`, `DeliveryStatements`, `LatticeRing`, `DiscreteGaussian`, `C12MpKem`, `AbdlopCommitment`, `MlweEnvelopePop`) and `None` on local variants.
//!   Dependency: `Lnp22VeParameterPreset::name`, `Lnp22VeHintInvariantKind::name`, `Lnp22VeExactNormClaimKind::name`, `Lnp22VeWireSection::name`, `VerifierForm::name`, `CredentialForm::name`, `DeliveryPurpose::name`.
//!   Outcome: writes a secret-free diagnostic message or returns the intact optional error source.
//!
//! Branches (`Lnp22VeProverEngine::new`, `prepare_public_parameters`, `prepare_delivery_statement`, `Lnp22VePublicParameters::prepare_delivery_statement`, and `extract_delivery_witness`):
//! - `BRANCH-ENGINE-NEW`: Condition: caller supplies `Lnp22VeProverEngineConstructorParams { lattice_ring, abdlop_commitment, mlwe_envelope_pop }`.
//!   Decision: constructs stateless deterministic `Lnp22VeProverEngine<R, A, E>` holding only the injected ring, `ABDLOP` commitment, and `Module-LWE` envelope capability engines its methods call.
//!   Dependency: none.
//!   Outcome: returns `Lnp22VeProverEngine<R, A, E>`.
//! - `BRANCH-PREPARE-PUBLIC-PARAMETERS-REFUSAL`: Condition: `payload.c12_public_parameters` disagrees with `params.parameters` in `PrimeRingDescriptor`, `module_rank`, `e_rest_len`, `Lnp22VeHintInvariantKind`, or `AlgebraicCapabilityChoice`, carries an all-zero `pp_binding_digest` or all-zero `A_{rest}` / `u` component, or optional `payload.parameter_set_product` fails `ParameterSetProduct::decode_receipt` or disagrees on `credential_form`, `identity_scope`, `parameter_set_digest == pp_binding_digest`, or packed public bytes.
//!   Decision: validates `C12-MP` public parameter dimensions, hint kind, non-zero digest, and optional `ParameterSetProduct` receipt binding ahead of `ABDLOP` matrix expansion.
//!   Dependency: `C12MpPublicParameters::descriptor`, `C12MpPublicParameters::pp_binding_digest`, `ParameterSetProduct::decode_receipt`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`ParameterSetMismatch`, `HintInvariantKindMismatch`, `ZeroParameterSetDigest`, `ParameterSetDigestMismatch`, `CredentialForms`, or `DegenerateZeroPublicComponent`).
//! - `BRANCH-PREPARE-PUBLIC-PARAMETERS-SUCCESS`: Condition: `payload.c12_public_parameters` (and optional `payload.parameter_set_product`) matches `params.parameters` in prime ring, dimensions, hint kind, and `64`-byte `pp_binding_digest`.
//!   Decision: extracts non-identity `A_{rest} = [A'_bar | A_{gad} | A_1] ∈ R_p^{ν × e_rest_len}`, `target_syndrome_u ∈ R_p^ν`, and `Lnp22VePublicHintRelation` (`ErasedRzLinear` or `PlantedBezoutOrthogonal`), derives non-zero `32`-byte `abdlop_matrix_seed` from `pp_binding_digest` under `LNP22_VE_ABDLOP_MATRIX_DOMAIN_TAG` via `tiny_keccak::Shake::v256`, expands `AbdlopPublicMatrix` via `IAbdlopCommitmentCapability::expand_public_matrix`, and constructs `Lnp22VePublicParameters`.
//!   Dependency: `tiny_keccak::Shake::v256`, `IAbdlopCommitmentCapability::expand_public_matrix`, `Lnp22VePublicHintRelation::try_new`, `Lnp22VePublicParameters::try_new`.
//!   Outcome: returns `Ok(PreparePublicParametersSuccessReturn { public_parameters })`.
//! - `BRANCH-PREPARE-STATEMENT-FORM-OR-RECEIPT-REFUSAL`: Condition: on `ILnp22VeProverCapability::prepare_delivery_statement` or `Lnp22VePublicParameters::prepare_delivery_statement`, `*payload.public_parameters.parameter_set() != params.parameters`, `payload.statement_product` carries a non-lattice `ChainedSchnorr*` form or a `VerifierForm` refused by `params.parameters.admits_verifier_form`, `payload.statement_product.decode_receipt` fails, `common.parameter_set_digest` differs from `payload.public_parameters.parameter_set_digest()`, `common.purpose == DeliveryPurpose::Grant` under `IdentityScope::Entitlement`, `shared_t3_context_digest` is missing on `AlternativeDConjunctive` or present on `UnchainedLnp22`, or embedded `recipient_public_key` / `new_envelope` fails receipt decoding or `ILatticeRingCapability::unpack_bit_packed_polynomial` (or unpacks to zero `matrix_seed_b`, zero `t_B`, or zero `(ct_kem, ct_pay)`).
//!   Decision: checks parameter-set equality, `VerifierForm` admission, `DeliveryStatementProduct::decode_receipt`, `parameter_set_digest` binding, `CD-08` grant scope gating, `shared_t3_context_digest` presence, and embedded `Module-LWE` public-key and ciphertext unpacking before framing the `E84` transcript (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `Lnp22VeParameterSet::admits_verifier_form`, `DeliveryStatementProduct::decode_receipt`, `EnvelopePublicKeyProduct::decode_receipt`, `EnvelopeProduct::decode_receipt`, `ILatticeRingCapability::unpack_bit_packed_polynomial`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`ParameterSetMismatch`, `UnsupportedVerifierForm`, `CategoryVerifierMismatch`, `BindingRegimeMismatch`, `DeliveryStatements`, `ParameterSetDigestMismatch`, `HolderAssistedGrantRefusedForEntitlement`, `MissingSharedT3ContextDigest`, `UnexpectedSharedT3ContextDigest`, `EnvelopeForms`, `LatticeRing`, or `DegenerateZeroPublicComponent`).
//! - `BRANCH-PREPARE-STATEMENT-SUCCESS`: Condition: `payload.statement_product` decodes cleanly to an admitted pure-PQ `UnchainedLnp22Cat{5,3}Regime{B,A}Asset` (`Mint`, `Resale`, `Grant`, or `Replacement`) or Category 5 `AlternativeDConjunctiveRegime{B,A}{Mint,Transfer}` view matching `payload.public_parameters`, and embedded `Module-LWE` `(matrix_seed_b, t_B)` and `E_n = (u_{kem}, v_{kem}, ct_{pay})` unpack cleanly.
//!   Decision: expands `B_0 ∈ R_p^{nu_env × nu_env}` (`MLWE_B0_DOMAIN_TAG`) and `A_{str} ∈ R_p^{e_rest_len × nu_env}` (`MLWE_A_STR_DOMAIN_TAG`) over `parameter_set_digest` and `matrix_seed_b`, and frames injective `u32be`-length-prefixed `transcript_statement_bytes` under `LNP22_VE_STATEMENT_FRAME_TAG` binding every header code, `DeliveryStatementCommonContext` field, optional `shared_t3_context_digest` and dual sub-frame bytes, `parameter_set_digest`, `abdlop_matrix_seed`, `(matrix_seed_b, public_vector_t_b)`, and `(kem_ciphertext_ct_kem, payload_stream_ct_pay)` with zero `E_o` chaining on pure-PQ statements (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `DeliveryStatementProduct::decode_receipt`, `EnvelopePublicKeyProduct::decode_receipt`, `EnvelopeProduct::decode_receipt`, `tiny_keccak::Shake::v256`, `ILatticeRingCapability::unpack_bit_packed_polynomial`, `ILatticeRingCapability::ntt_forward`, `Lnp22VePreparedStatement::try_new`.
//!   Outcome: returns `Ok(PrepareDeliveryStatementSuccessReturn { prepared_statement })`.
//! - `BRANCH-EXTRACT-WITNESS-REFUSAL`: Condition: `payload.public_parameters` or `payload.prepared_statement` disagrees with `params.parameters`, borrow-only `ReissueWitnessProduct::decode_receipt` or `WrapCoinsProduct::decode_receipt` (or algebraic `&C12MpMintWitness` / `&C12MpTransferWitness` + `&MlweSampledWrapCoins`) disagrees on `WitnessOrigin` (`prepared_statement.purpose().witness_origin()`), `CredentialForm`, `IdentityScope`, or `parameter_set_digest`, or `prepared_statement.purpose() == DeliveryPurpose::Grant` fails `IdentityScope::admits_holder_assisted_grant()`;
//!   or unpacked `e_{rest}`, optional `coset_perturbation_r`, or `MlweSampledWrapCoins` violates amplitude or non-zero bounds, `a_head = center_lift(u - A_{rest} · e_{rest} mod p)` exceeds `max_a_head_linf` or `max_a_head_l2_squared`, `(a_head, e_{rest})` exceeds `max_credential_l2_squared` or `∞`-hop hint bounds (`(b_1, Φ_1, Φ_2)` or `w_⊥`), or re-evaluating `(u_{kem}, v_{kem}, ct_{pay})` from `(e_{rest}, wrap_coins)` disagrees with `prepared_statement` in constant time.
//!   Decision: borrow-inspects product wrappers without consuming any `SingleUseWrapper`, checks `WitnessOrigin`, `CD-08` grant scope, `a_head` reconstruction, exact `C12-MP` `∞`-hop norm bounds (`X29`), and constant-time `E_n` ciphertext reproduction via `subtle::ConstantTimeEq`, and scrubs all unpacked temporary secret vectors via `zeroize::Zeroize` on failure.
//!   Dependency: `ReissueWitnessProduct::decode_receipt`, `WrapCoinsProduct::decode_receipt`, `IMlweEnvelopePopCapability::unpack_wrap_coins`, `ILatticeRingCapability::unpack_secret_polynomials`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::center_lift`, `ILatticeRingCapability::vector_norms`, `subtle::ConstantTimeEq::ct_eq`, `zeroize::Zeroize::zeroize`.
//!   Outcome: leaves any borrowed `SingleUseWrapper` unconsumed, scrubs working buffers, and returns `Err(Lnp22VeProverError)` (`ParameterSetMismatch`, `WitnessOriginMismatch`, `ParameterSetDigestMismatch`, `IdentityScopeMismatch`, `HolderAssistedGrantRefusedForEntitlement`, `CredentialForms`, `EnvelopeForms`, `MlweEnvelopePop`, `LatticeRing`, `CosetPerturbationOutOfBounds`, `AHeadInfinityBoundExceeded`, `CredentialSyndromeMismatch`, `CredentialNormBoundExceeded`, `HintInvariantNormExceeded`, or `EnvelopeCiphertextWitnessMismatch`).
//! - `BRANCH-EXTRACT-WITNESS-SUCCESS`: Condition: witness origin, `CD-08` scope gate, `parameter_set_digest`, `a_head` reconstruction, exact `C12-MP` `∞`-hop norm bounds, and constant-time `E_n = (u_{kem}, v_{kem}, ct_{pay})` reproduction all hold across `Mint`, `Resale`, `Grant`, or `Replacement`.
//!   Decision: decomposes `s_{eph} ∈ {-1, 0, 1}^{nu_env}` in constant time into binary `b_eph_pos = (s_eph == 1)` and `b_eph_neg = (s_eph == -1)` (`s_eph = b_eph_pos - b_eph_neg`) and moves all validated secret polynomials into zeroize-on-drop `Lnp22VeDeliveryWitness` without consuming borrowed single-use wrappers.
//!   Dependency: `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::center_lift`, `ILatticeRingCapability::vector_norms`, `subtle::ConditionallySelectable`, `Lnp22VeDeliveryWitness::try_new`.
//!   Outcome: returns `Ok(ExtractDeliveryWitnessSuccessReturn { witness })`.
//!
//! Branches (`prove_unchained_delivery` and `prove_single_use_delivery`):
//! - `BRANCH-PROVE-PARALLEL-REPETITION-FORBIDDEN`: Condition: `params.execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT` (`1`).
//!   Decision: refuses outer `t`-fold parallel repetition `FS[Π^t]` (`E83` Theorems 5–6, `X31`) ahead of witness inspection or sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(Lnp22VeProverError::ParallelRepetitionForbidden { requested_executions: params.execution_count })`.
//! - `BRANCH-PROVE-INPUT-OR-WITNESS-MISMATCH`: Condition: `params.execution_count == 1`, and `payload.public_parameters`, `payload.prepared_statement`, or `payload.witness` disagrees with `params.parameters`, `payload.witness.witness_origin() != payload.prepared_statement.purpose().witness_origin()`, `payload.proving_seed.form_descriptor().declared_byte_length()` falls outside `32..=1024`, `payload.transcript_context.len() > 65_536`, or re-verifying `a_head`, exact `L2` claim bounds, or `E_n` ciphertext consistency against `payload.witness` fails.
//!   Decision: validates parameter-set alignment, `WitnessOrigin` matching, seed and context bounds, and witness-to-statement equations ahead of `ABDLOP` mask sampling.
//!   Dependency: `DeliveryPurpose::witness_origin`, `SecretWrapper::form_descriptor`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::vector_norms`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`ParameterSetMismatch`, `WitnessOriginMismatch`, `SeedByteLengthOutOfBounds`, `TranscriptContextExceedsMaximum`, `AHeadInfinityBoundExceeded`, `CredentialSyndromeMismatch`, `CredentialNormBoundExceeded`, `HintInvariantNormExceeded`, or `EnvelopeCiphertextWitnessMismatch`).
//! - `BRANCH-PROVE-REJECTION-BUDGET-EXHAUSTED`: Condition: `params.execution_count == 1`, proving inputs and witness-to-statement checks pass, and every trial in `0..params.parameters.max_rejection_trials()` aborts with `AbdlopCommitmentError::RejectionSampleAborted` during `project_approximate_range` (`BimodalRej0`) or `compute_opening_response` (`StandardRej1`).
//!   Decision: scrubs all per-trial masks, binary-slack gadgets, openings, and candidate responses via `zeroize::Zeroize` and fails closed once the deterministic trial budget is exhausted.
//!   Dependency: `IAbdlopCommitmentCapability::project_approximate_range`, `IAbdlopCommitmentCapability::compute_opening_response`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: params.parameters.max_rejection_trials() })`.
//! - `BRANCH-PROVE-UNCHAINED-SUCCESS`: Condition: `params.execution_count == 1`, witness satisfies all `R_p`-linear and exact (`c_bar = 1, α_slack = 1`) integer `L2` bounds, and a deterministic trial within `0..max_rejection_trials` passes rejection sampling (`CD-01`, `CD-02`, `CR-09`, `X29`, `X31`).
//!   Decision: decomposes exact binary slack `x_0..x_{K-1}` across all `7` (`ErasedRzLinear`) or `5` (`PlantedBezoutOrthogonal`) active norm claims via `decompose_exact_l2_norm_slack`, commits `s_1 = [a_head ; e_rest ; b_eph_pos ; b_eph_neg ; r_kem_0 ; e_kem_0 ; e_kem_1 ; e_str ; x_0..x_{K-1}]` and BDLOP message `m = [y^{(e)} ; b^{(e)} ; g_0..g_{λ/2-1} ; q_1_mask]` (`commit_messages`), and chains all `4` ordered `E84` `cSHAKE256-512` QROM stages (`LNP22_VE_QROM_CONTEXT_TAG`, `transcript_statement_bytes`):
//!   `ProjectionStage` (`h_1`, `R^{(e)}` → `project_approximate_range`), `AggregationStage` (`h_2`, `Γ` aggregating `projection_rows + 255` range/bimodal rows plus `evaluate_exact_norm_residuals` `[T(x', x' - 1_d)]_0 = 0` and `[T(w_i, w_i) + T(p_i, x_i) - β_i^2]_0 = 0` into `pack_trace_garbage_evaluations`), `BatchingStage` (`h_3`, `μ` batching `λ / 2 + 1` quadratic identities), and `ChallengeStage` (`h_4`, `c` over `(w_{high_or_full}, d_1, v_{quad}, u_{mask})`), then runs `compute_opening_response`, packs fixed-width `Lnp22VeProofTranscript`, and scrubs all secret buffers.
//!   Dependency: `IAbdlopCommitmentCapability::sample_abdlop_randomness_and_masks`, `IAbdlopCommitmentCapability::decompose_exact_l2_norm_slack`, `IAbdlopCommitmentCapability::evaluate_exact_norm_residuals`, `IAbdlopCommitmentCapability::commit_messages`, `IAbdlopCommitmentCapability::derive_projection_stage_challenge`, `IAbdlopCommitmentCapability::project_approximate_range`, `IAbdlopCommitmentCapability::derive_aggregation_stage_challenge`, `IAbdlopCommitmentCapability::pack_trace_garbage_evaluations`, `IAbdlopCommitmentCapability::derive_batching_stage_challenge`, `IAbdlopCommitmentCapability::compute_masked_commitment_round`, `IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`, `IAbdlopCommitmentCapability::compute_opening_response`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ProveUnchainedDeliverySuccessReturn { transcript, proof_view })`.
//! - `BRANCH-PROVE-SINGLE-USE-PRE-COMMIT-RECOVERY`: Condition: on `prove_single_use_delivery`, `params.execution_count != 1`, `payload.statement_product` is not a pure-PQ `UnchainedLnp22Cat{5,3}Regime{B,A}Asset` statement or fails `prepare_delivery_statement`, `prepared_statement.purpose() == DeliveryPurpose::Grant` fails `ReissueWitnessProduct::admit_holder_assisted_grant` or `WrapCoinsProduct::admit_holder_assisted_grant` or encounters `payload.proving_coin.form_descriptor().scope() == SingleUseScope::EntitlementScope`, `payload.proving_coin` is not `SingleUsePayloadKind::Secret` of length `32..=1024`, or `extract_delivery_witness`, `prove_unchained_delivery`, or `assemble_delivery_proof_product` fails prior to wrapper consumption.
//!   Decision: completes all statement preparation, `CD-08` grant gating (admitting `SingleUseScope::Unscoped` entropy draws and `SingleUseScope::AssetScope` proving coins while refusing `SingleUseScope::EntitlementScope`), non-consuming witness extraction, `4`-round QROM proving, and `DeliveryProofProduct::try_new` plus relational `DeliveryProofProduct::decode_receipt` assembly ahead of committing any single-use wrapper, scrubbing transient secrets and returning all three move-only inputs unconsumed inside `Lnp22VeSingleUseProvingError`.
//!   Dependency: `ReissueWitnessProduct::admit_holder_assisted_grant`, `WrapCoinsProduct::admit_holder_assisted_grant`, `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::scope`, `DeliveryProofProduct::try_new`, `DeliveryProofProduct::decode_receipt`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(Lnp22VeSingleUseProvingError)` carrying `reason: Lnp22VeProverError` and `RecoveredLnp22VeProvingInputs { witness_product, wrap_coins_product, proving_coin }` by move.
//! - `BRANCH-PROVE-SINGLE-USE-SUCCESS-COMMITTED`: Condition: `params.execution_count == 1`, and pure-PQ `UnchainedLnp22` statement preparation, `CD-08` grant scope checks, witness extraction, `4`-round QROM proving, and `DeliveryProofProduct::try_new` plus relational `DeliveryProofProduct::decode_receipt` all succeed.
//!   Decision: commits `payload.witness_product` and `payload.wrap_coins_product` under `SingleUseCommitMode::HolderAssistedGrantEmission` on `DeliveryPurpose::Grant` (`SingleUseCommitMode::OutputEmission` on `Mint`, `Resale`, and `Replacement`) alongside `payload.proving_coin` under `SingleUseCommitMode::OutputEmission`, scrubbing all spent secret payloads on drop (`CD-01`, `CD-02`).
//!   Dependency: `ReissueWitnessProduct::commit`, `WrapCoinsProduct::commit`, `SingleUseWrapper::commit`, `DeliveryProofProduct::try_new`, `DeliveryProofProduct::decode_receipt`, `zeroize::Zeroize::zeroize`.
//!   Outcome: consumes and scrubs all three single-use inputs and returns `Ok(ProveSingleUseDeliverySuccessReturn { delivery_proof_product, transcript, witness_commit_receipt, wrap_coins_commit_receipt, coin_commit_receipt })`.
//!
//! Branches (`encode_proof_transcript`, `decode_proof_transcript`, `Lnp22VeParameterSet::decode_proof_transcript`, and `assemble_delivery_proof_product`):
//! - `BRANCH-ENCODE-TRANSCRIPT-MISMATCH`: Condition: `encode_proof_transcript` receives a `payload.transcript` whose `parameter_set`, `AbdlopBindingRegime`, `round_challenge_digests`, or vector dimensions disagree with `params.parameters`, or `IAbdlopCommitmentCapability::encode_commitment_frame` / `ILatticeRingCapability` packing fails.
//!   Decision: validates parameter-set equality, `4`-stage `E84` digest invariants, and vector shapes before fixed-width byte serialization.
//!   Dependency: `IAbdlopCommitmentCapability::encode_commitment_frame`, `ILatticeRingCapability::pack_signed_bit_packed_polynomial`, `ILatticeRingCapability::pack_u64le_coeffs`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`ParameterSetMismatch`, `BindingRegimeMismatch`, `RoundChallengeDigestZero`, `DuplicateRoundChallengeDigest`, `VectorLengthMismatch`, `AbdlopCommitment`, or `LatticeRing`).
//! - `BRANCH-ENCODE-TRANSCRIPT-SUCCESS`: Condition: `payload.transcript` matches `params.parameters`.
//!   Decision: writes `PROOF_TRANSCRIPT_HEADER_MAGIC`, regime/hint/dimension metadata, fixed-width `encode_commitment_frame` bytes for `(t_a_high, t_b)`, signed-bit-packed `projected_response`, `u64le`-packed CRT `trace_garbage_evaluations`, `quadratic_mask_difference`, and (under `CompressingRegimeB`) `w_1`, and signed-bit-packed `z_1`, `z_2_response`, optional `(-m/2, m/2]` `compression_hints`, and `challenge` into exact `encoded_proof_byte_length()` bytes.
//!   Dependency: `IAbdlopCommitmentCapability::encode_commitment_frame`, `ILatticeRingCapability::pack_signed_bit_packed_polynomial`, `ILatticeRingCapability::pack_u64le_coeffs`.
//!   Outcome: returns `Ok(EncodeProofTranscriptSuccessReturn { commitment_and_opening_bytes })`.
//! - `BRANCH-DECODE-TRANSCRIPT-REFUSAL`: Condition: on `ILnp22VeProverCapability::decode_proof_transcript` or `Lnp22VeParameterSet::decode_proof_transcript`, `!params.parameters.admits_verifier_form(params.verifier_form)`, `params.purpose == DeliveryPurpose::Grant` under `params.verifier_form.is_conjunctive_hybrid()`, any of the `4` `payload.round_challenge_digests` is all-zero or duplicated, `payload.commitment_and_opening_bytes.len() != params.parameters.encoded_proof_byte_length()` or is all-zero, `PROOF_TRANSCRIPT_HEADER_MAGIC` or header metadata/dimensions mismatch, any `Lnp22VeWireSection` fails `decode_commitment_frame`, `unpack_signed_bit_packed_polynomial`, or `unpack_u64le_coeffs`, or `validate_symmetric_challenge` rejects the unpacked `challenge`.
//!   Decision: enforces `VerifierForm` and `CD-08` `DeliveryPurpose` admission, exact secret-independent byte length, non-zero unique `E84` round digests, header magic/metadata, canonical `< p` / `< q_2` and signed-range unpacking across every `Lnp22VeWireSection`, and `E77` Lemma 2.6 / Lemma 2.15 symmetric challenge validity before constructing `Lnp22VeProofTranscript`.
//!   Dependency: `Lnp22VeParameterSet::admits_verifier_form`, `VerifierForm::is_conjunctive_hybrid`, `IAbdlopCommitmentCapability::decode_commitment_frame`, `IAbdlopCommitmentCapability::validate_symmetric_challenge`, `ILatticeRingCapability::unpack_signed_bit_packed_polynomial`, `ILatticeRingCapability::unpack_u64le_coeffs`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`UnsupportedVerifierForm`, `CategoryVerifierMismatch`, `BindingRegimeMismatch`, `HolderAssistedGrantRefusedForEntitlement`, `RoundChallengeDigestZero`, `DuplicateRoundChallengeDigest`, `InvalidProofTranscriptEncoding`, `AbdlopCommitment`, or `LatticeRing`).
//! - `BRANCH-DECODE-TRANSCRIPT-SUCCESS`: Condition: `params.verifier_form` and `params.purpose` are admitted, all `4` `round_challenge_digests` are non-zero and pairwise distinct, `commitment_and_opening_bytes` matches `encoded_proof_byte_length()` and `PROOF_TRANSCRIPT_HEADER_MAGIC`, and every polynomial section and `AbdlopSymmetricChallenge` unpacks cleanly.
//!   Decision: constructs validated `Lnp22VeProofTranscript` ready for `E84` QROM round-chain replay and `ABDLOP`, exact-norm, and `R_p`-linear verification.
//!   Dependency: `IAbdlopCommitmentCapability::decode_commitment_frame`, `IAbdlopCommitmentCapability::validate_symmetric_challenge`, `ILatticeRingCapability::unpack_signed_bit_packed_polynomial`, `ILatticeRingCapability::unpack_u64le_coeffs`, `Lnp22VeProofTranscript::try_new`.
//!   Outcome: returns `Ok(DecodeProofTranscriptSuccessReturn { transcript })`.
//! - `BRANCH-ASSEMBLE-PROOF-PRODUCT-REFUSAL`: Condition: `assemble_delivery_proof_product` receives a `payload.transcript` mismatching `params.parameters`, a `payload.statement_product` carrying an `AlternativeDConjunctive*` form or disagreeing with `transcript.verifier_form()` / `transcript.purpose()`, or `DeliveryProofFormDescriptor::resolve`, `DeliveryProofProduct::try_new`, or relational `DeliveryProofProduct::decode_receipt` fails.
//!   Decision: refuses non-pure-PQ or mismatched statements and validates relational `(DeliveryStatementProduct, DeliveryProofProduct)` conformance via `DeliveryProofProduct::decode_receipt` before emitting the boundary wrapper (`CR-09`).
//!   Dependency: `DeliveryProofFormDescriptor::resolve`, `DeliveryProofProduct::try_new`, `DeliveryProofProduct::decode_receipt`.
//!   Outcome: returns `Err(Lnp22VeProverError)` (`ParameterSetMismatch`, `UnsupportedVerifierForm`, `PurposeDisallowedForStatement`, or `DeliveryStatements`).
//! - `BRANCH-ASSEMBLE-PROOF-PRODUCT-SUCCESS`: Condition: `payload.transcript` matches `params.parameters` and pure-PQ `payload.statement_product`, and `DeliveryProofProduct::try_new` plus relational `DeliveryProofProduct::decode_receipt` succeed.
//!   Decision: wraps `payload.transcript.to_proof_view()` inside `DeliveryProofProduct` under the resolved `Lnp22VeCat{5,3}Regime{B,A}` `DeliveryProofFormDescriptor`.
//!   Dependency: `DeliveryProofFormDescriptor::resolve`, `Lnp22VeProofTranscript::to_proof_view`, `DeliveryProofProduct::try_new`, `DeliveryProofProduct::decode_receipt`.
//!   Outcome: returns `Ok(AssembleDeliveryProofProductSuccessReturn { delivery_proof_product })`.
//!
//! Branches (`run_lnp22_ve_prover_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: ILnp22VeProverCapability` violates any `Lnp22VeConformanceCheck` law (`PublicParametersAndStatementDeterminism`, `RegimeBUnchainedAllPurposesCompleteness`, `RegimeAStatisticallyBindingCompleteness`, `AlternativeDSharedT3TranscriptBinding`, `ExactZeroSlackNormAndTamperRefusal`, `ZeroOuterParallelRepetitionAndStageOrder`, `SingleUsePreEffectMoveRecoveryAndGrantGate`, or `SecretRedactionAndZeroization`) across persisted regression cases, boundary extremes, or deterministic `SHAKE256`-seeded Category 3 and Category 5 samples.
//!   Decision: conformance runner halts at the violated law and records the offending check, preset, purpose, and sample index in `Lnp22VeProverConformanceError`.
//!   Dependency: `ILnp22VeProverCapability` methods, `build_secret_wrapper`, `build_single_use_wrapper`.
//!   Outcome: returns `Err(Lnp22VeProverConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: ILnp22VeProverCapability` satisfies all `8` `Lnp22VeConformanceCheck` laws across persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded Category 3 and Category 5 samples (`CompressingRegimeB` and `StatisticallyBindingRegimeA`, across `Mint`, `Resale`, `Grant`, `Replacement`, and `Alternative D`).
//!   Decision: all parameter and statement determinism, `Regime B` and `Regime A` `1`-step unchained proving and transcript round trips (`CD-01`, `CD-02`, `CR-09`), `Alternative D` `shared_t3_context_digest` binding, exact (`c_bar = 1, α_slack = 1`) zero-slack norm and tamper refusals (`X29`), `execution_count != 1` outer-parallel-repetition refusals (`X31`), `CD-08` grant gating and pre-effect single-use move recovery, and secret redaction/zeroization laws complete without discrepancy.
//!   Dependency: `ILnp22VeProverCapability` methods, `build_secret_wrapper`, `build_single_use_wrapper`.
//!   Outcome: returns `Ok(Lnp22VeProverConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `Lnp22VeParameterPreset`, `Lnp22VeHintInvariantKind`, `Lnp22VeExactNormClaimKind`, `Lnp22VeWireSection`, `Lnp22VeExactNormBounds`, and `#[cfg(any(test, feature = "test-support"))]` `Lnp22VeConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `Lnp22VeParameterPreset`, `Lnp22VeHintInvariantKind`, `Lnp22VeExactNormClaimKind`, `Lnp22VeWireSection`, or `Lnp22VeConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`, and `Lnp22VeExactNormBounds` values are compared across distinct field values.
//!   Decision: derived `Ord` orders every parameterless closed set strictly in ascending declaration and `tag` order matching its `ALL` slice, and orders `Lnp22VeExactNormBounds` deterministically by field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` is strictly ascending under `Ord` with strictly ascending tags, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and `Lnp22VeExactNormBounds` orders deterministically.

mod capability_impl;
mod containers;
mod crt_algebra;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_containers;
mod interface_error;
mod interface_ops;
mod norm_bounds;
mod parameter_set;
mod prepare_ops;
mod prepare_statement_ops;
mod presets;
mod prove_mask_ops;
mod prove_ops;
mod quadratic_eval_ops;
mod quadratic_ops;
mod secret_containers;
mod single_use_ops;
mod transcript_container;
mod wire_ops;
mod witness_claim_ops;
mod witness_ops;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_refusal_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_containers;
#[cfg(any(test, feature = "test-support"))]
mod mock_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_seeded;
#[cfg(any(test, feature = "test-support"))]
mod mock_seeded_helpers;
#[cfg(any(test, feature = "test-support"))]
mod mock_seeded_products;
#[cfg(any(test, feature = "test-support"))]
mod mock_wire_ops;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_containers_and_errors;
#[cfg(test)]
mod test_prepare_and_witness;
#[cfg(test)]
mod test_prove_and_wire;
#[cfg(test)]
mod test_single_use;
#[cfg(test)]
mod test_wire;

pub use self::interface::{
    BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT, ERASED_RZ_EXACT_NORM_CLAIM_COUNT,
    LNP22_VE_ABDLOP_MATRIX_DOMAIN_TAG, LNP22_VE_PROVING_MASKS_DOMAIN_TAG,
    LNP22_VE_QROM_CONTEXT_TAG, LNP22_VE_REJECTION_DOMAIN_TAG, LNP22_VE_STATEMENT_FRAME_TAG,
    Lnp22VeExactNormBounds, Lnp22VeExactNormBoundsConstructorParams,
    Lnp22VeExactNormBoundsTryNewReturn, Lnp22VeExactNormClaimKind,
    Lnp22VeExactNormClaimKindTryFromNameReturn, Lnp22VeHintInvariantKind,
    Lnp22VeHintInvariantKindTryFromNameReturn, Lnp22VeParameterPreset,
    Lnp22VeParameterPresetTryFromNameReturn, Lnp22VeParameterSet,
    Lnp22VeParameterSetConstructorParams, Lnp22VeParameterSetTryNewReturn, Lnp22VeWireSection,
    Lnp22VeWireSectionTryFromNameReturn, MAX_LNP22_VE_E_REST_LEN, MAX_LNP22_VE_MODULE_RANK,
    MAX_LNP22_VE_REJECTION_TRIALS, MIN_LNP22_VE_E_REST_LEN, MIN_LNP22_VE_MODULE_RANK,
    PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT, PROOF_TRANSCRIPT_HEADER_MAGIC,
};
pub use self::interface_containers::{
    Lnp22VeDeliveryWitness, Lnp22VeDeliveryWitnessConstructorParams,
    Lnp22VeDeliveryWitnessTryNewReturn, Lnp22VePreparedStatement,
    Lnp22VePreparedStatementConstructorParams, Lnp22VePreparedStatementTryNewReturn,
    Lnp22VeProofTranscript, Lnp22VeProofTranscriptConstructorParams,
    Lnp22VeProofTranscriptTryNewReturn, Lnp22VeProverEngine, Lnp22VeProverEngineConstructorParams,
    Lnp22VePublicHintRelation, Lnp22VePublicHintRelationConstructorParams,
    Lnp22VePublicHintRelationTryNewReturn, Lnp22VePublicParameters,
    Lnp22VePublicParametersConstructorParams, Lnp22VePublicParametersTryNewReturn,
    Lnp22VeSingleUseProvingError, Lnp22VeSingleUseProvingErrorConstructorParams,
    RecoveredLnp22VeProvingInputs,
};
pub use self::interface_error::Lnp22VeProverError;
pub use self::interface_ops::{
    AssembleDeliveryProofProductParams, AssembleDeliveryProofProductPayload,
    AssembleDeliveryProofProductReturn, AssembleDeliveryProofProductSuccessReturn,
    DecodeProofTranscriptDeps, DecodeProofTranscriptParams, DecodeProofTranscriptPayload,
    DecodeProofTranscriptReturn, DecodeProofTranscriptSuccessReturn, EncodeProofTranscriptParams,
    EncodeProofTranscriptPayload, EncodeProofTranscriptReturn, EncodeProofTranscriptSuccessReturn,
    ExtractDeliveryWitnessParams, ExtractDeliveryWitnessPayload, ExtractDeliveryWitnessReturn,
    ExtractDeliveryWitnessSuccessReturn, ILnp22VeProverCapability, Lnp22VeWitnessSource,
    PrepareDeliveryStatementParams, PrepareDeliveryStatementPayload,
    PrepareDeliveryStatementReturn, PrepareDeliveryStatementSuccessReturn,
    PreparePublicParametersParams, PreparePublicParametersPayload, PreparePublicParametersReturn,
    PreparePublicParametersSuccessReturn, PrepareStatementWithRingDeps,
    ProveSingleUseDeliveryParams, ProveSingleUseDeliveryPayload, ProveSingleUseDeliveryReturn,
    ProveSingleUseDeliverySuccessReturn, ProveUnchainedDeliveryParams,
    ProveUnchainedDeliveryPayload, ProveUnchainedDeliveryReturn,
    ProveUnchainedDeliverySuccessReturn,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DEFAULT_LNP22_VE_TEST_SEED, DEFAULT_LNP22_VE_TRANSCRIPT_CONTEXT,
    Lnp22VeExactNormBoundsConstructorParamsOverrides,
    Lnp22VeParameterSetConstructorParamsOverrides,
    Lnp22VePreparedStatementConstructorParamsOverrides,
    Lnp22VePublicHintRelationConstructorParamsOverrides,
    Lnp22VePublicParametersConstructorParamsOverrides, build_lnp22_ve_exact_norm_bounds,
    build_lnp22_ve_exact_norm_bounds_constructor_params, build_lnp22_ve_parameter_set,
    build_lnp22_ve_parameter_set_constructor_params, build_lnp22_ve_prepared_statement,
    build_lnp22_ve_prepared_statement_constructor_params, build_lnp22_ve_public_hint_relation,
    build_lnp22_ve_public_hint_relation_constructor_params, build_lnp22_ve_public_parameters,
    build_lnp22_ve_public_parameters_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    Lnp22VeConformanceCheck, Lnp22VeProverConformanceDeps, Lnp22VeProverConformanceDepsOverrides,
    Lnp22VeProverConformanceError, Lnp22VeProverConformanceErrorOverrides,
    Lnp22VeProverConformanceParams, Lnp22VeProverConformanceParamsOverrides,
    Lnp22VeProverConformancePayload, Lnp22VeProverConformancePayloadOverrides,
    Lnp22VeProverConformanceRegressionCase, Lnp22VeProverConformanceRegressionCaseOverrides,
    Lnp22VeProverConformanceReturn, Lnp22VeProverConformanceSuccessReturn,
    Lnp22VeProverConformanceSuccessReturnOverrides, build_lnp22_ve_prover_conformance_deps,
    build_lnp22_ve_prover_conformance_error, build_lnp22_ve_prover_conformance_params,
    build_lnp22_ve_prover_conformance_payload, build_lnp22_ve_prover_conformance_regression_case,
    build_lnp22_ve_prover_conformance_success_return, run_lnp22_ve_prover_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_containers::{
    Lnp22VeDeliveryWitnessConstructorParamsOverrides,
    Lnp22VeProofTranscriptConstructorParamsOverrides,
    Lnp22VeProverEngineConstructorParamsOverrides, Lnp22VeProverErrorOverrides,
    Lnp22VeSingleUseProvingErrorConstructorParamsOverrides, RecoveredLnp22VeProvingInputsOverrides,
    build_default_lnp22_ve_prover_engine, build_lnp22_ve_delivery_witness,
    build_lnp22_ve_delivery_witness_constructor_params, build_lnp22_ve_proof_transcript,
    build_lnp22_ve_proof_transcript_constructor_params, build_lnp22_ve_prover_engine,
    build_lnp22_ve_prover_engine_constructor_params, build_lnp22_ve_prover_error,
    build_lnp22_ve_single_use_proving_error,
    build_lnp22_ve_single_use_proving_error_constructor_params,
    build_recovered_lnp22_ve_proving_inputs,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_ops::{
    DecodeProofTranscriptDepsOverrides, ExtractDeliveryWitnessParamsOverrides,
    ExtractDeliveryWitnessPayloadOverrides, ExtractDeliveryWitnessSuccessReturnOverrides,
    PrepareDeliveryStatementParamsOverrides, PrepareDeliveryStatementPayloadOverrides,
    PrepareDeliveryStatementSuccessReturnOverrides, PreparePublicParametersParamsOverrides,
    PreparePublicParametersPayloadOverrides, PreparePublicParametersSuccessReturnOverrides,
    PrepareStatementWithRingDepsOverrides, ProveSingleUseDeliveryParamsOverrides,
    ProveSingleUseDeliveryPayloadOverrides, ProveSingleUseDeliverySuccessReturnOverrides,
    ProveUnchainedDeliveryParamsOverrides, ProveUnchainedDeliveryPayloadOverrides,
    ProveUnchainedDeliverySuccessReturnOverrides, build_decode_proof_transcript_deps,
    build_extract_delivery_witness_params, build_extract_delivery_witness_payload,
    build_extract_delivery_witness_success_return, build_prepare_delivery_statement_params,
    build_prepare_delivery_statement_payload, build_prepare_delivery_statement_success_return,
    build_prepare_public_parameters_params, build_prepare_public_parameters_payload,
    build_prepare_public_parameters_success_return, build_prepare_statement_with_ring_deps,
    build_prove_single_use_delivery_params, build_prove_single_use_delivery_payload,
    build_prove_single_use_delivery_success_return, build_prove_unchained_delivery_params,
    build_prove_unchained_delivery_payload, build_prove_unchained_delivery_success_return,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_seeded::{
    Lnp22VeSeededDeliveryFixture, Lnp22VeSeededDeliveryFixtureOverrides,
    Lnp22VeSeededDeliveryFixtureParams, Lnp22VeSeededDeliveryFixtureParamsOverrides,
    Lnp22VeSeededDeliveryWithSingleUse, Lnp22VeSeededSingleUseInputs,
    build_lnp22_ve_seeded_delivery_fixture, build_lnp22_ve_seeded_delivery_fixture_params,
    build_seeded_lnp22_ve_delivery_fixture, build_seeded_lnp22_ve_delivery_fixture_with_single_use,
    build_seeded_planted_bezout_delivery_fixture,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_wire_ops::{
    AssembleDeliveryProofProductParamsOverrides, AssembleDeliveryProofProductPayloadOverrides,
    AssembleDeliveryProofProductSuccessReturnOverrides, DecodeProofTranscriptParamsOverrides,
    DecodeProofTranscriptPayloadOverrides, DecodeProofTranscriptSuccessReturnOverrides,
    EncodeProofTranscriptParamsOverrides, EncodeProofTranscriptPayloadOverrides,
    EncodeProofTranscriptSuccessReturnOverrides, build_assemble_delivery_proof_product_params,
    build_assemble_delivery_proof_product_payload,
    build_assemble_delivery_proof_product_success_return, build_decode_proof_transcript_params,
    build_decode_proof_transcript_payload, build_decode_proof_transcript_success_return,
    build_encode_proof_transcript_params, build_encode_proof_transcript_payload,
    build_encode_proof_transcript_success_return,
};
