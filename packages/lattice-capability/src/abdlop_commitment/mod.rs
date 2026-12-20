//! `ABDLOP` module commitment, binary-decomposition exact norm gadget, and `cSHAKE256-512` round-chained QROM Fiat–Shamir algebraic capability over [`boundary_wrappers::secret_wrapper`], [`canonical_codec::field_frame`], [`crate::ntt_ring`], and [`crate::discrete_gaussian`].
//!
//! This algebraic-capability folder sits inside `lattice-capability` strictly below post-quantum and `Alternative D` concrete packages and `adapter-chain-pq` (excluded from shared-product, `*-port`, and workflow-orchestrator packages), carrying zero `pairing-capability` or process-boundary port dependency and never sending raw algebraic values across a family boundary outside an owning product wrapper's canonical encoding.
//!
//! Algebraic, QROM, and constant-time rationales:
//! - Exact (`c_bar = 1, α_slack = 1`) integer-lifted binary-decomposition `L2` norm gadget (`E77` Lemma 5.2, Fig. 10, Theorem 5.3) over relaxed `E60` (`X29`): relaxed verifiable encryption yields `(e_bar, c_bar)` with `c_bar != 1` and `12 * σ` slack that cannot be divided back to `c_bar = 1` or reduced along `span(Z)^⊥` under `C12-MP` coset rerandomization, stranding secondary resales (`R09`).
//!   Appending binary slack polynomials `x_i ∈ {0, 1}^d ⊂ R` of `β_i^2 - ‖w_i‖_2^2 >= 0` directly into the Ajtai witness `s_1` adds zero commitment rows to `t_A`, proves constant-coefficient `[G(x')]_0 = [T(x', x' - 1_d)]_0 = 0 mod q` (`Lemma 5.2`) and `[I_i(w_i, x_i)]_0 = [T(w_i, w_i) + T(p_i, x_i) - β_i^2]_0 = 0 mod q` via `σ_{-1}`-conjugate inner products `T(u, v) = ∑_k σ_{-1}(u_k) * v_k`, and uses `Bin_1` approximate range projection (`E77` Fig. 9) solely to keep `3 * max_i(β_i^2) + B_e^2 < q` wrap-free so both equations lift identically from `Z_q` to `Z` (`c_bar = 1, α_slack = 1`).
//! - Unified `FiveModEight` commitment modulus ring (`SinglePrime` and `CompositeCrt` `q = q_1 * q_2`) and dual QROM commitment regimes (`CompressingRegimeB` and `StatisticallyBindingRegimeA`): requiring every prime factor `q_k ≡ 5 (mod 8)` splits `X^d + 1` into two irreducible degree-`d/2` factors (`E77` Lemma 2.6), making every nonzero `σ_{-1}`-symmetric challenge difference `c - c' ∈ C - C` with `‖c - c'‖_∞ <= 2 * κ_c < min_k q_k` invertible in `R_q^*` across `|S^{σ_{-1}}_{κ_c}| = (2 * κ_c + 1)^{d/2}`, while verifying Lemma 2.15's operator-norm bound `(‖σ_{-1}(c^{32}) * c^{32}‖_1)^{1/64} <= η` as the exact multi-limb integer inequality `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= η^{64}` eliminates floating-point drift across hosts and `Chain_PQ` `0x09`/`0x0A` native precompiles.
//!   Supporting single-prime `R_q` (`PrimeRingDescriptor` over `Primary256` and `Subring128` radix-`2^{18}` splits) alongside two-prime CRT `R_q ≅ R_{q_1} × R_{q_2}` (`CompositeCrtRingDescriptor` for `p | q` `approximate_norm_proof = 0` and wide `< 2^{124}` tall commitments) serves both `CompressingRegimeB` (`E77` Fig. 17–18 `Power2Round_q` and `MakeGHint_q`/`UseGHint_q` over the bijective half-open residue system `(-m/2, m/2]` for `m = (q - 1) / γ`, preventing `±m/2` hint malleability when `m` is even) and `StatisticallyBindingRegimeA` (`d_cut = 0`, `(2 * B_bar + 1)^2 < q`, and `q^n >= 4 * (2 * B_bar + 1)^{2 * (m_1 + m_2)}` emptying `MSIS` collisions `X_0 = ∅` across `(s_1, s_{2,1}, s_{2,2}) ∈ R^{m_1 + m_2}` on plain `Module-LWE` alone).
//! - Enforced-order `E84` (`[DFM20]`) `512`-bit `cSHAKE256-512` round-chained QROM Fiat–Shamir engine with zero outer parallel repetition (`CR-11`, `X31`): because outer `t`-fold parallel repetition `FS[Π^t]` (`t >= μ`) suffers `E83` Theorems 5–6's `Ω(Q^μ · κ^t)` round-splitting attack, soundness scales strictly inside one execution (`κ_c`, even `λ` `2`-for-`1` `σ_{-1}`-trace-packed garbage polynomials `Tr(a) + X^{d/2} * Tr(b)` from `E77` Lemma 4.7, and `N_{proj}` projection rows) while `execution_count != 1` is refused closed.
//!   Chaining `64`-byte (`512`-bit) `NIST SP 800-185` `cSHAKE256-512` digests `h_1 = H(0_u8, ctx, x, a_1)` and `h_i = H((i - 1)_u8, h_{i-1}, a_i)` across the four ordered QROM stages (`ProjectionStage` → `AggregationStage` → `BatchingStage` → `ChallengeStage`) provides `256`-bit collision and `512`-bit preimage resistance inside the single `Keccak-f[1600]` sponge TCB (`CR-11`).
//! - Pure-integer fixed-point constant-time rejection sampling (`E77` §2.6 `Rej1`, `Rej2`, `Rej0`): evaluating Gaussian and bimodal `cosh` acceptance ratios via `SHAKE256`-drawn `128`-bit thresholds and `u128` fixed-point Horner polynomials with zero IEEE-754 floating-point operations keeps acceptance decisions deterministic across architectures and timing-independent of secret witnesses.
//!
//! Requirements:
//! - `CR-09@v2`
//! - `CR-11`
//! - `X29`
//! - `X31`
//!
//! Architectural surface and owned types:
//! - Bounds and protocol constants (`E77`, `E84`, `E93`, `E94`, `CR-11`, `X31`):
//!   `ABDLOP_MATRIX_SEED_BYTES` (`32`), `CSHAKE256_512_DIGEST_BYTES` (`64`, matching `QRVM_WORD_BYTES` in `canonical_codec::field_frame`), `E84_QROM_STAGE_COUNT` (`4`), `SINGLE_PROTOCOL_EXECUTION_COUNT` (`1`), `CHALLENGE_NORM_POWER_K` (`32`), `CHALLENGE_NORM_EXPONENT` (`64`),
//!   `MAX_CHALLENGE_KAPPA` (`1_024`), `MAX_CHALLENGE_ETA` (`65_536`), `MAX_CHALLENGE_SAMPLE_TRIALS` (`256`), `MAX_PROJECTION_ROWS` (`4_096`), `MAX_PROJECTED_COLUMNS` (`65_536`), `MIN_GARBAGE_BOOST_LAMBDA` (`2`), `MAX_GARBAGE_BOOST_LAMBDA` (`64`),
//!   `MAX_EXACT_NORM_CLAIMS` (`32`), `MAX_EVALUATION_RELATIONS` (`4_352`), and `MAX_BATCHED_QUADRATIC_RELATIONS` (`512`).
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending `Ord` and `tag`/`round_prefix` order):
//!   - `AbdlopBindingRegime` (`CompressingRegimeB`, `StatisticallyBindingRegimeA`) with `AbdlopBindingRegime::ALL`, `AbdlopBindingRegime::name(self) -> &'static str` (`"compressing_regime_b"`, `"statistically_binding_regime_a"`), `AbdlopBindingRegime::tag(self) -> u8` (`1_u8`, `2_u8`), `AbdlopBindingRegime::try_from_name(name: &str) -> AbdlopBindingRegimeTryFromNameReturn`, and `TryFrom<&str> for AbdlopBindingRegime`;
//!   - `FiatShamirStage` (`ProjectionStage`, `AggregationStage`, `BatchingStage`, `ChallengeStage`) with `FiatShamirStage::ALL`, `FiatShamirStage::name(self) -> &'static str` (`"projection_stage"`, `"aggregation_stage"`, `"batching_stage"`, `"challenge_stage"`), `FiatShamirStage::round_prefix(self) -> u8` (`0_u8..=3_u8` for `E84` `h_1 = H(0, ...)` through `h_4 = H(3, ...)`), `FiatShamirStage::try_from_name(name: &str) -> FiatShamirStageTryFromNameReturn`, and `TryFrom<&str> for FiatShamirStage`;
//!   - `RejectionSamplingMode` (`StandardRej1`, `OneTimeSignRej2`, `BimodalRej0`) with `RejectionSamplingMode::ALL`, `RejectionSamplingMode::name(self) -> &'static str` (`"standard_rej1"`, `"one_time_sign_rej2"`, `"bimodal_rej0"`), `RejectionSamplingMode::tag(self) -> u8` (`1_u8..=3_u8`), `RejectionSamplingMode::try_from_name(name: &str) -> RejectionSamplingModeTryFromNameReturn`, and `TryFrom<&str> for RejectionSamplingMode`.
//! - Validated ring, parameter, commitment, gadget, and transcript value objects:
//!   - `AbdlopModulusRingSource` (`SinglePrime(PrimeRingDescriptor)`, `CompositeCrt(CompositeCrtRingDescriptor)`) and validated `AbdlopModulusRing` (enforcing `ModulusSplittingKind::FiveModEight` on every prime factor, constructed exclusively via `AbdlopModulusRing::try_new(params: AbdlopModulusRingConstructorParams) -> AbdlopModulusRingTryNewReturn`, exposing `degree(&self) -> CyclotomicDegree`, `modulus(&self) -> u128`, `smallest_prime_factor(&self) -> u64`, `modulus_bits(&self) -> u32`, and `is_composite_crt(&self) -> bool`);
//!   - Zeroize-on-drop `AbdlopRingElement` (holding a validated `RingPolynomial` or `CrtRingPolynomial` over `AbdlopModulusRing`, constructed exclusively via `AbdlopRingElement::try_new(params: AbdlopRingElementConstructorParams) -> AbdlopRingElementTryNewReturn`, exposing `modulus_ring(&self) -> &AbdlopModulusRing` and `degree(&self) -> CyclotomicDegree`);
//!   - Validated `AbdlopParameterSet` (constructed exclusively via `AbdlopParameterSet::try_new(params: AbdlopParameterSetConstructorParams) -> AbdlopParameterSetTryNewReturn` over `AbdlopBindingRegime`, `AbdlopModulusRing`, module dimensions `(ajtai_rows_n, ajtai_cols_m1, bdlop_rows_ell, randomness_cols_m2)`, `randomness_bound_nu`, compression `(d_cut_bits, gamma_cut)`, challenge `(challenge_kappa, challenge_eta)`, `projection_rows`, even `garbage_boost_lambda`, optional `stat_binding_b_bar`, Gaussian widths `(stdev_s1, stdev_s2, stdev_projection)`, and nonzero squared `L2` ceilings `(max_z1_l2_squared, max_z2_l2_squared, max_projection_l2_squared)`);
//!   - Public commitment matrix `AbdlopPublicMatrix` (`A_1`, `A'_2`, `B_1` with precomputed NTT representations), public `AbdlopCommitment` (`t_a_high`, `t_b`), zeroize-on-drop secret containers `AbdlopSampledMasks`, `AbdlopCommitmentOpening`, and `AbdlopMaskedRound` (redacting secret coefficients in `Debug`/`Display` and implementing `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`), and public `AbdlopOpeningResponse` (`z1`, `z2_response`, optional half-open `(-m/2, m/2]` `compression_hints`);
//!   - Exact-norm and QROM Fiat–Shamir value objects: zeroize-on-drop `ExactNormSlackGadget` (`slack_bits_poly`, `power_weights_element`, `bit_width`), validated `AbdlopProjectionMatrix` (`{-1, 0, 1}^{projection_rows × projected_columns}`, constructed exclusively via `AbdlopProjectionMatrix::try_new(params: AbdlopProjectionMatrixConstructorParams) -> AbdlopProjectionMatrixTryNewReturn`), `QromChainingDigest` (`stage`, `bytes: [u8; CSHAKE256_512_DIGEST_BYTES]`, exposing `to_field_value(&self) -> FieldValue` and `to_qrvm_uint512_word(&self) -> QrvmUint512WordTryNewReturn`), and validated `AbdlopSymmetricChallenge` (`polynomial`, `ring_element`);
//!   - Behind `#[cfg(test)]`, private thread-local `Drop` observers for `AbdlopRingElement`, `AbdlopSampledMasks`, `AbdlopCommitmentOpening`, `AbdlopMaskedRound`, and `ExactNormSlackGadget` are gated by thread-local `ARMED: std::cell::Cell<bool>` initialized to `false`: `clear_scrubbed_observations` sets `ARMED` to `true`, clears the snapshot stores, and returns a `ScrubbedObservationGuard` whose `Drop` resets `ARMED` to `false` and empties all stores on scope exit or unwind, while each `observe_*` hook returns immediately without copying or retaining dropped polynomial or residue buffers when `ARMED` is `false` and `take_*` drains the recorded snapshots.
//! - Cohesive algebraic-capability trait `IAbdlopCommitmentCapability: Send + Sync` (implemented by stateless `AbdlopCommitmentEngine<R = LatticeRingEngine, G = DiscreteGaussianEngine>`, constructed via `AbdlopCommitmentEngine::new(params: AbdlopCommitmentEngineConstructorParams<R, G>) -> AbdlopCommitmentEngine<R, G>` for `R: ILatticeRingCapability, G: IDiscreteGaussianCapability`) exposing fixed 3-arity methods `(&self, params, payload) -> <Method>Return` (`Result<<Method>SuccessReturn, AbdlopCommitmentError>`) with checked integer arithmetic, zero IEEE-754 floating-point operations, zeroized working buffers, and zero numeric `as` casts:
//!   - `ABDLOP` matrix, randomness/mask sampling, commitment, compression/hinting, rejection, opening, and `FieldFrame` framing: `expand_public_matrix`, `sample_abdlop_randomness_and_masks`, `commit_messages`, `compute_masked_commitment_round`, `evaluate_rejection_sample`, `compute_opening_response`, `verify_opening_relation`, `encode_commitment_frame`, and `decode_commitment_frame`;
//!   - Exact (`c_bar = 1, α_slack = 1`) binary-decomposition norm gadget, `σ_{-1}`-conjugate inner product, approximate range projection, and `2`-for-`1` `σ_{-1}`-trace garbage packing (`X29`): `conjugate_inner_product`, `decompose_exact_l2_norm_slack`, `evaluate_exact_norm_residuals`, `project_approximate_range`, `verify_approximate_range_bound`, `pack_trace_garbage_evaluations`, and `verify_trace_garbage_vanishing`;
//!   - `E84` `512`-bit `cSHAKE256-512` round-chained QROM Fiat–Shamir engine (`CR-11`, `X31`): `derive_projection_stage_challenge`, `derive_aggregation_stage_challenge`, `derive_batching_stage_challenge`, `derive_challenge_stage_symmetric`, and `validate_symmetric_challenge`.
//! - Secret-free uniquely owned thread-safe error `AbdlopCommitmentError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, omitting rejected secret seed bytes, witness coefficients, and secret witness `L2` norms while carrying callee errors intact under noun-named variants with zero shared prefix or suffix):
//!   `UnknownBindingRegimeName`, `UnknownFiatShamirStageName`, `UnknownRejectionModeName`, `ModulusSplittingNotFiveModEight`, `ModulusRingMismatch`, `AjtaiRowCountOutOfBounds`, `AjtaiColCountOutOfBounds`, `BdlopRowCountOutOfBounds`, `RandomnessColCountOutOfBounds`, `RandomnessBoundOutOfBounds`,
//!   `CompressionForbiddenInRegimeA`, `StatisticalBindingBoundMissing`, `StatisticalBindingThresholdViolated`, `CutBitWidthOutOfBounds`, `InvalidCompressionDivisor`, `ChallengeKappaOutOfBounds`, `ChallengeEtaOutOfBounds`, `ProjectionRowsInvalid`, `ProjectedColumnsInvalid`, `GarbageBoostLambdaInvalid`, `NormCeilingZero`,
//!   `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, `TranscriptBytesOutOfBounds`, `VectorLengthMismatch`, `MatrixDimensionMismatch`, `DegreeMismatch`, `SecretRandomnessBoundExceeded`, `RejectionSampleAborted`, `OpeningNormExceeded`, `HintCoefficientOutOfBounds`, `OpeningRelationMismatch`,
//!   `ExactClaimCountOutOfBounds`, `WrapFreeModulusTooSmall`, `ExactNormBoundExceeded`, `InvalidBimodalSign`, `ProjectionNormExceeded`, `GarbageMaskNonZeroAnchor`, `TraceGarbageEvaluationNonZero`,
//!   `ParallelRepetitionForbidden`, `InvalidStageTransition`, `EvaluationCountOutOfBounds`, `QuadraticBatchCountOutOfBounds`, `ChallengeCoefficientOutOfBounds`, `ChallengeNotConjugateSymmetric`, `ChallengeOperatorNormExceeded`, `ChallengeOperatorNormBudgetExhausted`, `InvalidCommitmentFrameEncoding`,
//!   `LatticeRing(LatticeRingError)`, `DiscreteGaussian(DiscreteGaussianError)`, `CanonicalCodec(CanonicalCodecError)`, and `EndianBoundary(EndianBoundaryError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`Default`), `build_*` builders for every owned struct, value object, params, payload, and success-return type (handing borrowed references and generic capability handles ahead of `overrides` in field order), and deterministic `SHAKE256`-seeded `ABDLOP` parameter/matrix/witness builders across `CompressingRegimeB` and `StatisticallyBindingRegimeA` (`SinglePrime` and `CompositeCrt`).
//!   - Reusable four-slot conformance runner `run_abdlop_commitment_conformance` generic over `C: IAbdlopCommitmentCapability` (`AbdlopCommitmentConformanceReturn = Result<AbdlopCommitmentConformanceSuccessReturn, AbdlopCommitmentConformanceError>`) over `AbdlopCommitmentConformanceDeps<'_, C>`, `AbdlopCommitmentConformanceParams`, `AbdlopCommitmentConformancePayload`, `AbdlopCommitmentConformanceRegressionCase`, and closed `AbdlopCommitmentConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`).
//!
//! Branches (`AbdlopBindingRegime::name`, `tag`, and `try_from_name`):
//! - `BRANCH-BINDING-REGIME-METADATA`: Condition: any closed `AbdlopBindingRegime` variant (`CompressingRegimeB` or `StatisticallyBindingRegimeA`) is queried for its canonical spelling or framing tag.
//!   Decision: exhaustive `match` maps `CompressingRegimeB` to `("compressing_regime_b", 1_u8)` and `StatisticallyBindingRegimeA` to `("statistically_binding_regime_a", 2_u8)`.
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str` spelling or `u8` tag.
//! - `BRANCH-BINDING-REGIME-NAME-KNOWN`: Condition: boundary `name` matches one of the canonical spellings in `AbdlopBindingRegime::ALL`.
//!   Decision: total spelling scan matches the unique `AbdlopBindingRegime` variant owning `name`.
//!   Dependency: `AbdlopBindingRegime::name`.
//!   Outcome: returns `Ok(AbdlopBindingRegime)` for `name`.
//! - `BRANCH-BINDING-REGIME-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `AbdlopBindingRegime::ALL`.
//!   Decision: spelling scan exhausts `AbdlopBindingRegime::ALL` without match.
//!   Dependency: `AbdlopBindingRegime::name`.
//!   Outcome: returns `Err(AbdlopCommitmentError::UnknownBindingRegimeName { unrecognized_name })`.
//!
//! Branches (`FiatShamirStage::name`, `round_prefix`, and `try_from_name`):
//! - `BRANCH-FS-STAGE-METADATA`: Condition: any closed `FiatShamirStage` variant (`ProjectionStage`, `AggregationStage`, `BatchingStage`, or `ChallengeStage`) is queried for its canonical spelling or `E84` `0`-based round byte prefix.
//!   Decision: exhaustive `match` maps the four stages to `("projection_stage", 0_u8)`, `("aggregation_stage", 1_u8)`, `("batching_stage", 2_u8)`, and `("challenge_stage", 3_u8)`.
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str` spelling or `0_u8..=3_u8` `E84` round prefix.
//! - `BRANCH-FS-STAGE-NAME-KNOWN`: Condition: boundary `name` matches one of the canonical spellings in `FiatShamirStage::ALL`.
//!   Decision: total spelling scan matches the unique `FiatShamirStage` variant owning `name`.
//!   Dependency: `FiatShamirStage::name`.
//!   Outcome: returns `Ok(FiatShamirStage)` for `name`.
//! - `BRANCH-FS-STAGE-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `FiatShamirStage::ALL`.
//!   Decision: spelling scan exhausts `FiatShamirStage::ALL` without match.
//!   Dependency: `FiatShamirStage::name`.
//!   Outcome: returns `Err(AbdlopCommitmentError::UnknownFiatShamirStageName { unrecognized_name })`.
//!
//! Branches (`RejectionSamplingMode::name`, `tag`, and `try_from_name`):
//! - `BRANCH-REJECTION-MODE-METADATA`: Condition: any closed `RejectionSamplingMode` variant (`StandardRej1`, `OneTimeSignRej2`, or `BimodalRej0`) is queried for its canonical spelling or framing tag.
//!   Decision: exhaustive `match` maps the three variants to `("standard_rej1", 1_u8)`, `("one_time_sign_rej2", 2_u8)`, and `("bimodal_rej0", 3_u8)`.
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str` spelling or `u8` tag.
//! - `BRANCH-REJECTION-MODE-NAME-KNOWN`: Condition: boundary `name` matches one of the canonical spellings in `RejectionSamplingMode::ALL`.
//!   Decision: total spelling scan matches the unique `RejectionSamplingMode` variant owning `name`.
//!   Dependency: `RejectionSamplingMode::name`.
//!   Outcome: returns `Ok(RejectionSamplingMode)` for `name`.
//! - `BRANCH-REJECTION-MODE-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `RejectionSamplingMode::ALL`.
//!   Decision: spelling scan exhausts `RejectionSamplingMode::ALL` without match.
//!   Dependency: `RejectionSamplingMode::name`.
//!   Outcome: returns `Err(AbdlopCommitmentError::UnknownRejectionModeName { unrecognized_name })`.
//!
//! Branches (`AbdlopModulusRing::try_new` and `AbdlopRingElement::try_new`):
//! - `BRANCH-MODULUS-RING-NOT-FIVE-MOD-EIGHT`: Condition: `params.source` is `AbdlopModulusRingSource::SinglePrime(ring)` with `ring.splitting_kind() != ModulusSplittingKind::FiveModEight`.
//!   Decision: `E77` Lemma 2.6 cyclotomic-splitting guard refuses primes not congruent to `5 (mod 8)`.
//!   Dependency: `PrimeRingDescriptor::splitting_kind`, `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(AbdlopCommitmentError::ModulusSplittingNotFiveModEight { modulus: ring.modulus(), actual_kind: ring.splitting_kind() })`.
//! - `BRANCH-MODULUS-RING-VALID`: Condition: `params.source` is `SinglePrime(ring)` with `ModulusSplittingKind::FiveModEight` or `CompositeCrt(crt_ring)`.
//!   Decision: computes `modulus`, `smallest_prime_factor` (`ring.modulus()` or `min(p, q_2)`), and `modulus_bits` (`u128::BITS - modulus.leading_zeros()`).
//!   Dependency: `PrimeRingDescriptor::modulus`, `CompositeCrtRingDescriptor::composite_modulus`.
//!   Outcome: returns `Ok(AbdlopModulusRing)`.
//! - `BRANCH-RING-ELEMENT-MODULUS-MISMATCH`: Condition: `AbdlopRingElement::try_new` receives a `RingPolynomial` or `CrtRingPolynomial` whose variant or ring descriptor differs from `params.modulus_ring`.
//!   Decision: descriptor equality guard refuses mismatched degree or prime factor(s) before wrapping.
//!   Dependency: `RingPolynomial::ring`, `CrtRingPolynomial::crt_ring`.
//!   Outcome: returns `Err(AbdlopCommitmentError::ModulusRingMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-RING-ELEMENT-VALID`: Condition: polynomial payload matches `params.modulus_ring` in variant, degree, and prime factor(s).
//!   Decision: moves the validated polynomial representation into zeroize-on-drop `AbdlopRingElement` custody.
//!   Dependency: none.
//!   Outcome: returns `Ok(AbdlopRingElement)`.
//!
//! Branches (`AbdlopParameterSet::try_new`):
//! - `BRANCH-PARAM-DIMENSIONS-OUT-OF-BOUNDS`: Condition: `ajtai_rows_n` lies outside `1..=MAX_MODULE_DIMENSION`, `ajtai_cols_m1` lies outside `1..=MAX_MODULE_DIMENSION`, `bdlop_rows_ell > MAX_MODULE_DIMENSION`, `randomness_cols_m2` lies outside `(ajtai_rows_n + 1)..=MAX_MODULE_DIMENSION`, or `randomness_bound_nu` lies outside `1..=CBD2_ABS_BOUND`.
//!   Decision: checks `(ajtai_rows_n, ajtai_cols_m1, bdlop_rows_ell, randomness_cols_m2, randomness_bound_nu)` in order and refuses out-of-range module dimensions or randomness amplitude.
//!   Dependency: none.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`AjtaiRowCountOutOfBounds`, `AjtaiColCountOutOfBounds`, `BdlopRowCountOutOfBounds`, `RandomnessColCountOutOfBounds`, or `RandomnessBoundOutOfBounds`).
//! - `BRANCH-PARAM-CHALLENGE-BOUNDS-INVALID`: Condition: dimensions and `randomness_bound_nu` are valid, and `challenge_kappa == 0`, `challenge_kappa > MAX_CHALLENGE_KAPPA`, or `2 * challenge_kappa >= smallest_prime_factor`, or `challenge_eta == 0` or `challenge_eta > MAX_CHALLENGE_ETA`.
//!   Decision: `E77` Lemma 2.6 challenge-invertibility guard (`2 * κ_c < q_smallest`) and operator-norm ceiling guard check `challenge_kappa` then `challenge_eta` via checked `u64` arithmetic.
//!   Dependency: `AbdlopModulusRing::smallest_prime_factor`.
//!   Outcome: returns `Err(AbdlopCommitmentError::ChallengeKappaOutOfBounds { min_kappa: 1, max_kappa: MAX_CHALLENGE_KAPPA, smallest_prime_factor, actual_kappa })` or `Err(AbdlopCommitmentError::ChallengeEtaOutOfBounds { min_eta: 1, max_eta: MAX_CHALLENGE_ETA, actual_eta })`.
//! - `BRANCH-PARAM-PROJECTION-GARBAGE-OR-CEILING-INVALID`: Condition: dimensions and challenge bounds are valid, and `projection_rows` lies outside `d..=MAX_PROJECTION_ROWS` or `projection_rows % d != 0`, `garbage_boost_lambda` lies outside `MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA` or is odd, or any of `(max_z1_l2_squared, max_z2_l2_squared, max_projection_l2_squared)` equals `0`.
//!   Decision: checks degree-aligned `projection_rows`, even `garbage_boost_lambda` (`E77` Lemma 4.7), and positive `L2` response ceilings in order.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`ProjectionRowsInvalid`, `GarbageBoostLambdaInvalid`, or `NormCeilingZero`).
//! - `BRANCH-PARAM-REGIME-A-COMPRESSION-FORBIDDEN`: Condition: common bounds are valid, `regime == AbdlopBindingRegime::StatisticallyBindingRegimeA`, and `d_cut_bits != 0 || gamma_cut != 0`.
//!   Decision: refuses `t_A` bit-cutting or `w` decomposition under statistically binding tall `Module-LWE` commitments (`S38`).
//!   Dependency: none.
//!   Outcome: returns `Err(AbdlopCommitmentError::CompressionForbiddenInRegimeA { d_cut_bits, gamma_cut })`.
//! - `BRANCH-PARAM-REGIME-A-STATISTICAL-BINDING-INVALID`: Condition: `regime == AbdlopBindingRegime::StatisticallyBindingRegimeA` with `d_cut_bits == 0` and `gamma_cut == 0`, and `stat_binding_b_bar` is `None` or `Some(0)` or fails `(2 * B_bar + 1)^2 < modulus` or exact multi-limb `modulus^n >= 4 * (2 * B_bar + 1)^{2 * (m_1 + m_2)}`.
//!   Decision: evaluates the `S38` `X_0 = ∅` statistical-binding inequalities in exact multi-limb integer arithmetic with zero floating-point logarithm rounding and refuses under-tall `n` or missing `B_bar`.
//!   Dependency: `AbdlopModulusRing::modulus`.
//!   Outcome: returns `Err(AbdlopCommitmentError::StatisticalBindingBoundMissing)` or `Err(AbdlopCommitmentError::StatisticalBindingThresholdViolated { b_bar, ajtai_rows_n, ajtai_cols_m1, randomness_cols_m2, modulus })`.
//! - `BRANCH-PARAM-REGIME-B-COMPRESSION-INVALID`: Condition: common bounds are valid, `regime == AbdlopBindingRegime::CompressingRegimeB`, and `d_cut_bits >= modulus_bits`, `(d_cut_bits > 0 && gamma_cut == 0)`, or `gamma_cut > 0` violates `gamma_cut % 2 == 0`, `2 * u128::from(gamma_cut) < modulus`, `(modulus - 1) % u128::from(gamma_cut) == 0`, or checked `u128` `2^{d_cut_bits} * challenge_kappa * d <= 2 * gamma_cut` (converting `d` via `u128::try_from`).
//!   Decision: checks `d_cut_bits` width ahead of `E77` Lemma A.1 / Eq. (70) even-divisor and hint-bound conditions on `gamma_cut`.
//!   Dependency: `AbdlopModulusRing::modulus`, `AbdlopModulusRing::modulus_bits`, `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError::CutBitWidthOutOfBounds { max_bits: modulus_bits - 1, actual_bits: d_cut_bits })` or `Err(AbdlopCommitmentError::InvalidCompressionDivisor { gamma_cut, modulus })`.
//! - `BRANCH-PARAM-VALID`: Condition: all dimension, challenge, projection, even-garbage, norm-ceiling, and regime-specific compression or statistical-binding invariants hold.
//!   Decision: admits validated `ABDLOP` parameter set.
//!   Dependency: none.
//!   Outcome: returns `Ok(AbdlopParameterSet)`.
//!
//! Branches (`AbdlopProjectionMatrix::try_new`):
//! - `BRANCH-PROJECTION-MATRIX-DIMENSIONS-INVALID`: Condition: `params.projection_rows` lies outside `d..=MAX_PROJECTION_ROWS` or `params.projection_rows % d != 0`, `params.projected_columns` lies outside `d..=MAX_PROJECTED_COLUMNS` or `params.projected_columns % d != 0`, or `params.entries.len() != params.projection_rows * params.projected_columns`.
//!   Decision: checks degree-aligned `projection_rows`, degree-aligned `projected_columns`, and checked `projection_rows * projected_columns` length equality in order ahead of entry inspection.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`ProjectionRowsInvalid`, `ProjectedColumnsInvalid`, or `MatrixDimensionMismatch`).
//! - `BRANCH-PROJECTION-MATRIX-ENTRY-INVALID`: Condition: dimensions and entry count hold, and at least one entry in `params.entries` lies outside `{-1, 0, 1}`.
//!   Decision: scans `params.entries` in order and refuses the first non-`Bin_1` entry.
//!   Dependency: none.
//!   Outcome: returns `Err(AbdlopCommitmentError::InvalidBimodalSign { actual_sign })`.
//! - `BRANCH-PROJECTION-MATRIX-VALID`: Condition: degree-aligned `(projection_rows, projected_columns)`, matching `entries.len()`, and every entry in `{-1, 0, 1}` hold.
//!   Decision: admits validated `Bin_1` projection matrix.
//!   Dependency: none.
//!   Outcome: returns `Ok(AbdlopProjectionMatrix)`.
//!
//! Branches (`QromChainingDigest` codec projections, secret-container redaction/zeroization, and `AbdlopCommitmentError::fmt`):
//! - `BRANCH-DIGEST-CODEC-PROJECTIONS`: Condition: `QromChainingDigest` is projected via `to_field_value` or `to_qrvm_uint512_word`.
//!   Decision: `to_field_value` wraps the `64`-byte `cSHAKE256-512` digest as `FieldValue::Bytes64`, and `to_qrvm_uint512_word` constructs a big-endian `512`-bit `QrvmUint512Word` (`require_u64_range: false`, `BS33`).
//!   Dependency: `QrvmUint512Word::try_new`.
//!   Outcome: returns `FieldValue::Bytes64` or `Ok(QrvmUint512Word)`.
//! - `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2`: Condition: `AbdlopRingElement`, `AbdlopSampledMasks`, `AbdlopCommitmentOpening`, `AbdlopMaskedRound`, or `ExactNormSlackGadget` is formatted via `Debug`/`Display`, drops (inside or outside an armed `#[cfg(test)]` `ScrubbedObservationGuard` zeroization assertion window), or is compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug`/`Display` render non-secret dimensions, ring metadata, or bit widths alone, `Drop` scrubs all private polynomial and residue buffers via `zeroize::Zeroize` while `#[cfg(test)]` `observe_*` hooks check thread-local `ARMED: std::cell::Cell<bool>` (`false` by default, set `true` by `clear_scrubbed_observations` returning `ScrubbedObservationGuard`, whose `Drop` resets `ARMED` to `false` and clears all snapshot stores) and return immediately without copying when `ARMED` is `false`, and test-only `ct_eq`/`eq` compare metadata and coefficients in constant time via `subtle::ConstantTimeEq`.
//!   Dependency: `zeroize::Zeroize::zeroize`, `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: writes secret-free diagnostics, zeroes released memory on drop (recording post-scrub snapshots while `ScrubbedObservationGuard` is live, emptying and disarming the stores when the guard drops, and retaining zero dropped-buffer snapshots when `ARMED` is `false`), or returns constant-time equality result.
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `AbdlopCommitmentError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret structural dimensions, bounds, stages, modes, indices, and moduli or delegates intact to `LatticeRingError::fmt`, `DiscreteGaussianError::fmt`, `CanonicalCodecError::fmt`, or `EndianBoundaryError::fmt`.
//!   Dependency: `LatticeRingError::fmt`, `DiscreteGaussianError::fmt`, `CanonicalCodecError::fmt`, `EndianBoundaryError::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`AbdlopCommitmentEngine::new`, `expand_public_matrix`, `sample_abdlop_randomness_and_masks`, and `commit_messages`):
//! - `BRANCH-ENGINE-NEW`: Condition: caller supplies `AbdlopCommitmentEngineConstructorParams { ring_capability, gaussian_capability }`.
//!   Decision: constructs stateless deterministic `IAbdlopCommitmentCapability` implementation over `R: ILatticeRingCapability` and `G: IDiscreteGaussianCapability`.
//!   Dependency: none.
//!   Outcome: returns `AbdlopCommitmentEngine<R, G>`.
//! - `BRANCH-EXPAND-MATRIX-DOMAIN-TAG-INVALID`: Condition: `payload.domain_tag.is_empty()` or `payload.domain_tag.len() > MAX_DOMAIN_TAG_BYTE_LENGTH`.
//!   Decision: domain-separation guard refuses empty or over-limit caller tag before sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(AbdlopCommitmentError::EmptyDomainTag)` or `Err(AbdlopCommitmentError::DomainTagExceedsMaximum { max_byte_length: MAX_DOMAIN_TAG_BYTE_LENGTH, actual_byte_length: payload.domain_tag.len() })`.
//! - `BRANCH-EXPAND-MATRIX-SUCCESS`: Condition: `payload.domain_tag.len()` lies within `1..=MAX_DOMAIN_TAG_BYTE_LENGTH`.
//!   Decision: absorbs `"CT-ABDLOP-MATRIX-V1"`, canonical `params.abdlop` dimensions and prime factor(s), length-framed `payload.domain_tag`, and `32`-byte `params.matrix_seed` into `tiny_keccak::CShake::v256`, expands `A_1 ∈ R_q^{n × m_1}`, `A'_2 ∈ R_q^{n × (m_2 - n)}`, and `B_1 ∈ R_q^{ℓ × (m_2 - n)}` via unbiased rejection modulo each prime factor, and precomputes NTT forms.
//!   Dependency: `tiny_keccak::CShake::v256`, `ILatticeRingCapability::ntt_forward`.
//!   Outcome: returns `Ok(ExpandPublicMatrixSuccessReturn { matrix })`.
//! - `BRANCH-SAMPLE-MASKS-DELEGATION-FAILURE`: Condition: `sample_abdlop_randomness_and_masks` fails while delegating `s_2`, `y_1`, `y_2`, or `y^{(e)}` to `IDiscreteGaussianCapability` (on seed width, `domain_tag`, or `transcript_context` bounds).
//!   Decision: scrubs any already-drawn polynomial vectors via `zeroize::Zeroize` and surfaces the `DiscreteGaussianError` unchanged.
//!   Dependency: `IDiscreteGaussianCapability::sample_uniform_ternary_vector`, `IDiscreteGaussianCapability::sample_cbd2_vector`, `IDiscreteGaussianCapability::sample_gaussian_vector`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(AbdlopCommitmentError::DiscreteGaussian(err))`.
//! - `BRANCH-SAMPLE-MASKS-SUCCESS`: Condition: seed, `domain_tag`, and `transcript_context` satisfy `IDiscreteGaussianCapability` bounds.
//!   Decision: deterministically samples `s_2` (`sample_uniform_ternary_vector` for `nu == 1` or `sample_cbd2_vector` for `nu == 2`), `y_1` (`stdev_s1`, `m_1` polynomials), `y_2` (`stdev_s2`, `m_2` polynomials), and `y^{(e)}` (`stdev_projection`, `projection_rows / d` polynomials) under distinct role-framed domain tags.
//!   Dependency: `IDiscreteGaussianCapability::sample_uniform_ternary_vector`, `IDiscreteGaussianCapability::sample_cbd2_vector`, `IDiscreteGaussianCapability::sample_gaussian_vector`.
//!   Outcome: returns `Ok(SampleAbdlopMasksSuccessReturn { masks })`.
//! - `BRANCH-COMMIT-DIMENSION-OR-RING-MISMATCH`: Condition: `payload.matrix.parameters() != &params.abdlop`, `payload.ajtai_witness_s1.len() != m_1`, `payload.bdlop_message_m.len() != ℓ`, `payload.randomness_s2.len() != m_2`, or any input element disagrees in `CyclotomicDegree` or `AbdlopModulusRing`.
//!   Decision: checks matrix parameters, slice arities, and per-element degree/modulus descriptors before evaluating inner products.
//!   Dependency: `SignedPolynomial::degree`, `AbdlopRingElement::modulus_ring`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`MatrixDimensionMismatch`, `VectorLengthMismatch`, `DegreeMismatch`, or `ModulusRingMismatch`).
//! - `BRANCH-COMMIT-RANDOMNESS-BOUND-EXCEEDED`: Condition: matrix and vector shapes match, and at least one coefficient in `payload.randomness_s2` satisfies `|s_{2,j,i}| > params.abdlop.randomness_bound_nu()`.
//!   Decision: constant-time full-vector scan records the lowest offending `(polynomial_index, coefficient_index)` via `subtle::ConditionallySelectable` without early secret-dependent branching and omits the secret value from the error.
//!   Dependency: `subtle::ConditionallySelectable`.
//!   Outcome: returns `Err(AbdlopCommitmentError::SecretRandomnessBoundExceeded { polynomial_index, coefficient_index, max_abs_bound: params.abdlop.randomness_bound_nu() })`.
//! - `BRANCH-COMMIT-UNCOMPRESSED-SUCCESS`: Condition: inputs are valid and `params.abdlop.d_cut_bits() == 0`.
//!   Decision: computes `t_A = A_1 s_1 + A'_2 s_{2,1} + s_{2,2} mod q` and `t_B = B_1 s_{2,1} + m mod q` via `ILatticeRingCapability` NTT inner products, keeping full `t_a_high = t_A` and zero `t_{A,2} = 0` inside zeroize-on-drop `AbdlopCommitmentOpening`.
//!   Dependency: `ILatticeRingCapability::embed_signed`, `ILatticeRingCapability::ntt_forward`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::ntt_inverse`, `ILatticeRingCapability::add_mod`.
//!   Outcome: returns `Ok(CommitMessagesSuccessReturn { commitment, opening })`.
//! - `BRANCH-COMMIT-COMPRESSED-SUCCESS`: Condition: inputs are valid and `params.abdlop.d_cut_bits() > 0` (`CompressingRegimeB`).
//!   Decision: computes `t_A` and `t_B` modulo `q` and applies `Power2Round_q(r, d_cut_bits)` (`E77` Fig. 17: `r = 2^D * r_1 + r_0` with `r_0 ∈ (-2^{D-1}, 2^{D-1}]`) coefficient-wise to `t_A`, placing `r_1` in public `commitment.t_a_high` and `r_0` in zeroize-on-drop `opening`.
//!   Dependency: `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::crt_reconstruct_centered`.
//!   Outcome: returns `Ok(CommitMessagesSuccessReturn { commitment, opening })`.
//!
//! Branches (`compute_masked_commitment_round`, `evaluate_rejection_sample`, `compute_opening_response`, `verify_opening_relation`, `encode_commitment_frame`, and `decode_commitment_frame`):
//! - `BRANCH-MASK-ROUND-SHAPE-MISMATCH`: Condition: `payload.matrix.parameters() != &params.abdlop`, `payload.mask_y1.len() != m_1`, `payload.mask_y2.len() != m_2`, or any mask polynomial disagrees in `CyclotomicDegree`.
//!   Decision: refuses mismatched matrix parameters, mask vector lengths, or polynomial degrees before computing `w`.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`MatrixDimensionMismatch`, `VectorLengthMismatch`, or `DegreeMismatch`).
//! - `BRANCH-MASK-ROUND-UNCOMPRESSED-SUCCESS`: Condition: mask shapes match `params.abdlop` and `params.abdlop.gamma_cut() == 0`.
//!   Decision: evaluates `w = A_1 y_1 + A'_2 y_{2,1} + y_{2,2} mod q` with zero `w_low`.
//!   Dependency: `ILatticeRingCapability::embed_signed`, `ILatticeRingCapability::ntt_forward`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::ntt_inverse`, `ILatticeRingCapability::add_mod`.
//!   Outcome: returns `Ok(ComputeMaskedRoundSuccessReturn { masked_round })`.
//! - `BRANCH-MASK-ROUND-DECOMPOSED-SUCCESS`: Condition: mask shapes match `params.abdlop` and `params.abdlop.gamma_cut() > 0` (`CompressingRegimeB`).
//!   Decision: evaluates `w = A_1 y_1 + A'_2 y_{2,1} + y_{2,2} mod q` and applies `Decompose_q(r, gamma_cut)` (`E77` Fig. 17, wrapping `r - r_0 == q - 1` to `(0, r_0 - 1)`) to split each residue into public `w_1` and zeroize-on-drop `w_0 ∈ [-gamma_cut / 2, gamma_cut / 2]`.
//!   Dependency: `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::crt_reconstruct_centered`.
//!   Outcome: returns `Ok(ComputeMaskedRoundSuccessReturn { masked_round })`.
//! - `BRANCH-REJECTION-INPUT-INVALID`: Condition: `payload.seed` byte length falls outside `MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH`, `payload.domain_tag` is empty or `> MAX_DOMAIN_TAG_BYTE_LENGTH`, or `payload.response_z` and `payload.shifted_secret_v` are empty, `> MAX_MODULE_DIMENSION`, unequal in length, or mismatched in `CyclotomicDegree`.
//!   Decision: checks seed descriptor width, non-empty bounded `domain_tag`, and vector dimensions/degrees in order without exposing secret seed bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`, `SignedPolynomial::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, `VectorLengthMismatch`, or `DegreeMismatch`).
//! - `BRANCH-REJECTION-ABORTED`: Condition: rejection inputs are valid, and constant-time evaluation finds `⟨z, v⟩ < 0` under `OneTimeSignRej2` or the `128`-bit `SHAKE256` draw exceeds the `u128` fixed-point Horner acceptance threshold (`StandardRej1`, `OneTimeSignRej2`, or `BimodalRej0` `cosh`).
//!   Decision: completes inner-product, squared-norm, XOF draw, and fixed-point threshold comparisons without secret-dependent early exit, scrubs working buffers, and aborts this trial.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(AbdlopCommitmentError::RejectionSampleAborted { mode: params.mode })`.
//! - `BRANCH-REJECTION-ACCEPTED`: Condition: rejection inputs are valid and the constant-time `u128` fixed-point threshold check accepts.
//!   Decision: scrubs XOF and inner-product buffers via `zeroize::Zeroize` and admits the masked response.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(EvaluateRejectionSampleSuccessReturn { mode: params.mode })`.
//! - `BRANCH-OPENING-RESPONSE-SHAPE-MISMATCH`: Condition: `payload.opening`, `payload.masked_round`, `payload.mask_y1`, `payload.mask_y2`, or `payload.challenge` disagrees with `params.abdlop` (or `params.s2_rejection_mode == RejectionSamplingMode::BimodalRej0`).
//!   Decision: validates opening/mask dimensions, ring descriptors, and `StandardRej1`/`OneTimeSignRej2` `s_2` mode before computing `z_1` and `z_2`.
//!   Dependency: `SignedPolynomial::degree`, `AbdlopRingElement::modulus_ring`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`VectorLengthMismatch`, `DegreeMismatch`, `ModulusRingMismatch`, or `RejectionSampleAborted`).
//! - `BRANCH-OPENING-RESPONSE-ABORT-OR-NORM-FAILURE`: Condition: shapes match, and `z_1 = y_1 + c * s_1` or `z_2 = y_2 + c * s_2` overflows signed arithmetic, fails `evaluate_rejection_sample`, or (after `z_{2,2} := z_{2,2} - c * t_{A,2} - w_0` when `gamma_cut > 0`) exceeds `max_z1_l2_squared` or `max_z2_l2_squared`.
//!   Decision: zeroizes candidate `z_1` and `z_2` buffers in place before returning so unaccepted masked openings never escape.
//!   Dependency: `ILatticeRingCapability::signed_negacyclic_mul`, `ILatticeRingCapability::signed_add`, `ILatticeRingCapability::vector_norms`, `AbdlopCommitmentEngine::evaluate_rejection_sample`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`LatticeRing`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, `RejectionSampleAborted`, or `OpeningNormExceeded`).
//! - `BRANCH-OPENING-RESPONSE-UNCOMPRESSED-SUCCESS`: Condition: rejection and `L2` bounds succeed with `params.abdlop.gamma_cut() == 0`.
//!   Decision: emits `(z_1, z_2)` directly with `compression_hints: None`.
//!   Dependency: `ILatticeRingCapability::signed_negacyclic_mul`, `ILatticeRingCapability::signed_add`, `ILatticeRingCapability::vector_norms`, `AbdlopCommitmentEngine::evaluate_rejection_sample`.
//!   Outcome: returns `Ok(ComputeOpeningResponseSuccessReturn { response })`.
//! - `BRANCH-OPENING-RESPONSE-COMPRESSED-SUCCESS`: Condition: rejection and `L2` bounds succeed with `params.abdlop.gamma_cut() > 0` (`CompressingRegimeB`).
//!   Decision: computes bijective half-open `(-m/2, m/2]` `MakeGHint_q(z_{2,2}, γ * w_1 - z_{2,2}, γ)` (`m = (q - 1) / γ`, `E77` Fig. 17–18) across the `n` tail polynomials, scrubs `z_{2,2}`, and emits `(z_1, z_{2,1}, Some(hints))`.
//!   Dependency: `ILatticeRingCapability::signed_negacyclic_mul`, `ILatticeRingCapability::vector_norms`, `AbdlopCommitmentEngine::evaluate_rejection_sample`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ComputeOpeningResponseSuccessReturn { response })`.
//! - `BRANCH-VERIFY-OPENING-SHAPE-OR-HINT-INVALID`: Condition: `payload.matrix`, `payload.commitment`, `payload.w_high_or_full`, `payload.response`, or `payload.challenge` disagrees with `params.abdlop`, `compression_hints` presence disagrees with `gamma_cut > 0`, or at the lowest offending `(polynomial_index, coefficient_index)` a hint falls outside half-open `(-m/2, m/2]` (`m = (q - 1) / γ`).
//!   Decision: validates public structural arities, descriptors, and non-malleable `(-m/2, m/2]` hint bounds (`E77` Lemma A.1) ahead of norm and matrix checks.
//!   Dependency: `SignedPolynomial::degree`, `AbdlopRingElement::modulus_ring`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`MatrixDimensionMismatch`, `VectorLengthMismatch`, `DegreeMismatch`, `ModulusRingMismatch`, or `HintCoefficientOutOfBounds`).
//! - `BRANCH-VERIFY-OPENING-NORM-EXCEEDED`: Condition: structural and hint bounds hold, and `‖z_1‖_2^2 > max_z1_l2_squared` or `‖z_2‖_2^2 > max_z2_l2_squared` (reconstructing `z_{2,2} = center_lift(A_1 z_1 + A'_2 z_{2,1} - c * 2^D * t_{A,1} - γ * w_1)` when `gamma_cut > 0`).
//!   Decision: exact integer `L2` verification via `ILatticeRingCapability::vector_norms` rejects oversized opening responses.
//!   Dependency: `ILatticeRingCapability::vector_norms`, `ILatticeRingCapability::center_lift`, `ILatticeRingCapability::crt_reconstruct_centered`.
//!   Outcome: returns `Err(AbdlopCommitmentError::OpeningNormExceeded { max_l2_squared, actual_l2_squared })`.
//! - `BRANCH-VERIFY-OPENING-RELATION-MISMATCH`: Condition: structural, hint, and `L2` bounds hold, and `A_1 z_1 + A'_2 z_{2,1} + z_{2,2} != w + c * t_A mod q` (`gamma_cut == 0`) or `UseGHint_q(h, A_1 z_1 + A'_2 z_{2,1} - c * 2^D * t_{A,1}, γ) != w_1` (`gamma_cut > 0`).
//!   Decision: deterministic `R_q` matrix relation or `UseGHint_q` high-bits check refuses non-matching commitments or hints.
//!   Dependency: `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::sub_mod`.
//!   Outcome: returns `Err(AbdlopCommitmentError::OpeningRelationMismatch)`.
//! - `BRANCH-VERIFY-OPENING-SUCCESS`: Condition: structural, hint-range, `L2` norm, and `ABDLOP` linear/hint verification equations all hold.
//!   Decision: accepts the `ABDLOP` commitment opening response.
//!   Dependency: `ILatticeRingCapability::vector_norms`, `ILatticeRingCapability::ntt_inner_product`.
//!   Outcome: returns `Ok(VerifyOpeningRelationSuccessReturn { verified_ajtai_rows: params.abdlop.ajtai_rows_n() })`.
//! - `BRANCH-COMMITMENT-FRAME-ENCODE-MISMATCH`: Condition: `encode_commitment_frame` receives a `payload.commitment` whose `t_a_high.len() != n`, `t_b.len() != ℓ`, or element `AbdlopModulusRing` differs from `params.abdlop`.
//!   Decision: refuses mismatched commitment arity or modulus ring ahead of `FieldFrame` construction.
//!   Dependency: `AbdlopRingElement::modulus_ring`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`VectorLengthMismatch` or `ModulusRingMismatch`).
//! - `BRANCH-COMMITMENT-FRAME-ENCODE-SUCCESS`: Condition: `payload.commitment` matches `params.abdlop`.
//!   Decision: packs regime tag, dimensions, and canonical `LittleEndianU64Coeffs` (`BS33`) polynomial slices for `t_a_high` and `t_b` into a `FieldFrame` and serializes deterministically via `FieldFrameCodec::encode_frame`.
//!   Dependency: `LittleEndianU64Coeffs::try_new`, `FieldFrameSchema::try_new`, `FieldFrame::try_new`, `FieldFrameCodec::encode_frame`.
//!   Outcome: returns `Ok(EncodeCommitmentFrameSuccessReturn { encoded_bytes })`.
//! - `BRANCH-COMMITMENT-FRAME-DECODE-REFUSAL`: Condition: `decode_commitment_frame` fails `FieldFrameCodec::decode_frame`, encounters mismatched regime/dimension header fields, or fails `LittleEndianU64Coeffs::try_new` / coefficient-count checks on any polynomial slot.
//!   Decision: surfaces `CanonicalCodecError` or `EndianBoundaryError` intact or refuses header/count mismatches as `InvalidCommitmentFrameEncoding`.
//!   Dependency: `FieldFrameCodec::decode_frame`, `LittleEndianU64Coeffs::try_new`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`CanonicalCodec`, `EndianBoundary`, or `InvalidCommitmentFrameEncoding`).
//! - `BRANCH-COMMITMENT-FRAME-DECODE-SUCCESS`: Condition: `payload.encoded_bytes` decodes cleanly under `FieldFrameCodec::decode_frame` and every polynomial slot passes `LittleEndianU64Coeffs::try_new` for `params.abdlop`.
//!   Decision: reconstructs canonical `AbdlopRingElement` vectors `(t_a_high, t_b)` into `AbdlopCommitment`.
//!   Dependency: `FieldFrameCodec::decode_frame`, `LittleEndianU64Coeffs::try_new`, `RingPolynomial::try_new`, `AbdlopRingElement::try_new`.
//!   Outcome: returns `Ok(DecodeCommitmentFrameSuccessReturn { commitment })`.
//!
//! Branches (`conjugate_inner_product`, `decompose_exact_l2_norm_slack`, `evaluate_exact_norm_residuals`, `project_approximate_range`, `verify_approximate_range_bound`, `pack_trace_garbage_evaluations`, and `verify_trace_garbage_vanishing`):
//! - `BRANCH-CONJUGATE-INNER-PRODUCT-MISMATCH`: Condition: `payload.lhs.is_empty()`, `payload.lhs.len() > MAX_MODULE_DIMENSION`, `payload.lhs.len() != payload.rhs.len()`, or any element disagrees with `params.modulus_ring`.
//!   Decision: checks non-empty bounded arity, equal vector lengths, and per-element `AbdlopModulusRing` ahead of conjugation and NTT multiplication.
//!   Dependency: `AbdlopRingElement::modulus_ring`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`VectorLengthMismatch` or `ModulusRingMismatch`).
//! - `BRANCH-CONJUGATE-INNER-PRODUCT-SUCCESS`: Condition: `payload.lhs` and `payload.rhs` share a length in `1..=MAX_MODULE_DIMENSION` and `params.modulus_ring`.
//!   Decision: computes `T(lhs, rhs) = ∑_{k=0}^{L-1} σ_{-1}(lhs_k) * rhs_k mod q` (`E77` Lemma 2.4, placing `⟨lhs, rhs⟩ mod q` in the constant coefficient).
//!   Dependency: `ILatticeRingCapability::conjugate_automorphism`, `ILatticeRingCapability::ntt_forward`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::ntt_inverse`.
//!   Outcome: returns `Ok(ConjugateInnerProductSuccessReturn { product })`.
//! - `BRANCH-EXACT-SLACK-WRAP-FREE-MODULUS-TOO-SMALL`: Condition: checked `u128` evaluation of `3 * params.bound_squared + params.projection_l2_bound_squared` overflows `u128` or is `>= params.modulus_ring.modulus()`.
//!   Decision: `E77` Theorem 5.3 integer-lifting guard refuses moduli where mod-`q` wraparound could admit a non-exact or relaxed witness (`X29`).
//!   Dependency: `AbdlopModulusRing::modulus`.
//!   Outcome: returns `Err(AbdlopCommitmentError::WrapFreeModulusTooSmall { bound_squared: params.bound_squared, projection_l2_bound_squared: params.projection_l2_bound_squared, modulus: params.modulus_ring.modulus() })`.
//! - `BRANCH-EXACT-SLACK-WITNESS-SHAPE-OR-OVERFLOW`: Condition: wrap-free modulus holds, and `ILatticeRingCapability::vector_norms` over `payload.witness_vector` fails (`ModuleDimensionOutOfBounds`, `DegreeMismatch`, or `NormSquaredOverflow`).
//!   Decision: surfaces the `LatticeRingError` unchanged before slack extraction.
//!   Dependency: `ILatticeRingCapability::vector_norms`.
//!   Outcome: returns `Err(AbdlopCommitmentError::LatticeRing(err))`.
//! - `BRANCH-EXACT-SLACK-BOUND-EXCEEDED`: Condition: `vector_norms` succeeds and `actual_l2_squared > params.bound_squared`.
//!   Decision: refuses over-bound witness with zero slack (`c_bar = 1, α_slack = 1`, `X29`) and omits the secret `actual_l2_squared` value from the error.
//!   Dependency: `ILatticeRingCapability::vector_norms`.
//!   Outcome: returns `Err(AbdlopCommitmentError::ExactNormBoundExceeded { max_l2_squared: params.bound_squared })`.
//! - `BRANCH-EXACT-SLACK-SUCCESS`: Condition: wrap-free modulus holds and `actual_l2_squared <= params.bound_squared` (where `required_bits = usize::try_from((u128::BITS - params.bound_squared.leading_zeros()).max(1))` satisfies `1 <= required_bits <= 123 < d` because `params.bound_squared < modulus / 3 < 2^{123}` and `d ∈ {128, 256}`).
//!   Decision: extracts `slack = params.bound_squared - actual_l2_squared` in constant time across `0..required_bits` into zeroize-on-drop binary `SignedPolynomial` `slack_bits_poly ∈ {0, 1}^d` (`0` on `required_bits..d`) and embeds `p_i = ∑_{j=0}^{required_bits - 1} 2^j X^j` into `AbdlopRingElement` `power_weights_element`.
//!   Dependency: `ILatticeRingCapability::vector_norms`, `SignedPolynomial::try_new`, `ILatticeRingCapability::embed_signed`, `ILatticeRingCapability::crt_embed_signed`.
//!   Outcome: returns `Ok(DecomposeExactL2NormSlackSuccessReturn { gadget })`.
//! - `BRANCH-EXACT-RESIDUALS-INPUT-INVALID`: Condition: `payload.claims.is_empty()` or `payload.claims.len() > MAX_EXACT_NORM_CLAIMS`, `payload.binary_elements.is_empty()` or `> MAX_MODULE_DIMENSION`, any claim violates `3 * bound_squared + params.projection_l2_bound_squared < q`, or any claim/binary element disagrees with `params.modulus_ring`.
//!   Decision: validates claim count, binary-vector length, per-claim `E77` Theorem 5.3 wrap-free bound, and `AbdlopModulusRing` equality ahead of residual evaluation.
//!   Dependency: `AbdlopModulusRing::modulus`, `AbdlopRingElement::modulus_ring`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`ExactClaimCountOutOfBounds`, `VectorLengthMismatch`, `WrapFreeModulusTooSmall`, or `ModulusRingMismatch`).
//! - `BRANCH-EXACT-RESIDUALS-SUCCESS`: Condition: all claims and binary elements match `params.modulus_ring` and satisfy `3 * bound_squared + params.projection_l2_bound_squared < q`.
//!   Decision: computes `binary_residual = T(x', x' - 1_d) mod q` (`E77` Eq. 63 & Lemma 5.2) across `payload.binary_elements` and `norm_residuals[i] = T(w_i, w_i) + T(p_i, x_i) - β_i^2 mod q` (`E77` Eq. 66) for each claim `i`.
//!   Dependency: `AbdlopCommitmentEngine::conjugate_inner_product`, `ILatticeRingCapability::sub_mod`, `ILatticeRingCapability::add_mod`.
//!   Outcome: returns `Ok(EvaluateExactNormResidualsSuccessReturn { binary_residual, norm_residuals })`.
//! - `BRANCH-PROJECT-RANGE-INPUT-INVALID`: Condition: `params.bimodal_sign` is neither `-1` nor `1`, `params.projection_rows` is invalid for `params.degree`, `payload.projection_matrix` dimensions differ from `(params.projection_rows, payload.witness_vector.len() * d)`, `payload.mask_ye.len() * d != params.projection_rows`, or any polynomial disagrees with `params.degree`.
//!   Decision: checks bimodal sign `{-1, 1}`, degree-aligned `projection_rows`, matrix dimensions, mask length, and polynomial degrees before projection.
//!   Dependency: `CyclotomicDegree::degree`, `SignedPolynomial::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`InvalidBimodalSign`, `ProjectionRowsInvalid`, `MatrixDimensionMismatch`, `VectorLengthMismatch`, or `DegreeMismatch`).
//! - `BRANCH-PROJECT-RANGE-REJECTION-OR-NORM-FAILURE`: Condition: projection inputs are valid, and evaluating `v^{(e)} = b^{(e)} * (R^{(e)} * e^{(e)})` and `z^{(e)} = v^{(e)} + y^{(e)}` overflows signed bounds, fails `evaluate_rejection_sample` (`RejectionSamplingMode::BimodalRej0`), or yields `‖z^{(e)}‖_2^2 > params.max_projection_l2_squared`.
//!   Decision: zeroizes `v^{(e)}` and `z^{(e)}` buffers in place before surfacing the arithmetic, rejection-abort, or norm error.
//!   Dependency: `AbdlopCommitmentEngine::evaluate_rejection_sample`, `ILatticeRingCapability::vector_norms`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`LatticeRing`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, `RejectionSampleAborted`, or `ProjectionNormExceeded`).
//! - `BRANCH-PROJECT-RANGE-SUCCESS`: Condition: projection inputs are valid, `BimodalRej0` accepts, and `‖z^{(e)}‖_2^2 <= params.max_projection_l2_squared`.
//!   Decision: scrubs `v^{(e)}` via `zeroize::Zeroize` and emits `z^{(e)}` as `N_{proj} / d` `SignedPolynomial`s.
//!   Dependency: `AbdlopCommitmentEngine::evaluate_rejection_sample`, `ILatticeRingCapability::vector_norms`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ProjectApproximateRangeSuccessReturn { projected_response })`.
//! - `BRANCH-VERIFY-RANGE-SHAPE-OR-OVERFLOW`: Condition: `params.projection_rows` lies outside `d..=MAX_PROJECTION_ROWS` or `params.projection_rows % d != 0`, `payload.projected_response.len() * d != params.projection_rows`, or `ILatticeRingCapability::vector_norms` fails.
//!   Decision: validates degree-aligned `projection_rows` and response length before delegating `L2` calculation to `vector_norms`.
//!   Dependency: `CyclotomicDegree::degree`, `ILatticeRingCapability::vector_norms`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`ProjectionRowsInvalid`, `VectorLengthMismatch`, or `LatticeRing`).
//! - `BRANCH-VERIFY-RANGE-NORM-EXCEEDED`: Condition: `vector_norms` succeeds and `l2_norm_squared > params.max_projection_l2_squared`.
//!   Decision: exact integer threshold comparison refuses oversized projected response `z^{(e)}`.
//!   Dependency: `ILatticeRingCapability::vector_norms`.
//!   Outcome: returns `Err(AbdlopCommitmentError::ProjectionNormExceeded { max_l2_squared: params.max_projection_l2_squared, actual_l2_squared: l2_norm_squared })`.
//! - `BRANCH-VERIFY-RANGE-SUCCESS`: Condition: `vector_norms` succeeds with `l2_norm_squared <= params.max_projection_l2_squared`.
//!   Decision: confirms projected response `z^{(e)}` satisfies the wrap-free integer-lifting norm bound.
//!   Dependency: `ILatticeRingCapability::vector_norms`.
//!   Outcome: returns `Ok(VerifyApproximateRangeBoundSuccessReturn { l2_norm_squared })`.
//! - `BRANCH-TRACE-GARBAGE-PACK-INVALID`: Condition: `params.garbage_boost_lambda` is odd or outside `MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA`, `payload.garbage_masks.len() != λ / 2`, `payload.aggregated_pairs.len() != λ`, any element disagrees with `params.modulus_ring`, or at the lowest offending `(polynomial_index, coefficient_index ∈ {0, d/2})` `payload.garbage_masks[polynomial_index]` is nonzero.
//!   Decision: validates even `λ`, vector arities, modulus descriptors, and `g_j[0] == g_j[d/2] == 0` anchor vanishing (`E77` §4.4) before packing.
//!   Dependency: `AbdlopRingElement::modulus_ring`, `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`GarbageBoostLambdaInvalid`, `VectorLengthMismatch`, `ModulusRingMismatch`, or `GarbageMaskNonZeroAnchor`).
//! - `BRANCH-TRACE-GARBAGE-PACK-SUCCESS`: Condition: `λ` is even in `2..=64`, all `λ / 2` garbage masks vanish at indices `0` and `d / 2`, and all elements match `params.modulus_ring`.
//!   Decision: evaluates `Tr(x) = 2^{-1} * (x + σ_{-1}(x)) mod q` (`E77` Lemma 4.7) and packs `h_j = g_j + Tr(a^{(j)}) + X^{d/2} * Tr(b^{(j)}) mod q` across `j ∈ 0..(λ / 2)`.
//!   Dependency: `ILatticeRingCapability::conjugate_automorphism`, `ILatticeRingCapability::add_mod`, `ILatticeRingCapability::scale_mod`.
//!   Outcome: returns `Ok(PackTraceGarbageEvaluationsSuccessReturn { packed_evaluations })`.
//! - `BRANCH-TRACE-GARBAGE-VERIFY-SHAPE-MISMATCH`: Condition: `params.garbage_boost_lambda` is odd or out of bounds, `payload.packed_evaluations.len() != λ / 2`, or any element disagrees with `params.modulus_ring`.
//!   Decision: refuses invalid `λ`, wrong polynomial count, or mismatched modulus ring ahead of coefficient checks.
//!   Dependency: `AbdlopRingElement::modulus_ring`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`GarbageBoostLambdaInvalid`, `VectorLengthMismatch`, or `ModulusRingMismatch`).
//! - `BRANCH-TRACE-GARBAGE-VERIFY-NONZERO`: Condition: shapes match, and at the lowest offending `(polynomial_index, coefficient_index ∈ {0, d/2})` `payload.packed_evaluations[polynomial_index]` has a nonzero constant (`0`) or middle (`d / 2`) coefficient on any prime factor of `params.modulus_ring`.
//!   Decision: rejects proof evaluation polynomial whose constant or middle coefficient fails to vanish modulo `q` (`E77` Lemma 4.7).
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError::TraceGarbageEvaluationNonZero { polynomial_index, coefficient_index })`.
//! - `BRANCH-TRACE-GARBAGE-VERIFY-SUCCESS`: Condition: shapes match and every `h_j` (`j ∈ 0..(λ / 2)`) vanishes at both `0` and `d / 2` modulo `q`.
//!   Decision: accepts all `λ` trace-packed constant-coefficient evaluations.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Ok(VerifyTraceGarbageVanishingSuccessReturn { verified_pair_count: params.garbage_boost_lambda / 2 })`.
//!
//! Branches (`derive_projection_stage_challenge`, `derive_aggregation_stage_challenge`, `derive_batching_stage_challenge`, `derive_challenge_stage_symmetric`, and `validate_symmetric_challenge`):
//! - `BRANCH-FS-PROJECTION-PARALLEL-REPETITION-FORBIDDEN`: Condition: `params.execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT` (`1`).
//!   Decision: refuses outer `t`-fold parallel repetition `FS[Π^t]` (`E83` Theorems 5–6, `X31`) ahead of sponge initialization.
//!   Dependency: none.
//!   Outcome: returns `Err(AbdlopCommitmentError::ParallelRepetitionForbidden { requested_executions: params.execution_count })`.
//! - `BRANCH-FS-PROJECTION-BOUNDS-INVALID`: Condition: `params.execution_count == 1`, and `payload.context_tag` is empty or `> MAX_DOMAIN_TAG_BYTE_LENGTH`, `payload.statement_bytes` or `payload.stage_message_bytes` is empty or `> MAX_FIELD_FRAME_BYTES`, `params.projection_rows` lies outside `d..=MAX_PROJECTION_ROWS` or `params.projection_rows % d != 0`, or `params.projected_columns` lies outside `d..=MAX_PROJECTED_COLUMNS` or `params.projected_columns % d != 0`.
//!   Decision: checks `context_tag`, `statement_bytes`, `stage_message_bytes`, `projection_rows`, and `projected_columns` bounds in order before sponge absorption.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`EmptyDomainTag`, `DomainTagExceedsMaximum`, `TranscriptBytesOutOfBounds`, `ProjectionRowsInvalid`, or `ProjectedColumnsInvalid`).
//! - `BRANCH-FS-PROJECTION-SUCCESS`: Condition: `params.execution_count == 1` and all framing and dimension bounds hold.
//!   Decision: hashes `(0_u8, u32be(|ctx|), ctx, u32be(|x|), x, u32be(|a_1|), a_1)` under `tiny_keccak::CShake::v256(b"", b"CT-E84-QROM-FS-CHAIN-V1")` into `64`-byte `chaining_digest` (`h_1`, `ProjectionStage`, `CR-11`) and expands `RO1` `AbdlopProjectionMatrix` `R^{(e)} = R^{(e)}_0 - R^{(e)}_1 ∈ {-1, 0, 1}^{projection_rows × projected_columns}` via `tiny_keccak::CShake::v256(b"", b"CT-E84-QROM-RO1-V1")`.
//!   Dependency: `tiny_keccak::CShake::v256`, `FiatShamirStage::round_prefix`.
//!   Outcome: returns `Ok(DeriveProjectionStageChallengeSuccessReturn { chaining_digest, projection_matrix })`.
//! - `BRANCH-FS-AGGREGATION-STAGE-ORDER-OR-BOUNDS-INVALID`: Condition: `payload.previous_digest.stage() != FiatShamirStage::ProjectionStage`, `payload.stage_message_bytes` is empty or `> MAX_FIELD_FRAME_BYTES`, `params.garbage_boost_lambda` is odd or outside `MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA`, or `params.evaluation_count` lies outside `1..=MAX_EVALUATION_RELATIONS`.
//!   Decision: enforces `E84` `ProjectionStage → AggregationStage` transition ahead of message-byte and matrix-arity checks.
//!   Dependency: `QromChainingDigest::stage`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`InvalidStageTransition`, `TranscriptBytesOutOfBounds`, `GarbageBoostLambdaInvalid`, or `EvaluationCountOutOfBounds`).
//! - `BRANCH-FS-AGGREGATION-SUCCESS`: Condition: `payload.previous_digest.stage() == FiatShamirStage::ProjectionStage` and bounds hold.
//!   Decision: hashes `(1_u8, h_1, u32be(|a_2|), a_2)` under `tiny_keccak::CShake::v256(b"", b"CT-E84-QROM-FS-CHAIN-V1")` into `64`-byte `chaining_digest` (`h_2`, `AggregationStage`, `CR-11`) and expands `RO2` `Γ ∈ Z_q^{λ × evaluation_count}` via `tiny_keccak::CShake::v256(b"", b"CT-E84-QROM-RO2-V1")` unbiased rejection modulo each prime factor of `params.modulus_ring`.
//!   Dependency: `tiny_keccak::CShake::v256`, `FiatShamirStage::round_prefix`.
//!   Outcome: returns `Ok(DeriveAggregationStageChallengeSuccessReturn { chaining_digest, aggregation_scalars })`.
//! - `BRANCH-FS-BATCHING-STAGE-ORDER-OR-BOUNDS-INVALID`: Condition: `payload.previous_digest.stage() != FiatShamirStage::AggregationStage`, `payload.stage_message_bytes` is empty or `> MAX_FIELD_FRAME_BYTES`, or `params.quadratic_count` lies outside `1..=MAX_BATCHED_QUADRATIC_RELATIONS`.
//!   Decision: enforces `E84` `AggregationStage → BatchingStage` transition ahead of message-byte and batch-arity checks.
//!   Dependency: `QromChainingDigest::stage`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`InvalidStageTransition`, `TranscriptBytesOutOfBounds`, or `QuadraticBatchCountOutOfBounds`).
//! - `BRANCH-FS-BATCHING-SUCCESS`: Condition: `payload.previous_digest.stage() == FiatShamirStage::AggregationStage` and bounds hold.
//!   Decision: hashes `(2_u8, h_2, u32be(|a_3|), a_3)` under `tiny_keccak::CShake::v256(b"", b"CT-E84-QROM-FS-CHAIN-V1")` into `64`-byte `chaining_digest` (`h_3`, `BatchingStage`, `CR-11`) and expands `RO3` `μ_1..μ_K ∈ R_q` via `tiny_keccak::CShake::v256(b"", b"CT-E84-QROM-RO3-V1")` unbiased coefficient rejection modulo each prime factor of `params.modulus_ring`.
//!   Dependency: `tiny_keccak::CShake::v256`, `FiatShamirStage::round_prefix`, `RingPolynomial::try_new`, `AbdlopRingElement::try_new`.
//!   Outcome: returns `Ok(DeriveBatchingStageChallengeSuccessReturn { chaining_digest, batching_weights })`.
//! - `BRANCH-FS-CHALLENGE-STAGE-ORDER-OR-BOUNDS-INVALID`: Condition: `payload.previous_digest.stage() != FiatShamirStage::BatchingStage`, `payload.stage_message_bytes` is empty or `> MAX_FIELD_FRAME_BYTES`, `params.challenge_kappa == 0`, `params.challenge_kappa > MAX_CHALLENGE_KAPPA`, or `2 * params.challenge_kappa >= params.modulus_ring.smallest_prime_factor()`, or `params.challenge_eta == 0` or `> MAX_CHALLENGE_ETA`.
//!   Decision: enforces `E84` `BatchingStage → ChallengeStage` transition ahead of message-byte and `E77` Lemma 2.6 / Lemma 2.15 challenge bounds.
//!   Dependency: `QromChainingDigest::stage`, `AbdlopModulusRing::smallest_prime_factor`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`InvalidStageTransition`, `TranscriptBytesOutOfBounds`, `ChallengeKappaOutOfBounds`, or `ChallengeEtaOutOfBounds`).
//! - `BRANCH-FS-CHALLENGE-BUDGET-EXHAUSTED`: Condition: stage transition and bounds hold, `(3_u8, h_3, u32be(|a_4|), a_4)` hashes into `64`-byte `h_4`, and all `MAX_CHALLENGE_SAMPLE_TRIALS` (`256`) unbiased `S^{σ_{-1}}_{κ_c}` trials drawn from `tiny_keccak::CShake::v256(b"", b"CT-E84-QROM-RO4-V1")` exceed `params.challenge_eta^{64}` under exact multi-limb `‖σ_{-1}(c^{32}) * c^{32}‖_1`.
//!   Decision: refuses under-sized `challenge_eta` after exhausting the deterministic `256`-trial budget.
//!   Dependency: `tiny_keccak::CShake::v256`, `FiatShamirStage::round_prefix`.
//!   Outcome: returns `Err(AbdlopCommitmentError::ChallengeOperatorNormBudgetExhausted { max_trials: MAX_CHALLENGE_SAMPLE_TRIALS, max_eta: params.challenge_eta })`.
//! - `BRANCH-FS-CHALLENGE-SUCCESS`: Condition: stage transition and bounds hold and an unbiased `S^{σ_{-1}}_{κ_c}` trial within `0..MAX_CHALLENGE_SAMPLE_TRIALS` satisfies exact multi-limb `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= params.challenge_eta^{64}`.
//!   Decision: constructs `SignedPolynomial` `c` (`c[d / 2] == 0`, `c[d - j] == -c[j]` for `1 <= j < d / 2`), embeds `c` into `AbdlopRingElement`, and emits `64`-byte `chaining_digest` (`h_4`, `ChallengeStage`, `CR-11`) with `AbdlopSymmetricChallenge`.
//!   Dependency: `tiny_keccak::CShake::v256`, `SignedPolynomial::try_new`, `ILatticeRingCapability::embed_signed`, `ILatticeRingCapability::crt_embed_signed`.
//!   Outcome: returns `Ok(DeriveChallengeStageSymmetricSuccessReturn { chaining_digest, challenge })`.
//! - `BRANCH-VALIDATE-CHALLENGE-DEGREE-OR-AMPLITUDE-INVALID`: Condition: `payload.candidate.degree() != params.modulus_ring.degree()`, `params.challenge_kappa` or `params.challenge_eta` fails bounds (`2 * κ_c >= q_smallest`), or at the lowest offending `index` `|c[index]| > params.challenge_kappa`.
//!   Decision: checks cyclotomic degree, Lemma 2.6 parameter bounds, and per-index `[-κ_c, κ_c]` amplitude in order.
//!   Dependency: `SignedPolynomial::degree`, `AbdlopModulusRing::smallest_prime_factor`.
//!   Outcome: returns `Err(AbdlopCommitmentError)` (`DegreeMismatch`, `ChallengeKappaOutOfBounds`, `ChallengeEtaOutOfBounds`, or `ChallengeCoefficientOutOfBounds`).
//! - `BRANCH-VALIDATE-CHALLENGE-SYMMETRY-OR-NORM-INVALID`: Condition: degree, parameter bounds, and `‖c‖_∞ <= κ_c` hold, and either `c[d / 2] != 0` or `c[j] + c[d - j] != 0` at the lowest offending `index` in `1..=(d / 2)`, or exact multi-limb `‖σ_{-1}(c^{32}) * c^{32}‖_1 > params.challenge_eta^{64}`.
//!   Decision: checks `σ_{-1}(c) == c` conjugation symmetry (`E77` Lemma 2.6) ahead of exact multi-limb Lemma 2.15 operator-norm verification with zero floating-point operations.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(AbdlopCommitmentError::ChallengeNotConjugateSymmetric { index })` or `Err(AbdlopCommitmentError::ChallengeOperatorNormExceeded { max_eta: params.challenge_eta })`.
//! - `BRANCH-VALIDATE-CHALLENGE-SUCCESS`: Condition: `payload.candidate` matches `params.modulus_ring.degree()`, satisfies `‖c‖_∞ <= κ_c < q_smallest / 2` and `σ_{-1}(c) == c`, and passes `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= η^{64}`.
//!   Decision: embeds `payload.candidate` into `AbdlopRingElement` and wraps both in `AbdlopSymmetricChallenge`.
//!   Dependency: `ILatticeRingCapability::embed_signed`, `ILatticeRingCapability::crt_embed_signed`.
//!   Outcome: returns `Ok(ValidateSymmetricChallengeSuccessReturn { challenge })`.
//!
//! Branches (`run_abdlop_commitment_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: IAbdlopCommitmentCapability` violates any `AbdlopCommitmentConformanceCheck` law (`PublicMatrixDeterminismAndDomainSeparation`, `RegimeBCompressedCommitHintAndOpeningRoundTrip`, `RegimeAStatisticallyBindingCommitAndOpeningRoundTrip`, `ExactBinaryNormGadgetZeroSlackAndWrapFreeLifting`, `ApproximateRangeProjectionAndTraceGarbageLaws`, `E84RoundChainedQromFiatShamirAndZeroParallelRepetition`, or `CommitmentFieldFrameRoundTripAndSecretSafety`) across persisted regression cases, boundary extremes, or deterministic `SHAKE256`-seeded samples over `Primary256` and `Subring128` (`SinglePrime` and `CompositeCrt`).
//!   Decision: conformance runner halts at the violated law and records the offending check, binding regime, modulus ring, and sample index in `AbdlopCommitmentConformanceError`.
//!   Dependency: `IAbdlopCommitmentCapability` methods, `build_secret_wrapper`.
//!   Outcome: returns `Err(AbdlopCommitmentConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: IAbdlopCommitmentCapability` satisfies all `7` `AbdlopCommitmentConformanceCheck` laws across persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded samples over `Primary256` and `Subring128` (`SinglePrime` and `CompositeCrt`).
//!   Decision: all matrix expansion, `CompressingRegimeB` hint/opening, `StatisticallyBindingRegimeA` tall opening, exact (`c_bar = 1, α_slack = 1`) binary norm gadget (`X29`), approximate projection, `2`-for-`1` `σ_{-1}`-trace garbage, `E84` `cSHAKE256-512` round-chained QROM Fiat–Shamir (`CR-09`, `CR-11`, `X31`), and `FieldFrame`/zeroization conformance checks complete without discrepancy.
//!   Dependency: `IAbdlopCommitmentCapability` methods, `build_secret_wrapper`.
//!   Outcome: returns `Ok(AbdlopCommitmentConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `AbdlopBindingRegime`, `FiatShamirStage`, `RejectionSamplingMode`, and `#[cfg(any(test, feature = "test-support"))]` `AbdlopCommitmentConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `AbdlopBindingRegime`, `FiatShamirStage`, `RejectionSamplingMode`, or `AbdlopCommitmentConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `tag`/`round_prefix`) order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod big_uint_ct;
mod capability_impl;
mod commitment_ops;
mod containers;
mod descriptors;
mod error_fmt;
mod fiat_shamir_ops;
mod frame_codec_ops;
mod gadget_ops;
mod interface;
mod interface_engine;
mod interface_error;
mod interface_gadget_fs;
mod interface_ops;
mod masked_round_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_fs_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_fiat_shamir;
#[cfg(any(test, feature = "test-support"))]
mod mock_gadget_builders;
#[cfg(any(test, feature = "test-support"))]
mod mock_gadget_fs;
#[cfg(any(test, feature = "test-support"))]
mod mock_ops;
mod opening_frame_ops;
mod parameter_set;
mod range_garbage_ops;
mod rejection_ct;
mod residue_decompose_ct;
mod ring_element_ops;
mod ring_helpers;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_commitment_and_opening;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_fiat_shamir;
#[cfg(test)]
mod test_gadget_and_garbage;
#[cfg(test)]
mod test_masked_round_and_rejection;
#[cfg(test)]
mod test_opening_and_frame;
#[cfg(test)]
mod test_parameters_and_containers;
#[cfg(test)]
mod test_range_and_trace_garbage;
#[cfg(test)]
mod test_verify_opening_and_frame;
mod verify_opening_ops;

pub use self::interface::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopBindingRegime, AbdlopBindingRegimeTryFromNameReturn,
    AbdlopCommitment, AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams,
    AbdlopCommitmentError, AbdlopCommitmentOpening, AbdlopMaskedRound, AbdlopModulusRing,
    AbdlopModulusRingConstructorParams, AbdlopModulusRingSource, AbdlopModulusRingTryNewReturn,
    AbdlopOpeningResponse, AbdlopParameterSet, AbdlopParameterSetConstructorParams,
    AbdlopParameterSetTryNewReturn, AbdlopPolynomialRepresentation, AbdlopProjectionMatrix,
    AbdlopProjectionMatrixConstructorParams, AbdlopProjectionMatrixTryNewReturn,
    AbdlopPublicMatrix, AbdlopRingElement, AbdlopRingElementConstructorParams,
    AbdlopRingElementTryNewReturn, AbdlopSampledMasks, AbdlopSymmetricChallenge,
    CHALLENGE_NORM_EXPONENT, CHALLENGE_NORM_POWER_K, CSHAKE256_512_DIGEST_BYTES,
    E84_QROM_STAGE_COUNT, ExactNormClaim, ExactNormSlackGadget, FiatShamirStage,
    FiatShamirStageTryFromNameReturn, MAX_BATCHED_QUADRATIC_RELATIONS, MAX_CHALLENGE_ETA,
    MAX_CHALLENGE_KAPPA, MAX_CHALLENGE_SAMPLE_TRIALS, MAX_EVALUATION_RELATIONS,
    MAX_EXACT_NORM_CLAIMS, MAX_GARBAGE_BOOST_LAMBDA, MAX_PROJECTED_COLUMNS, MAX_PROJECTION_ROWS,
    MIN_GARBAGE_BOOST_LAMBDA, QromChainingDigest, RejectionSamplingMode,
    RejectionSamplingModeTryFromNameReturn, SINGLE_PROTOCOL_EXECUTION_COUNT,
};
pub use self::interface_gadget_fs::{
    ConjugateInnerProductParams, ConjugateInnerProductPayload, ConjugateInnerProductReturn,
    ConjugateInnerProductSuccessReturn, DecomposeExactL2NormSlackParams,
    DecomposeExactL2NormSlackPayload, DecomposeExactL2NormSlackReturn,
    DecomposeExactL2NormSlackSuccessReturn, DeriveAggregationStageChallengeParams,
    DeriveAggregationStageChallengePayload, DeriveAggregationStageChallengeReturn,
    DeriveAggregationStageChallengeSuccessReturn, DeriveBatchingStageChallengeParams,
    DeriveBatchingStageChallengePayload, DeriveBatchingStageChallengeReturn,
    DeriveBatchingStageChallengeSuccessReturn, DeriveChallengeStageSymmetricParams,
    DeriveChallengeStageSymmetricPayload, DeriveChallengeStageSymmetricReturn,
    DeriveChallengeStageSymmetricSuccessReturn, DeriveProjectionStageChallengeParams,
    DeriveProjectionStageChallengePayload, DeriveProjectionStageChallengeReturn,
    DeriveProjectionStageChallengeSuccessReturn, EvaluateExactNormResidualsParams,
    EvaluateExactNormResidualsPayload, EvaluateExactNormResidualsReturn,
    EvaluateExactNormResidualsSuccessReturn, IAbdlopCommitmentCapability,
    PackTraceGarbageEvaluationsParams, PackTraceGarbageEvaluationsPayload,
    PackTraceGarbageEvaluationsReturn, PackTraceGarbageEvaluationsSuccessReturn,
    ProjectApproximateRangeParams, ProjectApproximateRangePayload, ProjectApproximateRangeReturn,
    ProjectApproximateRangeSuccessReturn, ValidateSymmetricChallengeParams,
    ValidateSymmetricChallengePayload, ValidateSymmetricChallengeReturn,
    ValidateSymmetricChallengeSuccessReturn, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyApproximateRangeBoundReturn,
    VerifyApproximateRangeBoundSuccessReturn, VerifyTraceGarbageVanishingParams,
    VerifyTraceGarbageVanishingPayload, VerifyTraceGarbageVanishingReturn,
    VerifyTraceGarbageVanishingSuccessReturn,
};
pub use self::interface_ops::{
    CommitMessagesParams, CommitMessagesPayload, CommitMessagesReturn, CommitMessagesSuccessReturn,
    ComputeMaskedRoundParams, ComputeMaskedRoundPayload, ComputeMaskedRoundReturn,
    ComputeMaskedRoundSuccessReturn, ComputeOpeningResponseParams, ComputeOpeningResponsePayload,
    ComputeOpeningResponseReturn, ComputeOpeningResponseSuccessReturn, DecodeCommitmentFrameParams,
    DecodeCommitmentFramePayload, DecodeCommitmentFrameReturn, DecodeCommitmentFrameSuccessReturn,
    EncodeCommitmentFrameParams, EncodeCommitmentFramePayload, EncodeCommitmentFrameReturn,
    EncodeCommitmentFrameSuccessReturn, EvaluateRejectionSampleParams,
    EvaluateRejectionSamplePayload, EvaluateRejectionSampleReturn,
    EvaluateRejectionSampleSuccessReturn, ExpandPublicMatrixParams, ExpandPublicMatrixPayload,
    ExpandPublicMatrixReturn, ExpandPublicMatrixSuccessReturn, SampleAbdlopMasksParams,
    SampleAbdlopMasksPayload, SampleAbdlopMasksReturn, SampleAbdlopMasksSuccessReturn,
    VerifyOpeningRelationParams, VerifyOpeningRelationPayload, VerifyOpeningRelationReturn,
    VerifyOpeningRelationSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopCommitmentOpeningOverrides,
    AbdlopCommitmentOverrides, AbdlopMaskedRoundOverrides,
    AbdlopModulusRingConstructorParamsOverrides, AbdlopOpeningResponseOverrides,
    AbdlopParameterSetConstructorParamsOverrides, AbdlopProjectionMatrixConstructorParamsOverrides,
    AbdlopPublicMatrixOverrides, AbdlopRingElementConstructorParamsOverrides,
    AbdlopSampledMasksOverrides, AbdlopSymmetricChallengeOverrides, DEFAULT_ABDLOP_DOMAIN_TAG,
    DEFAULT_ABDLOP_TEST_SEED, DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT, ExactNormClaimOverrides,
    ExactNormSlackGadgetOverrides, QromChainingDigestOverrides, SeededAbdlopWitnessParams,
    SeededAbdlopWitnessParamsOverrides, build_abdlop_commitment, build_abdlop_commitment_engine,
    build_abdlop_commitment_engine_constructor_params, build_abdlop_commitment_opening,
    build_abdlop_masked_round, build_abdlop_modulus_ring,
    build_abdlop_modulus_ring_constructor_params, build_abdlop_opening_response,
    build_abdlop_parameter_set, build_abdlop_parameter_set_constructor_params,
    build_abdlop_projection_matrix, build_abdlop_projection_matrix_constructor_params,
    build_abdlop_public_matrix, build_abdlop_ring_element,
    build_abdlop_ring_element_constructor_params, build_abdlop_sampled_masks,
    build_abdlop_symmetric_challenge, build_exact_norm_claim, build_exact_norm_slack_gadget,
    build_qrom_chaining_digest, build_seeded_abdlop_witness_params,
    build_seeded_abdlop_witness_vector,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    AbdlopCommitmentConformanceCheck, AbdlopCommitmentConformanceDeps,
    AbdlopCommitmentConformanceDepsOverrides, AbdlopCommitmentConformanceError,
    AbdlopCommitmentConformanceParams, AbdlopCommitmentConformanceParamsOverrides,
    AbdlopCommitmentConformancePayload, AbdlopCommitmentConformancePayloadOverrides,
    AbdlopCommitmentConformanceRegressionCase, AbdlopCommitmentConformanceRegressionCaseOverrides,
    AbdlopCommitmentConformanceReturn, AbdlopCommitmentConformanceSuccessReturn,
    AbdlopCommitmentConformanceSuccessReturnOverrides, build_abdlop_commitment_conformance_deps,
    build_abdlop_commitment_conformance_params, build_abdlop_commitment_conformance_payload,
    build_abdlop_commitment_conformance_regression_case,
    build_abdlop_commitment_conformance_success_return, run_abdlop_commitment_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_gadget_fs::{
    ConjugateInnerProductParamsOverrides, ConjugateInnerProductPayloadOverrides,
    ConjugateInnerProductSuccessReturnOverrides, DecomposeExactL2NormSlackParamsOverrides,
    DecomposeExactL2NormSlackPayloadOverrides, DecomposeExactL2NormSlackSuccessReturnOverrides,
    DeriveAggregationStageChallengeParamsOverrides,
    DeriveAggregationStageChallengePayloadOverrides,
    DeriveAggregationStageChallengeSuccessReturnOverrides,
    DeriveBatchingStageChallengeParamsOverrides, DeriveBatchingStageChallengePayloadOverrides,
    DeriveBatchingStageChallengeSuccessReturnOverrides,
    DeriveChallengeStageSymmetricParamsOverrides, DeriveChallengeStageSymmetricPayloadOverrides,
    DeriveChallengeStageSymmetricSuccessReturnOverrides,
    DeriveProjectionStageChallengeParamsOverrides, DeriveProjectionStageChallengePayloadOverrides,
    DeriveProjectionStageChallengeSuccessReturnOverrides,
    EvaluateExactNormResidualsParamsOverrides, EvaluateExactNormResidualsPayloadOverrides,
    EvaluateExactNormResidualsSuccessReturnOverrides, PackTraceGarbageEvaluationsParamsOverrides,
    PackTraceGarbageEvaluationsPayloadOverrides, PackTraceGarbageEvaluationsSuccessReturnOverrides,
    ProjectApproximateRangeParamsOverrides, ProjectApproximateRangePayloadOverrides,
    ProjectApproximateRangeSuccessReturnOverrides, ValidateSymmetricChallengeParamsOverrides,
    ValidateSymmetricChallengePayloadOverrides, ValidateSymmetricChallengeSuccessReturnOverrides,
    VerifyApproximateRangeBoundParamsOverrides, VerifyApproximateRangeBoundPayloadOverrides,
    VerifyApproximateRangeBoundSuccessReturnOverrides, VerifyTraceGarbageVanishingParamsOverrides,
    VerifyTraceGarbageVanishingPayloadOverrides, VerifyTraceGarbageVanishingSuccessReturnOverrides,
    build_conjugate_inner_product_params, build_conjugate_inner_product_payload,
    build_conjugate_inner_product_success_return, build_decompose_exact_l2_norm_slack_params,
    build_decompose_exact_l2_norm_slack_payload,
    build_decompose_exact_l2_norm_slack_success_return,
    build_derive_aggregation_stage_challenge_params,
    build_derive_aggregation_stage_challenge_payload,
    build_derive_aggregation_stage_challenge_success_return,
    build_derive_batching_stage_challenge_params, build_derive_batching_stage_challenge_payload,
    build_derive_batching_stage_challenge_success_return,
    build_derive_challenge_stage_symmetric_params, build_derive_challenge_stage_symmetric_payload,
    build_derive_challenge_stage_symmetric_success_return,
    build_derive_projection_stage_challenge_params,
    build_derive_projection_stage_challenge_payload,
    build_derive_projection_stage_challenge_success_return,
    build_evaluate_exact_norm_residuals_params, build_evaluate_exact_norm_residuals_payload,
    build_evaluate_exact_norm_residuals_success_return,
    build_pack_trace_garbage_evaluations_params, build_pack_trace_garbage_evaluations_payload,
    build_pack_trace_garbage_evaluations_success_return, build_project_approximate_range_params,
    build_project_approximate_range_payload, build_project_approximate_range_success_return,
    build_validate_symmetric_challenge_params, build_validate_symmetric_challenge_payload,
    build_validate_symmetric_challenge_success_return, build_verify_approximate_range_bound_params,
    build_verify_approximate_range_bound_payload,
    build_verify_approximate_range_bound_success_return,
    build_verify_trace_garbage_vanishing_params, build_verify_trace_garbage_vanishing_payload,
    build_verify_trace_garbage_vanishing_success_return,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_ops::{
    CommitMessagesParamsOverrides, CommitMessagesPayloadOverrides,
    CommitMessagesSuccessReturnOverrides, ComputeMaskedRoundParamsOverrides,
    ComputeMaskedRoundPayloadOverrides, ComputeMaskedRoundSuccessReturnOverrides,
    ComputeOpeningResponseParamsOverrides, ComputeOpeningResponsePayloadOverrides,
    ComputeOpeningResponseSuccessReturnOverrides, DecodeCommitmentFrameParamsOverrides,
    DecodeCommitmentFramePayloadOverrides, DecodeCommitmentFrameSuccessReturnOverrides,
    EncodeCommitmentFrameParamsOverrides, EncodeCommitmentFramePayloadOverrides,
    EncodeCommitmentFrameSuccessReturnOverrides, EvaluateRejectionSampleParamsOverrides,
    EvaluateRejectionSamplePayloadOverrides, EvaluateRejectionSampleSuccessReturnOverrides,
    ExpandPublicMatrixParamsOverrides, ExpandPublicMatrixPayloadOverrides,
    ExpandPublicMatrixSuccessReturnOverrides, SampleAbdlopMasksParamsOverrides,
    SampleAbdlopMasksPayloadOverrides, SampleAbdlopMasksSuccessReturnOverrides,
    VerifyOpeningRelationParamsOverrides, VerifyOpeningRelationPayloadOverrides,
    VerifyOpeningRelationSuccessReturnOverrides, build_commit_messages_params,
    build_commit_messages_payload, build_commit_messages_success_return,
    build_compute_masked_round_params, build_compute_masked_round_payload,
    build_compute_masked_round_success_return, build_compute_opening_response_params,
    build_compute_opening_response_payload, build_compute_opening_response_success_return,
    build_decode_commitment_frame_params, build_decode_commitment_frame_payload,
    build_decode_commitment_frame_success_return, build_encode_commitment_frame_params,
    build_encode_commitment_frame_payload, build_encode_commitment_frame_success_return,
    build_evaluate_rejection_sample_params, build_evaluate_rejection_sample_payload,
    build_evaluate_rejection_sample_success_return, build_expand_public_matrix_params,
    build_expand_public_matrix_payload, build_expand_public_matrix_success_return,
    build_sample_abdlop_masks_params, build_sample_abdlop_masks_payload,
    build_sample_abdlop_masks_success_return, build_verify_opening_relation_params,
    build_verify_opening_relation_payload, build_verify_opening_relation_success_return,
};
