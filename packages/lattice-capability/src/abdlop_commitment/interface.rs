//! Public protocol constants, closed binding/stage/rejection identifiers, validated `FiveModEight` modulus ring and
//! `ABDLOP` parameter/matrix/commitment/gadget/QROM value types, zeroize-on-drop secret containers, and stateless
//! [`AbdlopCommitmentEngine`] for [`super`].

use crate::discrete_gaussian::GaussianWidth;
use crate::ntt_ring::{
    CompositeCrtRingDescriptor, CrtRingPolynomial, CyclotomicDegree, NttPolynomial,
    PrimeRingDescriptor, RingPolynomial, SignedPolynomial,
};

pub use super::interface_engine::{
    AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams, AbdlopProjectionMatrix,
    AbdlopProjectionMatrixConstructorParams, AbdlopProjectionMatrixTryNewReturn,
    AbdlopSymmetricChallenge, ExactNormClaim, ExactNormSlackGadget, QromChainingDigest,
};
pub use super::interface_error::AbdlopCommitmentError;

/// Fixed byte length of a public `ABDLOP` commitment matrix expansion seed (`32`).
pub const ABDLOP_MATRIX_SEED_BYTES: usize = 32;

/// Fixed byte length of a `512`-bit `NIST SP 800-185` `cSHAKE256-512` QROM chaining digest (`64`).
pub const CSHAKE256_512_DIGEST_BYTES: usize = 64;

/// Total ordered stage count in the `E84` (`[DFM20]`) QROM round-chained Fiat–Shamir transform (`4`).
pub const E84_QROM_STAGE_COUNT: usize = 4;

/// Enforced single protocol execution count forbidding outer parallel repetition `FS[Π^t]` (`1`, `X31`).
pub const SINGLE_PROTOCOL_EXECUTION_COUNT: usize = 1;

/// Negacyclic power `k = 32` (`2^5`) used in Lemma 2.15's exact challenge operator-norm bound `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= η^{64}`.
pub const CHALLENGE_NORM_POWER_K: usize = 32;

/// Exact integer exponent `2 * k = 64` applied to `η` in Lemma 2.15's `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= η^{64}` check.
pub const CHALLENGE_NORM_EXPONENT: usize = 64;

/// Inclusive global upper bound on symmetric challenge infinity norm `κ_c` (`1_024`).
pub const MAX_CHALLENGE_KAPPA: u64 = 1_024;

/// Inclusive global upper bound on symmetric challenge operator-norm ceiling `η` (`65_536`).
pub const MAX_CHALLENGE_ETA: u64 = 65_536;

/// Deterministic trial budget for unbiased `S^{σ_{-1}}_{κ_c}` sampling under Lemma 2.15 (`256`).
pub const MAX_CHALLENGE_SAMPLE_TRIALS: usize = 256;

/// Inclusive upper bound on `Bin_1` approximate-range projection rows `N_{proj}` (`4_096`).
pub const MAX_PROJECTION_ROWS: usize = 4_096;

/// Inclusive upper bound on `Bin_1` approximate-range projected witness columns (`65_536`).
pub const MAX_PROJECTED_COLUMNS: usize = 65_536;

/// Minimum even soundness-boosting `σ_{-1}`-trace-packed garbage evaluation count `λ` (`2`).
pub const MIN_GARBAGE_BOOST_LAMBDA: usize = 2;

/// Inclusive maximum even soundness-boosting `σ_{-1}`-trace-packed garbage evaluation count `λ` (`64`).
pub const MAX_GARBAGE_BOOST_LAMBDA: usize = 64;

/// Inclusive upper bound on simultaneous exact binary-decomposition `L2` norm claims (`32`).
pub const MAX_EXACT_NORM_CLAIMS: usize = 32;

/// Inclusive upper bound on constant-coefficient evaluation relations aggregated in `AggregationStage` (`4_352`).
pub const MAX_EVALUATION_RELATIONS: usize = 4_352;

/// Inclusive upper bound on full-ring quadratic relations batched in `BatchingStage` (`512`).
pub const MAX_BATCHED_QUADRATIC_RELATIONS: usize = 512;

/// Closed identifier selecting the `ABDLOP` QROM commitment binding regime (`CompressingRegimeB` or `StatisticallyBindingRegimeA`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, BRANCH-BINDING-REGIME-METADATA, BRANCH-BINDING-REGIME-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: AbdlopBindingRegime maps closed variants to canonical spellings and ascending framing tags and round-trips try_from_name.
/// // Arrange: AbdlopBindingRegime::ALL across both binding regimes.
/// // Act: inspect name and tag on both variants and admit "statistically_binding_regime_a".
/// // Assert: CompressingRegimeB is ("compressing_regime_b", 1), StatisticallyBindingRegimeA is ("statistically_binding_regime_a", 2), and admission succeeds.
/// use lattice_capability::abdlop_commitment::AbdlopBindingRegime;
///
/// // Arrange
/// let all = AbdlopBindingRegime::ALL;
///
/// // Act
/// let first = (all[0].name(), all[0].tag());
/// let second = (all[1].name(), all[1].tag());
/// let admitted = AbdlopBindingRegime::try_from_name("statistically_binding_regime_a");
///
/// // Assert
/// assert_eq!(first, ("compressing_regime_b", 1_u8));
/// assert_eq!(second, ("statistically_binding_regime_a", 2_u8));
/// assert!(all[0] < all[1]);
/// assert_eq!(admitted, Ok(AbdlopBindingRegime::StatisticallyBindingRegimeA));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AbdlopBindingRegime {
    /// Compressing QROM regime supporting `Power2Round_q` bit-cutting and `MakeGHint_q`/`UseGHint_q` (`"compressing_regime_b"`, tag `1`).
    CompressingRegimeB,
    /// Statistically binding tall `Module-LWE` regime (`d_cut = 0`, `X_0 = ∅`, `"statistically_binding_regime_a"`, tag `2`).
    StatisticallyBindingRegimeA,
}

impl AbdlopBindingRegime {
    /// Complete ordered array of all `2` closed [`AbdlopBindingRegime`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::CompressingRegimeB, Self::StatisticallyBindingRegimeA];
}

/// Two-arm return type for [`AbdlopBindingRegime::try_from_name`] and `TryFrom<&str> for AbdlopBindingRegime`.
pub type AbdlopBindingRegimeTryFromNameReturn = Result<AbdlopBindingRegime, AbdlopCommitmentError>;

/// Closed identifier enumerating the `4` ordered `E84` (`[DFM20]`) QROM Fiat–Shamir transcript stages.
///
/// # Examples
///
/// ```
/// // Covers: CR-11, X31, BRANCH-FS-STAGE-METADATA, BRANCH-FS-STAGE-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: FiatShamirStage exposes canonical spellings, 0..=3 E84 round prefixes, and boundary spelling admission.
/// // Arrange: FiatShamirStage::ALL across all 4 ordered QROM stages.
/// // Act: query name and round_prefix on ProjectionStage and ChallengeStage and admit "batching_stage".
/// // Assert: prefixes ascend 0..=3, ALL is strictly ascending, and "batching_stage" admits BatchingStage.
/// use lattice_capability::abdlop_commitment::FiatShamirStage;
///
/// // Arrange
/// let all = FiatShamirStage::ALL;
///
/// // Act
/// let proj_meta = (all[0].name(), all[0].round_prefix());
/// let chal_meta = (all[3].name(), all[3].round_prefix());
/// let admitted = FiatShamirStage::try_from_name("batching_stage");
///
/// // Assert
/// assert_eq!(proj_meta, ("projection_stage", 0_u8));
/// assert_eq!(chal_meta, ("challenge_stage", 3_u8));
/// assert!(all.windows(2).all(|w| w[0] < w[1] && w[0].round_prefix() < w[1].round_prefix()));
/// assert_eq!(admitted, Ok(FiatShamirStage::BatchingStage));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FiatShamirStage {
    /// Stage 1 (`h_1 = H(0_u8, ctx, x, a_1)`), deriving `RO1` `Bin_1` `AbdlopProjectionMatrix` (`"projection_stage"`, prefix `0`).
    ProjectionStage,
    /// Stage 2 (`h_2 = H(1_u8, h_1, a_2)`), deriving `RO2` `Z_q` aggregation matrix `Γ` (`"aggregation_stage"`, prefix `1`).
    AggregationStage,
    /// Stage 3 (`h_3 = H(2_u8, h_2, a_3)`), deriving `RO3` `R_q` quadratic batching weights `μ_1..μ_K` (`"batching_stage"`, prefix `2`).
    BatchingStage,
    /// Stage 4 (`h_4 = H(3_u8, h_3, a_4)`), deriving `RO4` `σ_{-1}`-symmetric challenge `c ∈ S^{σ_{-1}}_{κ_c}` (`"challenge_stage"`, prefix `3`).
    ChallengeStage,
}

impl FiatShamirStage {
    /// Complete ordered array of all `4` closed [`FiatShamirStage`] variants in ascending `Ord` and `round_prefix` order.
    pub const ALL: [Self; E84_QROM_STAGE_COUNT] = [
        Self::ProjectionStage,
        Self::AggregationStage,
        Self::BatchingStage,
        Self::ChallengeStage,
    ];
}

/// Two-arm return type for [`FiatShamirStage::try_from_name`] and `TryFrom<&str> for FiatShamirStage`.
pub type FiatShamirStageTryFromNameReturn = Result<FiatShamirStage, AbdlopCommitmentError>;

/// Closed identifier selecting the `E77` §2.6 pure-integer fixed-point constant-time rejection-sampling mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RejectionSamplingMode {
    /// Standard Gaussian rejection sampling without sign restriction (`E77` Fig. 3, `"standard_rej1"`, tag `1`).
    StandardRej1,
    /// One-time sign-restricted `⟨z, v⟩ >= 0` Gaussian rejection sampling (`E77` Fig. 4, `"one_time_sign_rej2"`, tag `2`).
    OneTimeSignRej2,
    /// Bimodal `cosh(⟨z, v⟩ / σ^2)` rejection sampling (`E77` Fig. 5, `"bimodal_rej0"`, tag `3`).
    BimodalRej0,
}

impl RejectionSamplingMode {
    /// Complete ordered array of all `3` closed [`RejectionSamplingMode`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 3] = [Self::StandardRej1, Self::OneTimeSignRej2, Self::BimodalRej0];
}

/// Two-arm return type for [`RejectionSamplingMode::try_from_name`] and `TryFrom<&str> for RejectionSamplingMode`.
pub type RejectionSamplingModeTryFromNameReturn =
    Result<RejectionSamplingMode, AbdlopCommitmentError>;

/// Source ring descriptor for [`AbdlopModulusRing::try_new`], admitting single-prime `R_q` or two-prime CRT `R_q ≅ R_{q_1} × R_{q_2}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbdlopModulusRingSource {
    /// Single-prime cyclotomic ring `R_q` (`q ≡ 5 mod 8`).
    SinglePrime(PrimeRingDescriptor),
    /// Two-prime composite CRT cyclotomic ring `R_q ≅ R_{q_1} × R_{q_2}` (`q_1, q_2 ≡ 5 mod 8`).
    CompositeCrt(CompositeCrtRingDescriptor),
}

/// Typed constructor parameters for [`AbdlopModulusRing::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopModulusRingConstructorParams {
    /// Candidate single-prime or composite CRT ring descriptor.
    pub source: AbdlopModulusRingSource,
}

/// Two-arm return type for [`AbdlopModulusRing::try_new`].
pub type AbdlopModulusRingTryNewReturn = Result<AbdlopModulusRing, AbdlopCommitmentError>;

/// Validated `FiveModEight` commitment modulus ring supporting both `SinglePrime` and `CompositeCrt` `R_q` (`E77` Lemma 2.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopModulusRing {
    /// Validated `FiveModEight` single-prime or two-prime CRT ring source.
    pub(super) source: Box<AbdlopModulusRingSource>,
    /// Shared cyclotomic degree `d ∈ {256, 128}`.
    pub(super) degree: CyclotomicDegree,
    /// Exact modulus `q` (`u128::from(p)` or `p * q_2 < 2^{124}`).
    pub(super) modulus: u128,
    /// Smallest prime factor `min_k q_k` governing Lemma 2.6 challenge invertibility (`2 * κ_c < q_smallest`).
    pub(super) smallest_prime_factor: u64,
    /// Bit width `u128::BITS - modulus.leading_zeros()` of `modulus`.
    pub(super) modulus_bits: u32,
}

/// Canonical polynomial payload supplied to [`AbdlopRingElement::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbdlopPolynomialRepresentation {
    /// Canonical single-prime polynomial in `R_q`.
    SinglePrime(RingPolynomial),
    /// Boxed canonical aligned composite CRT polynomial pair in `R_{q_1} × R_{q_2}`.
    CompositeCrt(Box<CrtRingPolynomial>),
}

/// Typed constructor parameters moving a validated [`RingPolynomial`] or [`CrtRingPolynomial`] under [`AbdlopRingElement`] custody.
#[derive(Clone, PartialEq, Eq)]
pub struct AbdlopRingElementConstructorParams {
    /// Target validated `FiveModEight` commitment modulus ring.
    pub modulus_ring: AbdlopModulusRing,
    /// Canonical single-prime or composite CRT polynomial matching `modulus_ring`.
    pub polynomial: AbdlopPolynomialRepresentation,
}

/// Two-arm return type for [`AbdlopRingElement::try_new`].
pub type AbdlopRingElementTryNewReturn = Result<AbdlopRingElement, AbdlopCommitmentError>;

/// Zeroize-on-drop `R_q` ring element over [`AbdlopModulusRing`], redacting coefficients in `Debug` and `Display`.
#[derive(Clone)]
pub struct AbdlopRingElement {
    /// Owning validated `FiveModEight` commitment modulus ring.
    pub(super) modulus_ring: AbdlopModulusRing,
    /// Single-element zeroize-on-drop polynomial backing cleared on `Drop`.
    pub(super) backing: Vec<AbdlopPolynomialRepresentation>,
    /// Canonical primary-factor residue buffer scrubbed in place via `zeroize::Zeroize` on `Drop`.
    pub(super) primary_residues: Vec<u64>,
    /// Canonical auxiliary-factor residue buffer (empty on `SinglePrime`), scrubbed in place on `Drop`.
    pub(super) auxiliary_residues: Vec<u64>,
}

/// Typed constructor parameters for [`AbdlopParameterSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopParameterSetConstructorParams {
    /// Commitment binding regime (`CompressingRegimeB` or `StatisticallyBindingRegimeA`).
    pub regime: AbdlopBindingRegime,
    /// Validated `FiveModEight` commitment modulus ring `R_q`.
    pub modulus_ring: AbdlopModulusRing,
    /// Ajtai short-witness commitment row count `n` (`1..=MAX_MODULE_DIMENSION`).
    pub ajtai_rows_n: usize,
    /// Ajtai short-witness column count `m_1` (`1..=MAX_MODULE_DIMENSION`).
    pub ajtai_cols_m1: usize,
    /// BDLOP message commitment row count `ℓ` (`0..=MAX_MODULE_DIMENSION`).
    pub bdlop_rows_ell: usize,
    /// Commitment randomness column count `m_2` (`(ajtai_rows_n + 1)..=MAX_MODULE_DIMENSION`).
    pub randomness_cols_m2: usize,
    /// Short randomness infinity bound `ν` (`1` for uniform ternary, `2` for `CBD_2`).
    pub randomness_bound_nu: u64,
    /// `Power2Round_q` low-bit cut width `D` (`0` in `StatisticallyBindingRegimeA`, `< modulus_bits` in `CompressingRegimeB`).
    pub d_cut_bits: u32,
    /// Even `Decompose_q` / `MakeGHint_q` divisor `γ` (`0` when uncompressed, dividing `q - 1` when compressed).
    pub gamma_cut: u64,
    /// Symmetric challenge infinity bound `κ_c` (`1..=MAX_CHALLENGE_KAPPA`, `2 * κ_c < smallest_prime_factor`).
    pub challenge_kappa: u64,
    /// Lemma 2.15 challenge operator-norm bound `η` (`1..=MAX_CHALLENGE_ETA`).
    pub challenge_eta: u64,
    /// Degree-aligned `Bin_1` approximate-range projection row count `N_{proj}` (`d..=MAX_PROJECTION_ROWS`).
    pub projection_rows: usize,
    /// Even `2`-for-`1` `σ_{-1}`-trace-packed garbage evaluation count `λ` (`MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA`).
    pub garbage_boost_lambda: usize,
    /// Witness/randomness infinity bound `B_bar` required for `S38` `X_0 = ∅` statistical binding in `StatisticallyBindingRegimeA`.
    pub stat_binding_b_bar: Option<u64>,
    /// Rational Gaussian masking standard deviation `σ_{s1}` for `y_1`.
    pub stdev_s1: GaussianWidth,
    /// Rational Gaussian masking standard deviation `σ_{s2}` for `y_2`.
    pub stdev_s2: GaussianWidth,
    /// Rational Gaussian masking standard deviation `σ_e` for approximate-range mask `y^{(e)}`.
    pub stdev_projection: GaussianWidth,
    /// Positive inclusive squared Euclidean `L2` ceiling on opening response `z_1`.
    pub max_z1_l2_squared: u128,
    /// Positive inclusive squared Euclidean `L2` ceiling on opening response `z_2`.
    pub max_z2_l2_squared: u128,
    /// Positive inclusive squared Euclidean `L2` ceiling `B_e^2` on projected range response `z^{(e)}`.
    pub max_projection_l2_squared: u128,
}

/// Two-arm return type for [`AbdlopParameterSet::try_new`].
pub type AbdlopParameterSetTryNewReturn = Result<AbdlopParameterSet, AbdlopCommitmentError>;

/// Validated `ABDLOP` module commitment, compression/statistical-binding, challenge, projection, and Gaussian parameter set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopParameterSet {
    /// Validated commitment binding regime.
    pub(super) regime: AbdlopBindingRegime,
    /// Validated `FiveModEight` commitment modulus ring.
    pub(super) modulus_ring: AbdlopModulusRing,
    /// Validated Ajtai row count `n`.
    pub(super) ajtai_rows_n: usize,
    /// Validated Ajtai witness column count `m_1`.
    pub(super) ajtai_cols_m1: usize,
    /// Validated BDLOP message row count `ℓ`.
    pub(super) bdlop_rows_ell: usize,
    /// Validated randomness column count `m_2` (`>= n + 1`).
    pub(super) randomness_cols_m2: usize,
    /// Validated short randomness infinity bound `ν ∈ {1, 2}`.
    pub(super) randomness_bound_nu: u64,
    /// Validated `Power2Round_q` cut bit width `D`.
    pub(super) d_cut_bits: u32,
    /// Validated `Decompose_q` / `MakeGHint_q` divisor `γ`.
    pub(super) gamma_cut: u64,
    /// Validated challenge infinity bound `κ_c`.
    pub(super) challenge_kappa: u64,
    /// Validated challenge operator-norm bound `η`.
    pub(super) challenge_eta: u64,
    /// Validated degree-aligned `Bin_1` projection row count `N_{proj}`.
    pub(super) projection_rows: usize,
    /// Validated even `σ_{-1}`-trace garbage evaluation count `λ`.
    pub(super) garbage_boost_lambda: usize,
    /// Validated optional `S38` statistical-binding infinity bound `B_bar`.
    pub(super) stat_binding_b_bar: Option<u64>,
    /// Validated rational Gaussian width `σ_{s1}`.
    pub(super) stdev_s1: GaussianWidth,
    /// Validated rational Gaussian width `σ_{s2}`.
    pub(super) stdev_s2: GaussianWidth,
    /// Validated rational Gaussian width `σ_e`.
    pub(super) stdev_projection: GaussianWidth,
    /// Validated positive squared `L2` ceiling for `z_1`.
    pub(super) max_z1_l2_squared: u128,
    /// Validated positive squared `L2` ceiling for `z_2`.
    pub(super) max_z2_l2_squared: u128,
    /// Validated positive squared `L2` ceiling for `z^{(e)}`.
    pub(super) max_projection_l2_squared: u128,
}

/// Internal precomputed NTT polynomial representation over a `SinglePrime` or `CompositeCrt` modulus ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum AbdlopNttElement {
    /// Single-prime NTT evaluation slots.
    SinglePrime(Box<NttPolynomial>),
    /// Two-prime composite CRT NTT evaluation slot pair `(primary, auxiliary)`.
    CompositeCrt {
        /// Primary-factor NTT representation.
        primary: Box<NttPolynomial>,
        /// Auxiliary-factor NTT representation.
        auxiliary: Box<NttPolynomial>,
    },
}

/// Deterministically expanded public `ABDLOP` commitment matrix `(A_1, A'_2, B_1)` with precomputed NTT representations.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct AbdlopPublicMatrix {
    /// Governing validated `ABDLOP` parameter set.
    pub(super) parameters: AbdlopParameterSet,
    /// `A_1 ∈ R_q^{n × m_1}` in canonical coefficient domain.
    pub(super) a1_rows: Vec<Vec<AbdlopRingElement>>,
    /// `A'_2 ∈ R_q^{n × (m_2 - n)}` in canonical coefficient domain.
    pub(super) a2_prime_rows: Vec<Vec<AbdlopRingElement>>,
    /// `B_1 ∈ R_q^{ℓ × (m_2 - n)}` in canonical coefficient domain.
    pub(super) b1_rows: Vec<Vec<AbdlopRingElement>>,
    /// Precomputed forward-NTT representation of `A_1`.
    pub(super) a1_ntt_rows: Vec<Vec<AbdlopNttElement>>,
    /// Precomputed forward-NTT representation of `A'_2`.
    pub(super) a2_prime_ntt_rows: Vec<Vec<AbdlopNttElement>>,
    /// Precomputed forward-NTT representation of `B_1`.
    pub(super) b1_ntt_rows: Vec<Vec<AbdlopNttElement>>,
}

/// Public `ABDLOP` commitment `(t_{A,1}, t_B)` (`t_{A,1} = t_A` when `d_cut_bits == 0`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct AbdlopCommitment {
    /// High-bits (or full) Ajtai commitment vector `t_{A,1} ∈ R_q^n`.
    pub t_a_high: Vec<AbdlopRingElement>,
    /// Full BDLOP message commitment vector `t_B ∈ R_q^ℓ`.
    pub t_b: Vec<AbdlopRingElement>,
}

/// Zeroize-on-drop container holding deterministically sampled short randomness `s_2` and Gaussian masks `(y_1, y_2, y^{(e)})`.
#[derive(Clone)]
pub struct AbdlopSampledMasks {
    /// Cyclotomic degree shared across all sampled vectors.
    pub(super) degree: CyclotomicDegree,
    /// Short commitment randomness `s_2 ∈ [-ν, ν]^{m_2 * d}`, scrubbed on `Drop`.
    pub(super) s2: Vec<SignedPolynomial>,
    /// Ajtai witness masking vector `y_1 ∼ D_{R^{m_1}, σ_{s1}}`, scrubbed on `Drop`.
    pub(super) y1: Vec<SignedPolynomial>,
    /// Commitment randomness masking vector `y_2 ∼ D_{R^{m_2}, σ_{s2}}`, scrubbed on `Drop`.
    pub(super) y2: Vec<SignedPolynomial>,
    /// Approximate-range projection masking vector `y^{(e)} ∼ D_{R^{N_{proj}/d}, σ_e}`, scrubbed on `Drop`.
    pub(super) ye: Vec<SignedPolynomial>,
}

/// Zeroize-on-drop secret commitment opening holding `(s_1, m, s_2, t_{A,2})` and redacting coefficients in diagnostics.
#[derive(Clone)]
pub struct AbdlopCommitmentOpening {
    /// Governing commitment modulus ring.
    pub(super) modulus_ring: AbdlopModulusRing,
    /// Short Ajtai witness vector `s_1 ∈ R^{m_1}`, scrubbed on `Drop`.
    pub(super) ajtai_witness_s1: Vec<SignedPolynomial>,
    /// BDLOP message vector `m ∈ R_q^ℓ`, scrubbed on `Drop`.
    pub(super) bdlop_message_m: Vec<AbdlopRingElement>,
    /// Short randomness vector `s_2 ∈ R^{m_2}`, scrubbed on `Drop`.
    pub(super) randomness_s2: Vec<SignedPolynomial>,
    /// Low-bits `Power2Round_q` remainder `t_{A,2} ∈ (-2^{D-1}, 2^{D-1}]^{n * d}` (`0` when `d_cut_bits == 0`), scrubbed on `Drop`.
    pub(super) t_a_low: Vec<SignedPolynomial>,
}

/// Zeroize-on-drop masked commitment round holding public `w_1` (or full `w`) alongside secret `Decompose_q` low bits `w_0`.
#[derive(Clone)]
pub struct AbdlopMaskedRound {
    /// Governing commitment modulus ring.
    pub(super) modulus_ring: AbdlopModulusRing,
    /// Public high-bits `w_1` (`gamma_cut > 0`) or full `w = A_1 y_1 + A'_2 y_{2,1} + y_{2,2} mod q` (`gamma_cut == 0`).
    pub(super) w_high_or_full: Vec<AbdlopRingElement>,
    /// Secret low-bits `w_0 ∈ [-gamma_cut / 2, gamma_cut / 2]^{n * d}` (`0` when `gamma_cut == 0`), scrubbed on `Drop`.
    pub(super) w_low: Vec<SignedPolynomial>,
}

/// Public `ABDLOP` opening response `(z_1, z_2` or `z_{2,1}`, and optional half-open `(-m/2, m/2]` `compression_hints)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopOpeningResponse {
    /// Masked Ajtai opening response `z_1 = y_1 + c * s_1 ∈ R^{m_1}`.
    pub z1: Vec<SignedPolynomial>,
    /// Masked randomness opening response (`z_2 ∈ R^{m_2}` when `gamma_cut == 0`, or `z_{2,1} ∈ R^{m_2 - n}` when `gamma_cut > 0`).
    pub z2_response: Vec<SignedPolynomial>,
    /// Generalized hints `h ∈ (-m/2, m/2]^{n * d}` (`Some` when `gamma_cut > 0`, `None` when `gamma_cut == 0`).
    pub compression_hints: Option<Vec<SignedPolynomial>>,
}
