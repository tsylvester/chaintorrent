//! Exact-norm gadget, `Bin_1` projection matrix, `E84` `cSHAKE256-512` QROM chaining digest, symmetric challenge,
//! and stateless [`AbdlopCommitmentEngine`] value types for [`super`].

use crate::discrete_gaussian::DiscreteGaussianEngine;
use crate::ntt_ring::{CyclotomicDegree, LatticeRingEngine, SignedPolynomial};

use super::interface::{
    AbdlopCommitmentError, AbdlopRingElement, CSHAKE256_512_DIGEST_BYTES, FiatShamirStage,
};

/// Zeroize-on-drop exact (`c_bar = 1, α_slack = 1`) binary-decomposition `L2` norm slack gadget (`E77` Lemma 5.2, Fig. 10, `X29`).
#[derive(Clone)]
pub struct ExactNormSlackGadget {
    /// Secret binary slack polynomial `x_i ∈ {0, 1}^d` of `β_i^2 - ‖w_i‖_2^2` (`0` on `bit_width..d`), scrubbed on `Drop`.
    pub(super) slack_bits_poly: Vec<SignedPolynomial>,
    /// Direct secret bit buffer scrubbed in place via `zeroize::Zeroize` on `Drop`.
    pub(super) slack_bits: Vec<i64>,
    /// Public power-of-two weight ring element `p_i = ∑_{j=0}^{bit_width - 1} 2^j X^j ∈ R_q`.
    pub(super) power_weights_element: Vec<AbdlopRingElement>,
    /// Active binary decomposition bit width (`1..=123 < d`).
    pub(super) bit_width: u32,
}

/// Single exact (`c_bar = 1, α_slack = 1`) `L2` norm residual claim `I_i(w_i, x_i) = T(w_i, w_i) + T(p_i, x_i) - β_i^2 mod q` (`E77` Eq. 66).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct ExactNormClaim {
    /// Witness vector `w_i ∈ R_q^{L_i}` (`1..=MAX_MODULE_DIMENSION`).
    pub witness_elements: Vec<AbdlopRingElement>,
    /// Power-of-two weight polynomial `p_i ∈ R_q`.
    pub power_weights_element: AbdlopRingElement,
    /// Binary slack polynomial `x_i ∈ R_q` embedded into `s_1`.
    pub slack_bits_element: AbdlopRingElement,
    /// Exact squared `L2` bound `β_i^2` satisfying `3 * β_i^2 + B_e^2 < q`.
    pub bound_squared: u128,
}

/// Typed constructor parameters for [`AbdlopProjectionMatrix::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopProjectionMatrixConstructorParams {
    /// Target cyclotomic degree `d ∈ {256, 128}` governing row/column block alignment.
    pub degree: CyclotomicDegree,
    /// Degree-aligned projection row count `N_{proj}` (`d..=MAX_PROJECTION_ROWS`).
    pub projection_rows: usize,
    /// Degree-aligned projected column count (`d..=MAX_PROJECTED_COLUMNS`).
    pub projected_columns: usize,
    /// Row-major `Bin_1` matrix entries in `{-1, 0, 1}` of length `projection_rows * projected_columns`.
    pub entries: Vec<i8>,
}

/// Two-arm return type for [`AbdlopProjectionMatrix::try_new`].
pub type AbdlopProjectionMatrixTryNewReturn = Result<AbdlopProjectionMatrix, AbdlopCommitmentError>;

/// Validated `Bin_1` approximate-range projection matrix `R^{(e)} ∈ {-1, 0, 1}^{projection_rows × projected_columns}` (`E77` Fig. 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopProjectionMatrix {
    /// Governing cyclotomic degree `d`.
    pub(super) degree: CyclotomicDegree,
    /// Projection row count `N_{proj}`.
    pub(super) projection_rows: usize,
    /// Projected witness coordinate column count.
    pub(super) projected_columns: usize,
    /// Validated row-major `{-1, 0, 1}` entries.
    pub(super) entries: Vec<i8>,
}

/// Stage-tagged `64`-byte (`512`-bit) `NIST SP 800-185` `cSHAKE256-512` `E84` QROM Fiat–Shamir chaining digest (`CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, CR-11, BRANCH-DIGEST-CODEC-PROJECTIONS
/// // Contract: QromChainingDigest projects its 64-byte cSHAKE256-512 digest to FieldValue::Bytes64 and QrvmUint512Word.
/// // Arrange: QromChainingDigest at AggregationStage carrying 64 non-zero high-bit bytes [0xA5; 64].
/// // Act: project via to_field_value and to_qrvm_uint512_word.
/// // Assert: to_field_value returns FieldValue::Bytes64([0xA5; 64]) and to_qrvm_uint512_word preserves all 64 big-endian bytes.
/// use canonical_codec::field_frame::{EndianBoundaryError, FieldValue};
/// use lattice_capability::abdlop_commitment::{
///     CSHAKE256_512_DIGEST_BYTES, FiatShamirStage, QromChainingDigest,
/// };
///
/// // Arrange
/// let digest = QromChainingDigest {
///     stage: FiatShamirStage::AggregationStage,
///     bytes: [0xA5_u8; CSHAKE256_512_DIGEST_BYTES],
/// };
///
/// // Act
/// let field_val = digest.to_field_value();
/// let word512 = digest.to_qrvm_uint512_word()?;
///
/// // Assert
/// assert_eq!(field_val, FieldValue::Bytes64([0xA5_u8; CSHAKE256_512_DIGEST_BYTES]));
/// assert_eq!(word512.be_bytes(), &[0xA5_u8; CSHAKE256_512_DIGEST_BYTES]);
/// # Ok::<(), EndianBoundaryError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QromChainingDigest {
    /// `E84` QROM Fiat–Shamir stage that emitted this `64`-byte chaining digest.
    pub stage: FiatShamirStage,
    /// Raw `64`-byte (`512`-bit) `cSHAKE256-512` chaining digest bytes (`QRVM_WORD_BYTES`).
    pub bytes: [u8; CSHAKE256_512_DIGEST_BYTES],
}

/// Validated `σ_{-1}`-conjugate-symmetric challenge `c ∈ S^{σ_{-1}}_{κ_c}` satisfying `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= η^{64}` (`E77` Lemmas 2.6 & 2.15).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct AbdlopSymmetricChallenge {
    /// Exact signed integer challenge polynomial `c ∈ [-κ_c, κ_c]^d` with `σ_{-1}(c) == c`.
    pub(super) polynomial: SignedPolynomial,
    /// Canonical `R_q` embedding of `c` over [`super::AbdlopModulusRing`].
    pub(super) ring_element: AbdlopRingElement,
}

/// Typed constructor parameters injecting ring and discrete-Gaussian algebraic capabilities into [`AbdlopCommitmentEngine::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbdlopCommitmentEngineConstructorParams<
    R = LatticeRingEngine,
    G = DiscreteGaussianEngine,
> {
    /// Cyclotomic ring, NTT, CRT, and norm capability (`R: ILatticeRingCapability`).
    pub ring_capability: R,
    /// Constant-time `SHAKE256`-seeded Gaussian, `CBD_2`, and ternary sampler capability (`G: IDiscreteGaussianCapability`).
    pub gaussian_capability: G,
}

/// Stateless deterministic implementation of [`super::IAbdlopCommitmentCapability`] generic over `R` and `G`.
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, CR-11, X29, X31, BRANCH-ENGINE-NEW, BRANCH-MODULUS-RING-VALID, BRANCH-EXACT-SLACK-SUCCESS, BRANCH-FS-PROJECTION-SUCCESS
/// // Contract: AbdlopCommitmentEngine decomposes exact L2 binary slack without relaxation and derives E84 Stage-1 512-bit cSHAKE256-512 challenges.
/// // Arrange: Subring128 FiveModEight ring over E77_SET1_Q, short witness with L2^2 == 25, exact bound_squared == 100, and AbdlopCommitmentEngine.
/// // Act: decompose exact binary slack via decompose_exact_l2_norm_slack and derive Stage-1 QROM digest via derive_projection_stage_challenge.
/// // Assert: binary slack bits decode back to 100 - 25 = 75 in {0, 1}^128 and Stage-1 chaining digest carries ProjectionStage and 64 bytes.
/// use lattice_capability::abdlop_commitment::{
///     AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams, AbdlopCommitmentError,
///     AbdlopModulusRing, AbdlopModulusRingConstructorParams, AbdlopModulusRingSource,
///     CSHAKE256_512_DIGEST_BYTES, DecomposeExactL2NormSlackParams,
///     DecomposeExactL2NormSlackPayload, DeriveProjectionStageChallengeParams,
///     DeriveProjectionStageChallengePayload, FiatShamirStage, IAbdlopCommitmentCapability,
///     SINGLE_PROTOCOL_EXECUTION_COUNT,
/// };
/// use lattice_capability::discrete_gaussian::{
///     DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
/// };
/// use lattice_capability::ntt_ring::{
///     CyclotomicDegree, E77_SET1_Q, LatticeRingEngine, LatticeRingEngineConstructorParams,
///     PrimeRingDescriptor, PrimeRingDescriptorConstructorParams, SignedPolynomial,
///     SignedPolynomialConstructorParams,
/// };
///
/// // Arrange
/// let prime_ring = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
///     degree: CyclotomicDegree::Subring128,
///     modulus: E77_SET1_Q,
/// }).expect("E77_SET1_Q is FiveModEight");
/// let modulus_ring = AbdlopModulusRing::try_new(AbdlopModulusRingConstructorParams {
///     source: AbdlopModulusRingSource::SinglePrime(prime_ring),
/// })?;
/// let mut coeffs = vec![0_i64; 128];
/// coeffs[0] = 3;
/// coeffs[1] = -4;
/// let witness = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
///     degree: CyclotomicDegree::Subring128,
///     coefficients: coeffs,
/// }).expect("short witness valid");
/// let engine = AbdlopCommitmentEngine::new(AbdlopCommitmentEngineConstructorParams {
///     ring_capability: LatticeRingEngine::new(LatticeRingEngineConstructorParams),
///     gaussian_capability: DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams),
/// });
///
/// // Act
/// let gadget = engine.decompose_exact_l2_norm_slack(
///     DecomposeExactL2NormSlackParams {
///         modulus_ring,
///         bound_squared: 100,
///         projection_l2_bound_squared: 256,
///     },
///     DecomposeExactL2NormSlackPayload {
///         witness_vector: std::slice::from_ref(&witness),
///     },
/// )?.gadget;
/// let stage1 = engine.derive_projection_stage_challenge(
///     DeriveProjectionStageChallengeParams {
///         execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
///         degree: CyclotomicDegree::Subring128,
///         projection_rows: 128,
///         projected_columns: 128,
///     },
///     DeriveProjectionStageChallengePayload {
///         context_tag: b"ct.lnp22.ve.v1",
///         statement_bytes: b"public-statement",
///         stage_message_bytes: b"round-1-commitment",
///     },
/// )?;
///
/// // Assert
/// let reconstructed_slack: i64 = gadget
///     .slack_bits_poly()
///     .coefficients()
///     .iter()
///     .take(7)
///     .enumerate()
///     .map(|(j, &bit)| bit * (1_i64 << j))
///     .sum();
/// assert_eq!(reconstructed_slack, 75);
/// assert_eq!(stage1.chaining_digest.stage, FiatShamirStage::ProjectionStage);
/// assert_eq!(stage1.chaining_digest.bytes.len(), CSHAKE256_512_DIGEST_BYTES);
/// # Ok::<(), AbdlopCommitmentError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbdlopCommitmentEngine<R = LatticeRingEngine, G = DiscreteGaussianEngine> {
    /// Injected cyclotomic ring and NTT algebraic capability.
    pub(super) ring_capability: R,
    /// Injected constant-time discrete Gaussian and short-vector sampler capability.
    pub(super) gaussian_capability: G,
}
