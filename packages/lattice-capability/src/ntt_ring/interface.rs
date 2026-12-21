//! Public bounds, prime constants, closed cyclotomic and splitting identifiers, and validated ring and polynomial
//! value types for [`super`].

pub use super::interface_error::LatticeRingError;

/// Primary cyclotomic polynomial degree `d = 256` for `R_p = Z_p[X]/(X^{256} + 1)`.
pub const RING_DEGREE_PRIMARY: usize = 256;

/// Subring cyclotomic polynomial degree `d_{zkp} = 128` for `Z_p[Y]/(Y^{128} + 1)`.
pub const RING_DEGREE_ZKP: usize = 128;

/// Incomplete negacyclic Cooley–Tukey / Gentleman–Sande butterfly layer count on `Primary256` (`7`).
pub const NTT_INCOMPLETE_LAYERS_D256: usize = 7;

/// Degree-`2` quadratic evaluation slot count on `Primary256` (`128`).
pub const NTT_QUADRATIC_SLOTS_D256: usize = 128;

/// Incomplete negacyclic Cooley–Tukey / Gentleman–Sande butterfly layer count on `Subring128` (`6`).
pub const NTT_INCOMPLETE_LAYERS_D128: usize = 6;

/// Degree-`2` quadratic evaluation slot count on `Subring128` (`64`).
pub const NTT_QUADRATIC_SLOTS_D128: usize = 64;

/// Minimum admitted prime modulus (`5`, smallest odd prime `≡ 5 mod 8`).
pub const MIN_PRIME_MODULUS: u64 = 5;

/// Maximum admitted single-limb `62`-bit prime modulus (`(1_u64 << 62) - 1 = 4_611_686_018_427_387_903`).
pub const MAX_PRIME_MODULUS: u64 = 4_611_686_018_427_387_903;

/// Inclusive upper bound on module vector dimension across NTT inner products, vector norms, and secret packing (`256`).
pub const MAX_MODULE_DIMENSION: usize = 256;

/// Bit shift `18` for balanced radix-`2^{18}` (`262_144`) invariant limb decomposition.
pub const RADIX_2_18_SHIFT: u32 = 18;

/// Radix base `2^{18} = 262_144` for balanced limb decomposition and recombination.
pub const RADIX_2_18_BASE: i64 = 262_144;

/// Inclusive minimum canonical digit `-2^{17} = -131_072` in a balanced radix-`2^{18}` limb.
pub const RADIX_2_18_MIN_DIGIT: i64 = -131_072;

/// Inclusive maximum canonical digit `2^{17} - 1 = 131_071` in a balanced radix-`2^{18}` limb.
pub const RADIX_2_18_MAX_DIGIT: i64 = 131_071;

/// Inclusive maximum number of balanced radix-`2^{18}` limbs (`3`, spanning `54`-bit signed invariants).
pub const MAX_RADIX_2_18_LIMBS: usize = 3;

/// Minimum bit width per packed polynomial field (`1`).
pub const MIN_BIT_PACK_WIDTH: u32 = 1;

/// Maximum bit width per unsigned bit-packed residue (`62`).
pub const MAX_UNSIGNED_BIT_PACK_WIDTH: u32 = 62;

/// Maximum bit width per signed biased bit-packed coefficient (`63`).
pub const MAX_SIGNED_BIT_PACK_WIDTH: u32 = 63;

/// Maximum inclusive magnitude bound `B` for signed and `SecretWrapper` polynomial packing (`(1_u64 << 61) - 1`).
pub const MAX_SECRET_PACKED_BOUND: u64 = 2_305_843_009_213_693_951;

/// Verified `E77` Set 1 prime modulus `q = 68_719_476_157` (`≡ 5 mod 8`).
pub const E77_SET1_Q: u64 = 68_719_476_157;

/// Verified `E77` Set 2 primary prime modulus `p = 3_253` (`≡ 5 mod 8`).
pub const E77_SET2_P: u64 = 3_253;

/// Verified `E77` Set 2 auxiliary CRT prime modulus `q_2 = 660_061` (`≡ 5 mod 8`).
pub const E77_SET2_Q2: u64 = 660_061;

/// Verified `C12-MP` Category 3 statistical prime modulus `p = 1_073_741_789` (`≡ 5 mod 8`).
pub const C12_CAT3_STAT_P: u64 = 1_073_741_789;

/// Verified `C12-MP` Category 3 computational-soundness prime modulus `p = 17_179_869_053` (`≡ 5 mod 8`).
pub const C12_CAT3_CS_P: u64 = 17_179_869_053;

/// Verified `C12-MP` Category 5 statistical prime modulus `p = 4_294_967_197` (`≡ 5 mod 8`).
pub const C12_CAT5_STAT_P: u64 = 4_294_967_197;

/// Verified `C12-MP` Category 5 computational-soundness prime modulus `p = 34_359_737_917` (`≡ 5 mod 8`).
pub const C12_CAT5_CS_P: u64 = 34_359_737_917;

/// Verified `CT-MLWE` Category 3 NTT-native prime modulus `p = 68_719_464_449` (`256 | (p - 1)`).
pub const CT_MLWE_CAT3_NTT_P: u64 = 68_719_464_449;

/// Verified `CT-MLWE` Category 5 NTT-native prime modulus `p = 137_438_949_889` (`256 | (p - 1)`).
pub const CT_MLWE_CAT5_NTT_P: u64 = 137_438_949_889;

/// Closed power-of-two negacyclic cyclotomic degree identifier (`d ∈ {256, 128}`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08@v2, E93@v2, BRANCH-DEGREE-METADATA, BRANCH-DEGREE-ADMIT-KNOWN, BRANCH-DEGREE-NAME-KNOWN
/// // Contract: CyclotomicDegree exposes canonical spellings and dimensions and admits known numeric and text degrees.
/// // Arrange: CyclotomicDegree::Primary256 and CyclotomicDegree::Subring128.
/// // Act: query name, degree, ntt_layers, quadratic_slots, try_from_degree, and try_from_name.
/// // Assert: Primary256 maps to ("d256", 256, 7, 128), Subring128 maps to ("d128", 128, 6, 64), and admissions round-trip.
/// use lattice_capability::ntt_ring::CyclotomicDegree;
///
/// // Arrange
/// let primary = CyclotomicDegree::Primary256;
/// let subring = CyclotomicDegree::Subring128;
///
/// // Act
/// let admitted_deg = CyclotomicDegree::try_from_degree(256);
/// let admitted_name = CyclotomicDegree::try_from_name("d128");
///
/// // Assert
/// assert_eq!((primary.name(), primary.degree(), primary.ntt_layers(), primary.quadratic_slots()), ("d256", 256, 7, 128));
/// assert_eq!((subring.name(), subring.degree(), subring.ntt_layers(), subring.quadratic_slots()), ("d128", 128, 6, 64));
/// assert_eq!(admitted_deg, Ok(CyclotomicDegree::Primary256));
/// assert_eq!(admitted_name, Ok(CyclotomicDegree::Subring128));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CyclotomicDegree {
    /// Primary `d = 256` cyclotomic ring `Z[X]/(X^{256} + 1)` (`"d256"`, `7` incomplete NTT layers, `128` quadratic slots).
    Primary256,
    /// Isometric `d_{zkp} = 128` subring `Z[Y]/(Y^{128} + 1)` (`"d128"`, `6` incomplete NTT layers, `64` quadratic slots).
    Subring128,
}

impl CyclotomicDegree {
    /// Complete ordered list of all closed [`CyclotomicDegree`] variants.
    pub const ALL: [Self; 2] = [Self::Primary256, Self::Subring128];
}

/// Two-arm return type for [`CyclotomicDegree::try_from_degree`].
pub type CyclotomicDegreeTryFromDegreeReturn = Result<CyclotomicDegree, LatticeRingError>;

/// Two-arm return type for [`CyclotomicDegree::try_from_name`] and `TryFrom<&str> for CyclotomicDegree`.
pub type CyclotomicDegreeTryFromNameReturn = Result<CyclotomicDegree, LatticeRingError>;

/// Closed prime-modulus cyclotomic splitting classification over `R_p = Z_p[X]/(X^d + 1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModulusSplittingKind {
    /// Prime `p ≡ 5 (mod 8)` splitting `X^d + 1` into two irreducible degree-`d/2` factors (`"five_mod_eight"`).
    FiveModEight,
    /// Prime `p` with `d | (p - 1)` splitting `X^d + 1` directly into `d / 2` quadratic factors in `Z_p` (`"incomplete_ntt_native"`).
    IncompleteNttNative,
}

impl ModulusSplittingKind {
    /// Complete ordered list of all closed [`ModulusSplittingKind`] variants.
    pub const ALL: [Self; 2] = [Self::FiveModEight, Self::IncompleteNttNative];
}

/// Closed identifier naming each exact signed integer ring operation over `R = Z[X]/(X^d + 1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignedRingOperation {
    /// Exact per-coefficient signed addition (`"signed_add"`).
    Add,
    /// Exact per-coefficient signed subtraction (`"signed_sub"`).
    Sub,
    /// Exact negacyclic signed convolution in `Z[X]/(X^d + 1)` (`"signed_negacyclic_mul"`).
    NegacyclicMul,
    /// Exact negacyclic signed module inner product `∑_i lhs[i] * rhs[i]` in `Z[X]/(X^d + 1)` (`"signed_negacyclic_inner_product"`).
    NegacyclicInnerProduct,
}

impl SignedRingOperation {
    /// Complete ordered list of all closed [`SignedRingOperation`] variants.
    pub const ALL: [Self; 4] = [
        Self::Add,
        Self::Sub,
        Self::NegacyclicMul,
        Self::NegacyclicInnerProduct,
    ];
}

/// Typed constructor parameters for [`PrimeRingDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PrimeRingDescriptorConstructorParams {
    /// Closed power-of-two cyclotomic degree (`Primary256` or `Subring128`).
    pub degree: CyclotomicDegree,
    /// Candidate prime modulus in `[MIN_PRIME_MODULUS, MAX_PRIME_MODULUS]`.
    pub modulus: u64,
}

/// Two-arm return type for [`PrimeRingDescriptor::try_new`].
pub type PrimeRingDescriptorTryNewReturn = Result<PrimeRingDescriptor, LatticeRingError>;

/// Validated prime cyclotomic ring descriptor `R_p = Z_p[X]/(X^d + 1)` with precomputed roots, twiddles, and
/// `u128` Barrett reduction constants.
///
/// # Examples
///
/// ```
/// // Covers: CR-08@v2, E93@v2, BRANCH-PRIME-RING-VALID-FIVE-MOD-EIGHT, BRANCH-PRIME-RING-VALID-INCOMPLETE-NTT-NATIVE
/// // Contract: PrimeRingDescriptor::try_new classifies FiveModEight and IncompleteNttNative primes and computes metadata.
/// // Arrange: E77_SET1_Q (5 mod 8) on Primary256 and CT_MLWE_CAT3_NTT_P (256 | p - 1) on Subring128.
/// // Act: construct both PrimeRingDescriptor instances via PrimeRingDescriptor::try_new.
/// // Assert: E77_SET1_Q classifies as FiveModEight (36 bits, 2048 u64le bytes) and CT_MLWE_CAT3_NTT_P as IncompleteNttNative (36 bits, 1024 u64le bytes).
/// use lattice_capability::ntt_ring::{
///     CT_MLWE_CAT3_NTT_P, CyclotomicDegree, E77_SET1_Q, LatticeRingError,
///     ModulusSplittingKind, PrimeRingDescriptor, PrimeRingDescriptorConstructorParams,
/// };
///
/// // Arrange
/// let five_params = PrimeRingDescriptorConstructorParams {
///     degree: CyclotomicDegree::Primary256,
///     modulus: E77_SET1_Q,
/// };
/// let ntt_params = PrimeRingDescriptorConstructorParams {
///     degree: CyclotomicDegree::Subring128,
///     modulus: CT_MLWE_CAT3_NTT_P,
/// };
///
/// // Act
/// let five_ring = PrimeRingDescriptor::try_new(five_params)?;
/// let ntt_ring = PrimeRingDescriptor::try_new(ntt_params)?;
///
/// // Assert
/// assert_eq!(five_ring.splitting_kind(), ModulusSplittingKind::FiveModEight);
/// assert_eq!(five_ring.modulus_bits(), 36);
/// assert_eq!(five_ring.u64le_byte_length(), 2048);
/// assert_eq!(ntt_ring.splitting_kind(), ModulusSplittingKind::IncompleteNttNative);
/// assert_eq!(ntt_ring.modulus_bits(), 36);
/// assert_eq!(ntt_ring.u64le_byte_length(), 1024);
/// # Ok::<(), LatticeRingError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrimeRingDescriptor {
    /// Validated cyclotomic degree `d ∈ {256, 128}`.
    pub(super) degree: CyclotomicDegree,
    /// Verified `u64` prime modulus `p ∈ [MIN_PRIME_MODULUS, MAX_PRIME_MODULUS]`.
    pub(super) modulus: u64,
    /// Cyclotomic splitting classification (`FiveModEight` or `IncompleteNttNative`).
    pub(super) splitting_kind: ModulusSplittingKind,
    /// Bit width `u64::BITS - modulus.leading_zeros()` of `modulus` (`3..=62`).
    pub(super) modulus_bits: u32,
    /// Canonical smallest positive primitive `4`th root (`FiveModEight`) or `d`-th root (`IncompleteNttNative`).
    pub(super) canonical_root: u64,
    /// Bit-reversed forward Cooley–Tukey twiddles (`d / 2` entries on `IncompleteNttNative`, empty on `FiveModEight`).
    pub(super) forward_twiddles: Vec<u64>,
    /// Bit-reversed inverse Gentleman–Sande twiddles (`d / 2` entries on `IncompleteNttNative`, empty on `FiveModEight`).
    pub(super) inverse_twiddles: Vec<u64>,
    /// Quadratic-slot roots `ζ_i` for `X^2 - ζ_i` (`d / 2` entries on `IncompleteNttNative`, empty on `FiveModEight`).
    pub(super) slot_roots: Vec<u64>,
    /// Multiplicative inverse `(d / 2)^{-1} mod p` on `IncompleteNttNative` (`0` on `FiveModEight`).
    pub(super) half_degree_inv: u64,
    /// Precomputed `u128` Barrett constant `⌊2^{2 * modulus_bits} / p⌋` (`< 2^{63}`).
    pub(super) barrett_product_mu: u64,
    /// Precomputed `64`-bit Barrett constant `⌊2^{64} / p⌋` (`< 2^{62}`).
    pub(super) barrett_u64_mu: u64,
}

/// Typed constructor parameters for [`CompositeCrtRingDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositeCrtRingDescriptorConstructorParams {
    /// Primary `FiveModEight` prime factor ring `R_p`.
    pub primary_ring: PrimeRingDescriptor,
    /// Distinct auxiliary `FiveModEight` prime factor ring `R_{q_2}` sharing `CyclotomicDegree`.
    pub auxiliary_ring: PrimeRingDescriptor,
}

/// Two-arm return type for [`CompositeCrtRingDescriptor::try_new`].
pub type CompositeCrtRingDescriptorTryNewReturn =
    Result<CompositeCrtRingDescriptor, LatticeRingError>;

/// Validated two-prime composite CRT ring descriptor `R_q ≅ R_p × R_{q_2}` (`q = p * q_2`, `p, q_2 ≡ 5 mod 8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositeCrtRingDescriptor {
    /// Shared cyclotomic degree of `primary_ring` and `auxiliary_ring`.
    pub(super) degree: CyclotomicDegree,
    /// Primary `FiveModEight` prime factor ring `R_p`.
    pub(super) primary_ring: PrimeRingDescriptor,
    /// Auxiliary `FiveModEight` prime factor ring `R_{q_2}`.
    pub(super) auxiliary_ring: PrimeRingDescriptor,
    /// Exact composite modulus `q = u128::from(p) * u128::from(q_2)`.
    pub(super) composite_modulus: u128,
    /// Garner inverse `p^{-1} mod q_2 = p^{q_2 - 2} mod q_2`.
    pub(super) primary_inv_mod_auxiliary: u64,
}

/// Typed constructor parameters for [`RingPolynomial::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingPolynomialConstructorParams {
    /// Validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
    /// Ascending-power residue vector of length `ring.degree().degree()` with each entry `< ring.modulus()`.
    pub coefficients: Vec<u64>,
}

/// Two-arm return type for [`RingPolynomial::try_new`].
pub type RingPolynomialTryNewReturn = Result<RingPolynomial, LatticeRingError>;

/// Zeroize-on-drop canonical polynomial element in `R_p = Z_p[X]/(X^d + 1)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingPolynomial {
    /// Owning prime ring descriptor `R_p`.
    pub(super) ring: PrimeRingDescriptor,
    /// Canonical residues strictly `< ring.modulus()`, scrubbed with `zeroize::Zeroize` on `Drop`.
    pub(super) coefficients: Vec<u64>,
}

/// Typed constructor parameters for [`SignedPolynomial::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPolynomialConstructorParams {
    /// Cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
    /// Ascending-power signed integer coefficients in `(-i64::MAX)..=i64::MAX` (excluding `i64::MIN`).
    pub coefficients: Vec<i64>,
}

/// Two-arm return type for [`SignedPolynomial::try_new`].
pub type SignedPolynomialTryNewReturn = Result<SignedPolynomial, LatticeRingError>;

/// Zeroize-on-drop exact signed integer polynomial in `R = Z[X]/(X^d + 1)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPolynomial {
    /// Cyclotomic degree `d ∈ {256, 128}`.
    pub(super) degree: CyclotomicDegree,
    /// Signed integer coefficients in `(-i64::MAX)..=i64::MAX`, scrubbed with `zeroize::Zeroize` on `Drop`.
    pub(super) coefficients: Vec<i64>,
}

/// Degree-`2` incomplete negacyclic NTT evaluation slot `c0 + c1 * X mod (X^2 - ζ_i)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, zeroize::Zeroize)]
pub struct QuadraticSlot {
    /// Constant residue term `c0`.
    pub c0: u64,
    /// Linear `X` residue term `c1`.
    pub c1: u64,
}

/// Internal evaluation representation held by [`NttPolynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum NttEvaluationBacking {
    /// Direct single-limb `IncompleteNttNative` evaluation slots in `Z_p`.
    Native {
        /// `d / 2` quadratic slots modulo `p`.
        slots: Vec<QuadraticSlot>,
    },
    /// Lifted `4`-prime `60`-bit `Q_k ≡ 1 (mod 512)` CRT quadratic-slot buffers for `FiveModEight` rings.
    CrtFiveModEight {
        /// Four `d / 2`-slot evaluation buffers modulo `(Q_0, Q_1, Q_2, Q_3)`.
        limb_slots: [Vec<QuadraticSlot>; 4],
        /// Worst-case unsigned `256`-bit little-endian integer coefficient bound prior to `mod p` reduction.
        magnitude_bound: [u64; 4],
    },
}

/// Zeroize-on-drop incomplete negacyclic NTT evaluation representation over `R_p`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttPolynomial {
    /// Owning prime ring descriptor `R_p`.
    pub(super) ring: PrimeRingDescriptor,
    /// Private single-limb or `4`-prime CRT quadratic-slot backing scrubbed on `Drop`.
    pub(super) backing: NttEvaluationBacking,
}

/// Typed constructor parameters for [`CrtRingPolynomial::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtRingPolynomialConstructorParams {
    /// Validated two-prime composite CRT descriptor `(p, q_2)`.
    pub crt_ring: CompositeCrtRingDescriptor,
    /// Primary residue component in `R_p`.
    pub primary: RingPolynomial,
    /// Auxiliary residue component in `R_{q_2}`.
    pub auxiliary: RingPolynomial,
}

/// Two-arm return type for [`CrtRingPolynomial::try_new`].
pub type CrtRingPolynomialTryNewReturn = Result<CrtRingPolynomial, LatticeRingError>;

/// Validated composite CRT polynomial pair `(primary, auxiliary)` in `R_p × R_{q_2}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtRingPolynomial {
    /// Validated composite CRT descriptor `(p, q_2)`.
    pub(super) crt_ring: CompositeCrtRingDescriptor,
    /// Primary residue polynomial in `R_p`.
    pub(super) primary: RingPolynomial,
    /// Auxiliary residue polynomial in `R_{q_2}`.
    pub(super) auxiliary: RingPolynomial,
}

/// Bijective balanced radix-`2^{18}` (`[-131_072, 131_071]`) limb decomposition and `R_{q_{zkp}}` embeddings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Radix2Pow18Split {
    /// Target `u64` prime ring descriptor `R_{q_{zkp}}` into which each limb is embedded.
    pub target_ring: PrimeRingDescriptor,
    /// Canonical balanced signed limb polynomials (`1..=MAX_RADIX_2_18_LIMBS`, least-significant limb first).
    pub signed_limbs: Vec<SignedPolynomial>,
    /// Canonical `target_ring` embeddings corresponding `1:1` with `signed_limbs`.
    pub ring_limbs: Vec<RingPolynomial>,
}
