//! Secret-free uniquely owned thread-safe [`LatticeRingError`] enum for [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use canonical_codec::field_frame::EndianBoundaryError;

use super::interface::{CyclotomicDegree, ModulusSplittingKind, SignedRingOperation};
#[cfg(doc)]
use super::interface::{
    MAX_MODULE_DIMENSION, MAX_PRIME_MODULUS, MAX_RADIX_2_18_LIMBS, MAX_SECRET_PACKED_BOUND,
    MIN_PRIME_MODULUS, PrimeRingDescriptor, RADIX_2_18_MAX_DIGIT, RADIX_2_18_MIN_DIGIT,
};

/// Secret-free uniquely owned thread-safe error surface for [`super`] ring descriptors, polynomials, arithmetic,
/// incomplete NTT, composite CRT, subring/radix splits, norms, and polynomial packing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LatticeRingError {
    /// Numeric polynomial degree matched neither `256` nor `128`.
    UnsupportedCyclotomicDegree {
        /// Unsupported polynomial degree supplied.
        actual_degree: usize,
    },
    /// Boundary text matched no closed spelling in [`CyclotomicDegree::ALL`].
    UnknownCyclotomicDegreeName {
        /// Unrecognized boundary spelling supplied to [`CyclotomicDegree::try_from_name`].
        unrecognized_name: String,
    },
    /// Candidate modulus fell outside `[MIN_PRIME_MODULUS, MAX_PRIME_MODULUS]`.
    ModulusOutOfBounds {
        /// Minimum admitted prime modulus ([`MIN_PRIME_MODULUS`]).
        min_modulus: u64,
        /// Maximum admitted `62`-bit prime modulus ([`MAX_PRIME_MODULUS`]).
        max_modulus: u64,
        /// Actual modulus supplied.
        actual_modulus: u64,
    },
    /// Candidate modulus failed deterministic `u64` Miller–Rabin primality testing.
    CompositeModulus {
        /// Rejected even or composite odd modulus.
        modulus: u64,
    },
    /// Prime modulus satisfied neither `p ≡ 5 (mod 8)` nor `d | (p - 1)`.
    IncompatibleModulusSplitting {
        /// Requested cyclotomic degree `d`.
        degree: CyclotomicDegree,
        /// Prime modulus incompatible with `degree`.
        modulus: u64,
    },
    /// Composite CRT primary and auxiliary factor rings carried different cyclotomic degrees.
    CrtDegreeMismatch {
        /// Cyclotomic degree of `primary_ring`.
        primary_degree: CyclotomicDegree,
        /// Cyclotomic degree of `auxiliary_ring`.
        auxiliary_degree: CyclotomicDegree,
    },
    /// Composite CRT factor ring did not carry [`ModulusSplittingKind::FiveModEight`].
    CrtSplittingNotFiveModEight {
        /// Modulus of the non-`5 mod 8` factor ring.
        modulus: u64,
        /// Observed splitting classification of that factor ring.
        actual_kind: ModulusSplittingKind,
    },
    /// Composite CRT primary and auxiliary factor rings used the same prime modulus (`gcd(p, q_2) != 1`).
    DuplicateCrtPrimes {
        /// Duplicated prime modulus.
        modulus: u64,
    },
    /// Coefficient vector or decoded `u64le` slice length disagreed with `degree.degree()`.
    CoefficientCountMismatch {
        /// Required polynomial coefficient count (`256` or `128`).
        expected_count: usize,
        /// Actual coefficient count supplied.
        actual_count: usize,
    },
    /// Lowest-index unsigned residue was greater than or equal to `modulus`.
    ResidueExceedsModulus {
        /// Lowest zero-based offending coefficient index.
        index: usize,
        /// Exclusive prime modulus bound `p`.
        modulus: u64,
        /// Non-canonical residue (`>= modulus`) at `index`.
        actual_residue: u64,
    },
    /// Lowest-index signed coefficient equaled `i64::MIN`, which cannot be negated or centered losslessly in `i64`.
    SignedCoefficientMinOverflow {
        /// Lowest zero-based coefficient index carrying `i64::MIN`.
        index: usize,
    },
    /// Operand polynomial ring descriptor disagreed with the expected [`PrimeRingDescriptor`].
    RingDescriptorMismatch {
        /// Expected cyclotomic degree.
        expected_degree: CyclotomicDegree,
        /// Expected prime modulus.
        expected_modulus: u64,
        /// Actual operand cyclotomic degree.
        actual_degree: CyclotomicDegree,
        /// Actual operand prime modulus.
        actual_modulus: u64,
    },
    /// Operand composite CRT ring descriptor disagreed with the expected `(p, q_2)` descriptor.
    CrtDescriptorMismatch {
        /// Expected primary prime modulus `p`.
        expected_primary: u64,
        /// Expected auxiliary prime modulus `q_2`.
        expected_auxiliary: u64,
        /// Actual operand primary prime modulus.
        actual_primary: u64,
        /// Actual operand auxiliary prime modulus.
        actual_auxiliary: u64,
    },
    /// Operand polynomial degree disagreed with the expected [`CyclotomicDegree`].
    DegreeMismatch {
        /// Expected cyclotomic degree.
        expected_degree: CyclotomicDegree,
        /// Actual operand cyclotomic degree.
        actual_degree: CyclotomicDegree,
    },
    /// Scalar factor supplied to `scale_mod` was greater than or equal to `ring.modulus()`.
    ScalarExceedsModulus {
        /// Exclusive prime modulus bound `p`.
        modulus: u64,
        /// Non-canonical scalar (`>= modulus`).
        actual_scalar: u64,
    },
    /// Exact signed integer ring operation overflowed `(-i64::MAX)..=i64::MAX` at `index`.
    SignedArithmeticOverflow {
        /// Closed signed ring operation that overflowed.
        operation: SignedRingOperation,
        /// Lowest zero-based offending coefficient index.
        index: usize,
    },
    /// Checked `u128` squared Euclidean L2 norm accumulation overflowed `u128`.
    NormSquaredOverflow {
        /// Zero-based polynomial index (`0` for single-polynomial norm).
        polynomial_index: usize,
        /// Lowest zero-based offending coefficient index.
        coefficient_index: usize,
    },
    /// Exact integer infinity or squared Euclidean L2 norm exceeded its threshold.
    NormBoundExceeded {
        /// Computed infinity norm `‖·‖_∞`.
        actual_linf: u64,
        /// Permitted maximum infinity norm.
        max_linf: u64,
        /// Computed squared L2 norm `‖·‖_2^2`.
        actual_l2_squared: u128,
        /// Permitted maximum squared L2 norm.
        max_l2_squared: u128,
    },
    /// Module polynomial vector length fell outside `1..=MAX_MODULE_DIMENSION`.
    ModuleDimensionOutOfBounds {
        /// Minimum allowed module vector length (`1`).
        min_dimension: usize,
        /// Maximum allowed module vector length ([`MAX_MODULE_DIMENSION`]).
        max_dimension: usize,
        /// Actual module vector length supplied.
        actual_dimension: usize,
    },
    /// Left and right module vectors carried unequal lengths.
    VectorLengthMismatch {
        /// Length of `lhs` slice.
        lhs_len: usize,
        /// Length of `rhs` slice.
        rhs_len: usize,
    },
    /// Subring split or join received a polynomial with the wrong [`CyclotomicDegree`].
    SubringDegreeInvalid {
        /// Required cyclotomic degree for the split or join operation.
        expected_degree: CyclotomicDegree,
        /// Actual cyclotomic degree supplied.
        actual_degree: CyclotomicDegree,
    },
    /// Balanced radix-`2^{18}` limb count fell outside `1..=MAX_RADIX_2_18_LIMBS`.
    RadixLimbCountOutOfBounds {
        /// Minimum allowed limb count (`1`).
        min_limbs: usize,
        /// Maximum allowed limb count ([`MAX_RADIX_2_18_LIMBS`]).
        max_limbs: usize,
        /// Actual limb count supplied.
        actual_limbs: usize,
    },
    /// Signed coefficient at `index` left a nonzero residual carry after `limb_count` radix-`2^{18}` limbs.
    RadixDecompositionOutOfRange {
        /// Lowest zero-based unrepresentable coefficient index.
        index: usize,
        /// Requested balanced limb count.
        limb_count: usize,
    },
    /// Balanced radix-`2^{18}` recombination encountered a non-canonical digit outside `-131_072..=131_071`.
    RadixLimbValueOutOfBounds {
        /// Zero-based offending limb index.
        limb_index: usize,
        /// Lowest zero-based offending coefficient index within `limb_index`.
        coefficient_index: usize,
        /// Inclusive minimum canonical digit ([`RADIX_2_18_MIN_DIGIT`]).
        min_value: i64,
        /// Inclusive maximum canonical digit ([`RADIX_2_18_MAX_DIGIT`]).
        max_value: i64,
        /// Non-canonical digit observed.
        actual_value: i64,
    },
    /// Bit-packing width fell outside `[min_bits, max_bits]`.
    BitWidthOutOfBounds {
        /// Minimum non-truncating bit width required.
        min_bits: u32,
        /// Maximum permitted bit width.
        max_bits: u32,
        /// Actual bit width supplied.
        actual_bits: u32,
    },
    /// Bit-packed or `SecretWrapper` byte buffer length disagreed with exact `(d / 8) * bit_width` arity.
    PackedByteLengthMismatch {
        /// Expected exact packed byte length.
        expected_bytes: usize,
        /// Actual packed byte length supplied.
        actual_bytes: usize,
    },
    /// Lowest-index public bit-packed coefficient exceeded `max_inclusive`.
    BitPackedValueOutOfRange {
        /// Lowest zero-based offending coefficient index.
        index: usize,
        /// Inclusive maximum canonical value (`modulus - 1`, `bound`, or `2 * bound`).
        max_inclusive: u64,
        /// Out-of-range public value observed at `index`.
        actual_value: u64,
    },
    /// Signed or secret packing magnitude bound fell outside `1..=MAX_SECRET_PACKED_BOUND`.
    SecretBoundOutOfBounds {
        /// Minimum allowed magnitude bound (`1`).
        min_bound: u64,
        /// Maximum allowed magnitude bound ([`MAX_SECRET_PACKED_BOUND`]).
        max_bound: u64,
        /// Actual magnitude bound supplied.
        actual_bound: u64,
    },
    /// `SecretWrapper` form descriptor material classification disagreed with `expected_material_kind`.
    SecretMaterialKindMismatch {
        /// Expected secret material kind.
        expected_kind: SecretMaterialKind,
        /// Actual secret material kind on `SecretWrapper::form_descriptor()`.
        actual_kind: SecretMaterialKind,
    },
    /// Secret coefficient exceeded `max_abs_bound` (omitting the secret coefficient value).
    SecretCoefficientOutOfBounds {
        /// Lowest zero-based offending polynomial index.
        polynomial_index: usize,
        /// Lowest zero-based offending coefficient index within `polynomial_index`.
        coefficient_index: usize,
        /// Inclusive maximum permitted magnitude `B`.
        max_abs_bound: u64,
    },
    /// `BS33` little-endian `u64le` framing or modulus check failed in [`canonical_codec::field_frame`].
    EndianBoundary(EndianBoundaryError),
    /// `SecretWrapper` custody construction failed in [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
}
