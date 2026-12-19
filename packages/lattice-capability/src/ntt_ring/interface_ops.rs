//! Parameter, payload, return types, and stateless [`LatticeRingEngine`] for `R_p`, exact signed `R`, and
//! incomplete negacyclic NTT operations in [`super`].

use super::interface::{
    CyclotomicDegree, LatticeRingError, NttPolynomial, PrimeRingDescriptor, RingPolynomial,
    SignedPolynomial,
};
pub use super::interface_crt_radix::{
    CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtEmbedSignedReturn, CrtEmbedSignedSuccessReturn,
    CrtMultiplyParams, CrtMultiplyPayload, CrtMultiplyReturn, CrtMultiplySuccessReturn,
    CrtReconstructCenteredParams, CrtReconstructCenteredPayload, CrtReconstructCenteredReturn,
    CrtReconstructCenteredSuccessReturn, DecomposeRadix2Pow18Params, DecomposeRadix2Pow18Payload,
    DecomposeRadix2Pow18Return, DecomposeRadix2Pow18SuccessReturn, JoinD128ToD256Params,
    JoinD128ToD256Payload, JoinD128ToD256Return, JoinD128ToD256SuccessReturn,
    RecombineRadix2Pow18Params, RecombineRadix2Pow18Payload, RecombineRadix2Pow18Return,
    RecombineRadix2Pow18SuccessReturn, SplitD256ToD128Params, SplitD256ToD128Payload,
    SplitD256ToD128Return, SplitD256ToD128SuccessReturn,
};
#[cfg(doc)]
use super::interface_packing::ILatticeRingCapability;

/// Typed constructor parameters for [`LatticeRingEngine::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LatticeRingEngineConstructorParams;

/// Stateless deterministic [`ILatticeRingCapability`] implementation backed by fixed `4`-prime `60`-bit
/// `Q_k ≡ 1 (mod 512)` CRT-NTT tables.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-09@v2, E93, BRANCH-ENGINE-NEW, BRANCH-MULTIPLY-POLY-SUCCESS, BRANCH-PACK-U64LE-SUCCESS, BRANCH-UNPACK-U64LE-SUCCESS
/// // Contract: LatticeRingEngine multiplies polynomials in R_p = Z_p[X]/(X^d + 1) and round-trips canonical BS33 u64le framing.
/// // Arrange: Subring128 ring over E77_SET2_P (3253), a(X) = 1 + X^127, and b(X) = X.
/// // Act: multiply a(X) * b(X) via multiply_polynomials (yielding X - 1 mod X^128 + 1 = 3252 + X) and pack/unpack u64le bytes.
/// // Assert: product has constant term 3252, X term 1, remaining terms 0, and u64le round-trip preserves product identically.
/// use lattice_capability::ntt_ring::{
///     CyclotomicDegree, E77_SET2_P, ILatticeRingCapability, LatticeRingEngine,
///     LatticeRingEngineConstructorParams, LatticeRingError, PackU64LeCoeffsParams,
///     PackU64LeCoeffsPayload, PrimeRingDescriptor, PrimeRingDescriptorConstructorParams,
///     RingMultiplyParams, RingMultiplyPayload, RingPolynomial,
///     RingPolynomialConstructorParams, UnpackU64LeCoeffsParams, UnpackU64LeCoeffsPayload,
/// };
///
/// // Arrange
/// let ring = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
///     degree: CyclotomicDegree::Subring128,
///     modulus: E77_SET2_P,
/// })?;
/// let mut a_coeffs = vec![0_u64; 128];
/// a_coeffs[0] = 1;
/// a_coeffs[127] = 1;
/// let mut b_coeffs = vec![0_u64; 128];
/// b_coeffs[1] = 1;
/// let lhs = RingPolynomial::try_new(RingPolynomialConstructorParams {
///     ring: ring.clone(),
///     coefficients: a_coeffs,
/// })?;
/// let rhs = RingPolynomial::try_new(RingPolynomialConstructorParams {
///     ring: ring.clone(),
///     coefficients: b_coeffs,
/// })?;
/// let engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
///
/// // Act
/// let product = engine
///     .multiply_polynomials(
///         RingMultiplyParams { ring: ring.clone() },
///         RingMultiplyPayload { lhs: &lhs, rhs: &rhs },
///     )?
///     .product;
/// let packed = engine
///     .pack_u64le_coeffs(
///         PackU64LeCoeffsParams { ring: ring.clone() },
///         PackU64LeCoeffsPayload { polynomial: &product },
///     )?
///     .packed;
/// let unpacked = engine
///     .unpack_u64le_coeffs(
///         UnpackU64LeCoeffsParams { ring },
///         UnpackU64LeCoeffsPayload { bytes: packed.le_bytes() },
///     )?
///     .polynomial;
///
/// // Assert
/// assert_eq!(product.coefficients()[0], 3_252);
/// assert_eq!(product.coefficients()[1], 1);
/// assert!(product.coefficients()[2..].iter().all(|&c| c == 0));
/// assert_eq!(unpacked, product);
/// # Ok::<(), LatticeRingError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatticeRingEngine {
    /// Private unit field enforcing construction through [`LatticeRingEngine::new`].
    pub(super) _private: (),
}

/// Parameters slot for [`ILatticeRingCapability::add_mod`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingAddModParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::add_mod`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingAddModPayload<'a> {
    /// Left summand in `R_p`.
    pub lhs: &'a RingPolynomial,
    /// Right summand in `R_p`.
    pub rhs: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::add_mod`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingAddModSuccessReturn {
    /// Component-wise modular sum `(lhs + rhs) mod p`.
    pub sum: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::add_mod`].
pub type RingAddModReturn = Result<RingAddModSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::sub_mod`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingSubModParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::sub_mod`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingSubModPayload<'a> {
    /// Minuend polynomial in `R_p`.
    pub lhs: &'a RingPolynomial,
    /// Subtrahend polynomial in `R_p`.
    pub rhs: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::sub_mod`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingSubModSuccessReturn {
    /// Component-wise modular difference `(lhs - rhs) mod p`.
    pub difference: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::sub_mod`].
pub type RingSubModReturn = Result<RingSubModSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::neg_mod`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingNegModParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::neg_mod`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingNegModPayload<'a> {
    /// Operand polynomial in `R_p` to negate modulo `p`.
    pub polynomial: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::neg_mod`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingNegModSuccessReturn {
    /// Negated polynomial `(-polynomial) mod p`.
    pub negated: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::neg_mod`].
pub type RingNegModReturn = Result<RingNegModSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::scale_mod`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingScaleModParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
    /// Canonical scalar factor strictly below `ring.modulus()`.
    pub scalar: u64,
}

/// Borrowed payload slot for [`ILatticeRingCapability::scale_mod`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingScaleModPayload<'a> {
    /// Operand polynomial in `R_p` to scale by `params.scalar`.
    pub polynomial: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::scale_mod`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingScaleModSuccessReturn {
    /// Scaled polynomial `(scalar * polynomial) mod p`.
    pub scaled: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::scale_mod`].
pub type RingScaleModReturn = Result<RingScaleModSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::conjugate_automorphism`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingConjugateAutomorphismParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::conjugate_automorphism`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingConjugateAutomorphismPayload<'a> {
    /// Operand polynomial in `R_p` under `σ_{-1}(X) = -X^{d-1}`.
    pub polynomial: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::conjugate_automorphism`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingConjugateAutomorphismSuccessReturn {
    /// Conjugated polynomial `σ_{-1}(polynomial)` in `R_p`.
    pub conjugated: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::conjugate_automorphism`].
pub type RingConjugateAutomorphismReturn =
    Result<RingConjugateAutomorphismSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::embed_signed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbedSignedParams {
    /// Target validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::embed_signed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmbedSignedPayload<'a> {
    /// Signed integer polynomial in `Z[X]/(X^d + 1)` to embed modulo `p`.
    pub polynomial: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::embed_signed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbedSignedSuccessReturn {
    /// Canonical `R_p` projection of `payload.polynomial`.
    pub polynomial: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::embed_signed`].
pub type EmbedSignedReturn = Result<EmbedSignedSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::center_lift`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CenterLiftParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::center_lift`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CenterLiftPayload<'a> {
    /// Canonical `R_p` polynomial to lift into `[-(p - 1)/2, (p - 1)/2]`.
    pub polynomial: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::center_lift`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CenterLiftSuccessReturn {
    /// Centered `mod^± p` polynomial in `Z[X]/(X^d + 1)`.
    pub centered: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::center_lift`].
pub type CenterLiftReturn = Result<CenterLiftSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::signed_add`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedAddParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
}

/// Borrowed payload slot for [`ILatticeRingCapability::signed_add`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedAddPayload<'a> {
    /// Left signed summand in `Z[X]/(X^d + 1)`.
    pub lhs: &'a SignedPolynomial,
    /// Right signed summand in `Z[X]/(X^d + 1)`.
    pub rhs: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::signed_add`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedAddSuccessReturn {
    /// Exact per-coefficient signed sum `lhs + rhs`.
    pub sum: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::signed_add`].
pub type SignedAddReturn = Result<SignedAddSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::signed_sub`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedSubParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
}

/// Borrowed payload slot for [`ILatticeRingCapability::signed_sub`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedSubPayload<'a> {
    /// Minuend signed polynomial in `Z[X]/(X^d + 1)`.
    pub lhs: &'a SignedPolynomial,
    /// Subtrahend signed polynomial in `Z[X]/(X^d + 1)`.
    pub rhs: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::signed_sub`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSubSuccessReturn {
    /// Exact per-coefficient signed difference `lhs - rhs`.
    pub difference: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::signed_sub`].
pub type SignedSubReturn = Result<SignedSubSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::signed_conjugate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedConjugateParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
}

/// Borrowed payload slot for [`ILatticeRingCapability::signed_conjugate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedConjugatePayload<'a> {
    /// Operand signed polynomial in `Z[X]/(X^d + 1)` under `σ_{-1}(X) = -X^{d-1}`.
    pub polynomial: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::signed_conjugate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConjugateSuccessReturn {
    /// Conjugated signed polynomial `σ_{-1}(polynomial)`.
    pub conjugated: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::signed_conjugate`].
pub type SignedConjugateReturn = Result<SignedConjugateSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::signed_negacyclic_mul`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedNegacyclicMulParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
}

/// Borrowed payload slot for [`ILatticeRingCapability::signed_negacyclic_mul`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedNegacyclicMulPayload<'a> {
    /// Left signed factor in `Z[X]/(X^d + 1)`.
    pub lhs: &'a SignedPolynomial,
    /// Right signed factor in `Z[X]/(X^d + 1)`.
    pub rhs: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::signed_negacyclic_mul`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedNegacyclicMulSuccessReturn {
    /// Exact negacyclic convolution product `(lhs * rhs) mod (X^d + 1)`.
    pub product: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::signed_negacyclic_mul`].
pub type SignedNegacyclicMulReturn = Result<SignedNegacyclicMulSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::ntt_forward`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttForwardParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::ntt_forward`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NttForwardPayload<'a> {
    /// Coefficient-domain `R_p` polynomial to transform into incomplete negacyclic NTT slots.
    pub polynomial: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::ntt_forward`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttForwardSuccessReturn {
    /// Incomplete negacyclic NTT representation with `d / 2` quadratic slots.
    pub ntt_polynomial: NttPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::ntt_forward`].
pub type NttForwardReturn = Result<NttForwardSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::ntt_inverse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttInverseParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::ntt_inverse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NttInversePayload<'a> {
    /// Incomplete negacyclic NTT representation to invert back to `R_p`.
    pub ntt_polynomial: &'a NttPolynomial,
}

/// Success return value of [`ILatticeRingCapability::ntt_inverse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttInverseSuccessReturn {
    /// Reconstructed canonical `R_p` polynomial.
    pub polynomial: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::ntt_inverse`].
pub type NttInverseReturn = Result<NttInverseSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::ntt_add`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttAddParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::ntt_add`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NttAddPayload<'a> {
    /// Left NTT summand.
    pub lhs: &'a NttPolynomial,
    /// Right NTT summand.
    pub rhs: &'a NttPolynomial,
}

/// Success return value of [`ILatticeRingCapability::ntt_add`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttAddSuccessReturn {
    /// Component-wise NTT slot sum.
    pub sum: NttPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::ntt_add`].
pub type NttAddReturn = Result<NttAddSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::ntt_pointwise_mul`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttPointwiseMulParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::ntt_pointwise_mul`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NttPointwiseMulPayload<'a> {
    /// Left NTT factor.
    pub lhs: &'a NttPolynomial,
    /// Right NTT factor.
    pub rhs: &'a NttPolynomial,
}

/// Success return value of [`ILatticeRingCapability::ntt_pointwise_mul`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttPointwiseMulSuccessReturn {
    /// Pointwise quadratic-slot product modulo `(X^2 - ζ_i)`.
    pub product: NttPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::ntt_pointwise_mul`].
pub type NttPointwiseMulReturn = Result<NttPointwiseMulSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::ntt_inner_product`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttInnerProductParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::ntt_inner_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NttInnerProductPayload<'a> {
    /// Left module vector of NTT polynomials (`1..=MAX_MODULE_DIMENSION`).
    pub lhs: &'a [NttPolynomial],
    /// Right module vector of NTT polynomials matching `lhs.len()`.
    pub rhs: &'a [NttPolynomial],
}

/// Success return value of [`ILatticeRingCapability::ntt_inner_product`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NttInnerProductSuccessReturn {
    /// Accumulated NTT inner product `∑_j lhs[j] * rhs[j]`.
    pub inner_product: NttPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::ntt_inner_product`].
pub type NttInnerProductReturn = Result<NttInnerProductSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::multiply_polynomials`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingMultiplyParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::multiply_polynomials`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingMultiplyPayload<'a> {
    /// Left `R_p` factor.
    pub lhs: &'a RingPolynomial,
    /// Right `R_p` factor.
    pub rhs: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::multiply_polynomials`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingMultiplySuccessReturn {
    /// Negacyclic product `(lhs * rhs) mod (X^d + 1, p)` computed via incomplete NTT/INTT.
    pub product: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::multiply_polynomials`].
pub type RingMultiplyReturn = Result<RingMultiplySuccessReturn, LatticeRingError>;
