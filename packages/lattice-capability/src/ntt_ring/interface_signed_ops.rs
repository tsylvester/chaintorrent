//! Parameter, payload, and return types for exact signed `R = Z[X]/(X^d + 1)` operations (`signed_add`,
//! `signed_sub`, `signed_conjugate`, `signed_negacyclic_mul`, and `signed_negacyclic_inner_product`) in [`super`].

use super::interface::{CyclotomicDegree, LatticeRingError, SignedPolynomial};
#[cfg(doc)]
use super::interface_packing::ILatticeRingCapability;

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

/// Parameters slot for [`ILatticeRingCapability::signed_negacyclic_inner_product`].
///
/// # Examples
///
/// ```
/// // Covers: CR-08@v2, E93@v2, BRANCH-SIGNED-MUL-SUCCESS@v2, BRANCH-SIGNED-INNER-PRODUCT-SUCCESS
/// // Contract: LatticeRingEngine evaluates exact signed negacyclic multiplication and module inner products in Z[X]/(X^d + 1) via 4-prime CRT-NTT.
/// // Arrange: Subring128 polynomials a0(X) = 2 + X^127, b0(X) = 3 + X, a1(X) = -1, b1(X) = 4 - X.
/// // Act: evaluate signed_negacyclic_mul(a0, b0) and signed_negacyclic_inner_product([a0, a1], [b0, b1]).
/// // Assert: a0 * b0 equals 5 + 2X + 3X^127 and a0 * b0 + a1 * b1 equals 1 + 3X + 3X^127.
/// use lattice_capability::ntt_ring::{
///     CyclotomicDegree, ILatticeRingCapability, LatticeRingEngine,
///     LatticeRingEngineConstructorParams, LatticeRingError, SignedNegacyclicInnerProductParams,
///     SignedNegacyclicInnerProductPayload, SignedNegacyclicMulParams, SignedNegacyclicMulPayload,
///     SignedPolynomial, SignedPolynomialConstructorParams,
/// };
///
/// // Arrange
/// let mut a0_c = vec![0_i64; 128];
/// a0_c[0] = 2;
/// a0_c[127] = 1;
/// let mut b0_c = vec![0_i64; 128];
/// b0_c[0] = 3;
/// b0_c[1] = 1;
/// let mut a1_c = vec![0_i64; 128];
/// a1_c[0] = -1;
/// let mut b1_c = vec![0_i64; 128];
/// b1_c[0] = 4;
/// b1_c[1] = -1;
/// let a0 = SignedPolynomial::try_new(SignedPolynomialConstructorParams { degree: CyclotomicDegree::Subring128, coefficients: a0_c })?;
/// let b0 = SignedPolynomial::try_new(SignedPolynomialConstructorParams { degree: CyclotomicDegree::Subring128, coefficients: b0_c })?;
/// let a1 = SignedPolynomial::try_new(SignedPolynomialConstructorParams { degree: CyclotomicDegree::Subring128, coefficients: a1_c })?;
/// let b1 = SignedPolynomial::try_new(SignedPolynomialConstructorParams { degree: CyclotomicDegree::Subring128, coefficients: b1_c })?;
/// let engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
///
/// // Act
/// let prod = engine.signed_negacyclic_mul(
///     SignedNegacyclicMulParams { degree: CyclotomicDegree::Subring128 },
///     SignedNegacyclicMulPayload { lhs: &a0, rhs: &b0 },
/// )?.product;
/// let inner = engine.signed_negacyclic_inner_product(
///     SignedNegacyclicInnerProductParams { degree: CyclotomicDegree::Subring128 },
///     SignedNegacyclicInnerProductPayload { lhs: &[a0, a1], rhs: &[b0, b1] },
/// )?.inner_product;
///
/// // Assert
/// assert_eq!((prod.coefficients()[0], prod.coefficients()[1], prod.coefficients()[127]), (5, 2, 3));
/// assert_eq!((inner.coefficients()[0], inner.coefficients()[1], inner.coefficients()[127]), (1, 3, 3));
/// # Ok::<(), LatticeRingError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedNegacyclicInnerProductParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}` across all vector elements.
    pub degree: CyclotomicDegree,
}

/// Borrowed payload slot for [`ILatticeRingCapability::signed_negacyclic_inner_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedNegacyclicInnerProductPayload<'a> {
    /// Left module vector of signed polynomials (`1..=MAX_MODULE_DIMENSION`).
    pub lhs: &'a [SignedPolynomial],
    /// Right module vector of signed polynomials matching `lhs.len()`.
    pub rhs: &'a [SignedPolynomial],
}

/// Success return value of [`ILatticeRingCapability::signed_negacyclic_inner_product`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedNegacyclicInnerProductSuccessReturn {
    /// Exact negacyclic signed inner product `∑_{i=0}^{m-1} lhs[i] * rhs[i]` in `Z[X]/(X^d + 1)`.
    pub inner_product: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::signed_negacyclic_inner_product`].
pub type SignedNegacyclicInnerProductReturn =
    Result<SignedNegacyclicInnerProductSuccessReturn, LatticeRingError>;
