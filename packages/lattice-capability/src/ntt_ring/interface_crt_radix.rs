//! Composite CRT (`q = p * q_2`), isometric `Primary256 ↔ Subring128` subring split/join, and balanced
//! radix-`2^{18}` signature types for [`super`].

use super::interface::{
    CompositeCrtRingDescriptor, CrtRingPolynomial, CyclotomicDegree, LatticeRingError,
    PrimeRingDescriptor, Radix2Pow18Split, SignedPolynomial,
};
#[cfg(doc)]
use super::interface_packing::ILatticeRingCapability;

/// Parameters slot for [`ILatticeRingCapability::crt_embed_signed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtEmbedSignedParams {
    /// Target validated composite CRT descriptor `q = p * q_2`.
    pub crt_ring: CompositeCrtRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::crt_embed_signed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrtEmbedSignedPayload<'a> {
    /// Signed polynomial in `Z[X]/(X^d + 1)` to project onto `(R_p, R_{q_2})`.
    pub polynomial: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::crt_embed_signed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtEmbedSignedSuccessReturn {
    /// Aligned `(R_p, R_{q_2})` composite CRT polynomial pair.
    pub crt_polynomial: CrtRingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::crt_embed_signed`].
pub type CrtEmbedSignedReturn = Result<CrtEmbedSignedSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::crt_multiply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtMultiplyParams {
    /// Expected validated composite CRT descriptor `q = p * q_2`.
    pub crt_ring: CompositeCrtRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::crt_multiply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrtMultiplyPayload<'a> {
    /// Left composite CRT polynomial factor.
    pub lhs: &'a CrtRingPolynomial,
    /// Right composite CRT polynomial factor.
    pub rhs: &'a CrtRingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::crt_multiply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtMultiplySuccessReturn {
    /// Factor-wise negacyclic product in `R_p × R_{q_2}`.
    pub product: CrtRingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::crt_multiply`].
pub type CrtMultiplyReturn = Result<CrtMultiplySuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::crt_reconstruct_centered`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtReconstructCenteredParams {
    /// Expected validated composite CRT descriptor `q = p * q_2`.
    pub crt_ring: CompositeCrtRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::crt_reconstruct_centered`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrtReconstructCenteredPayload<'a> {
    /// Composite CRT polynomial pair to reconstruct modulo `q = p * q_2`.
    pub crt_polynomial: &'a CrtRingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::crt_reconstruct_centered`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtReconstructCenteredSuccessReturn {
    /// Centered Garner-reconstructed coefficients in `[-(q - 1)/2, (q - 1)/2]`.
    pub centered_coefficients: Vec<i128>,
}

/// Two-arm return type for [`ILatticeRingCapability::crt_reconstruct_centered`].
pub type CrtReconstructCenteredReturn =
    Result<CrtReconstructCenteredSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::split_d256_to_d128_subring`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SplitD256ToD128Params;

/// Borrowed payload slot for [`ILatticeRingCapability::split_d256_to_d128_subring`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitD256ToD128Payload<'a> {
    /// `Primary256` signed polynomial `f(X) = f_even(X^2) + X * f_odd(X^2)`.
    pub polynomial: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::split_d256_to_d128_subring`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitD256ToD128SuccessReturn {
    /// Even-index `Subring128` polynomial `f_even(Y)`.
    pub even_half: SignedPolynomial,
    /// Odd-index `Subring128` polynomial `f_odd(Y)`.
    pub odd_half: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::split_d256_to_d128_subring`].
pub type SplitD256ToD128Return = Result<SplitD256ToD128SuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::join_d128_subring_to_d256`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct JoinD128ToD256Params;

/// Borrowed payload slot for [`ILatticeRingCapability::join_d128_subring_to_d256`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinD128ToD256Payload<'a> {
    /// Even-index `Subring128` polynomial half.
    pub even_half: &'a SignedPolynomial,
    /// Odd-index `Subring128` polynomial half.
    pub odd_half: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::join_d128_subring_to_d256`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinD128ToD256SuccessReturn {
    /// Recombined `Primary256` signed polynomial `even_half(X^2) + X * odd_half(X^2)`.
    pub combined: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::join_d128_subring_to_d256`].
pub type JoinD128ToD256Return = Result<JoinD128ToD256SuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::decompose_radix_2_18`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecomposeRadix2Pow18Params {
    /// Target `u64` prime ring `R_{q_{zkp}}` into which each balanced limb is embedded.
    pub target_ring: PrimeRingDescriptor,
    /// Requested number of balanced radix-`2^{18}` limbs (`1..=MAX_RADIX_2_18_LIMBS`).
    pub limb_count: usize,
}

/// Borrowed payload slot for [`ILatticeRingCapability::decompose_radix_2_18`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecomposeRadix2Pow18Payload<'a> {
    /// Wide signed polynomial to decompose into canonical balanced `[-131_072, 131_071]` limbs.
    pub polynomial: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::decompose_radix_2_18`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecomposeRadix2Pow18SuccessReturn {
    /// Canonical balanced signed limbs and their `target_ring` embeddings.
    pub split: Radix2Pow18Split,
}

/// Two-arm return type for [`ILatticeRingCapability::decompose_radix_2_18`].
pub type DecomposeRadix2Pow18Return = Result<DecomposeRadix2Pow18SuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::recombine_radix_2_18`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RecombineRadix2Pow18Params {
    /// Expected cyclotomic degree `d ∈ {256, 128}` across all limb polynomials.
    pub degree: CyclotomicDegree,
}

/// Borrowed payload slot for [`ILatticeRingCapability::recombine_radix_2_18`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecombineRadix2Pow18Payload<'a> {
    /// Canonical balanced signed limbs (`1..=MAX_RADIX_2_18_LIMBS`, least-significant limb first).
    pub signed_limbs: &'a [SignedPolynomial],
}

/// Success return value of [`ILatticeRingCapability::recombine_radix_2_18`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecombineRadix2Pow18SuccessReturn {
    /// Recombined signed polynomial `∑_{l=0}^{L-1} d_l * 262_144^l`.
    pub recombined: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::recombine_radix_2_18`].
pub type RecombineRadix2Pow18Return = Result<RecombineRadix2Pow18SuccessReturn, LatticeRingError>;
