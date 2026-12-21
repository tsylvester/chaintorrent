//! Norm, canonical `u64le`, exact-byte-aligned bit-packed, and zeroizing `SecretWrapper` packing signature types
//! and cohesive [`ILatticeRingCapability`] trait declaration for [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper};
use canonical_codec::field_frame::LittleEndianU64Coeffs;

use super::interface::{
    CyclotomicDegree, LatticeRingError, PrimeRingDescriptor, RingPolynomial, SignedPolynomial,
};
use super::interface_ops::{
    CenterLiftParams, CenterLiftPayload, CenterLiftReturn, CrtEmbedSignedParams,
    CrtEmbedSignedPayload, CrtEmbedSignedReturn, CrtMultiplyParams, CrtMultiplyPayload,
    CrtMultiplyReturn, CrtReconstructCenteredParams, CrtReconstructCenteredPayload,
    CrtReconstructCenteredReturn, DecomposeRadix2Pow18Params, DecomposeRadix2Pow18Payload,
    DecomposeRadix2Pow18Return, EmbedSignedParams, EmbedSignedPayload, EmbedSignedReturn,
    JoinD128ToD256Params, JoinD128ToD256Payload, JoinD128ToD256Return, NttAddParams, NttAddPayload,
    NttAddReturn, NttForwardParams, NttForwardPayload, NttForwardReturn, NttInnerProductParams,
    NttInnerProductPayload, NttInnerProductReturn, NttInverseParams, NttInversePayload,
    NttInverseReturn, NttPointwiseMulParams, NttPointwiseMulPayload, NttPointwiseMulReturn,
    RecombineRadix2Pow18Params, RecombineRadix2Pow18Payload, RecombineRadix2Pow18Return,
    RingAddModParams, RingAddModPayload, RingAddModReturn, RingConjugateAutomorphismParams,
    RingConjugateAutomorphismPayload, RingConjugateAutomorphismReturn, RingMultiplyParams,
    RingMultiplyPayload, RingMultiplyReturn, RingNegModParams, RingNegModPayload, RingNegModReturn,
    RingScaleModParams, RingScaleModPayload, RingScaleModReturn, RingSubModParams,
    RingSubModPayload, RingSubModReturn, SignedAddParams, SignedAddPayload, SignedAddReturn,
    SignedConjugateParams, SignedConjugatePayload, SignedConjugateReturn,
    SignedNegacyclicInnerProductParams, SignedNegacyclicInnerProductPayload,
    SignedNegacyclicInnerProductReturn, SignedNegacyclicMulParams, SignedNegacyclicMulPayload,
    SignedNegacyclicMulReturn, SignedSubParams, SignedSubPayload, SignedSubReturn,
    SplitD256ToD128Params, SplitD256ToD128Payload, SplitD256ToD128Return,
};

/// Parameters slot for [`ILatticeRingCapability::polynomial_norms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PolynomialNormsParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
}

/// Borrowed payload slot for [`ILatticeRingCapability::polynomial_norms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolynomialNormsPayload<'a> {
    /// Signed polynomial whose exact `‖·‖_∞` and `‖·‖_2^2` norms are computed.
    pub polynomial: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::polynomial_norms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PolynomialNormsSuccessReturn {
    /// Exact infinity norm `max_i |c_i|`.
    pub linf_norm: u64,
    /// Exact squared Euclidean L2 norm `∑_i |c_i|^2`.
    pub l2_norm_squared: u128,
}

/// Two-arm return type for [`ILatticeRingCapability::polynomial_norms`].
pub type PolynomialNormsReturn = Result<PolynomialNormsSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::vector_norms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VectorNormsParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}` across all vector elements.
    pub degree: CyclotomicDegree,
}

/// Borrowed payload slot for [`ILatticeRingCapability::vector_norms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorNormsPayload<'a> {
    /// Non-empty module vector of signed polynomials (`1..=MAX_MODULE_DIMENSION`).
    pub polynomials: &'a [SignedPolynomial],
}

/// Success return value of [`ILatticeRingCapability::vector_norms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VectorNormsSuccessReturn {
    /// Exact vector infinity norm `max_{j,i} |c_{j,i}|`.
    pub linf_norm: u64,
    /// Exact vector squared Euclidean L2 norm `∑_{j,i} |c_{j,i}|^2`.
    pub l2_norm_squared: u128,
}

/// Two-arm return type for [`ILatticeRingCapability::vector_norms`].
pub type VectorNormsReturn = Result<VectorNormsSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::check_norm_bounds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CheckNormBoundsParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}` across all vector elements.
    pub degree: CyclotomicDegree,
    /// Inclusive upper threshold on `‖·‖_∞`.
    pub max_linf: u64,
    /// Inclusive upper threshold on `‖·‖_2^2`.
    pub max_l2_squared: u128,
}

/// Borrowed payload slot for [`ILatticeRingCapability::check_norm_bounds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckNormBoundsPayload<'a> {
    /// Non-empty module vector of signed polynomials (`1..=MAX_MODULE_DIMENSION`).
    pub polynomials: &'a [SignedPolynomial],
}

/// Success return value of [`ILatticeRingCapability::check_norm_bounds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CheckNormBoundsSuccessReturn {
    /// Verified vector infinity norm `<= params.max_linf`.
    pub linf_norm: u64,
    /// Verified vector squared Euclidean L2 norm `<= params.max_l2_squared`.
    pub l2_norm_squared: u128,
}

/// Two-arm return type for [`ILatticeRingCapability::check_norm_bounds`].
pub type CheckNormBoundsReturn = Result<CheckNormBoundsSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::pack_u64le_coeffs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackU64LeCoeffsParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::pack_u64le_coeffs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackU64LeCoeffsPayload<'a> {
    /// Canonical `R_p` polynomial to frame as `8`-byte little-endian `u64le` residues (`BS33`).
    pub polynomial: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::pack_u64le_coeffs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackU64LeCoeffsSuccessReturn {
    /// Validated `BS33` `u64le` coefficient frame.
    pub packed: LittleEndianU64Coeffs,
}

/// Two-arm return type for [`ILatticeRingCapability::pack_u64le_coeffs`].
pub type PackU64LeCoeffsReturn = Result<PackU64LeCoeffsSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::unpack_u64le_coeffs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackU64LeCoeffsParams {
    /// Target validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
}

/// Borrowed payload slot for [`ILatticeRingCapability::unpack_u64le_coeffs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnpackU64LeCoeffsPayload<'a> {
    /// Candidate `8`-byte-aligned little-endian `u64le` coefficient byte slice.
    pub bytes: &'a [u8],
}

/// Success return value of [`ILatticeRingCapability::unpack_u64le_coeffs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackU64LeCoeffsSuccessReturn {
    /// Validated canonical `R_p` polynomial.
    pub polynomial: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::unpack_u64le_coeffs`].
pub type UnpackU64LeCoeffsReturn = Result<UnpackU64LeCoeffsSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::pack_bit_packed_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackBitPackedPolynomialParams {
    /// Expected validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
    /// Bit width per unsigned residue (`ring.modulus_bits()..=MAX_UNSIGNED_BIT_PACK_WIDTH`).
    pub bit_width: u32,
}

/// Borrowed payload slot for [`ILatticeRingCapability::pack_bit_packed_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackBitPackedPolynomialPayload<'a> {
    /// Canonical `R_p` polynomial to pack into `(d / 8) * bit_width` bytes.
    pub polynomial: &'a RingPolynomial,
}

/// Success return value of [`ILatticeRingCapability::pack_bit_packed_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackBitPackedPolynomialSuccessReturn {
    /// Exact-byte-aligned little-endian bit-packed buffer.
    pub bytes: Vec<u8>,
}

/// Two-arm return type for [`ILatticeRingCapability::pack_bit_packed_polynomial`].
pub type PackBitPackedPolynomialReturn =
    Result<PackBitPackedPolynomialSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::unpack_bit_packed_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackBitPackedPolynomialParams {
    /// Target validated prime ring descriptor `R_p`.
    pub ring: PrimeRingDescriptor,
    /// Bit width per unsigned residue (`ring.modulus_bits()..=MAX_UNSIGNED_BIT_PACK_WIDTH`).
    pub bit_width: u32,
}

/// Borrowed payload slot for [`ILatticeRingCapability::unpack_bit_packed_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnpackBitPackedPolynomialPayload<'a> {
    /// Candidate bit-packed byte slice of length `(d / 8) * bit_width`.
    pub bytes: &'a [u8],
}

/// Success return value of [`ILatticeRingCapability::unpack_bit_packed_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackBitPackedPolynomialSuccessReturn {
    /// Unpacked canonical `R_p` polynomial.
    pub polynomial: RingPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::unpack_bit_packed_polynomial`].
pub type UnpackBitPackedPolynomialReturn =
    Result<UnpackBitPackedPolynomialSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::pack_signed_bit_packed_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PackSignedBitPackedPolynomialParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
    /// Inclusive magnitude bound `B ∈ [1, MAX_SECRET_PACKED_BOUND]`.
    pub coefficient_bound: u64,
    /// Bit width per biased coefficient `c + B ∈ [0, 2 * B]` (`required_bits..=MAX_SIGNED_BIT_PACK_WIDTH`).
    pub bit_width: u32,
}

/// Borrowed payload slot for [`ILatticeRingCapability::pack_signed_bit_packed_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackSignedBitPackedPolynomialPayload<'a> {
    /// Signed polynomial with every `|c_i| <= params.coefficient_bound`.
    pub polynomial: &'a SignedPolynomial,
}

/// Success return value of [`ILatticeRingCapability::pack_signed_bit_packed_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackSignedBitPackedPolynomialSuccessReturn {
    /// Exact-byte-aligned biased signed bit-packed buffer.
    pub bytes: Vec<u8>,
}

/// Two-arm return type for [`ILatticeRingCapability::pack_signed_bit_packed_polynomial`].
pub type PackSignedBitPackedPolynomialReturn =
    Result<PackSignedBitPackedPolynomialSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::unpack_signed_bit_packed_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnpackSignedBitPackedPolynomialParams {
    /// Target cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
    /// Inclusive magnitude bound `B ∈ [1, MAX_SECRET_PACKED_BOUND]`.
    pub coefficient_bound: u64,
    /// Bit width per biased coefficient `c + B ∈ [0, 2 * B]` (`required_bits..=MAX_SIGNED_BIT_PACK_WIDTH`).
    pub bit_width: u32,
}

/// Borrowed payload slot for [`ILatticeRingCapability::unpack_signed_bit_packed_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnpackSignedBitPackedPolynomialPayload<'a> {
    /// Candidate biased signed bit-packed byte slice.
    pub bytes: &'a [u8],
}

/// Success return value of [`ILatticeRingCapability::unpack_signed_bit_packed_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackSignedBitPackedPolynomialSuccessReturn {
    /// Unbiased signed polynomial with coefficients in `[-B, B]`.
    pub polynomial: SignedPolynomial,
}

/// Two-arm return type for [`ILatticeRingCapability::unpack_signed_bit_packed_polynomial`].
pub type UnpackSignedBitPackedPolynomialReturn =
    Result<UnpackSignedBitPackedPolynomialSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::pack_secret_polynomials`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PackSecretPolynomialsParams {
    /// Expected cyclotomic degree `d ∈ {256, 128}` across all secret polynomials.
    pub degree: CyclotomicDegree,
    /// Inclusive secret coefficient magnitude bound `B ∈ [1, MAX_SECRET_PACKED_BOUND]`.
    pub coefficient_bound: u64,
    /// Closed secret material classification assigned to the emitted [`SecretWrapper`].
    pub material_kind: SecretMaterialKind,
}

/// Borrowed payload slot for [`ILatticeRingCapability::pack_secret_polynomials`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackSecretPolynomialsPayload<'a> {
    /// Non-empty secret polynomial vector (`1..=MAX_MODULE_DIMENSION`).
    pub polynomials: &'a [SignedPolynomial],
}

/// Success return value of [`ILatticeRingCapability::pack_secret_polynomials`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackSecretPolynomialsSuccessReturn {
    /// Zeroize-on-drop [`SecretWrapper`] holding the constant-time packed secret vector.
    pub secret_wrapper: SecretWrapper,
}

/// Two-arm return type for [`ILatticeRingCapability::pack_secret_polynomials`].
pub type PackSecretPolynomialsReturn = Result<PackSecretPolynomialsSuccessReturn, LatticeRingError>;

/// Parameters slot for [`ILatticeRingCapability::unpack_secret_polynomials`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnpackSecretPolynomialsParams {
    /// Target cyclotomic degree `d ∈ {256, 128}` of each unpacked polynomial.
    pub degree: CyclotomicDegree,
    /// Expected secret polynomial count (`1..=MAX_MODULE_DIMENSION`).
    pub polynomial_count: usize,
    /// Inclusive secret coefficient magnitude bound `B ∈ [1, MAX_SECRET_PACKED_BOUND]`.
    pub coefficient_bound: u64,
    /// Expected [`SecretMaterialKind`] on `payload.secret_wrapper.form_descriptor()`.
    pub expected_material_kind: SecretMaterialKind,
}

/// Borrowed payload slot for [`ILatticeRingCapability::unpack_secret_polynomials`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnpackSecretPolynomialsPayload<'a> {
    /// Borrowed [`SecretWrapper`] unpacked in place with zero intermediate byte copy.
    pub secret_wrapper: &'a SecretWrapper,
}

/// Success return value of [`ILatticeRingCapability::unpack_secret_polynomials`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackSecretPolynomialsSuccessReturn {
    /// Unpacked zeroize-on-drop secret [`SignedPolynomial`] vector.
    pub polynomials: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`ILatticeRingCapability::unpack_secret_polynomials`].
pub type UnpackSecretPolynomialsReturn =
    Result<UnpackSecretPolynomialsSuccessReturn, LatticeRingError>;

/// Cohesive thread-safe algebraic-capability trait for negacyclic cyclotomic ring arithmetic, incomplete negacyclic
/// NTT/INTT, composite CRT, subring/radix-`2^{18}` splits, exact integer norms, and canonical polynomial packing.
pub trait ILatticeRingCapability: Send + Sync {
    /// Computes `(lhs + rhs) mod p` over `R_p`.
    fn add_mod(&self, params: RingAddModParams, payload: RingAddModPayload<'_>)
    -> RingAddModReturn;

    /// Computes `(lhs - rhs) mod p` over `R_p`.
    fn sub_mod(&self, params: RingSubModParams, payload: RingSubModPayload<'_>)
    -> RingSubModReturn;

    /// Computes `(-polynomial) mod p` over `R_p`.
    fn neg_mod(&self, params: RingNegModParams, payload: RingNegModPayload<'_>)
    -> RingNegModReturn;

    /// Multiplies `payload.polynomial` by canonical `params.scalar < p` modulo `p`.
    fn scale_mod(
        &self,
        params: RingScaleModParams,
        payload: RingScaleModPayload<'_>,
    ) -> RingScaleModReturn;

    /// Evaluates the conjugation automorphism `σ_{-1}(X) = -X^{d-1}` over `R_p`.
    fn conjugate_automorphism(
        &self,
        params: RingConjugateAutomorphismParams,
        payload: RingConjugateAutomorphismPayload<'_>,
    ) -> RingConjugateAutomorphismReturn;

    /// Projects a `SignedPolynomial` from `Z[X]/(X^d + 1)` into `R_p` in constant time.
    fn embed_signed(
        &self,
        params: EmbedSignedParams,
        payload: EmbedSignedPayload<'_>,
    ) -> EmbedSignedReturn;

    /// Center-lifts a `RingPolynomial` from `[0, p)` into `[-(p - 1)/2, (p - 1)/2]` in constant time.
    fn center_lift(
        &self,
        params: CenterLiftParams,
        payload: CenterLiftPayload<'_>,
    ) -> CenterLiftReturn;

    /// Computes exact per-coefficient addition in `Z[X]/(X^d + 1)`.
    fn signed_add(&self, params: SignedAddParams, payload: SignedAddPayload<'_>)
    -> SignedAddReturn;

    /// Computes exact per-coefficient subtraction in `Z[X]/(X^d + 1)`.
    fn signed_sub(&self, params: SignedSubParams, payload: SignedSubPayload<'_>)
    -> SignedSubReturn;

    /// Evaluates `σ_{-1}(X) = -X^{d-1}` exactly in `Z[X]/(X^d + 1)`.
    fn signed_conjugate(
        &self,
        params: SignedConjugateParams,
        payload: SignedConjugatePayload<'_>,
    ) -> SignedConjugateReturn;

    /// Computes exact negacyclic convolution in `Z[X]/(X^d + 1)` via `4`-prime `60`-bit CRT-NTT with symmetric Garner
    /// mixed-radix reconstruction.
    fn signed_negacyclic_mul(
        &self,
        params: SignedNegacyclicMulParams,
        payload: SignedNegacyclicMulPayload<'_>,
    ) -> SignedNegacyclicMulReturn;

    /// Computes exact negacyclic signed module inner product `∑_{i=0}^{m-1} lhs[i] * rhs[i]` in `Z[X]/(X^d + 1)`
    /// via `4`-prime `60`-bit CRT-NTT with symmetric Garner mixed-radix reconstruction.
    fn signed_negacyclic_inner_product(
        &self,
        params: SignedNegacyclicInnerProductParams,
        payload: SignedNegacyclicInnerProductPayload<'_>,
    ) -> SignedNegacyclicInnerProductReturn;

    /// Evaluates the `7`-layer (`Primary256`) or `6`-layer (`Subring128`) incomplete negacyclic forward NTT.
    fn ntt_forward(
        &self,
        params: NttForwardParams,
        payload: NttForwardPayload<'_>,
    ) -> NttForwardReturn;

    /// Evaluates the `7`-layer (`Primary256`) or `6`-layer (`Subring128`) incomplete negacyclic inverse NTT.
    fn ntt_inverse(
        &self,
        params: NttInverseParams,
        payload: NttInversePayload<'_>,
    ) -> NttInverseReturn;

    /// Adds two incomplete negacyclic NTT representations component-wise.
    fn ntt_add(&self, params: NttAddParams, payload: NttAddPayload<'_>) -> NttAddReturn;

    /// Multiplies two incomplete negacyclic NTT representations slot-wise modulo `(X^2 - ζ_i)`.
    fn ntt_pointwise_mul(
        &self,
        params: NttPointwiseMulParams,
        payload: NttPointwiseMulPayload<'_>,
    ) -> NttPointwiseMulReturn;

    /// Accumulates an NTT module inner product `∑_j lhs[j] * rhs[j]`.
    fn ntt_inner_product(
        &self,
        params: NttInnerProductParams,
        payload: NttInnerProductPayload<'_>,
    ) -> NttInnerProductReturn;

    /// Multiplies two `R_p` polynomials via incomplete negacyclic NTT/INTT.
    fn multiply_polynomials(
        &self,
        params: RingMultiplyParams,
        payload: RingMultiplyPayload<'_>,
    ) -> RingMultiplyReturn;

    /// Embeds a `SignedPolynomial` into a two-prime composite CRT pair `(R_p, R_{q_2})`.
    fn crt_embed_signed(
        &self,
        params: CrtEmbedSignedParams,
        payload: CrtEmbedSignedPayload<'_>,
    ) -> CrtEmbedSignedReturn;

    /// Multiplies two composite CRT polynomial pairs factor-wise modulo `p` and `q_2`.
    fn crt_multiply(
        &self,
        params: CrtMultiplyParams,
        payload: CrtMultiplyPayload<'_>,
    ) -> CrtMultiplyReturn;

    /// Reconstructs centered `i128` residues modulo `q = p * q_2` via Garner's mixed-radix formula.
    fn crt_reconstruct_centered(
        &self,
        params: CrtReconstructCenteredParams,
        payload: CrtReconstructCenteredPayload<'_>,
    ) -> CrtReconstructCenteredReturn;

    /// Splits a `Primary256` signed polynomial isometrically into even and odd `Subring128` halves.
    fn split_d256_to_d128_subring(
        &self,
        params: SplitD256ToD128Params,
        payload: SplitD256ToD128Payload<'_>,
    ) -> SplitD256ToD128Return;

    /// Interleaves even and odd `Subring128` signed halves back into a `Primary256` polynomial.
    fn join_d128_subring_to_d256(
        &self,
        params: JoinD128ToD256Params,
        payload: JoinD128ToD256Payload<'_>,
    ) -> JoinD128ToD256Return;

    /// Decomposes a signed polynomial into `1..=3` canonical balanced radix-`2^{18}` limbs and `target_ring` embeddings.
    fn decompose_radix_2_18(
        &self,
        params: DecomposeRadix2Pow18Params,
        payload: DecomposeRadix2Pow18Payload<'_>,
    ) -> DecomposeRadix2Pow18Return;

    /// Recombines `1..=3` canonical balanced radix-`2^{18}` signed limbs back into a single signed polynomial.
    fn recombine_radix_2_18(
        &self,
        params: RecombineRadix2Pow18Params,
        payload: RecombineRadix2Pow18Payload<'_>,
    ) -> RecombineRadix2Pow18Return;

    /// Computes exact integer `‖·‖_∞` (`u64`) and `‖·‖_2^2` (`u128`) norms of a signed polynomial.
    fn polynomial_norms(
        &self,
        params: PolynomialNormsParams,
        payload: PolynomialNormsPayload<'_>,
    ) -> PolynomialNormsReturn;

    /// Computes exact integer `‖·‖_∞` (`u64`) and `‖·‖_2^2` (`u128`) norms of a signed polynomial vector.
    fn vector_norms(
        &self,
        params: VectorNormsParams,
        payload: VectorNormsPayload<'_>,
    ) -> VectorNormsReturn;

    /// Verifies exact integer `‖·‖_∞ <= max_linf` and `‖·‖_2^2 <= max_l2_squared` bounds over a vector.
    fn check_norm_bounds(
        &self,
        params: CheckNormBoundsParams,
        payload: CheckNormBoundsPayload<'_>,
    ) -> CheckNormBoundsReturn;

    /// Frames a `RingPolynomial` as canonical `BS33` `8`-byte little-endian `u64le` residues.
    fn pack_u64le_coeffs(
        &self,
        params: PackU64LeCoeffsParams,
        payload: PackU64LeCoeffsPayload<'_>,
    ) -> PackU64LeCoeffsReturn;

    /// Validates and unpacks canonical `BS33` `8`-byte little-endian `u64le` bytes into a `RingPolynomial`.
    fn unpack_u64le_coeffs(
        &self,
        params: UnpackU64LeCoeffsParams,
        payload: UnpackU64LeCoeffsPayload<'_>,
    ) -> UnpackU64LeCoeffsReturn;

    /// Packs a `RingPolynomial` into exact-byte-aligned `(d / 8) * bit_width` little-endian bitfields.
    fn pack_bit_packed_polynomial(
        &self,
        params: PackBitPackedPolynomialParams,
        payload: PackBitPackedPolynomialPayload<'_>,
    ) -> PackBitPackedPolynomialReturn;

    /// Unpacks exact-byte-aligned `(d / 8) * bit_width` little-endian bitfields into a `RingPolynomial`.
    fn unpack_bit_packed_polynomial(
        &self,
        params: UnpackBitPackedPolynomialParams,
        payload: UnpackBitPackedPolynomialPayload<'_>,
    ) -> UnpackBitPackedPolynomialReturn;

    /// Biases and packs a bounded `SignedPolynomial` into exact `(d / 8) * bit_width` bytes.
    fn pack_signed_bit_packed_polynomial(
        &self,
        params: PackSignedBitPackedPolynomialParams,
        payload: PackSignedBitPackedPolynomialPayload<'_>,
    ) -> PackSignedBitPackedPolynomialReturn;

    /// Validates and unpacks exact `(d / 8) * bit_width` biased bytes into a bounded `SignedPolynomial`.
    fn unpack_signed_bit_packed_polynomial(
        &self,
        params: UnpackSignedBitPackedPolynomialParams,
        payload: UnpackSignedBitPackedPolynomialPayload<'_>,
    ) -> UnpackSignedBitPackedPolynomialReturn;

    /// Constant-time packs a bounded secret `SignedPolynomial` vector directly into a zeroizing [`SecretWrapper`].
    fn pack_secret_polynomials(
        &self,
        params: PackSecretPolynomialsParams,
        payload: PackSecretPolynomialsPayload<'_>,
    ) -> PackSecretPolynomialsReturn;

    /// Constant-time unpacks a borrowed [`SecretWrapper`] in place into zeroize-on-drop `SignedPolynomial`s.
    fn unpack_secret_polynomials(
        &self,
        params: UnpackSecretPolynomialsParams,
        payload: UnpackSecretPolynomialsPayload<'_>,
    ) -> UnpackSecretPolynomialsReturn;
}
