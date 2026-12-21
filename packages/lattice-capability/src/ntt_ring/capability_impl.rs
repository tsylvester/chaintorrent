//! Cohesive [`ILatticeRingCapability`] trait implementation for stateless [`LatticeRingEngine`].

use super::interface_ops::{
    CenterLiftParams, CenterLiftPayload, CenterLiftReturn, CrtEmbedSignedParams,
    CrtEmbedSignedPayload, CrtEmbedSignedReturn, CrtMultiplyParams, CrtMultiplyPayload,
    CrtMultiplyReturn, CrtReconstructCenteredParams, CrtReconstructCenteredPayload,
    CrtReconstructCenteredReturn, DecomposeRadix2Pow18Params, DecomposeRadix2Pow18Payload,
    DecomposeRadix2Pow18Return, EmbedSignedParams, EmbedSignedPayload, EmbedSignedReturn,
    JoinD128ToD256Params, JoinD128ToD256Payload, JoinD128ToD256Return, LatticeRingEngine,
    NttAddParams, NttAddPayload, NttAddReturn, NttForwardParams, NttForwardPayload,
    NttForwardReturn, NttInnerProductParams, NttInnerProductPayload, NttInnerProductReturn,
    NttInverseParams, NttInversePayload, NttInverseReturn, NttPointwiseMulParams,
    NttPointwiseMulPayload, NttPointwiseMulReturn, RecombineRadix2Pow18Params,
    RecombineRadix2Pow18Payload, RecombineRadix2Pow18Return, RingAddModParams, RingAddModPayload,
    RingAddModReturn, RingConjugateAutomorphismParams, RingConjugateAutomorphismPayload,
    RingConjugateAutomorphismReturn, RingMultiplyParams, RingMultiplyPayload, RingMultiplyReturn,
    RingNegModParams, RingNegModPayload, RingNegModReturn, RingScaleModParams, RingScaleModPayload,
    RingScaleModReturn, RingSubModParams, RingSubModPayload, RingSubModReturn, SignedAddParams,
    SignedAddPayload, SignedAddReturn, SignedConjugateParams, SignedConjugatePayload,
    SignedConjugateReturn, SignedNegacyclicInnerProductParams, SignedNegacyclicInnerProductPayload,
    SignedNegacyclicInnerProductReturn, SignedNegacyclicMulParams, SignedNegacyclicMulPayload,
    SignedNegacyclicMulReturn, SignedSubParams, SignedSubPayload, SignedSubReturn,
    SplitD256ToD128Params, SplitD256ToD128Payload, SplitD256ToD128Return,
};
use super::interface_packing::{
    CheckNormBoundsParams, CheckNormBoundsPayload, CheckNormBoundsReturn, ILatticeRingCapability,
    PackBitPackedPolynomialParams, PackBitPackedPolynomialPayload, PackBitPackedPolynomialReturn,
    PackSecretPolynomialsParams, PackSecretPolynomialsPayload, PackSecretPolynomialsReturn,
    PackSignedBitPackedPolynomialParams, PackSignedBitPackedPolynomialPayload,
    PackSignedBitPackedPolynomialReturn, PackU64LeCoeffsParams, PackU64LeCoeffsPayload,
    PackU64LeCoeffsReturn, PolynomialNormsParams, PolynomialNormsPayload, PolynomialNormsReturn,
    UnpackBitPackedPolynomialParams, UnpackBitPackedPolynomialPayload,
    UnpackBitPackedPolynomialReturn, UnpackSecretPolynomialsParams, UnpackSecretPolynomialsPayload,
    UnpackSecretPolynomialsReturn, UnpackSignedBitPackedPolynomialParams,
    UnpackSignedBitPackedPolynomialPayload, UnpackSignedBitPackedPolynomialReturn,
    UnpackU64LeCoeffsParams, UnpackU64LeCoeffsPayload, UnpackU64LeCoeffsReturn, VectorNormsParams,
    VectorNormsPayload, VectorNormsReturn,
};

impl ILatticeRingCapability for LatticeRingEngine {
    fn add_mod(
        &self,
        params: RingAddModParams,
        payload: RingAddModPayload<'_>,
    ) -> RingAddModReturn {
        Self::add_mod_impl(params, payload)
    }

    fn sub_mod(
        &self,
        params: RingSubModParams,
        payload: RingSubModPayload<'_>,
    ) -> RingSubModReturn {
        Self::sub_mod_impl(params, payload)
    }

    fn neg_mod(
        &self,
        params: RingNegModParams,
        payload: RingNegModPayload<'_>,
    ) -> RingNegModReturn {
        Self::neg_mod_impl(params, payload)
    }

    fn scale_mod(
        &self,
        params: RingScaleModParams,
        payload: RingScaleModPayload<'_>,
    ) -> RingScaleModReturn {
        Self::scale_mod_impl(params, payload)
    }

    fn conjugate_automorphism(
        &self,
        params: RingConjugateAutomorphismParams,
        payload: RingConjugateAutomorphismPayload<'_>,
    ) -> RingConjugateAutomorphismReturn {
        Self::conjugate_automorphism_impl(params, payload)
    }

    fn embed_signed(
        &self,
        params: EmbedSignedParams,
        payload: EmbedSignedPayload<'_>,
    ) -> EmbedSignedReturn {
        Self::embed_signed_impl(params, payload)
    }

    fn center_lift(
        &self,
        params: CenterLiftParams,
        payload: CenterLiftPayload<'_>,
    ) -> CenterLiftReturn {
        Self::center_lift_impl(params, payload)
    }

    fn signed_add(
        &self,
        params: SignedAddParams,
        payload: SignedAddPayload<'_>,
    ) -> SignedAddReturn {
        Self::signed_add_impl(params, payload)
    }

    fn signed_sub(
        &self,
        params: SignedSubParams,
        payload: SignedSubPayload<'_>,
    ) -> SignedSubReturn {
        Self::signed_sub_impl(params, payload)
    }

    fn signed_conjugate(
        &self,
        params: SignedConjugateParams,
        payload: SignedConjugatePayload<'_>,
    ) -> SignedConjugateReturn {
        Self::signed_conjugate_impl(params, payload)
    }

    fn signed_negacyclic_mul(
        &self,
        params: SignedNegacyclicMulParams,
        payload: SignedNegacyclicMulPayload<'_>,
    ) -> SignedNegacyclicMulReturn {
        Self::signed_negacyclic_mul_impl(params, payload)
    }

    fn signed_negacyclic_inner_product(
        &self,
        params: SignedNegacyclicInnerProductParams,
        payload: SignedNegacyclicInnerProductPayload<'_>,
    ) -> SignedNegacyclicInnerProductReturn {
        Self::signed_negacyclic_inner_product_impl(params, payload)
    }

    fn ntt_forward(
        &self,
        params: NttForwardParams,
        payload: NttForwardPayload<'_>,
    ) -> NttForwardReturn {
        Self::ntt_forward_impl(params, payload)
    }

    fn ntt_inverse(
        &self,
        params: NttInverseParams,
        payload: NttInversePayload<'_>,
    ) -> NttInverseReturn {
        Self::ntt_inverse_impl(params, payload)
    }

    fn ntt_add(&self, params: NttAddParams, payload: NttAddPayload<'_>) -> NttAddReturn {
        Self::ntt_add_impl(params, payload)
    }

    fn ntt_pointwise_mul(
        &self,
        params: NttPointwiseMulParams,
        payload: NttPointwiseMulPayload<'_>,
    ) -> NttPointwiseMulReturn {
        Self::ntt_pointwise_mul_impl(params, payload)
    }

    fn ntt_inner_product(
        &self,
        params: NttInnerProductParams,
        payload: NttInnerProductPayload<'_>,
    ) -> NttInnerProductReturn {
        Self::ntt_inner_product_impl(params, payload)
    }

    fn multiply_polynomials(
        &self,
        params: RingMultiplyParams,
        payload: RingMultiplyPayload<'_>,
    ) -> RingMultiplyReturn {
        Self::multiply_polynomials_impl(params, payload)
    }

    fn crt_embed_signed(
        &self,
        params: CrtEmbedSignedParams,
        payload: CrtEmbedSignedPayload<'_>,
    ) -> CrtEmbedSignedReturn {
        Self::crt_embed_signed_impl(params, payload)
    }

    fn crt_multiply(
        &self,
        params: CrtMultiplyParams,
        payload: CrtMultiplyPayload<'_>,
    ) -> CrtMultiplyReturn {
        Self::crt_multiply_impl(params, payload)
    }

    fn crt_reconstruct_centered(
        &self,
        params: CrtReconstructCenteredParams,
        payload: CrtReconstructCenteredPayload<'_>,
    ) -> CrtReconstructCenteredReturn {
        Self::crt_reconstruct_centered_impl(params, payload)
    }

    fn split_d256_to_d128_subring(
        &self,
        params: SplitD256ToD128Params,
        payload: SplitD256ToD128Payload<'_>,
    ) -> SplitD256ToD128Return {
        Self::split_d256_to_d128_subring_impl(params, payload)
    }

    fn join_d128_subring_to_d256(
        &self,
        params: JoinD128ToD256Params,
        payload: JoinD128ToD256Payload<'_>,
    ) -> JoinD128ToD256Return {
        Self::join_d128_subring_to_d256_impl(params, payload)
    }

    fn decompose_radix_2_18(
        &self,
        params: DecomposeRadix2Pow18Params,
        payload: DecomposeRadix2Pow18Payload<'_>,
    ) -> DecomposeRadix2Pow18Return {
        Self::decompose_radix_2_18_impl(params, payload)
    }

    fn recombine_radix_2_18(
        &self,
        params: RecombineRadix2Pow18Params,
        payload: RecombineRadix2Pow18Payload<'_>,
    ) -> RecombineRadix2Pow18Return {
        Self::recombine_radix_2_18_impl(params, payload)
    }

    fn polynomial_norms(
        &self,
        params: PolynomialNormsParams,
        payload: PolynomialNormsPayload<'_>,
    ) -> PolynomialNormsReturn {
        Self::polynomial_norms_impl(params, payload)
    }

    fn vector_norms(
        &self,
        params: VectorNormsParams,
        payload: VectorNormsPayload<'_>,
    ) -> VectorNormsReturn {
        Self::vector_norms_impl(params, payload)
    }

    fn check_norm_bounds(
        &self,
        params: CheckNormBoundsParams,
        payload: CheckNormBoundsPayload<'_>,
    ) -> CheckNormBoundsReturn {
        Self::check_norm_bounds_impl(params, payload)
    }

    fn pack_u64le_coeffs(
        &self,
        params: PackU64LeCoeffsParams,
        payload: PackU64LeCoeffsPayload<'_>,
    ) -> PackU64LeCoeffsReturn {
        Self::pack_u64le_coeffs_impl(params, payload)
    }

    fn unpack_u64le_coeffs(
        &self,
        params: UnpackU64LeCoeffsParams,
        payload: UnpackU64LeCoeffsPayload<'_>,
    ) -> UnpackU64LeCoeffsReturn {
        Self::unpack_u64le_coeffs_impl(params, payload)
    }

    fn pack_bit_packed_polynomial(
        &self,
        params: PackBitPackedPolynomialParams,
        payload: PackBitPackedPolynomialPayload<'_>,
    ) -> PackBitPackedPolynomialReturn {
        Self::pack_bit_packed_polynomial_impl(params, payload)
    }

    fn unpack_bit_packed_polynomial(
        &self,
        params: UnpackBitPackedPolynomialParams,
        payload: UnpackBitPackedPolynomialPayload<'_>,
    ) -> UnpackBitPackedPolynomialReturn {
        Self::unpack_bit_packed_polynomial_impl(params, payload)
    }

    fn pack_signed_bit_packed_polynomial(
        &self,
        params: PackSignedBitPackedPolynomialParams,
        payload: PackSignedBitPackedPolynomialPayload<'_>,
    ) -> PackSignedBitPackedPolynomialReturn {
        Self::pack_signed_bit_packed_polynomial_impl(params, payload)
    }

    fn unpack_signed_bit_packed_polynomial(
        &self,
        params: UnpackSignedBitPackedPolynomialParams,
        payload: UnpackSignedBitPackedPolynomialPayload<'_>,
    ) -> UnpackSignedBitPackedPolynomialReturn {
        Self::unpack_signed_bit_packed_polynomial_impl(params, payload)
    }

    fn pack_secret_polynomials(
        &self,
        params: PackSecretPolynomialsParams,
        payload: PackSecretPolynomialsPayload<'_>,
    ) -> PackSecretPolynomialsReturn {
        Self::pack_secret_polynomials_impl(params, payload)
    }

    fn unpack_secret_polynomials(
        &self,
        params: UnpackSecretPolynomialsParams,
        payload: UnpackSecretPolynomialsPayload<'_>,
    ) -> UnpackSecretPolynomialsReturn {
        Self::unpack_secret_polynomials_impl(params, payload)
    }
}
