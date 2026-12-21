//! Unit tests proving reusable [`super::run_lattice_ring_conformance`] success and law-violation detection
//! branches across all `18` `E77`/`E93`/`E94` parameter-table rings.

#![allow(clippy::expect_used)]

use super::interface::{CyclotomicDegree, E77_SET2_P};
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
    RingAddModReturn, RingAddModSuccessReturn, RingConjugateAutomorphismParams,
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
use super::mock::{
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    build_prime_ring_descriptor, build_ring_polynomial,
};
use super::mock_conformance::{
    LatticeRingConformanceCheck, LatticeRingConformanceDepsOverrides, LatticeRingConformanceError,
    LatticeRingConformanceParamsOverrides, LatticeRingConformancePayloadOverrides,
    build_lattice_ring_conformance_deps, build_lattice_ring_conformance_params,
    build_lattice_ring_conformance_payload, run_lattice_ring_conformance,
};
use super::mock_ops::{LatticeRingEngineConstructorParamsOverrides, build_lattice_ring_engine};

struct PerturbedAddCapability {
    inner: LatticeRingEngine,
}

impl ILatticeRingCapability for PerturbedAddCapability {
    fn add_mod(
        &self,
        params: RingAddModParams,
        payload: RingAddModPayload<'_>,
    ) -> RingAddModReturn {
        let mut out = self.inner.add_mod(params.clone(), payload)?;
        let mut perturbed = out.sum.coefficients().to_vec();
        if let Some(first) = perturbed.first_mut() {
            *first = first
                .saturating_add(1)
                .checked_rem(params.ring.modulus())
                .unwrap_or(0);
        }
        out.sum = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
            ring: Some(params.ring),
            coefficients: Some(perturbed),
        });
        Ok(RingAddModSuccessReturn { sum: out.sum })
    }
    fn sub_mod(&self, p: RingSubModParams, d: RingSubModPayload<'_>) -> RingSubModReturn {
        self.inner.sub_mod(p, d)
    }
    fn neg_mod(&self, p: RingNegModParams, d: RingNegModPayload<'_>) -> RingNegModReturn {
        self.inner.neg_mod(p, d)
    }
    fn scale_mod(&self, p: RingScaleModParams, d: RingScaleModPayload<'_>) -> RingScaleModReturn {
        self.inner.scale_mod(p, d)
    }
    fn conjugate_automorphism(
        &self,
        p: RingConjugateAutomorphismParams,
        d: RingConjugateAutomorphismPayload<'_>,
    ) -> RingConjugateAutomorphismReturn {
        self.inner.conjugate_automorphism(p, d)
    }
    fn embed_signed(&self, p: EmbedSignedParams, d: EmbedSignedPayload<'_>) -> EmbedSignedReturn {
        self.inner.embed_signed(p, d)
    }
    fn center_lift(&self, p: CenterLiftParams, d: CenterLiftPayload<'_>) -> CenterLiftReturn {
        self.inner.center_lift(p, d)
    }
    fn signed_add(&self, p: SignedAddParams, d: SignedAddPayload<'_>) -> SignedAddReturn {
        self.inner.signed_add(p, d)
    }
    fn signed_sub(&self, p: SignedSubParams, d: SignedSubPayload<'_>) -> SignedSubReturn {
        self.inner.signed_sub(p, d)
    }
    fn signed_conjugate(
        &self,
        p: SignedConjugateParams,
        d: SignedConjugatePayload<'_>,
    ) -> SignedConjugateReturn {
        self.inner.signed_conjugate(p, d)
    }
    fn signed_negacyclic_mul(
        &self,
        p: SignedNegacyclicMulParams,
        d: SignedNegacyclicMulPayload<'_>,
    ) -> SignedNegacyclicMulReturn {
        self.inner.signed_negacyclic_mul(p, d)
    }
    fn signed_negacyclic_inner_product(
        &self,
        p: SignedNegacyclicInnerProductParams,
        d: SignedNegacyclicInnerProductPayload<'_>,
    ) -> SignedNegacyclicInnerProductReturn {
        self.inner.signed_negacyclic_inner_product(p, d)
    }
    fn ntt_forward(&self, p: NttForwardParams, d: NttForwardPayload<'_>) -> NttForwardReturn {
        self.inner.ntt_forward(p, d)
    }
    fn ntt_inverse(&self, p: NttInverseParams, d: NttInversePayload<'_>) -> NttInverseReturn {
        self.inner.ntt_inverse(p, d)
    }
    fn ntt_add(&self, p: NttAddParams, d: NttAddPayload<'_>) -> NttAddReturn {
        self.inner.ntt_add(p, d)
    }
    fn ntt_pointwise_mul(
        &self,
        p: NttPointwiseMulParams,
        d: NttPointwiseMulPayload<'_>,
    ) -> NttPointwiseMulReturn {
        self.inner.ntt_pointwise_mul(p, d)
    }
    fn ntt_inner_product(
        &self,
        p: NttInnerProductParams,
        d: NttInnerProductPayload<'_>,
    ) -> NttInnerProductReturn {
        self.inner.ntt_inner_product(p, d)
    }
    fn multiply_polynomials(
        &self,
        p: RingMultiplyParams,
        d: RingMultiplyPayload<'_>,
    ) -> RingMultiplyReturn {
        self.inner.multiply_polynomials(p, d)
    }
    fn crt_embed_signed(
        &self,
        p: CrtEmbedSignedParams,
        d: CrtEmbedSignedPayload<'_>,
    ) -> CrtEmbedSignedReturn {
        self.inner.crt_embed_signed(p, d)
    }
    fn crt_multiply(&self, p: CrtMultiplyParams, d: CrtMultiplyPayload<'_>) -> CrtMultiplyReturn {
        self.inner.crt_multiply(p, d)
    }
    fn crt_reconstruct_centered(
        &self,
        p: CrtReconstructCenteredParams,
        d: CrtReconstructCenteredPayload<'_>,
    ) -> CrtReconstructCenteredReturn {
        self.inner.crt_reconstruct_centered(p, d)
    }
    fn split_d256_to_d128_subring(
        &self,
        p: SplitD256ToD128Params,
        d: SplitD256ToD128Payload<'_>,
    ) -> SplitD256ToD128Return {
        self.inner.split_d256_to_d128_subring(p, d)
    }
    fn join_d128_subring_to_d256(
        &self,
        p: JoinD128ToD256Params,
        d: JoinD128ToD256Payload<'_>,
    ) -> JoinD128ToD256Return {
        self.inner.join_d128_subring_to_d256(p, d)
    }
    fn decompose_radix_2_18(
        &self,
        p: DecomposeRadix2Pow18Params,
        d: DecomposeRadix2Pow18Payload<'_>,
    ) -> DecomposeRadix2Pow18Return {
        self.inner.decompose_radix_2_18(p, d)
    }
    fn recombine_radix_2_18(
        &self,
        p: RecombineRadix2Pow18Params,
        d: RecombineRadix2Pow18Payload<'_>,
    ) -> RecombineRadix2Pow18Return {
        self.inner.recombine_radix_2_18(p, d)
    }
    fn polynomial_norms(
        &self,
        p: PolynomialNormsParams,
        d: PolynomialNormsPayload<'_>,
    ) -> PolynomialNormsReturn {
        self.inner.polynomial_norms(p, d)
    }
    fn vector_norms(&self, p: VectorNormsParams, d: VectorNormsPayload<'_>) -> VectorNormsReturn {
        self.inner.vector_norms(p, d)
    }
    fn check_norm_bounds(
        &self,
        p: CheckNormBoundsParams,
        d: CheckNormBoundsPayload<'_>,
    ) -> CheckNormBoundsReturn {
        self.inner.check_norm_bounds(p, d)
    }
    fn pack_u64le_coeffs(
        &self,
        p: PackU64LeCoeffsParams,
        d: PackU64LeCoeffsPayload<'_>,
    ) -> PackU64LeCoeffsReturn {
        self.inner.pack_u64le_coeffs(p, d)
    }
    fn unpack_u64le_coeffs(
        &self,
        p: UnpackU64LeCoeffsParams,
        d: UnpackU64LeCoeffsPayload<'_>,
    ) -> UnpackU64LeCoeffsReturn {
        self.inner.unpack_u64le_coeffs(p, d)
    }
    fn pack_bit_packed_polynomial(
        &self,
        p: PackBitPackedPolynomialParams,
        d: PackBitPackedPolynomialPayload<'_>,
    ) -> PackBitPackedPolynomialReturn {
        self.inner.pack_bit_packed_polynomial(p, d)
    }
    fn unpack_bit_packed_polynomial(
        &self,
        p: UnpackBitPackedPolynomialParams,
        d: UnpackBitPackedPolynomialPayload<'_>,
    ) -> UnpackBitPackedPolynomialReturn {
        self.inner.unpack_bit_packed_polynomial(p, d)
    }
    fn pack_signed_bit_packed_polynomial(
        &self,
        p: PackSignedBitPackedPolynomialParams,
        d: PackSignedBitPackedPolynomialPayload<'_>,
    ) -> PackSignedBitPackedPolynomialReturn {
        self.inner.pack_signed_bit_packed_polynomial(p, d)
    }
    fn unpack_signed_bit_packed_polynomial(
        &self,
        p: UnpackSignedBitPackedPolynomialParams,
        d: UnpackSignedBitPackedPolynomialPayload<'_>,
    ) -> UnpackSignedBitPackedPolynomialReturn {
        self.inner.unpack_signed_bit_packed_polynomial(p, d)
    }
    fn pack_secret_polynomials(
        &self,
        p: PackSecretPolynomialsParams,
        d: PackSecretPolynomialsPayload<'_>,
    ) -> PackSecretPolynomialsReturn {
        self.inner.pack_secret_polynomials(p, d)
    }
    fn unpack_secret_polynomials(
        &self,
        p: UnpackSecretPolynomialsParams,
        d: UnpackSecretPolynomialsPayload<'_>,
    ) -> UnpackSecretPolynomialsReturn {
        self.inner.unpack_secret_polynomials(p, d)
    }
}

/// Covers: CR-08@v2, CR-09@v2, E93@v2, BRANCH-CONFORMANCE-SUCCESS, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_lattice_ring_conformance succeeds across all 18 E77/E93/E94 parameter-table rings on LatticeRingEngine and halts with LatticeRingConformanceError when a law is violated.
/// Arrange: default LatticeRingEngine across full parameter-table conformance payload and PerturbedAddCapability over Subring128 E77_SET2_P.
/// Act: invoke run_lattice_ring_conformance on LatticeRingEngine and on PerturbedAddCapability.
/// Assert: LatticeRingEngine verifies all parameter rings cleanly while PerturbedAddCapability returns Err(AlgebraicIdentityMismatch) for AdditiveAbelianGroupIdentities.
#[test]
fn run_lattice_ring_conformance_verifies_all_parameter_rings_and_detects_law_violations() {
    // Arrange
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let broken = PerturbedAddCapability { inner: engine };
    let fault_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET2_P),
    });

    // Act
    let ok_outcome = run_lattice_ring_conformance(
        &build_lattice_ring_conformance_deps(&engine, LatticeRingConformanceDepsOverrides),
        build_lattice_ring_conformance_params(LatticeRingConformanceParamsOverrides {
            sample_count: Some(1),
            seed: None,
        }),
        build_lattice_ring_conformance_payload(LatticeRingConformancePayloadOverrides::default()),
    )
    .expect("LatticeRingEngine satisfies all 13 conformance laws across all 18 parameter rings");
    let broken_outcome = run_lattice_ring_conformance(
        &build_lattice_ring_conformance_deps(&broken, LatticeRingConformanceDepsOverrides),
        build_lattice_ring_conformance_params(LatticeRingConformanceParamsOverrides {
            sample_count: Some(1),
            seed: None,
        }),
        build_lattice_ring_conformance_payload(LatticeRingConformancePayloadOverrides {
            rings: Some(vec![fault_ring]),
            regression_cases: Some(Vec::new()),
        }),
    );

    // Assert
    assert!(ok_outcome.cases_verified >= 74);
    assert_eq!(LatticeRingConformanceCheck::ALL.len(), 13);
    assert_eq!(
        broken_outcome,
        Err(LatticeRingConformanceError::AlgebraicIdentityMismatch {
            check: LatticeRingConformanceCheck::AdditiveAbelianGroupIdentities,
            degree: CyclotomicDegree::Subring128,
            modulus: E77_SET2_P,
            sample_index: 0,
        })
    );
} // run_lattice_ring_conformance_verifies_all_parameter_rings_and_detects_law_violations
