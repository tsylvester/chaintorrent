//! Unit tests proving `SecretWrapper` and non-consuming `SingleUseWrapper` `T_0` packing, unpacking, header/form
//! validation, and collaborator fault propagation branches.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceipt,
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_single_use_commit_params, build_single_use_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
    DiscreteGaussianEngineConstructorParamsOverrides, build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CyclotomicDegree, E77_SET2_P, ILatticeRingCapability, LatticeRingEngine,
    LatticeRingEngineConstructorParams, LatticeRingError, PackSecretPolynomialsParams,
    PackSecretPolynomialsPayload, PackSecretPolynomialsReturn,
    PrimeRingDescriptorConstructorParamsOverrides, SignedRingOperation,
    build_prime_ring_descriptor,
};

use super::interface::{Mp12TrapdoorError, PACKED_TRAPDOOR_MAGIC};
use super::interface_ops::IMp12TrapdoorCapability;
use super::mock::{
    Mp12GadgetDescriptorConstructorParamsOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    Mp12TrapdoorSecretConstructorParamsOverrides, build_mp12_gadget_descriptor,
    build_mp12_trapdoor_engine, build_mp12_trapdoor_secret,
};
use super::mock_sampling_packing_ops::{
    InspectSingleUseTrapdoorSecretParamsOverrides, InspectSingleUseTrapdoorSecretPayloadOverrides,
    PackSingleUseTrapdoorSecretParamsOverrides, PackSingleUseTrapdoorSecretPayloadOverrides,
    PackTrapdoorSecretParamsOverrides, PackTrapdoorSecretPayloadOverrides,
    UnpackTrapdoorSecretParamsOverrides, UnpackTrapdoorSecretPayloadOverrides,
    build_inspect_single_use_trapdoor_secret_params,
    build_inspect_single_use_trapdoor_secret_payload, build_pack_single_use_trapdoor_secret_params,
    build_pack_single_use_trapdoor_secret_payload, build_pack_trapdoor_secret_params,
    build_pack_trapdoor_secret_payload, build_unpack_trapdoor_secret_params,
    build_unpack_trapdoor_secret_payload,
};

#[derive(Clone)]
pub(super) struct InstrumentedRingCapability {
    inner: LatticeRingEngine,
    fail_pack: bool,
    fail_inner_product_at: Option<usize>,
    inner_product_calls: Arc<AtomicUsize>,
    signed_mul_calls: Arc<AtomicUsize>,
}

impl InstrumentedRingCapability {
    pub(super) fn faulty_pack() -> Self {
        Self {
            inner: LatticeRingEngine::new(LatticeRingEngineConstructorParams),
            fail_pack: true,
            fail_inner_product_at: None,
            inner_product_calls: Arc::new(AtomicUsize::new(0)),
            signed_mul_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(super) fn counting_inner_product(
        fail_inner_product_at: Option<usize>,
        inner_product_calls: Arc<AtomicUsize>,
        signed_mul_calls: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            inner: LatticeRingEngine::new(LatticeRingEngineConstructorParams),
            fail_pack: false,
            fail_inner_product_at,
            inner_product_calls,
            signed_mul_calls,
        }
    }
}

impl ILatticeRingCapability for InstrumentedRingCapability {
    fn add_mod(
        &self,
        params: crate::ntt_ring::RingAddModParams,
        payload: crate::ntt_ring::RingAddModPayload<'_>,
    ) -> crate::ntt_ring::RingAddModReturn {
        self.inner.add_mod(params, payload)
    }
    fn sub_mod(
        &self,
        params: crate::ntt_ring::RingSubModParams,
        payload: crate::ntt_ring::RingSubModPayload<'_>,
    ) -> crate::ntt_ring::RingSubModReturn {
        self.inner.sub_mod(params, payload)
    }
    fn neg_mod(
        &self,
        params: crate::ntt_ring::RingNegModParams,
        payload: crate::ntt_ring::RingNegModPayload<'_>,
    ) -> crate::ntt_ring::RingNegModReturn {
        self.inner.neg_mod(params, payload)
    }
    fn scale_mod(
        &self,
        params: crate::ntt_ring::RingScaleModParams,
        payload: crate::ntt_ring::RingScaleModPayload<'_>,
    ) -> crate::ntt_ring::RingScaleModReturn {
        self.inner.scale_mod(params, payload)
    }
    fn conjugate_automorphism(
        &self,
        params: crate::ntt_ring::RingConjugateAutomorphismParams,
        payload: crate::ntt_ring::RingConjugateAutomorphismPayload<'_>,
    ) -> crate::ntt_ring::RingConjugateAutomorphismReturn {
        self.inner.conjugate_automorphism(params, payload)
    }
    fn embed_signed(
        &self,
        params: crate::ntt_ring::EmbedSignedParams,
        payload: crate::ntt_ring::EmbedSignedPayload<'_>,
    ) -> crate::ntt_ring::EmbedSignedReturn {
        self.inner.embed_signed(params, payload)
    }
    fn center_lift(
        &self,
        params: crate::ntt_ring::CenterLiftParams,
        payload: crate::ntt_ring::CenterLiftPayload<'_>,
    ) -> crate::ntt_ring::CenterLiftReturn {
        self.inner.center_lift(params, payload)
    }
    fn signed_add(
        &self,
        params: crate::ntt_ring::SignedAddParams,
        payload: crate::ntt_ring::SignedAddPayload<'_>,
    ) -> crate::ntt_ring::SignedAddReturn {
        self.inner.signed_add(params, payload)
    }
    fn signed_sub(
        &self,
        params: crate::ntt_ring::SignedSubParams,
        payload: crate::ntt_ring::SignedSubPayload<'_>,
    ) -> crate::ntt_ring::SignedSubReturn {
        self.inner.signed_sub(params, payload)
    }
    fn signed_conjugate(
        &self,
        params: crate::ntt_ring::SignedConjugateParams,
        payload: crate::ntt_ring::SignedConjugatePayload<'_>,
    ) -> crate::ntt_ring::SignedConjugateReturn {
        self.inner.signed_conjugate(params, payload)
    }
    fn signed_negacyclic_mul(
        &self,
        params: crate::ntt_ring::SignedNegacyclicMulParams,
        payload: crate::ntt_ring::SignedNegacyclicMulPayload<'_>,
    ) -> crate::ntt_ring::SignedNegacyclicMulReturn {
        self.signed_mul_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.signed_negacyclic_mul(params, payload)
    }
    fn signed_negacyclic_inner_product(
        &self,
        params: crate::ntt_ring::SignedNegacyclicInnerProductParams,
        payload: crate::ntt_ring::SignedNegacyclicInnerProductPayload<'_>,
    ) -> crate::ntt_ring::SignedNegacyclicInnerProductReturn {
        let call_index = self.inner_product_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_inner_product_at == Some(call_index) {
            return Err(LatticeRingError::SignedArithmeticOverflow {
                operation: SignedRingOperation::NegacyclicInnerProduct,
                index: 3,
            });
        }
        self.inner.signed_negacyclic_inner_product(params, payload)
    }
    fn ntt_forward(
        &self,
        params: crate::ntt_ring::NttForwardParams,
        payload: crate::ntt_ring::NttForwardPayload<'_>,
    ) -> crate::ntt_ring::NttForwardReturn {
        self.inner.ntt_forward(params, payload)
    }
    fn ntt_inverse(
        &self,
        params: crate::ntt_ring::NttInverseParams,
        payload: crate::ntt_ring::NttInversePayload<'_>,
    ) -> crate::ntt_ring::NttInverseReturn {
        self.inner.ntt_inverse(params, payload)
    }
    fn ntt_add(
        &self,
        params: crate::ntt_ring::NttAddParams,
        payload: crate::ntt_ring::NttAddPayload<'_>,
    ) -> crate::ntt_ring::NttAddReturn {
        self.inner.ntt_add(params, payload)
    }
    fn ntt_pointwise_mul(
        &self,
        params: crate::ntt_ring::NttPointwiseMulParams,
        payload: crate::ntt_ring::NttPointwiseMulPayload<'_>,
    ) -> crate::ntt_ring::NttPointwiseMulReturn {
        self.inner.ntt_pointwise_mul(params, payload)
    }
    fn ntt_inner_product(
        &self,
        params: crate::ntt_ring::NttInnerProductParams,
        payload: crate::ntt_ring::NttInnerProductPayload<'_>,
    ) -> crate::ntt_ring::NttInnerProductReturn {
        self.inner.ntt_inner_product(params, payload)
    }
    fn multiply_polynomials(
        &self,
        params: crate::ntt_ring::RingMultiplyParams,
        payload: crate::ntt_ring::RingMultiplyPayload<'_>,
    ) -> crate::ntt_ring::RingMultiplyReturn {
        self.inner.multiply_polynomials(params, payload)
    }
    fn crt_embed_signed(
        &self,
        params: crate::ntt_ring::CrtEmbedSignedParams,
        payload: crate::ntt_ring::CrtEmbedSignedPayload<'_>,
    ) -> crate::ntt_ring::CrtEmbedSignedReturn {
        self.inner.crt_embed_signed(params, payload)
    }
    fn crt_multiply(
        &self,
        params: crate::ntt_ring::CrtMultiplyParams,
        payload: crate::ntt_ring::CrtMultiplyPayload<'_>,
    ) -> crate::ntt_ring::CrtMultiplyReturn {
        self.inner.crt_multiply(params, payload)
    }
    fn crt_reconstruct_centered(
        &self,
        params: crate::ntt_ring::CrtReconstructCenteredParams,
        payload: crate::ntt_ring::CrtReconstructCenteredPayload<'_>,
    ) -> crate::ntt_ring::CrtReconstructCenteredReturn {
        self.inner.crt_reconstruct_centered(params, payload)
    }
    fn split_d256_to_d128_subring(
        &self,
        params: crate::ntt_ring::SplitD256ToD128Params,
        payload: crate::ntt_ring::SplitD256ToD128Payload<'_>,
    ) -> crate::ntt_ring::SplitD256ToD128Return {
        self.inner.split_d256_to_d128_subring(params, payload)
    }
    fn join_d128_subring_to_d256(
        &self,
        params: crate::ntt_ring::JoinD128ToD256Params,
        payload: crate::ntt_ring::JoinD128ToD256Payload<'_>,
    ) -> crate::ntt_ring::JoinD128ToD256Return {
        self.inner.join_d128_subring_to_d256(params, payload)
    }
    fn decompose_radix_2_18(
        &self,
        params: crate::ntt_ring::DecomposeRadix2Pow18Params,
        payload: crate::ntt_ring::DecomposeRadix2Pow18Payload<'_>,
    ) -> crate::ntt_ring::DecomposeRadix2Pow18Return {
        self.inner.decompose_radix_2_18(params, payload)
    }
    fn recombine_radix_2_18(
        &self,
        params: crate::ntt_ring::RecombineRadix2Pow18Params,
        payload: crate::ntt_ring::RecombineRadix2Pow18Payload<'_>,
    ) -> crate::ntt_ring::RecombineRadix2Pow18Return {
        self.inner.recombine_radix_2_18(params, payload)
    }
    fn polynomial_norms(
        &self,
        params: crate::ntt_ring::PolynomialNormsParams,
        payload: crate::ntt_ring::PolynomialNormsPayload<'_>,
    ) -> crate::ntt_ring::PolynomialNormsReturn {
        self.inner.polynomial_norms(params, payload)
    }
    fn vector_norms(
        &self,
        params: crate::ntt_ring::VectorNormsParams,
        payload: crate::ntt_ring::VectorNormsPayload<'_>,
    ) -> crate::ntt_ring::VectorNormsReturn {
        self.inner.vector_norms(params, payload)
    }
    fn check_norm_bounds(
        &self,
        params: crate::ntt_ring::CheckNormBoundsParams,
        payload: crate::ntt_ring::CheckNormBoundsPayload<'_>,
    ) -> crate::ntt_ring::CheckNormBoundsReturn {
        self.inner.check_norm_bounds(params, payload)
    }
    fn pack_u64le_coeffs(
        &self,
        params: crate::ntt_ring::PackU64LeCoeffsParams,
        payload: crate::ntt_ring::PackU64LeCoeffsPayload<'_>,
    ) -> crate::ntt_ring::PackU64LeCoeffsReturn {
        self.inner.pack_u64le_coeffs(params, payload)
    }
    fn unpack_u64le_coeffs(
        &self,
        params: crate::ntt_ring::UnpackU64LeCoeffsParams,
        payload: crate::ntt_ring::UnpackU64LeCoeffsPayload<'_>,
    ) -> crate::ntt_ring::UnpackU64LeCoeffsReturn {
        self.inner.unpack_u64le_coeffs(params, payload)
    }
    fn pack_bit_packed_polynomial(
        &self,
        params: crate::ntt_ring::PackBitPackedPolynomialParams,
        payload: crate::ntt_ring::PackBitPackedPolynomialPayload<'_>,
    ) -> crate::ntt_ring::PackBitPackedPolynomialReturn {
        self.inner.pack_bit_packed_polynomial(params, payload)
    }
    fn unpack_bit_packed_polynomial(
        &self,
        params: crate::ntt_ring::UnpackBitPackedPolynomialParams,
        payload: crate::ntt_ring::UnpackBitPackedPolynomialPayload<'_>,
    ) -> crate::ntt_ring::UnpackBitPackedPolynomialReturn {
        self.inner.unpack_bit_packed_polynomial(params, payload)
    }
    fn pack_signed_bit_packed_polynomial(
        &self,
        params: crate::ntt_ring::PackSignedBitPackedPolynomialParams,
        payload: crate::ntt_ring::PackSignedBitPackedPolynomialPayload<'_>,
    ) -> crate::ntt_ring::PackSignedBitPackedPolynomialReturn {
        self.inner
            .pack_signed_bit_packed_polynomial(params, payload)
    }
    fn unpack_signed_bit_packed_polynomial(
        &self,
        params: crate::ntt_ring::UnpackSignedBitPackedPolynomialParams,
        payload: crate::ntt_ring::UnpackSignedBitPackedPolynomialPayload<'_>,
    ) -> crate::ntt_ring::UnpackSignedBitPackedPolynomialReturn {
        self.inner
            .unpack_signed_bit_packed_polynomial(params, payload)
    }
    fn pack_secret_polynomials(
        &self,
        params: PackSecretPolynomialsParams,
        payload: PackSecretPolynomialsPayload<'_>,
    ) -> PackSecretPolynomialsReturn {
        if self.fail_pack {
            return Err(LatticeRingError::SecretBoundOutOfBounds {
                min_bound: 1,
                max_bound: 100,
                actual_bound: 0,
            });
        }
        self.inner.pack_secret_polynomials(params, payload)
    }
    fn unpack_secret_polynomials(
        &self,
        params: crate::ntt_ring::UnpackSecretPolynomialsParams,
        payload: crate::ntt_ring::UnpackSecretPolynomialsPayload<'_>,
    ) -> crate::ntt_ring::UnpackSecretPolynomialsReturn {
        self.inner.unpack_secret_polynomials(params, payload)
    }
}

/// Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-PACK-TRAPDOOR-SECRET-COLLABORATOR-FAILURE, BRANCH-PACK-TRAPDOOR-SECRET-SUCCESS, BRANCH-UNPACK-TRAPDOOR-SECRET-HEADER-OR-FORM-REFUSAL, BRANCH-UNPACK-TRAPDOOR-SECRET-SUCCESS, BRANCH-PACK-SINGLE-USE-TRAPDOOR-SUCCESS, BRANCH-INSPECT-SINGLE-USE-TRAPDOOR-REFUSAL, BRANCH-INSPECT-SINGLE-USE-TRAPDOOR-SUCCESS
/// Contract: pack/unpack_trapdoor_secret and pack/inspect_single_use_trapdoor_secret round-trip T_0 under IssuanceSecret, surface collaborator failures, and refuse bad headers/forms without consuming SingleUseWrapper.
/// Arrange: valid T_0 across EntitlementScope, faulty packing ring engine, wrong SecretMaterialKind wrapper, bad magic bytes, mismatched expected_descriptor, and mismatched accepted_form.
/// Act: pack, unpack, and non-consumingly inspect T_0 across valid and invalid inputs, then commit the inspected SingleUseWrapper.
/// Assert: faulty ring packing surfaces LatticeRingError, packed wrapper carries IssuanceSecret and PACKED_TRAPDOOR_MAGIC, valid round-trips equal T_0, invalid headers/forms return exact errors, and inspected SingleUseWrapper remains unconsumed for DurableStoreCustody commit.
#[test]
fn trapdoor_secret_packing_unpacking_and_single_use_borrow_inspection_round_trip_and_refuse_malformed()
 {
    // Arrange
    let engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let faulty_pack_engine = build_mp12_trapdoor_engine(
        InstrumentedRingCapability::faulty_pack(),
        DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let trapdoor =
        build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default());
    let desc = trapdoor.descriptor().clone();
    let alt_desc = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(build_prime_ring_descriptor(
            PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET2_P),
            },
        )),
        module_rank: Some(1),
        gadget_base: Some(64),
    });

    let wrong_kind_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 128,
        }),
        secret_bytes: Some(vec![0_u8; 128]),
    });
    let bad_magic_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 128,
        }),
        secret_bytes: Some(vec![0xFF_u8; 128]),
    });
    let pack_params = build_pack_trapdoor_secret_params(PackTrapdoorSecretParamsOverrides);
    let pack_payload =
        build_pack_trapdoor_secret_payload(&trapdoor, PackTrapdoorSecretPayloadOverrides);
    let unpack_expected =
        build_unpack_trapdoor_secret_params(UnpackTrapdoorSecretParamsOverrides {
            expected_descriptor: Some(desc.clone()),
        });

    // Act
    let collab_err = faulty_pack_engine.pack_trapdoor_secret(pack_params, pack_payload);
    let packed = engine
        .pack_trapdoor_secret(pack_params, pack_payload)
        .expect("pack_trapdoor_secret succeeds")
        .secret_wrapper;
    let unpacked = engine
        .unpack_trapdoor_secret(
            unpack_expected.clone(),
            build_unpack_trapdoor_secret_payload(&packed, UnpackTrapdoorSecretPayloadOverrides),
        )
        .expect("unpack_trapdoor_secret succeeds")
        .trapdoor;
    let wrong_kind_res = engine.unpack_trapdoor_secret(
        unpack_expected.clone(),
        build_unpack_trapdoor_secret_payload(
            &wrong_kind_wrapper,
            UnpackTrapdoorSecretPayloadOverrides,
        ),
    );
    let bad_magic_res = engine.unpack_trapdoor_secret(
        unpack_expected,
        build_unpack_trapdoor_secret_payload(
            &bad_magic_wrapper,
            UnpackTrapdoorSecretPayloadOverrides,
        ),
    );
    let wrong_desc_res = engine.unpack_trapdoor_secret(
        build_unpack_trapdoor_secret_params(UnpackTrapdoorSecretParamsOverrides {
            expected_descriptor: Some(alt_desc),
        }),
        build_unpack_trapdoor_secret_payload(&packed, UnpackTrapdoorSecretPayloadOverrides),
    );

    let su_packed = engine
        .pack_single_use_trapdoor_secret(
            build_pack_single_use_trapdoor_secret_params(
                PackSingleUseTrapdoorSecretParamsOverrides {
                    scope: Some(SingleUseScope::EntitlementScope),
                },
            ),
            build_pack_single_use_trapdoor_secret_payload(
                &trapdoor,
                PackSingleUseTrapdoorSecretPayloadOverrides,
            ),
        )
        .expect("pack_single_use_trapdoor_secret succeeds")
        .single_use_wrapper;
    let actual_form = su_packed.form_descriptor();
    let wrong_scope_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: actual_form.declared_byte_length(),
        },
    };
    let inspect_wrong_form = engine.inspect_single_use_trapdoor_secret(
        build_inspect_single_use_trapdoor_secret_params(
            InspectSingleUseTrapdoorSecretParamsOverrides {
                expected_descriptor: Some(desc.clone()),
                accepted_form: Some(wrong_scope_form),
            },
        ),
        build_inspect_single_use_trapdoor_secret_payload(
            &su_packed,
            InspectSingleUseTrapdoorSecretPayloadOverrides,
        ),
    );
    let non_issuance_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            },
        }),
        material: None,
    });
    let non_issuance_form = non_issuance_su.form_descriptor();
    let inspect_wrong_material = engine.inspect_single_use_trapdoor_secret(
        build_inspect_single_use_trapdoor_secret_params(
            InspectSingleUseTrapdoorSecretParamsOverrides {
                expected_descriptor: Some(desc.clone()),
                accepted_form: Some(non_issuance_form),
            },
        ),
        build_inspect_single_use_trapdoor_secret_payload(
            &non_issuance_su,
            InspectSingleUseTrapdoorSecretPayloadOverrides,
        ),
    );
    let inspected = engine
        .inspect_single_use_trapdoor_secret(
            build_inspect_single_use_trapdoor_secret_params(
                InspectSingleUseTrapdoorSecretParamsOverrides {
                    expected_descriptor: Some(desc),
                    accepted_form: Some(actual_form),
                },
            ),
            build_inspect_single_use_trapdoor_secret_payload(
                &su_packed,
                InspectSingleUseTrapdoorSecretPayloadOverrides,
            ),
        )
        .expect("inspect_single_use_trapdoor_secret succeeds")
        .trapdoor;
    let commit_after_inspect = su_packed.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::DurableStoreCustody),
        },
    ));

    // Assert
    assert_eq!(
        collab_err,
        Err(Mp12TrapdoorError::LatticeRing(
            LatticeRingError::SecretBoundOutOfBounds {
                min_bound: 1,
                max_bound: 100,
                actual_bound: 0,
            }
        ))
    );
    assert_eq!(
        packed.form_descriptor().material_kind(),
        SecretMaterialKind::IssuanceSecret
    );
    assert_eq!(
        &packed.expose_secret_bytes()[..8],
        PACKED_TRAPDOOR_MAGIC.as_slice()
    );
    assert_eq!(unpacked, trapdoor);
    assert_eq!(
        wrong_kind_res,
        Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)
    );
    assert_eq!(
        bad_magic_res,
        Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)
    );
    assert_eq!(
        wrong_desc_res,
        Err(Mp12TrapdoorError::GadgetDescriptorMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            expected_modulus: E77_SET2_P,
            expected_rank: 1,
            expected_base: 64,
            actual_degree: CyclotomicDegree::Subring128,
            actual_modulus: E77_SET2_P,
            actual_rank: 2,
            actual_base: 64,
        })
    );
    assert_eq!(
        inspect_wrong_form,
        Err(Mp12TrapdoorError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: wrong_scope_form,
                actual_form,
            }
        ))
    );
    assert_eq!(
        inspect_wrong_material,
        Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)
    );
    assert_eq!(inspected, trapdoor);
    assert_eq!(
        commit_after_inspect,
        Ok(SingleUseCommitReceipt {
            form_descriptor: actual_form,
            commit_mode: SingleUseCommitMode::DurableStoreCustody,
        })
    );
} // trapdoor_secret_packing_unpacking_and_single_use_borrow_inspection_round_trip_and_refuse_malformed
