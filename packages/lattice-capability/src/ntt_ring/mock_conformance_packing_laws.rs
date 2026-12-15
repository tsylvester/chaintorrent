//! Structural CRT, subring, radix-`2^{18}`, norm, and public/secret packing conformance law helpers (`7..=13`)
//! invoked by [`super::mock_conformance::run_lattice_ring_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use super::interface::{
    CompositeCrtRingDescriptor, CompositeCrtRingDescriptorConstructorParams, CyclotomicDegree,
    E77_SET2_P, E77_SET2_Q2, LatticeRingError, ModulusSplittingKind, PrimeRingDescriptor,
    PrimeRingDescriptorConstructorParams, RADIX_2_18_MAX_DIGIT, RADIX_2_18_MIN_DIGIT,
    RingPolynomial, SignedPolynomial, SignedPolynomialConstructorParams,
};
use super::interface_ops::{
    CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtMultiplyParams, CrtMultiplyPayload,
    CrtReconstructCenteredParams, CrtReconstructCenteredPayload, DecomposeRadix2Pow18Params,
    DecomposeRadix2Pow18Payload, JoinD128ToD256Params, JoinD128ToD256Payload,
    RecombineRadix2Pow18Params, RecombineRadix2Pow18Payload, SignedNegacyclicMulParams,
    SignedNegacyclicMulPayload, SplitD256ToD128Params, SplitD256ToD128Payload,
};
use super::interface_packing::{
    CheckNormBoundsParams, CheckNormBoundsPayload, ILatticeRingCapability,
    PackBitPackedPolynomialParams, PackBitPackedPolynomialPayload, PackSecretPolynomialsParams,
    PackSecretPolynomialsPayload, PackSignedBitPackedPolynomialParams,
    PackSignedBitPackedPolynomialPayload, PackU64LeCoeffsParams, PackU64LeCoeffsPayload,
    PolynomialNormsParams, PolynomialNormsPayload, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload, UnpackSecretPolynomialsParams,
    UnpackSecretPolynomialsPayload, UnpackSignedBitPackedPolynomialParams,
    UnpackSignedBitPackedPolynomialPayload, UnpackU64LeCoeffsParams, UnpackU64LeCoeffsPayload,
    VectorNormsParams, VectorNormsPayload,
};
use super::mock_conformance::{LatticeRingConformanceCheck, LatticeRingConformanceError};
use super::mock_conformance_laws::{ensure_law, map_op_err};

/// Verifies laws 7 through 13 on `(ring, ring_poly, signed_sample)`.
pub(super) fn verify_structural_and_packing_laws<C: ILatticeRingCapability>(
    cap: &C,
    ring: &PrimeRingDescriptor,
    ring_poly: &RingPolynomial,
    signed_sample: &SignedPolynomial,
    sample_index: u64,
) -> Result<(), LatticeRingConformanceError> {
    let degree = ring.degree();

    if ring.splitting_kind() == ModulusSplittingKind::FiveModEight {
        let check7 = LatticeRingConformanceCheck::CrtGarnerReconstructionExactness;
        let aux_mod = if ring.modulus() == E77_SET2_Q2 {
            E77_SET2_P
        } else {
            E77_SET2_Q2
        };
        let aux_ring = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
            degree,
            modulus: aux_mod,
        })
        .expect("E77 FiveModEight prime valid");
        let crt_ring =
            CompositeCrtRingDescriptor::try_new(CompositeCrtRingDescriptorConstructorParams {
                primary_ring: ring.clone(),
                auxiliary_ring: aux_ring,
            })
            .expect("distinct FiveModEight CRT descriptor valid");
        let crt_a = cap
            .crt_embed_signed(
                CrtEmbedSignedParams {
                    crt_ring: crt_ring.clone(),
                },
                CrtEmbedSignedPayload {
                    polynomial: signed_sample,
                },
            )
            .map_err(|e| map_op_err(check7, ring, sample_index, e))?
            .crt_polynomial;
        let crt_prod = cap
            .crt_multiply(
                CrtMultiplyParams {
                    crt_ring: crt_ring.clone(),
                },
                CrtMultiplyPayload {
                    lhs: &crt_a,
                    rhs: &crt_a,
                },
            )
            .map_err(|e| map_op_err(check7, ring, sample_index, e))?
            .product;
        let reconstructed = cap
            .crt_reconstruct_centered(
                CrtReconstructCenteredParams { crt_ring },
                CrtReconstructCenteredPayload {
                    crt_polynomial: &crt_prod,
                },
            )
            .map_err(|e| map_op_err(check7, ring, sample_index, e))?
            .centered_coefficients;
        let exact_sq = cap
            .signed_negacyclic_mul(
                SignedNegacyclicMulParams { degree },
                SignedNegacyclicMulPayload {
                    lhs: signed_sample,
                    rhs: signed_sample,
                },
            )
            .map_err(|e| map_op_err(check7, ring, sample_index, e))?
            .product;
        let expected_i128: Vec<i128> = exact_sq
            .coefficients()
            .iter()
            .map(|&c| i128::from(c))
            .collect();
        ensure_law(reconstructed == expected_i128, check7, ring, sample_index)?;
    }

    if degree == CyclotomicDegree::Primary256 {
        let check8 = LatticeRingConformanceCheck::SubringIsometricSplitJoin;
        let split = cap
            .split_d256_to_d128_subring(
                SplitD256ToD128Params,
                SplitD256ToD128Payload {
                    polynomial: signed_sample,
                },
            )
            .map_err(|e| map_op_err(check8, ring, sample_index, e))?;
        let full_norms = cap
            .polynomial_norms(
                PolynomialNormsParams {
                    degree: CyclotomicDegree::Primary256,
                },
                PolynomialNormsPayload {
                    polynomial: signed_sample,
                },
            )
            .map_err(|e| map_op_err(check8, ring, sample_index, e))?;
        let pair = [split.even_half, split.odd_half];
        let half_norms = cap
            .vector_norms(
                VectorNormsParams {
                    degree: CyclotomicDegree::Subring128,
                },
                VectorNormsPayload { polynomials: &pair },
            )
            .map_err(|e| map_op_err(check8, ring, sample_index, e))?;
        let joined = cap
            .join_d128_subring_to_d256(
                JoinD128ToD256Params,
                JoinD128ToD256Payload {
                    even_half: &pair[0],
                    odd_half: &pair[1],
                },
            )
            .map_err(|e| map_op_err(check8, ring, sample_index, e))?
            .combined;
        ensure_law(
            &joined == signed_sample
                && full_norms.linf_norm == half_norms.linf_norm
                && full_norms.l2_norm_squared == half_norms.l2_norm_squared,
            check8,
            ring,
            sample_index,
        )?;
    }

    let check9 = LatticeRingConformanceCheck::Radix2Pow18BijectiveSplitRecombine;
    let split = cap
        .decompose_radix_2_18(
            DecomposeRadix2Pow18Params {
                target_ring: ring.clone(),
                limb_count: 3,
            },
            DecomposeRadix2Pow18Payload {
                polynomial: signed_sample,
            },
        )
        .map_err(|e| map_op_err(check9, ring, sample_index, e))?
        .split;
    let digits_canonical = split.signed_limbs.iter().all(|limb| {
        limb.coefficients()
            .iter()
            .all(|&d| (RADIX_2_18_MIN_DIGIT..=RADIX_2_18_MAX_DIGIT).contains(&d))
    });
    let recombined = cap
        .recombine_radix_2_18(
            RecombineRadix2Pow18Params { degree },
            RecombineRadix2Pow18Payload {
                signed_limbs: &split.signed_limbs,
            },
        )
        .map_err(|e| map_op_err(check9, ring, sample_index, e))?
        .recombined;
    ensure_law(
        digits_canonical && &recombined == signed_sample,
        check9,
        ring,
        sample_index,
    )?;

    let bad_limb = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree,
        coefficients: vec![RADIX_2_18_MAX_DIGIT.saturating_add(1); degree.degree()],
    })
    .expect("non-canonical digit fits SignedPolynomial");
    let bad_recombine = cap.recombine_radix_2_18(
        RecombineRadix2Pow18Params { degree },
        RecombineRadix2Pow18Payload {
            signed_limbs: std::slice::from_ref(&bad_limb),
        },
    );
    if !matches!(
        bad_recombine,
        Err(LatticeRingError::RadixLimbValueOutOfBounds { .. })
    ) {
        return Err(LatticeRingConformanceError::RefusalContractBroken {
            check: check9,
            degree,
            modulus: ring.modulus(),
            sample_index,
            actual_error: bad_recombine.err(),
        });
    }

    let check10 = LatticeRingConformanceCheck::NormBoundsAndOverflowDetection;
    let norms = cap
        .polynomial_norms(
            PolynomialNormsParams { degree },
            PolynomialNormsPayload {
                polynomial: signed_sample,
            },
        )
        .map_err(|e| map_op_err(check10, ring, sample_index, e))?;
    let sample_slice = [signed_sample.clone()];
    let admitted = cap
        .check_norm_bounds(
            CheckNormBoundsParams {
                degree,
                max_linf: norms.linf_norm,
                max_l2_squared: norms.l2_norm_squared,
            },
            CheckNormBoundsPayload {
                polynomials: &sample_slice,
            },
        )
        .map_err(|e| map_op_err(check10, ring, sample_index, e))?;
    ensure_law(
        admitted.linf_norm == norms.linf_norm && admitted.l2_norm_squared == norms.l2_norm_squared,
        check10,
        ring,
        sample_index,
    )?;
    if norms.linf_norm > 0 {
        let refused_norm = cap.check_norm_bounds(
            CheckNormBoundsParams {
                degree,
                max_linf: norms.linf_norm.saturating_sub(1),
                max_l2_squared: norms.l2_norm_squared,
            },
            CheckNormBoundsPayload {
                polynomials: &sample_slice,
            },
        );
        if !matches!(
            refused_norm,
            Err(LatticeRingError::NormBoundExceeded { .. })
        ) {
            return Err(LatticeRingConformanceError::RefusalContractBroken {
                check: check10,
                degree,
                modulus: ring.modulus(),
                sample_index,
                actual_error: refused_norm.err(),
            });
        }
    }

    let check11 = LatticeRingConformanceCheck::U64LeCanonicalPackingAndRefusals;
    let packed_le = cap
        .pack_u64le_coeffs(
            PackU64LeCoeffsParams { ring: ring.clone() },
            PackU64LeCoeffsPayload {
                polynomial: ring_poly,
            },
        )
        .map_err(|e| map_op_err(check11, ring, sample_index, e))?
        .packed;
    let unpacked_le = cap
        .unpack_u64le_coeffs(
            UnpackU64LeCoeffsParams { ring: ring.clone() },
            UnpackU64LeCoeffsPayload {
                bytes: packed_le.le_bytes(),
            },
        )
        .map_err(|e| map_op_err(check11, ring, sample_index, e))?
        .polynomial;
    ensure_law(
        packed_le.le_bytes().len() == ring.u64le_byte_length() && &unpacked_le == ring_poly,
        check11,
        ring,
        sample_index,
    )?;
    let truncated_le = cap.unpack_u64le_coeffs(
        UnpackU64LeCoeffsParams { ring: ring.clone() },
        UnpackU64LeCoeffsPayload {
            bytes: &packed_le.le_bytes()[..8],
        },
    );
    if !matches!(
        truncated_le,
        Err(LatticeRingError::CoefficientCountMismatch { .. })
    ) {
        return Err(LatticeRingConformanceError::RefusalContractBroken {
            check: check11,
            degree,
            modulus: ring.modulus(),
            sample_index,
            actual_error: truncated_le.err(),
        });
    }

    let check12 = LatticeRingConformanceCheck::BitPackingRoundTripAndRefusals;
    let bit_width = ring.modulus_bits();
    let bit_packed = cap
        .pack_bit_packed_polynomial(
            PackBitPackedPolynomialParams {
                ring: ring.clone(),
                bit_width,
            },
            PackBitPackedPolynomialPayload {
                polynomial: ring_poly,
            },
        )
        .map_err(|e| map_op_err(check12, ring, sample_index, e))?
        .bytes;
    let bit_unpacked = cap
        .unpack_bit_packed_polynomial(
            UnpackBitPackedPolynomialParams {
                ring: ring.clone(),
                bit_width,
            },
            UnpackBitPackedPolynomialPayload { bytes: &bit_packed },
        )
        .map_err(|e| map_op_err(check12, ring, sample_index, e))?
        .polynomial;
    let signed_bound = norms.linf_norm.max(1);
    let signed_bits = u64::BITS.saturating_sub(signed_bound.saturating_mul(2).leading_zeros());
    let signed_packed = cap
        .pack_signed_bit_packed_polynomial(
            PackSignedBitPackedPolynomialParams {
                degree,
                coefficient_bound: signed_bound,
                bit_width: signed_bits,
            },
            PackSignedBitPackedPolynomialPayload {
                polynomial: signed_sample,
            },
        )
        .map_err(|e| map_op_err(check12, ring, sample_index, e))?
        .bytes;
    let signed_unpacked = cap
        .unpack_signed_bit_packed_polynomial(
            UnpackSignedBitPackedPolynomialParams {
                degree,
                coefficient_bound: signed_bound,
                bit_width: signed_bits,
            },
            UnpackSignedBitPackedPolynomialPayload {
                bytes: &signed_packed,
            },
        )
        .map_err(|e| map_op_err(check12, ring, sample_index, e))?
        .polynomial;
    ensure_law(
        &bit_unpacked == ring_poly && &signed_unpacked == signed_sample,
        check12,
        ring,
        sample_index,
    )?;

    let check13 = LatticeRingConformanceCheck::SecretWrapperPackingZeroizingRoundTrip;
    let secret_wrapper = cap
        .pack_secret_polynomials(
            PackSecretPolynomialsParams {
                degree,
                coefficient_bound: signed_bound,
                material_kind: SecretMaterialKind::ProtocolWitness,
            },
            PackSecretPolynomialsPayload {
                polynomials: &sample_slice,
            },
        )
        .map_err(|e| map_op_err(check13, ring, sample_index, e))?
        .secret_wrapper;
    let unpacked_secret = cap
        .unpack_secret_polynomials(
            UnpackSecretPolynomialsParams {
                degree,
                polynomial_count: 1,
                coefficient_bound: signed_bound,
                expected_material_kind: SecretMaterialKind::ProtocolWitness,
            },
            UnpackSecretPolynomialsPayload {
                secret_wrapper: &secret_wrapper,
            },
        )
        .map_err(|e| map_op_err(check13, ring, sample_index, e))?
        .polynomials;
    ensure_law(unpacked_secret == sample_slice, check13, ring, sample_index)?;
    let wrong_kind = cap.unpack_secret_polynomials(
        UnpackSecretPolynomialsParams {
            degree,
            polynomial_count: 1,
            coefficient_bound: signed_bound,
            expected_material_kind: SecretMaterialKind::IssuanceSecret,
        },
        UnpackSecretPolynomialsPayload {
            secret_wrapper: &secret_wrapper,
        },
    );
    if !matches!(
        wrong_kind,
        Err(LatticeRingError::SecretMaterialKindMismatch { .. })
    ) {
        return Err(LatticeRingConformanceError::RefusalContractBroken {
            check: check13,
            degree,
            modulus: ring.modulus(),
            sample_index,
            actual_error: wrong_kind.err(),
        });
    }

    Ok(())
}
