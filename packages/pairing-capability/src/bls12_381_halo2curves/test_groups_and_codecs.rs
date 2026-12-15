//! Unit tests proving `G1`/`G2` trait contracts, prime-subgroup arithmetic, bounded MSM, and shared cofactor-coset wire fixtures for [`super`].

#![allow(clippy::expect_used)]

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES,
    BLS12_381_G2_COMPRESSED_BYTES, BLS12_381_G2_EVM_BYTES, DecodePointParamsOverrides,
    EncodePointParamsOverrides, EncodedPointPayloadOverrides, GroupBinaryParamsOverrides,
    GroupBinaryPayloadOverrides, GroupConstantParamsOverrides, GroupConstantPayloadOverrides,
    GroupInspectParamsOverrides, GroupInspectPayloadOverrides, GroupMsmParamsOverrides,
    GroupMsmPayloadOverrides, GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides,
    GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides, IPairingCapability, IdentityPointPolicy,
    MAX_MSM_TERMS, MsmTermOverrides, PairingCapabilityError, PairingGroupIdentifier,
    SourceGroupEncodingFormat, build_decode_point_params, build_encode_point_params,
    build_encoded_point_payload, build_g1_msm_term, build_g2_msm_term, build_group_binary_params,
    build_group_binary_payload, build_group_constant_params, build_group_constant_payload,
    build_group_inspect_params, build_group_inspect_payload, build_group_msm_params,
    build_group_msm_payload, build_group_scalar_mul_params, build_group_scalar_mul_payload,
    build_group_unary_params, build_group_unary_payload,
};

use super::{
    Bls12_381Halo2CurvesPairingConstructorParamsOverrides, Bls12_381Halo2CurvesScalarOverrides,
    build_bls12_381_halo2curves_pairing, build_bls12_381_halo2curves_scalar,
};

pub(super) const BLS12_381_BASE_MODULUS_BE: [u8; BLS12_381_BASE_FIELD_BYTES] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

pub(super) fn g1_outside_subgroup_evm_bytes() -> [u8; BLS12_381_G1_EVM_BYTES] {
    let mut out = [0_u8; BLS12_381_G1_EVM_BYTES];
    out[127] = 2;
    out
}

pub(super) fn g1_outside_subgroup_compressed_bytes() -> [u8; BLS12_381_G1_COMPRESSED_BYTES] {
    let mut out = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    out[0] = 0x80;
    out
}

pub(super) fn g2_outside_subgroup_evm_bytes() -> [u8; BLS12_381_G2_EVM_BYTES] {
    let mut p_minus_one = BLS12_381_BASE_MODULUS_BE;
    p_minus_one[47] = 0xaa;
    let mut out = [0_u8; BLS12_381_G2_EVM_BYTES];
    out[16..64].copy_from_slice(&p_minus_one);
    out[191] = 2;
    out[255] = 1;
    out
}

pub(super) fn g2_outside_subgroup_compressed_bytes() -> [u8; BLS12_381_G2_COMPRESSED_BYTES] {
    let mut p_minus_one = BLS12_381_BASE_MODULUS_BE;
    p_minus_one[47] = 0xaa;
    let mut out = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    out[0] = 0x80;
    out[48..96].copy_from_slice(&p_minus_one);
    out
}

/// Covers: CR-10, BRANCH-GROUP-ELEMENT-EQUIVALENCE-AND-DEBUG
/// Contract: Bls12_381Halo2CurvesG1Element and Bls12_381Halo2CurvesG2Element compare by projective curve equivalence and format vendor-free structural Debug text.
/// Arrange: G1 and G2 identities, generators doubled via binary addition (non-unit Z), and matching points re-decoded from compressed affine bytes (unit Z).
/// Act: compare unnormalized vs decoded-affine elements via PartialEq and render Debug diagnostics on identity and finite points.
/// Assert: differently scaled projective representations compare equal, distinct points compare unequal, identity and finite Debug outputs match exact owned-struct is_identity diagnostics, and Debug text outside the owned struct identifier contains zero halo2curves paths, vendor curve types, or raw limb hex.
#[test]
fn group_elements_compare_by_projective_equivalence_and_format_vendor_free_debug() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let g1_id = capability.g1_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_id = capability.g2_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_added = capability.g1_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g1_gen, &g1_gen, GroupBinaryPayloadOverrides),
    );
    let g2_added = capability.g2_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g2_gen, &g2_gen, GroupBinaryPayloadOverrides),
    );
    let g1_redecoded = capability
        .decode_g1(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(
                    &capability
                        .encode_g1(
                            build_encode_point_params(EncodePointParamsOverrides {
                                format: Some(SourceGroupEncodingFormat::Compressed),
                            }),
                            build_group_inspect_payload(&g1_added, GroupInspectPayloadOverrides),
                        )
                        .bytes,
                ),
            }),
        )
        .expect("compressed G1 point decodes");
    let g2_redecoded = capability
        .decode_g2(
            build_decode_point_params(DecodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
                identity_policy: Some(IdentityPointPolicy::Reject),
            }),
            build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(
                    &capability
                        .encode_g2(
                            build_encode_point_params(EncodePointParamsOverrides {
                                format: Some(SourceGroupEncodingFormat::Compressed),
                            }),
                            build_group_inspect_payload(&g2_added, GroupInspectPayloadOverrides),
                        )
                        .bytes,
                ),
            }),
        )
        .expect("compressed G2 point decodes");

    // Act
    let g1_debug = format!("{g1_gen:?}");
    let g1_id_debug = format!("{g1_id:?}");
    let g2_debug = format!("{g2_gen:?}");
    let g2_id_debug = format!("{g2_id:?}");

    // Assert
    assert_eq!(g1_added, g1_redecoded);
    assert_ne!(g1_added, g1_gen);
    assert_eq!(g2_added, g2_redecoded);
    assert_ne!(g2_added, g2_gen);
    assert_eq!(
        g1_debug,
        "Bls12_381Halo2CurvesG1Element { is_identity: false }"
    );
    assert_eq!(
        g1_id_debug,
        "Bls12_381Halo2CurvesG1Element { is_identity: true }"
    );
    assert_eq!(
        g2_debug,
        "Bls12_381Halo2CurvesG2Element { is_identity: false }"
    );
    assert_eq!(
        g2_id_debug,
        "Bls12_381Halo2CurvesG2Element { is_identity: true }"
    );
    for (rendered, owned_name) in [
        (&g1_debug, "Bls12_381Halo2CurvesG1Element"),
        (&g1_id_debug, "Bls12_381Halo2CurvesG1Element"),
        (&g2_debug, "Bls12_381Halo2CurvesG2Element"),
        (&g2_id_debug, "Bls12_381Halo2CurvesG2Element"),
    ] {
        let without_owned_name = rendered.replacen(owned_name, "", 1);
        assert!(
            !without_owned_name
                .to_ascii_lowercase()
                .contains("halo2curves")
        );
        assert!(!rendered.contains("halo2curves::"));
        assert!(!rendered.contains("G1Affine"));
        assert!(!rendered.contains("G2Affine"));
        assert!(!rendered.contains("G1Projective"));
        assert!(!rendered.contains("G2Projective"));
        assert!(!rendered.contains("0x"));
    }
} // group_elements_compare_by_projective_equivalence_and_format_vendor_free_debug

/// Covers: CR-10, BRANCH-GROUP-CONSTANTS, BRANCH-GROUP-IS-IDENTITY-TRUE, BRANCH-GROUP-IS-IDENTITY-FALSE, BRANCH-GROUP-ARITHMETIC, BRANCH-MSM-EMPTY-TERMS, BRANCH-MSM-EXCEEDS-MAXIMUM, BRANCH-MSM-VALID
/// Contract: G1 and G2 identity/generator constants, identity predicates, negation/addition/scalar-mul, and bounded 1..=MAX_MSM_TERMS MSM uphold prime-subgroup laws including identity bases.
/// Arrange: Bls12_381Halo2CurvesPairing, G1/G2 identities and generators, scalars 0, 1, 9, 14, empty/65-term MSM slices, and mixed finite+identity MSM slices.
/// Act: evaluate g1/g2 identity checks, negation, addition, scalar multiplication, and g1_msm/g2_msm across empty, oversized, max-64, and identity-containing terms.
/// Assert: identity predicates and group laws hold, empty/65-term MSMs return EmptyMsmTerms/MsmTermsExceedMaximum, and valid MSMs match sequential scalar-mul sums.
#[test]
fn source_group_laws_and_bounded_msm_hold_across_g1_and_g2() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let s0 =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(0) });
    let s1 =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(1) });
    let s9 =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(9) });
    let s14 =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(14) });
    let s23 =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(23) });
    let s64 =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(64) });
    let g1_id = capability.g1_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_id = capability.g2_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let over_limit = MAX_MSM_TERMS.checked_add(1).expect("65 fits in usize");
    let g1_over: Vec<_> = (0..over_limit)
        .map(|_| {
            build_g1_msm_term(
                &capability,
                MsmTermOverrides {
                    base: Some(g1_gen.clone()),
                    scalar: Some(s1.clone()),
                },
            )
        })
        .collect();
    let g2_over: Vec<_> = (0..over_limit)
        .map(|_| {
            build_g2_msm_term(
                &capability,
                MsmTermOverrides {
                    base: Some(g2_gen.clone()),
                    scalar: Some(s1.clone()),
                },
            )
        })
        .collect();
    let mixed_g1_terms = [
        build_g1_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g1_id.clone()),
                scalar: Some(s9.clone()),
            },
        ),
        build_g1_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g1_gen.clone()),
                scalar: Some(s9.clone()),
            },
        ),
        build_g1_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g1_gen.clone()),
                scalar: Some(s0.clone()),
            },
        ),
        build_g1_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g1_gen.clone()),
                scalar: Some(s14.clone()),
            },
        ),
    ];
    let mixed_g2_terms = [
        build_g2_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g2_id.clone()),
                scalar: Some(s14.clone()),
            },
        ),
        build_g2_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g2_gen.clone()),
                scalar: Some(s9),
            },
        ),
        build_g2_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g2_gen.clone()),
                scalar: Some(s0),
            },
        ),
        build_g2_msm_term(
            &capability,
            MsmTermOverrides {
                base: Some(g2_gen.clone()),
                scalar: Some(s14),
            },
        ),
    ];

    // Act
    let g1_neg = capability.g1_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g1_cancel = capability.g1_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g1_gen, &g1_neg, GroupBinaryPayloadOverrides),
    );
    let g2_neg = capability.g2_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g2_gen, GroupUnaryPayloadOverrides),
    );
    let g2_cancel = capability.g2_add(
        build_group_binary_params(GroupBinaryParamsOverrides),
        build_group_binary_payload(&g2_gen, &g2_neg, GroupBinaryPayloadOverrides),
    );
    let g1_empty = capability.g1_msm(
        build_group_msm_params(GroupMsmParamsOverrides),
        build_group_msm_payload(&[], GroupMsmPayloadOverrides),
    );
    let g2_empty = capability.g2_msm(
        build_group_msm_params(GroupMsmParamsOverrides),
        build_group_msm_payload(&[], GroupMsmPayloadOverrides),
    );
    let g1_exceed = capability.g1_msm(
        build_group_msm_params(GroupMsmParamsOverrides),
        build_group_msm_payload(&g1_over, GroupMsmPayloadOverrides),
    );
    let g2_exceed = capability.g2_msm(
        build_group_msm_params(GroupMsmParamsOverrides),
        build_group_msm_payload(&g2_over, GroupMsmPayloadOverrides),
    );
    let g1_mixed_out = capability
        .g1_msm(
            build_group_msm_params(GroupMsmParamsOverrides),
            build_group_msm_payload(&mixed_g1_terms, GroupMsmPayloadOverrides),
        )
        .expect("4-term G1 MSM valid");
    let g2_mixed_out = capability
        .g2_msm(
            build_group_msm_params(GroupMsmParamsOverrides),
            build_group_msm_payload(&mixed_g2_terms, GroupMsmPayloadOverrides),
        )
        .expect("4-term G2 MSM valid");
    let g2_max_out = capability
        .g2_msm(
            build_group_msm_params(GroupMsmParamsOverrides),
            build_group_msm_payload(&g2_over[..MAX_MSM_TERMS], GroupMsmPayloadOverrides),
        )
        .expect("64-term G2 MSM valid");

    // Assert
    assert!(capability.g1_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
    ));
    assert!(!capability.g1_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
    ));
    assert!(capability.g2_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
    ));
    assert!(!capability.g2_is_identity(
        build_group_inspect_params(GroupInspectParamsOverrides),
        build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
    ));
    assert_eq!(g1_cancel, g1_id);
    assert_eq!(g2_cancel, g2_id);
    assert_eq!(
        g1_empty,
        Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        g2_empty,
        Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        g1_exceed,
        Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G1,
            actual_terms: over_limit,
            max_terms: MAX_MSM_TERMS,
        })
    );
    assert_eq!(
        g2_exceed,
        Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G2,
            actual_terms: over_limit,
            max_terms: MAX_MSM_TERMS,
        })
    );
    assert_eq!(
        g1_mixed_out,
        capability.g1_mul(
            build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
            build_group_scalar_mul_payload(&g1_gen, &s23, GroupScalarMulPayloadOverrides),
        )
    );
    assert_eq!(
        g2_mixed_out,
        capability.g2_mul(
            build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
            build_group_scalar_mul_payload(&g2_gen, &s23, GroupScalarMulPayloadOverrides),
        )
    );
    assert_eq!(
        g2_max_out,
        capability.g2_mul(
            build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
            build_group_scalar_mul_payload(&g2_gen, &s64, GroupScalarMulPayloadOverrides),
        )
    );
} // source_group_laws_and_bounded_msm_hold_across_g1_and_g2
