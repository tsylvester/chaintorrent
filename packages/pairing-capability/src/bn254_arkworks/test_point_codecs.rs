//! Unit tests proving `IPairingCapability` `G1`/`G2` subgroup verification and `EvmPrecompile`/`Compressed` point codecs on [`super::Bn254ArkworksPairingCapability`].

use core::ops::{Add, Mul};

use ark_bn254::{Fq, Fq2};
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ff::{AdditiveGroup, Field};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;

use crate::pairing_trait::{
    BN254_G1_COMPRESSED_BYTES, BN254_G1_EVM_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES,
    CheckSubgroupParamsOverrides, CheckSubgroupSuccessReturnOverrides, DecodePointParamsOverrides,
    EncodePointParamsOverrides, EncodedPointPayloadOverrides, GroupConstantParamsOverrides,
    GroupConstantPayloadOverrides, GroupInspectPayloadOverrides, GroupUnaryParamsOverrides,
    GroupUnaryPayloadOverrides, IPairingCapability, IdentityPointPolicy, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier, SourceGroupEncodingFormat,
    build_check_subgroup_params, build_check_subgroup_success_return, build_decode_point_params,
    build_encode_point_params, build_encoded_point_payload, build_group_constant_params,
    build_group_constant_payload, build_group_inspect_payload, build_group_unary_params,
    build_group_unary_payload,
};

use super::test::{fq_to_be_32_oracle, sample_bn254_g2_cofactor_coset_encodings};
use super::{
    Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    build_bn254_arkworks_pairing_capability,
};

/// Covers: CR-10, BRANCH-ENCODE-POINT-EVM-PRECOMPILE, BRANCH-ENCODE-POINT-COMPRESSED, BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP, BRANCH-DECODE-POINT-IDENTITY-DISALLOWED, BRANCH-DECODE-POINT-VALID
/// Contract: encode_g1/encode_g2 emit word-aligned EIP-196/EIP-197 EvmPrecompile and sign-flagged Compressed bytes, check_g1_subgroup/check_g2_subgroup confirm prime-subgroup membership, and decode_g1/decode_g2 round-trip points while enforcing IdentityPointPolicy.
/// Arrange: capability and G1/G2 identity, generator, and negated-generator points across EvmPrecompile and Compressed formats.
/// Act: encode all six points in both formats, verify check_g1_subgroup/check_g2_subgroup, decode under IdentityPointPolicy::Allow, and decode identities under IdentityPointPolicy::Reject.
/// Assert: EVM lengths equal 2*32 and 4*32, identity encodings equal [0; 64]/[0; 128] and [0x80, 0, ..], G and -G carry opposite 0x40 compressed sign bits, subgroup checks return true, Allow round-trips all points, and Reject refuses O with IdentityPointDisallowed.
#[test]
fn bn254_arkworks_point_codecs_round_trip_and_enforce_identity_policy() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let g1_id = capability.g1_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_neg = capability.g1_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g2_id = capability.g2_identity(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_neg = capability.g2_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g2_gen, GroupUnaryPayloadOverrides),
    );

    // Act
    let g1_id_evm = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides::default()),
        build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
    );
    let g1_id_comp = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
    );
    let g1_gen_comp = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
    );
    let g1_neg_comp = capability.encode_g1(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(&g1_neg, GroupInspectPayloadOverrides),
    );
    let g2_id_evm = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides::default()),
        build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
    );
    let g2_id_comp = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
    );
    let g2_gen_comp = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
    );
    let g2_neg_comp = capability.encode_g2(
        build_encode_point_params(EncodePointParamsOverrides {
            format: Some(SourceGroupEncodingFormat::Compressed),
        }),
        build_group_inspect_payload(&g2_neg, GroupInspectPayloadOverrides),
    );

    // Assert
    assert_eq!(BN254_G1_EVM_BYTES, 2 * EVM_ABI_WORD_BYTES);
    assert_eq!(BN254_G2_EVM_BYTES, 4 * EVM_ABI_WORD_BYTES);
    assert_eq!(g1_id_evm.bytes, vec![0_u8; BN254_G1_EVM_BYTES]);
    assert_eq!(g2_id_evm.bytes, vec![0_u8; BN254_G2_EVM_BYTES]);
    assert_eq!(g1_id_comp.bytes[0], 0x80_u8);
    assert!(g1_id_comp.bytes[1..].iter().all(|&b| b == 0_u8));
    assert_eq!(g2_id_comp.bytes[0], 0x80_u8);
    assert!(g2_id_comp.bytes[1..].iter().all(|&b| b == 0_u8));
    assert_ne!(g1_gen_comp.bytes[0] & 0x40, g1_neg_comp.bytes[0] & 0x40);
    assert_ne!(g2_gen_comp.bytes[0] & 0x40, g2_neg_comp.bytes[0] & 0x40);

    for format in [
        SourceGroupEncodingFormat::EvmPrecompile,
        SourceGroupEncodingFormat::Compressed,
    ] {
        for point in [&g1_id, &g1_gen, &g1_neg] {
            let encoded = capability.encode_g1(
                build_encode_point_params(EncodePointParamsOverrides {
                    format: Some(format),
                }),
                build_group_inspect_payload(point, GroupInspectPayloadOverrides),
            );
            let sub = capability.check_g1_subgroup(
                build_check_subgroup_params(CheckSubgroupParamsOverrides {
                    format: Some(format),
                }),
                build_encoded_point_payload(EncodedPointPayloadOverrides {
                    bytes: Some(&encoded.bytes),
                }),
            );
            let decoded = capability
                .decode_g1(
                    build_decode_point_params(DecodePointParamsOverrides {
                        format: Some(format),
                        ..Default::default()
                    }),
                    build_encoded_point_payload(EncodedPointPayloadOverrides {
                        bytes: Some(&encoded.bytes),
                    }),
                )
                .expect("valid G1 point decodes under IdentityPointPolicy::Allow");
            assert_eq!(
                sub,
                Ok(build_check_subgroup_success_return(
                    CheckSubgroupSuccessReturnOverrides::default(),
                ))
            );
            assert_eq!(&decoded, point);
        }

        for point in [&g2_id, &g2_gen, &g2_neg] {
            let encoded = capability.encode_g2(
                build_encode_point_params(EncodePointParamsOverrides {
                    format: Some(format),
                }),
                build_group_inspect_payload(point, GroupInspectPayloadOverrides),
            );
            let sub = capability.check_g2_subgroup(
                build_check_subgroup_params(CheckSubgroupParamsOverrides {
                    format: Some(format),
                }),
                build_encoded_point_payload(EncodedPointPayloadOverrides {
                    bytes: Some(&encoded.bytes),
                }),
            );
            let decoded = capability
                .decode_g2(
                    build_decode_point_params(DecodePointParamsOverrides {
                        format: Some(format),
                        ..Default::default()
                    }),
                    build_encoded_point_payload(EncodedPointPayloadOverrides {
                        bytes: Some(&encoded.bytes),
                    }),
                )
                .expect("valid G2 point decodes under IdentityPointPolicy::Allow");
            assert_eq!(
                sub,
                Ok(build_check_subgroup_success_return(
                    CheckSubgroupSuccessReturnOverrides::default(),
                ))
            );
            assert_eq!(&decoded, point);
        }

        let id_g1_bytes = capability
            .encode_g1(
                build_encode_point_params(EncodePointParamsOverrides {
                    format: Some(format),
                }),
                build_group_inspect_payload(&g1_id, GroupInspectPayloadOverrides),
            )
            .bytes;
        let id_g2_bytes = capability
            .encode_g2(
                build_encode_point_params(EncodePointParamsOverrides {
                    format: Some(format),
                }),
                build_group_inspect_payload(&g2_id, GroupInspectPayloadOverrides),
            )
            .bytes;
        assert_eq!(
            capability.decode_g1(
                build_decode_point_params(DecodePointParamsOverrides {
                    format: Some(format),
                    identity_policy: Some(IdentityPointPolicy::Reject),
                }),
                build_encoded_point_payload(EncodedPointPayloadOverrides {
                    bytes: Some(&id_g1_bytes),
                }),
            ),
            Err(PairingCapabilityError::IdentityPointDisallowed {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            })
        );
        assert_eq!(
            capability.decode_g2(
                build_decode_point_params(DecodePointParamsOverrides {
                    format: Some(format),
                    identity_policy: Some(IdentityPointPolicy::Reject),
                }),
                build_encoded_point_payload(EncodedPointPayloadOverrides {
                    bytes: Some(&id_g2_bytes),
                }),
            ),
            Err(PairingCapabilityError::IdentityPointDisallowed {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G2,
            })
        );
    }
} // bn254_arkworks_point_codecs_round_trip_and_enforce_identity_policy

struct MalformedPointCase<'a> {
    case_name: &'static str,
    branch_tag: &'static str,
    format: SourceGroupEncodingFormat,
    bytes: &'a [u8],
    expected_error: PairingCapabilityError,
}

/// Covers: CR-10, E93, BRANCH-POINT-INVALID-BYTE-LENGTH, BRANCH-POINT-MALFORMED-COMPRESSED-FLAGS, BRANCH-POINT-COORDINATE-OUT-OF-FIELD, BRANCH-POINT-NOT-ON-CURVE-OR-TWIST, BRANCH-CHECK-SUBGROUP-G2-OUTSIDE-PRIME-SUBGROUP, BRANCH-DECODE-G2-OUTSIDE-PRIME-SUBGROUP-REFUSED
/// Contract: check_g1_subgroup, check_g2_subgroup, decode_g1, and decode_g2 refuse wrong byte lengths, malformed compressed flags, coordinates >= p, and off-curve/off-twist coordinates, while G2 cofactor-coset points return Ok(in_prime_subgroup: false) in check_g2_subgroup and Err(PointOutsidePrimeSubgroup) in decode_g2.
/// Arrange: capability, wrong-length slices, malformed compressed infinity flags, >= p field limbs, off-curve/off-twist EvmPrecompile and Compressed coordinates, and on-twist G2 cofactor-coset samples.
/// Act: invoke check_g1_subgroup, check_g2_subgroup, decode_g1, and decode_g2 across all malformed and cofactor-coset fixtures.
/// Assert: each malformed fixture returns its exact PairingCapabilityError across check_* and decode_*, check_g2_subgroup classifies G2 cofactor cosets as in_prime_subgroup == false, and decode_g2 refuses them with PointOutsidePrimeSubgroup.
#[test]
fn bn254_arkworks_point_codecs_and_subgroup_checks_refuse_malformed_and_coset_inputs() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let curve = PairingCurveIdentifier::Bn254;
    let evm = SourceGroupEncodingFormat::EvmPrecompile;
    let comp = SourceGroupEncodingFormat::Compressed;

    let short_g1 = [0_u8; 31];
    let short_g2 = [0_u8; 127];

    let mut bad_g1_inf_sign = [0_u8; BN254_G1_COMPRESSED_BYTES];
    bad_g1_inf_sign[0] = 0xc0;
    let mut bad_g1_inf_tail = [0_u8; BN254_G1_COMPRESSED_BYTES];
    bad_g1_inf_tail[0] = 0x80;
    bad_g1_inf_tail[31] = 1;
    let mut bad_g2_inf_sign = [0_u8; BN254_G2_COMPRESSED_BYTES];
    bad_g2_inf_sign[0] = 0xc0;
    let mut bad_g2_inf_tail = [0_u8; BN254_G2_COMPRESSED_BYTES];
    bad_g2_inf_tail[0] = 0x80;
    bad_g2_inf_tail[63] = 1;

    let mut oof_g1_comp = [u8::MAX; BN254_G1_COMPRESSED_BYTES];
    oof_g1_comp[0] = 0x3f;
    let oof_g1_evm = [u8::MAX; BN254_G1_EVM_BYTES];
    let mut oof_g2_comp_c0 = [0_u8; BN254_G2_COMPRESSED_BYTES];
    oof_g2_comp_c0[32] = 0x80;
    let oof_g2_evm = [u8::MAX; BN254_G2_EVM_BYTES];

    let mut off_g1_evm = [0_u8; BN254_G1_EVM_BYTES];
    off_g1_evm[31] = 1;
    off_g1_evm[63] = 3;
    let non_res_g1_x = (1_u64..32_u64)
        .map(Fq::from)
        .find(|x| {
            Add::add(Mul::mul(x.square(), *x), Fq::from(3_u64))
                .sqrt()
                .is_none()
        })
        .expect("non-residue G1 x exists");
    let off_g1_comp = fq_to_be_32_oracle(&non_res_g1_x);

    let mut off_g2_evm = [0_u8; BN254_G2_EVM_BYTES];
    off_g2_evm[63] = 1;
    off_g2_evm[127] = 1;
    let twist_b = <ark_bn254::g2::Config as SWCurveConfig>::COEFF_B;
    let non_res_g2_x = (1_u64..32_u64)
        .map(|k| Fq2::new(Fq::from(k), Fq::ZERO))
        .find(|x| Add::add(Mul::mul(x.square(), *x), twist_b).sqrt().is_none())
        .expect("non-residue G2 x exists");
    let mut off_g2_comp = [0_u8; BN254_G2_COMPRESSED_BYTES];
    off_g2_comp[0..32].copy_from_slice(&fq_to_be_32_oracle(&non_res_g2_x.c1));
    off_g2_comp[32..64].copy_from_slice(&fq_to_be_32_oracle(&non_res_g2_x.c0));

    let malformed_g1_cases = [
        MalformedPointCase {
            case_name: "g1_compressed_short_31_bytes",
            branch_tag: "BRANCH-POINT-INVALID-BYTE-LENGTH",
            format: comp,
            bytes: &short_g1,
            expected_error: PairingCapabilityError::InvalidPointByteLength {
                curve,
                group: PairingGroupIdentifier::G1,
                format: comp,
                expected_bytes: BN254_G1_COMPRESSED_BYTES,
                actual_bytes: 31,
            },
        },
        MalformedPointCase {
            case_name: "g1_compressed_infinity_with_sign_bit",
            branch_tag: "BRANCH-POINT-MALFORMED-COMPRESSED-FLAGS",
            format: comp,
            bytes: &bad_g1_inf_sign,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: comp,
            },
        },
        MalformedPointCase {
            case_name: "g1_compressed_infinity_with_nonzero_tail",
            branch_tag: "BRANCH-POINT-MALFORMED-COMPRESSED-FLAGS",
            format: comp,
            bytes: &bad_g1_inf_tail,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: comp,
            },
        },
        MalformedPointCase {
            case_name: "g1_compressed_coordinate_out_of_field",
            branch_tag: "BRANCH-POINT-COORDINATE-OUT-OF-FIELD",
            format: comp,
            bytes: &oof_g1_comp,
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        MalformedPointCase {
            case_name: "g1_evm_coordinate_out_of_field",
            branch_tag: "BRANCH-POINT-COORDINATE-OUT-OF-FIELD",
            format: evm,
            bytes: &oof_g1_evm,
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        MalformedPointCase {
            case_name: "g1_evm_point_not_on_curve",
            branch_tag: "BRANCH-POINT-NOT-ON-CURVE-OR-TWIST",
            format: evm,
            bytes: &off_g1_evm,
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
        MalformedPointCase {
            case_name: "g1_compressed_point_not_on_curve",
            branch_tag: "BRANCH-POINT-NOT-ON-CURVE-OR-TWIST",
            format: comp,
            bytes: &off_g1_comp,
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G1,
            },
        },
    ];

    let malformed_g2_cases = [
        MalformedPointCase {
            case_name: "g2_evm_short_127_bytes",
            branch_tag: "BRANCH-POINT-INVALID-BYTE-LENGTH",
            format: evm,
            bytes: &short_g2,
            expected_error: PairingCapabilityError::InvalidPointByteLength {
                curve,
                group: PairingGroupIdentifier::G2,
                format: evm,
                expected_bytes: BN254_G2_EVM_BYTES,
                actual_bytes: 127,
            },
        },
        MalformedPointCase {
            case_name: "g2_compressed_infinity_with_sign_bit",
            branch_tag: "BRANCH-POINT-MALFORMED-COMPRESSED-FLAGS",
            format: comp,
            bytes: &bad_g2_inf_sign,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G2,
                format: comp,
            },
        },
        MalformedPointCase {
            case_name: "g2_compressed_infinity_with_nonzero_tail",
            branch_tag: "BRANCH-POINT-MALFORMED-COMPRESSED-FLAGS",
            format: comp,
            bytes: &bad_g2_inf_tail,
            expected_error: PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G2,
                format: comp,
            },
        },
        MalformedPointCase {
            case_name: "g2_compressed_c0_out_of_field",
            branch_tag: "BRANCH-POINT-COORDINATE-OUT-OF-FIELD",
            format: comp,
            bytes: &oof_g2_comp_c0,
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        MalformedPointCase {
            case_name: "g2_evm_coordinate_out_of_field",
            branch_tag: "BRANCH-POINT-COORDINATE-OUT-OF-FIELD",
            format: evm,
            bytes: &oof_g2_evm,
            expected_error: PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        MalformedPointCase {
            case_name: "g2_evm_point_not_on_twist",
            branch_tag: "BRANCH-POINT-NOT-ON-CURVE-OR-TWIST",
            format: evm,
            bytes: &off_g2_evm,
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
        MalformedPointCase {
            case_name: "g2_compressed_point_not_on_twist",
            branch_tag: "BRANCH-POINT-NOT-ON-CURVE-OR-TWIST",
            format: comp,
            bytes: &off_g2_comp,
            expected_error: PairingCapabilityError::PointNotOnCurve {
                curve,
                group: PairingGroupIdentifier::G2,
            },
        },
    ];

    let (coset_evm, coset_comp) = sample_bn254_g2_cofactor_coset_encodings();

    // Act
    let g1_outcomes: Vec<_> = malformed_g1_cases
        .iter()
        .map(|case| {
            let check_params = build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(case.format),
            });
            let decode_params = build_decode_point_params(DecodePointParamsOverrides {
                format: Some(case.format),
                ..Default::default()
            });
            let payload = build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(case.bytes),
            });
            (
                case,
                capability.check_g1_subgroup(check_params, payload),
                capability.decode_g1(decode_params, payload),
            )
        })
        .collect();
    let g2_outcomes: Vec<_> = malformed_g2_cases
        .iter()
        .map(|case| {
            let check_params = build_check_subgroup_params(CheckSubgroupParamsOverrides {
                format: Some(case.format),
            });
            let decode_params = build_decode_point_params(DecodePointParamsOverrides {
                format: Some(case.format),
                ..Default::default()
            });
            let payload = build_encoded_point_payload(EncodedPointPayloadOverrides {
                bytes: Some(case.bytes),
            });
            (
                case,
                capability.check_g2_subgroup(check_params, payload),
                capability.decode_g2(decode_params, payload),
            )
        })
        .collect();
    let coset_evm_check = capability.check_g2_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides::default()),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&coset_evm),
        }),
    );
    let coset_comp_check = capability.check_g2_subgroup(
        build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(comp) }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&coset_comp),
        }),
    );
    let coset_evm_decode = capability.decode_g2(
        build_decode_point_params(DecodePointParamsOverrides::default()),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&coset_evm),
        }),
    );
    let coset_comp_decode = capability.decode_g2(
        build_decode_point_params(DecodePointParamsOverrides {
            format: Some(comp),
            ..Default::default()
        }),
        build_encoded_point_payload(EncodedPointPayloadOverrides {
            bytes: Some(&coset_comp),
        }),
    );

    // Assert
    for (case, check_outcome, decode_outcome) in g1_outcomes {
        let label = format!("{} ({})", case.case_name, case.branch_tag);
        assert_eq!(
            check_outcome,
            Err(case.expected_error),
            "{label} check_g1_subgroup"
        );
        assert_eq!(
            decode_outcome,
            Err(case.expected_error),
            "{label} decode_g1"
        );
    }
    for (case, check_outcome, decode_outcome) in g2_outcomes {
        let label = format!("{} ({})", case.case_name, case.branch_tag);
        assert_eq!(
            check_outcome,
            Err(case.expected_error),
            "{label} check_g2_subgroup"
        );
        assert_eq!(
            decode_outcome,
            Err(case.expected_error),
            "{label} decode_g2"
        );
    }
    assert_eq!(
        coset_evm_check,
        Ok(build_check_subgroup_success_return(
            CheckSubgroupSuccessReturnOverrides {
                in_prime_subgroup: Some(false),
            },
        ))
    );
    assert_eq!(
        coset_comp_check,
        Ok(build_check_subgroup_success_return(
            CheckSubgroupSuccessReturnOverrides {
                in_prime_subgroup: Some(false),
            },
        ))
    );
    assert_eq!(
        coset_evm_decode,
        Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve,
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        coset_comp_decode,
        Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve,
            group: PairingGroupIdentifier::G2,
        })
    );
} // bn254_arkworks_point_codecs_and_subgroup_checks_refuse_malformed_and_coset_inputs
