//! Unit tests proving `BLS12-381` prime-order `r`-torsion subgroup classification, cofactor-coset decoding rejection, and `IdentityPointPolicy` enforcement for [`super`].

use crate::pairing_trait::{
    BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES, BLS12_381_G2_COMPRESSED_BYTES,
    BLS12_381_G2_EVM_BYTES, CheckSubgroupParamsOverrides, CheckSubgroupSuccessReturnOverrides,
    DecodePointParamsOverrides, EncodePointParamsOverrides, EncodedPointPayloadOverrides,
    GroupConstantParamsOverrides, GroupConstantPayloadOverrides, GroupInspectPayloadOverrides,
    IPairingCapability, IdentityPointPolicy, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, SourceGroupEncodingFormat, build_check_subgroup_params,
    build_check_subgroup_success_return, build_decode_point_params, build_encode_point_params,
    build_encoded_point_payload, build_group_constant_params, build_group_constant_payload,
    build_group_inspect_payload,
};

use super::mock::{
    Bls12_381ArkworksConstructorParamsOverrides, build_bls12_381_arkworks_capability,
};
use super::test_groups_and_codecs::BLS12_381_BASE_MODULUS_P_BE;

pub(super) struct G1CofactorCosetEncodings {
    pub(super) evm: [u8; BLS12_381_G1_EVM_BYTES],
    pub(super) compressed: [u8; BLS12_381_G1_COMPRESSED_BYTES],
}

pub(super) struct G2CofactorCosetEncodings {
    pub(super) evm: [u8; BLS12_381_G2_EVM_BYTES],
    pub(super) compressed: [u8; BLS12_381_G2_COMPRESSED_BYTES],
}

/// Returns `EvmPrecompile` (`128`B) and `Compressed` (`48`B) encodings of order-`3` `E(Fp)` point `(0, 2)` outside `G1`.
pub(super) fn g1_cofactor_coset_encodings() -> G1CofactorCosetEncodings {
    let mut evm = [0_u8; BLS12_381_G1_EVM_BYTES];
    evm[127] = 2;
    let mut compressed = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    compressed[0] = 0x80;
    G1CofactorCosetEncodings { evm, compressed }
}

/// Returns `EvmPrecompile` (`256`B) and `Compressed` (`96`B) encodings of `E'(Fp2)` point `(-1, 2 + u)` outside `G2`.
pub(super) fn g2_cofactor_coset_encodings() -> G2CofactorCosetEncodings {
    let mut p_minus_one = BLS12_381_BASE_MODULUS_P_BE;
    p_minus_one[47] = 0xaa;
    let mut evm = [0_u8; BLS12_381_G2_EVM_BYTES];
    evm[16..64].copy_from_slice(&p_minus_one);
    evm[191] = 2;
    evm[255] = 1;
    let mut compressed = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    compressed[0] = 0x80;
    compressed[48..96].copy_from_slice(&p_minus_one);
    G2CofactorCosetEncodings { evm, compressed }
}

/// Covers: CR-10, BRANCH-CHECK-SUBGROUP-OUTSIDE-PRIME-SUBGROUP, BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP, BRANCH-DECODE-POINT-OUTSIDE-PRIME-SUBGROUP, BRANCH-DECODE-POINT-IDENTITY-DISALLOWED, BRANCH-DECODE-POINT-VALID
/// Contract: check_g1_subgroup and check_g2_subgroup report in_prime_subgroup == false on cofactor cosets and true on identities and generators across EvmPrecompile and Compressed, while decode_g1 and decode_g2 refuse cofactor cosets with PointOutsidePrimeSubgroup, admit identities under IdentityPointPolicy::Allow, and refuse identities under IdentityPointPolicy::Reject across both formats.
/// Arrange: Bls12_381ArkworksCapability and EvmPrecompile and Compressed encodings of order-3 G1 point (0, 2), on-twist G2 point (-1, 2 + u), G1/G2 identities, and G1/G2 generators.
/// Act: invoke check_g1_subgroup and check_g2_subgroup on cofactor cosets, identities, and generators, and decode_g1 and decode_g2 on cofactor cosets and identities under IdentityPointPolicy::Allow and IdentityPointPolicy::Reject across EvmPrecompile and Compressed.
/// Assert: across both EvmPrecompile and Compressed, check_g1_subgroup and check_g2_subgroup return Ok(in_prime_subgroup: false) on cofactor cosets and Ok(in_prime_subgroup: true) on identities and generators, and decode_g1 and decode_g2 return Err(PointOutsidePrimeSubgroup) on cofactor cosets, Ok(g1_id) / Ok(g2_id) on identities under Allow, and Err(IdentityPointDisallowed) on identities under Reject.
#[test]
fn subgroup_checks_and_decoders_classify_cofactor_cosets_and_enforce_identity_policy() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let evm = SourceGroupEncodingFormat::EvmPrecompile;
    let comp = SourceGroupEncodingFormat::Compressed;
    let const_params = build_group_constant_params(GroupConstantParamsOverrides);
    let const_payload = build_group_constant_payload(GroupConstantPayloadOverrides);
    let g1_id = capability.g1_identity(const_params, const_payload);
    let g2_id = capability.g2_identity(const_params, const_payload);
    let g1_gen = capability.g1_generator(const_params, const_payload);
    let g2_gen = capability.g2_generator(const_params, const_payload);
    let g1_coset = g1_cofactor_coset_encodings();
    let g2_coset = g2_cofactor_coset_encodings();
    let g1_id_evm = [0_u8; BLS12_381_G1_EVM_BYTES];
    let g2_id_evm = [0_u8; BLS12_381_G2_EVM_BYTES];
    let mut g1_id_comp = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
    g1_id_comp[0] = 0xc0;
    let mut g2_id_comp = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
    g2_id_comp[0] = 0xc0;
    let g1_gen_evm = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
            build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g1_gen_comp = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
            build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_gen_evm = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
            build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_gen_comp = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
            build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let check_evm = build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(evm) });
    let check_comp =
        build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(comp) });
    let dec_allow_evm = build_decode_point_params(DecodePointParamsOverrides {
        format: Some(evm),
        identity_policy: Some(IdentityPointPolicy::Allow),
    });
    let dec_allow_comp = build_decode_point_params(DecodePointParamsOverrides {
        format: Some(comp),
        identity_policy: Some(IdentityPointPolicy::Allow),
    });
    let dec_reject_evm = build_decode_point_params(DecodePointParamsOverrides {
        format: Some(evm),
        identity_policy: Some(IdentityPointPolicy::Reject),
    });
    let dec_reject_comp = build_decode_point_params(DecodePointParamsOverrides {
        format: Some(comp),
        identity_policy: Some(IdentityPointPolicy::Reject),
    });
    let outside = build_check_subgroup_success_return(CheckSubgroupSuccessReturnOverrides {
        in_prime_subgroup: Some(false),
    });
    let inside = build_check_subgroup_success_return(CheckSubgroupSuccessReturnOverrides {
        in_prime_subgroup: Some(true),
    });
    let curve = PairingCurveIdentifier::Bls12_381;
    let check_cases = [
        (
            "g1_coset_evm",
            "BRANCH-CHECK-SUBGROUP-OUTSIDE-PRIME-SUBGROUP",
            PairingGroupIdentifier::G1,
            check_evm,
            g1_coset.evm.as_slice(),
            Ok(outside),
        ),
        (
            "g1_coset_comp",
            "BRANCH-CHECK-SUBGROUP-OUTSIDE-PRIME-SUBGROUP",
            PairingGroupIdentifier::G1,
            check_comp,
            g1_coset.compressed.as_slice(),
            Ok(outside),
        ),
        (
            "g2_coset_evm",
            "BRANCH-CHECK-SUBGROUP-OUTSIDE-PRIME-SUBGROUP",
            PairingGroupIdentifier::G2,
            check_evm,
            g2_coset.evm.as_slice(),
            Ok(outside),
        ),
        (
            "g2_coset_comp",
            "BRANCH-CHECK-SUBGROUP-OUTSIDE-PRIME-SUBGROUP",
            PairingGroupIdentifier::G2,
            check_comp,
            g2_coset.compressed.as_slice(),
            Ok(outside),
        ),
        (
            "g1_id_evm",
            "BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP",
            PairingGroupIdentifier::G1,
            check_evm,
            g1_id_evm.as_slice(),
            Ok(inside),
        ),
        (
            "g1_id_comp",
            "BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP",
            PairingGroupIdentifier::G1,
            check_comp,
            g1_id_comp.as_slice(),
            Ok(inside),
        ),
        (
            "g2_id_evm",
            "BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP",
            PairingGroupIdentifier::G2,
            check_evm,
            g2_id_evm.as_slice(),
            Ok(inside),
        ),
        (
            "g2_id_comp",
            "BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP",
            PairingGroupIdentifier::G2,
            check_comp,
            g2_id_comp.as_slice(),
            Ok(inside),
        ),
        (
            "g1_gen_evm",
            "BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP",
            PairingGroupIdentifier::G1,
            check_evm,
            g1_gen_evm.as_slice(),
            Ok(inside),
        ),
        (
            "g1_gen_comp",
            "BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP",
            PairingGroupIdentifier::G1,
            check_comp,
            g1_gen_comp.as_slice(),
            Ok(inside),
        ),
        (
            "g2_gen_evm",
            "BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP",
            PairingGroupIdentifier::G2,
            check_evm,
            g2_gen_evm.as_slice(),
            Ok(inside),
        ),
        (
            "g2_gen_comp",
            "BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP",
            PairingGroupIdentifier::G2,
            check_comp,
            g2_gen_comp.as_slice(),
            Ok(inside),
        ),
    ];
    let g1_decode_cases = [
        (
            "g1_coset_evm_decode",
            "BRANCH-DECODE-POINT-OUTSIDE-PRIME-SUBGROUP",
            dec_allow_evm,
            g1_coset.evm.as_slice(),
            Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve,
                group: PairingGroupIdentifier::G1,
            }),
        ),
        (
            "g1_coset_comp_decode",
            "BRANCH-DECODE-POINT-OUTSIDE-PRIME-SUBGROUP",
            dec_allow_comp,
            g1_coset.compressed.as_slice(),
            Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve,
                group: PairingGroupIdentifier::G1,
            }),
        ),
        (
            "g1_id_evm_allow",
            "BRANCH-DECODE-POINT-VALID",
            dec_allow_evm,
            g1_id_evm.as_slice(),
            Ok(g1_id.clone()),
        ),
        (
            "g1_id_comp_allow",
            "BRANCH-DECODE-POINT-VALID",
            dec_allow_comp,
            g1_id_comp.as_slice(),
            Ok(g1_id),
        ),
        (
            "g1_id_evm_reject",
            "BRANCH-DECODE-POINT-IDENTITY-DISALLOWED",
            dec_reject_evm,
            g1_id_evm.as_slice(),
            Err(PairingCapabilityError::IdentityPointDisallowed {
                curve,
                group: PairingGroupIdentifier::G1,
            }),
        ),
        (
            "g1_id_comp_reject",
            "BRANCH-DECODE-POINT-IDENTITY-DISALLOWED",
            dec_reject_comp,
            g1_id_comp.as_slice(),
            Err(PairingCapabilityError::IdentityPointDisallowed {
                curve,
                group: PairingGroupIdentifier::G1,
            }),
        ),
    ];
    let g2_decode_cases = [
        (
            "g2_coset_evm_decode",
            "BRANCH-DECODE-POINT-OUTSIDE-PRIME-SUBGROUP",
            dec_allow_evm,
            g2_coset.evm.as_slice(),
            Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve,
                group: PairingGroupIdentifier::G2,
            }),
        ),
        (
            "g2_coset_comp_decode",
            "BRANCH-DECODE-POINT-OUTSIDE-PRIME-SUBGROUP",
            dec_allow_comp,
            g2_coset.compressed.as_slice(),
            Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve,
                group: PairingGroupIdentifier::G2,
            }),
        ),
        (
            "g2_id_evm_allow",
            "BRANCH-DECODE-POINT-VALID",
            dec_allow_evm,
            g2_id_evm.as_slice(),
            Ok(g2_id.clone()),
        ),
        (
            "g2_id_comp_allow",
            "BRANCH-DECODE-POINT-VALID",
            dec_allow_comp,
            g2_id_comp.as_slice(),
            Ok(g2_id),
        ),
        (
            "g2_id_evm_reject",
            "BRANCH-DECODE-POINT-IDENTITY-DISALLOWED",
            dec_reject_evm,
            g2_id_evm.as_slice(),
            Err(PairingCapabilityError::IdentityPointDisallowed {
                curve,
                group: PairingGroupIdentifier::G2,
            }),
        ),
        (
            "g2_id_comp_reject",
            "BRANCH-DECODE-POINT-IDENTITY-DISALLOWED",
            dec_reject_comp,
            g2_id_comp.as_slice(),
            Err(PairingCapabilityError::IdentityPointDisallowed {
                curve,
                group: PairingGroupIdentifier::G2,
            }),
        ),
    ];

    // Act
    let check_outcomes: Vec<_> = check_cases
        .into_iter()
        .map(|(case_name, branch_tag, group, params, bytes, expected)| {
            let payload =
                build_encoded_point_payload(EncodedPointPayloadOverrides { bytes: Some(bytes) });
            let outcome = match group {
                PairingGroupIdentifier::G1 => capability.check_g1_subgroup(params, payload),
                PairingGroupIdentifier::G2 => capability.check_g2_subgroup(params, payload),
            };
            (case_name, branch_tag, outcome, expected)
        })
        .collect();
    let g1_decode_outcomes: Vec<_> = g1_decode_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, bytes, expected)| {
            let outcome = capability.decode_g1(
                params,
                build_encoded_point_payload(EncodedPointPayloadOverrides { bytes: Some(bytes) }),
            );
            (case_name, branch_tag, outcome, expected)
        })
        .collect();
    let g2_decode_outcomes: Vec<_> = g2_decode_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, bytes, expected)| {
            let outcome = capability.decode_g2(
                params,
                build_encoded_point_payload(EncodedPointPayloadOverrides { bytes: Some(bytes) }),
            );
            (case_name, branch_tag, outcome, expected)
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected) in check_outcomes {
        assert_eq!(outcome, expected, "{case_name} ({branch_tag})");
    }
    for (case_name, branch_tag, outcome, expected) in g1_decode_outcomes {
        assert_eq!(outcome, expected, "{case_name} ({branch_tag})");
    }
    for (case_name, branch_tag, outcome, expected) in g2_decode_outcomes {
        assert_eq!(outcome, expected, "{case_name} ({branch_tag})");
    }
} // subgroup_checks_and_decoders_classify_cofactor_cosets_and_enforce_identity_policy
