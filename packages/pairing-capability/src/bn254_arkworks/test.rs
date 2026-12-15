//! Unit and conformance tests for [`super`] covering capability construction, opaque type trait contracts, `test-support` builders, and `EIP-197` exact `(p^12 - 1) / r` conformance.

use core::ops::{Add, Div, Mul, Neg, Rem, Sub};
use std::str::FromStr;

use ark_bn254::{Bn254, Fq, Fq2, Fq12, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ec::pairing::Pairing;
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use num_bigint::BigUint;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::pairing_trait::{
    BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES, BN254_SCALAR_MODULUS_BE,
    BN254_TARGET_GROUP_BYTES, DeclarationParamsOverrides, DeclarationPayloadOverrides,
    DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides, EncodePointParamsOverrides,
    EncodeScalarParamsOverrides, GroupBinaryParamsOverrides, GroupBinaryPayloadOverrides,
    GroupConstantParamsOverrides, GroupConstantPayloadOverrides, GroupInspectPayloadOverrides,
    GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides, GroupUnaryParamsOverrides,
    GroupUnaryPayloadOverrides, IPairingCapability,
    PairingCapabilityDeclarationConstructorParamsOverrides, PairingConformanceDepsOverrides,
    PairingConformanceFixturesOverrides, PairingConformanceParamsOverrides,
    PairingConformanceSuccessReturnOverrides, PairingCurveIdentifier,
    PairingKnownAnswerPairOverrides, PairingKnownAnswerVectorOverrides,
    PairingPointFixtureOverrides, SCALAR_CANONICAL_BYTES, ScalarInspectPayloadOverrides,
    SourceGroupEncodingFormat, build_declaration_params, build_declaration_payload,
    build_decode_scalar_params, build_decode_scalar_payload, build_encode_point_params,
    build_encode_scalar_params, build_group_binary_params, build_group_binary_payload,
    build_group_constant_params, build_group_constant_payload, build_group_inspect_payload,
    build_group_scalar_mul_params, build_group_scalar_mul_payload, build_group_unary_params,
    build_group_unary_payload, build_pairing_capability_declaration,
    build_pairing_conformance_deps, build_pairing_conformance_fixtures,
    build_pairing_conformance_params, build_pairing_conformance_success_return,
    build_pairing_known_answer_pair, build_pairing_known_answer_vector,
    build_pairing_point_fixture, build_scalar_inspect_payload, run_pairing_capability_conformance,
};

use super::{
    Bn254ArkworksG1ElementOverrides, Bn254ArkworksG2ElementOverrides,
    Bn254ArkworksPairingCapability, Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    Bn254ArkworksScalarOverrides, build_bn254_arkworks_g1_element, build_bn254_arkworks_g2_element,
    build_bn254_arkworks_pairing_capability,
    build_bn254_arkworks_pairing_capability_constructor_params, build_bn254_arkworks_scalar,
};

const BN254_BASE_PRIME_DEC: &str =
    "21888242871839275222246405745257275088696311157297823662689037894645226208583";
const BN254_SCALAR_PRIME_DEC: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

pub(super) fn fq_to_be_32_oracle(value: &Fq) -> [u8; 32] {
    let limbs = value.into_bigint().0;
    let mut out = [0_u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

pub(super) fn serialize_fq12_eip197_oracle(element: &Fq12) -> [u8; BN254_TARGET_GROUP_BYTES] {
    let coeffs = [
        element.c0.c0.c0,
        element.c0.c0.c1,
        element.c0.c1.c0,
        element.c0.c1.c1,
        element.c0.c2.c0,
        element.c0.c2.c1,
        element.c1.c0.c0,
        element.c1.c0.c1,
        element.c1.c1.c0,
        element.c1.c1.c1,
        element.c1.c2.c0,
        element.c1.c2.c1,
    ];
    let mut out = [0_u8; BN254_TARGET_GROUP_BYTES];
    for (slot, coeff) in out.as_chunks_mut::<32>().0.iter_mut().zip(coeffs.iter()) {
        slot.copy_from_slice(&fq_to_be_32_oracle(coeff));
    }
    out
}

pub(super) fn exact_miller_loop_gt_bytes_oracle(
    pairs: &[(G1Affine, G2Affine)],
) -> [u8; BN254_TARGET_GROUP_BYTES] {
    let p = BigUint::from_str(BN254_BASE_PRIME_DEC).expect("valid BN254 base prime");
    let r = BigUint::from_str(BN254_SCALAR_PRIME_DEC).expect("valid BN254 scalar prime");
    assert_eq!(r, BigUint::from_bytes_be(&BN254_SCALAR_MODULUS_BE));

    let numer = Sub::sub(p.pow(12_u32), BigUint::from(1_u32));
    assert_eq!(Rem::rem(&numer, &r), BigUint::from(0_u32));
    let exact_exp = Div::div(numer, &r);

    let g1_list: Vec<G1Affine> = pairs.iter().map(|(g1, _)| *g1).collect();
    let g2_list: Vec<G2Affine> = pairs.iter().map(|(_, g2)| *g2).collect();
    let miller = Bn254::multi_miller_loop(g1_list, g2_list).0;

    let mut acc = Fq12::ONE;
    for byte in exact_exp.to_bytes_be() {
        for shift in (0_u8..8_u8).rev() {
            acc.square_in_place();
            if ((byte >> shift) & 1_u8) == 1_u8 {
                acc = Mul::mul(acc, miller);
            }
        }
    }
    serialize_fq12_eip197_oracle(&acc)
}

pub(super) fn sample_bn254_g2_cofactor_coset_encodings()
-> ([u8; BN254_G2_EVM_BYTES], [u8; BN254_G2_COMPRESSED_BYTES]) {
    let twist_b = <ark_bn254::g2::Config as SWCurveConfig>::COEFF_B;
    for candidate in 1_u64..64_u64 {
        let x = Fq2::new(Fq::from(candidate), Fq::ONE);
        let rhs = Add::add(Mul::mul(x.square(), x), twist_b);
        if let Some(y) = rhs.sqrt() {
            let point = G2Affine::new_unchecked(x, y);
            if point.is_on_curve() && !point.is_in_correct_subgroup_assuming_on_curve() {
                let x_c1 = fq_to_be_32_oracle(&x.c1);
                let x_c0 = fq_to_be_32_oracle(&x.c0);
                let y_c1 = fq_to_be_32_oracle(&y.c1);
                let y_c0 = fq_to_be_32_oracle(&y.c0);

                let mut evm = [0_u8; BN254_G2_EVM_BYTES];
                evm[0..32].copy_from_slice(&x_c1);
                evm[32..64].copy_from_slice(&x_c0);
                evm[64..96].copy_from_slice(&y_c1);
                evm[96..128].copy_from_slice(&y_c0);

                let neg_y = Neg::neg(y);
                let y_sign = if y.c1 == Fq::ZERO {
                    y_c0 > fq_to_be_32_oracle(&neg_y.c0)
                } else {
                    y_c1 > fq_to_be_32_oracle(&neg_y.c1)
                };
                let mut compressed = [0_u8; BN254_G2_COMPRESSED_BYTES];
                compressed[0..32].copy_from_slice(&x_c1);
                compressed[32..64].copy_from_slice(&x_c0);
                if y_sign {
                    compressed[0] |= 0x40;
                }
                return (evm, compressed);
            }
        }
    }
    panic!("expected deterministic on-twist BN254 G2 cofactor-coset sample within 1..64");
}

/// Covers: CR-10, BRANCH-CONSTRUCT-CAPABILITY, BRANCH-CAPABILITY-DECLARATION
/// Contract: Bn254ArkworksPairingCapability::try_new constructs a capability with a nonzero exact-exponent Fr adjustment scalar and declaration() returns the validated BN254 EIP-197 descriptor.
/// Arrange: Bn254ArkworksPairingCapabilityConstructorParams and expected PairingCapabilityDeclaration for BN254.
/// Act: invoke Bn254ArkworksPairingCapability::try_new twice and inspect declaration().
/// Assert: both calls return Ok with equal capabilities, exact_exponent_adjustment is nonzero, and declaration() equals the expected BN254 EIP-197 declaration.
#[test]
fn bn254_arkworks_try_new_and_declaration_report_validated_bn254_eip197_descriptor() {
    // Arrange
    let params = build_bn254_arkworks_pairing_capability_constructor_params(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let expected_declaration = build_pairing_capability_declaration(
        PairingCapabilityDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let first = Bn254ArkworksPairingCapability::try_new(params)
        .expect("BN254 capability construction succeeds");
    let second = Bn254ArkworksPairingCapability::try_new(params)
        .expect("BN254 capability construction is deterministic");
    let actual_declaration = first.declaration(
        build_declaration_params(DeclarationParamsOverrides),
        build_declaration_payload(DeclarationPayloadOverrides),
    );

    // Assert
    assert_eq!(first, second);
    assert_ne!(first.exact_exponent_adjustment, ark_bn254::Fr::ZERO);
    assert_eq!(actual_declaration, expected_declaration);
    assert_eq!(actual_declaration.curve(), PairingCurveIdentifier::Bn254);
} // bn254_arkworks_try_new_and_declaration_report_validated_bn254_eip197_descriptor

/// Covers: CR-10, BRANCH-SCALAR-DEBUG-REDACTED
/// Contract: Debug formatting of Bn254ArkworksScalar writes "Bn254ArkworksScalar([REDACTED])" without exposing any scalar limb or byte.
/// Arrange: Bn254ArkworksPairingCapability and a 32-byte canary scalar containing recognizable hex patterns 0xdeadbeef and 0xcafebabe.
/// Act: decode the canary scalar and format it through std::fmt::Debug.
/// Assert: formatted output equals "Bn254ArkworksScalar([REDACTED])" and contains neither "deadbeef" nor "cafebabe".
#[test]
fn bn254_arkworks_scalar_debug_redacts_secret_limbs() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let canary_bytes: [u8; SCALAR_CANONICAL_BYTES] = [
        0x00, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
        0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff,
    ];
    let scalar = capability
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides::default()),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&canary_bytes),
            }),
        )
        .expect("canary scalar lies strictly below BN254 modulus r");

    // Act
    let rendered = format!("{scalar:?}");
    let lowered = rendered.to_ascii_lowercase();

    // Assert
    assert_eq!(rendered, "Bn254ArkworksScalar([REDACTED])");
    assert!(!lowered.contains("deadbeef"));
    assert!(!lowered.contains("cafebabe"));
} // bn254_arkworks_scalar_debug_redacts_secret_limbs

/// Covers: CR-10, BRANCH-SCALAR-CT-EQ-MATCH, BRANCH-SCALAR-CT-EQ-MISMATCH
/// Contract: ConstantTimeEq::ct_eq and PartialEq::eq on Bn254ArkworksScalar return (1_u8, true) on matching Fr residues and (0_u8, false) on distinct Fr residues.
/// Arrange: two independently constructed Bn254ArkworksScalar instances for seed 19 and one for seed 23.
/// Act: evaluate ct_eq and PartialEq::eq across matching and distinct scalar pairs.
/// Assert: matching residues return Choice(1_u8) and true, while distinct residues return Choice(0_u8) and false.
#[test]
fn bn254_arkworks_scalar_constant_time_eq_and_partial_eq_distinguish_residues() {
    // Arrange
    let first_19 = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(19) });
    let second_19 = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(19) });
    let distinct_23 = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(23) });

    // Act
    let match_choice = first_19.ct_eq(&second_19);
    let match_eq = first_19 == second_19;
    let mismatch_choice = first_19.ct_eq(&distinct_23);
    let mismatch_eq = first_19 == distinct_23;

    // Assert
    assert_eq!(match_choice.unwrap_u8(), 1_u8);
    assert!(match_eq);
    assert_eq!(mismatch_choice.unwrap_u8(), 0_u8);
    assert!(!mismatch_eq);
} // bn254_arkworks_scalar_constant_time_eq_and_partial_eq_distinguish_residues

/// Covers: CR-10, BRANCH-SCALAR-ZEROIZE-AND-DROP
/// Contract: Zeroize::zeroize on Bn254ArkworksScalar overwrites every u64 limb of the private ark_bn254::Fr storage with 0_u64, and cloning then dropping leaves the surviving scalar intact.
/// Arrange: Bn254ArkworksPairingCapability and a nonzero multi-limb Bn254ArkworksScalar with all four u64 limbs populated.
/// Act: clone and drop one copy, then invoke Zeroize::zeroize on the surviving scalar and encode it.
/// Assert: prior to zeroize all limbs were nonzero and survived clone drop; after zeroize inner limbs equal [0_u64; 4] and encoded bytes equal [0_u8; 32].
#[test]
fn bn254_arkworks_scalar_zeroize_and_drop_overwrite_all_limbs_in_place() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let rich_bytes: [u8; SCALAR_CANONICAL_BYTES] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef,
        0xf1, 0x03,
    ];
    let mut scalar = capability
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides::default()),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&rich_bytes),
            }),
        )
        .expect("rich 32-byte scalar < r");
    let pre_zeroize_limbs = scalar.inner.0.0;

    // Act
    {
        let transient_clone = std::hint::black_box(scalar.clone());
        drop(transient_clone);
    }
    let post_clone_drop_encoded = capability
        .encode_scalar(
            build_encode_scalar_params(EncodeScalarParamsOverrides),
            build_scalar_inspect_payload(&scalar, ScalarInspectPayloadOverrides),
        )
        .bytes;
    scalar.zeroize();
    let post_zeroize_limbs = scalar.inner.0.0;
    let post_zeroize_encoded = capability
        .encode_scalar(
            build_encode_scalar_params(EncodeScalarParamsOverrides),
            build_scalar_inspect_payload(&scalar, ScalarInspectPayloadOverrides),
        )
        .bytes;

    // Assert
    assert!(pre_zeroize_limbs.iter().all(|&limb| limb != 0_u64));
    assert_eq!(post_clone_drop_encoded, rich_bytes);
    assert_eq!(post_zeroize_limbs, [0_u64; 4]);
    assert_eq!(post_zeroize_encoded, [0_u8; SCALAR_CANONICAL_BYTES]);
} // bn254_arkworks_scalar_zeroize_and_drop_overwrite_all_limbs_in_place

/// Covers: CR-10, BRANCH-SOURCE-GROUP-ELEMENT-EQUALITY-AND-DEBUG
/// Contract: PartialEq::eq and Debug on Bn254ArkworksG1Element and Bn254ArkworksG2Element evaluate projective-invariant point equality (including O == O) and format vendor-type-free diagnostics.
/// Arrange: capability, G1/G2 identities and generators, and non-affine-Z projective representations built via (G + G) + (-G).
/// Act: compare affine-Z and non-affine-Z representations for equality and format G1 and G2 elements with Debug.
/// Assert: O == O, (G + G) + (-G) equals G with distinct projective Z, G != O, and Debug strings name Bn254ArkworksG1Element/Bn254ArkworksG2Element without arkworks type names.
#[test]
fn bn254_arkworks_source_group_elements_evaluate_projective_equality_and_private_debug() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let const_params = build_group_constant_params(GroupConstantParamsOverrides);
    let const_payload = build_group_constant_payload(GroupConstantPayloadOverrides);
    let unary_params = build_group_unary_params(GroupUnaryParamsOverrides);
    let binary_params = build_group_binary_params(GroupBinaryParamsOverrides);

    let g1_id_a = capability.g1_identity(const_params, const_payload);
    let g1_id_b = capability.g1_identity(const_params, const_payload);
    let g1_gen = capability.g1_generator(const_params, const_payload);
    let g1_neg = capability.g1_neg(
        unary_params,
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g1_doubled = capability.g1_add(
        binary_params,
        build_group_binary_payload(&g1_gen, &g1_gen, GroupBinaryPayloadOverrides),
    );
    let g1_reprojected = capability.g1_add(
        binary_params,
        build_group_binary_payload(&g1_doubled, &g1_neg, GroupBinaryPayloadOverrides),
    );

    let g2_id_a = capability.g2_identity(const_params, const_payload);
    let g2_id_b = capability.g2_identity(const_params, const_payload);
    let g2_gen = capability.g2_generator(const_params, const_payload);
    let g2_neg = capability.g2_neg(
        unary_params,
        build_group_unary_payload(&g2_gen, GroupUnaryPayloadOverrides),
    );
    let g2_doubled = capability.g2_add(
        binary_params,
        build_group_binary_payload(&g2_gen, &g2_gen, GroupBinaryPayloadOverrides),
    );
    let g2_reprojected = capability.g2_add(
        binary_params,
        build_group_binary_payload(&g2_doubled, &g2_neg, GroupBinaryPayloadOverrides),
    );

    // Act
    let g1_debug = format!("{g1_gen:?}");
    let g2_debug = format!("{g2_gen:?}");

    // Assert
    assert_eq!(g1_id_a, g1_id_b);
    assert_eq!(g1_reprojected, g1_gen);
    assert_ne!(g1_reprojected.inner.z, g1_gen.inner.z);
    assert_ne!(g1_gen, g1_id_a);
    assert_eq!(g2_id_a, g2_id_b);
    assert_eq!(g2_reprojected, g2_gen);
    assert_ne!(g2_reprojected.inner.z, g2_gen.inner.z);
    assert_ne!(g2_gen, g2_id_a);
    assert!(g1_debug.starts_with("Bn254ArkworksG1Element"));
    assert!(g2_debug.starts_with("Bn254ArkworksG2Element"));
    assert!(!g1_debug.contains("ark_"));
    assert!(!g2_debug.contains("ark_"));
} // bn254_arkworks_source_group_elements_evaluate_projective_equality_and_private_debug

/// Covers: CR-10, BRANCH-TEST-BUILD-BN254-ARKWORKS-CAPABILITY-AND-ELEMENTS
/// Contract: build_bn254_arkworks_* builders construct valid constructor params, capability, scalar, G1 element, and G2 element with default and overridden u64 seeds.
/// Arrange: default and seed-overridden (seed = 37) builder Overrides, seed-11 reference scalar, and expected 32-byte scalar encodings for seeds 7 and 37.
/// Act: invoke all five build_bn254_arkworks_* builders with default and overridden Overrides and compute [11] and [37] generator multiples in G1 and G2.
/// Assert: constructor params and capability match try_new, default scalar/elements match seeds 7 and 11, and overridden scalar/elements match [37] in Fr, G1, and G2 while differing from defaults.
#[test]
fn build_bn254_arkworks_builders_construct_capability_and_seeded_elements() {
    // Arrange
    let mut expected_seed_7 = [0_u8; SCALAR_CANONICAL_BYTES];
    expected_seed_7[31] = 7_u8;
    let mut expected_seed_37 = [0_u8; SCALAR_CANONICAL_BYTES];
    expected_seed_37[31] = 37_u8;
    let scalar_11 = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(11) });
    let const_params = build_group_constant_params(GroupConstantParamsOverrides);
    let const_payload = build_group_constant_payload(GroupConstantPayloadOverrides);
    let mul_params = build_group_scalar_mul_params(GroupScalarMulParamsOverrides);
    let enc_params = build_encode_scalar_params(EncodeScalarParamsOverrides);

    // Act
    let ctor_params = build_bn254_arkworks_pairing_capability_constructor_params(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let default_scalar = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides::default());
    let custom_scalar =
        build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(37) });
    let default_g1 = build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides::default());
    let custom_g1 =
        build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides { seed: Some(37) });
    let default_g2 = build_bn254_arkworks_g2_element(Bn254ArkworksG2ElementOverrides::default());
    let custom_g2 =
        build_bn254_arkworks_g2_element(Bn254ArkworksG2ElementOverrides { seed: Some(37) });

    let g1_gen = capability.g1_generator(const_params, const_payload);
    let g2_gen = capability.g2_generator(const_params, const_payload);
    let expected_g1_11 = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &scalar_11, GroupScalarMulPayloadOverrides),
    );
    let expected_g2_11 = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &scalar_11, GroupScalarMulPayloadOverrides),
    );
    let expected_g1_37 = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &custom_scalar, GroupScalarMulPayloadOverrides),
    );
    let expected_g2_37 = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &custom_scalar, GroupScalarMulPayloadOverrides),
    );

    let default_inspect =
        build_scalar_inspect_payload(&default_scalar, ScalarInspectPayloadOverrides);
    let custom_inspect =
        build_scalar_inspect_payload(&custom_scalar, ScalarInspectPayloadOverrides);

    // Assert
    assert_eq!(
        Ok(capability),
        Bn254ArkworksPairingCapability::try_new(ctor_params)
    );
    assert_eq!(
        capability.encode_scalar(enc_params, default_inspect).bytes,
        expected_seed_7
    );
    assert_eq!(
        capability.encode_scalar(enc_params, custom_inspect).bytes,
        expected_seed_37
    );
    assert_eq!(default_g1, expected_g1_11);
    assert_eq!(default_g2, expected_g2_11);
    assert_eq!(custom_g1, expected_g1_37);
    assert_eq!(custom_g2, expected_g2_37);
    assert_ne!(default_scalar, custom_scalar);
    assert_ne!(default_g1, custom_g1);
    assert_ne!(default_g2, custom_g2);
} // build_bn254_arkworks_builders_construct_capability_and_seeded_elements

/// Covers: CR-10, E93, BRANCH-CONSTRUCT-CAPABILITY, BRANCH-ENCODE-PAIRING-PRODUCT-EXACT-VALID
/// Contract: Bn254ArkworksPairingCapability passes run_pairing_capability_conformance and agrees byte-for-byte with direct num-bigint (p^12 - 1) / r exponentiation of ark_bn254::Bn254::multi_miller_loop over the EIP-197 generators.
/// Arrange: capability, direct num-bigint (p^12 - 1) / r generator and Cancelling/Scaled Miller-loop GT vectors across EvmPrecompile and Compressed formats, and on-twist G2 cofactor-coset samples.
/// Act: invoke run_pairing_capability_conformance over Bn254ArkworksPairingCapability and the BN254 EIP-197 fixtures.
/// Assert: run_pairing_capability_conformance returns Ok(PairingConformanceSuccessReturn { curve: Bn254, checks_verified: 16 }).
#[test]
fn bn254_arkworks_passes_conformance_runner_and_num_bigint_exact_miller_loop_oracle() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let ark_g1_gen = G1Affine::generator();
    let ark_g2_gen = G2Affine::generator();
    let expected_generator_gt = exact_miller_loop_gt_bytes_oracle(&[(ark_g1_gen, ark_g2_gen)]);

    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_neg = capability.g1_neg(
        build_group_unary_params(GroupUnaryParamsOverrides),
        build_group_unary_payload(&g1_gen, GroupUnaryPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g1_5 = build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides { seed: Some(5) });
    let g2_9 = build_bn254_arkworks_g2_element(Bn254ArkworksG2ElementOverrides { seed: Some(9) });
    let g1_45 = build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides { seed: Some(45) });
    let expected_45_gt =
        exact_miller_loop_gt_bytes_oracle(&[(G1Affine::from(g1_45.inner), ark_g2_gen)]);
    let mut expected_identity_gt = [0_u8; BN254_TARGET_GROUP_BYTES];
    expected_identity_gt[31] = 1_u8;

    let evm_encode = build_encode_point_params(EncodePointParamsOverrides::default());
    let comp_encode = build_encode_point_params(EncodePointParamsOverrides {
        format: Some(SourceGroupEncodingFormat::Compressed),
    });
    let g1_gen_evm = capability
        .encode_g1(
            evm_encode,
            build_group_inspect_payload(&g1_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g1_neg_evm = capability
        .encode_g1(
            evm_encode,
            build_group_inspect_payload(&g1_neg, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_gen_evm = capability
        .encode_g2(
            evm_encode,
            build_group_inspect_payload(&g2_gen, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g1_5_comp = capability
        .encode_g1(
            comp_encode,
            build_group_inspect_payload(&g1_5, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_9_comp = capability
        .encode_g2(
            comp_encode,
            build_group_inspect_payload(&g2_9, GroupInspectPayloadOverrides),
        )
        .bytes;

    let gen_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_gen_evm),
            g2_bytes: Some(&g2_gen_evm),
        },
    )];
    let cancel_pairs = [
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_gen_evm),
            g2_bytes: Some(&g2_gen_evm),
        }),
        build_pairing_known_answer_pair(PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_neg_evm),
            g2_bytes: Some(&g2_gen_evm),
        }),
    ];
    let scaled_comp_pairs = [build_pairing_known_answer_pair(
        PairingKnownAnswerPairOverrides {
            g1_bytes: Some(&g1_5_comp),
            g2_bytes: Some(&g2_9_comp),
        },
    )];

    let vectors = [
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("eip197_generator_exact_gt"),
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            pairs: Some(&gen_pairs),
            expected_product_is_one: Some(false),
            expected_gt_bytes: Some(Some(&expected_generator_gt)),
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("eip197_inverse_cancelling_product"),
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            pairs: Some(&cancel_pairs),
            expected_gt_bytes: Some(Some(&expected_identity_gt)),
            ..Default::default()
        }),
        build_pairing_known_answer_vector(PairingKnownAnswerVectorOverrides {
            label: Some("bn254_compressed_5_by_9_exact_gt"),
            pairs: Some(&scaled_comp_pairs),
            expected_product_is_one: Some(false),
            expected_gt_bytes: Some(Some(&expected_45_gt)),
            ..Default::default()
        }),
    ];

    let (coset_evm, coset_comp) = sample_bn254_g2_cofactor_coset_encodings();
    let coset_fixtures = [
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            bytes: Some(&coset_evm),
        }),
        build_pairing_point_fixture(PairingPointFixtureOverrides {
            bytes: Some(&coset_comp),
            ..Default::default()
        }),
    ];

    let deps = build_pairing_conformance_deps(&capability, PairingConformanceDepsOverrides);
    let params = build_pairing_conformance_params(PairingConformanceParamsOverrides::default());
    let fixtures = build_pairing_conformance_fixtures(PairingConformanceFixturesOverrides {
        expected_generator_pairing_gt_bytes: Some(&expected_generator_gt),
        known_answer_vectors: Some(&vectors),
        g2_outside_subgroup_samples: Some(&coset_fixtures),
        ..Default::default()
    });

    // Act
    let outcome = run_pairing_capability_conformance(&deps, params, fixtures);

    // Assert
    assert_eq!(
        outcome,
        Ok(build_pairing_conformance_success_return(
            PairingConformanceSuccessReturnOverrides {
                checks_verified: Some(16),
                ..Default::default()
            },
        ))
    );
} // bn254_arkworks_passes_conformance_runner_and_num_bigint_exact_miller_loop_oracle
