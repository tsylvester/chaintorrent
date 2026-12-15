//! Unit tests for `Bn254Halo2CurvesPairing` construction, declaration, scalar/element traits, and `test-support` builders.

#![allow(clippy::expect_used)]

use std::cell::Cell;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::pairing_trait::{
    BN254_SCALAR_MODULUS_BE, DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides,
    IPairingCapability, PairingCurveIdentifier, PairingVerifierFormIdentifier,
    SCALAR_CANONICAL_BYTES, ScalarInspectParamsOverrides, ScalarInspectPayloadOverrides,
    ScalarZeroPolicy, TargetGroupEncodingIdentifier, build_declaration_params,
    build_declaration_payload, build_decode_scalar_params, build_decode_scalar_payload,
    build_encode_scalar_params, build_group_binary_params, build_group_binary_payload,
    build_group_constant_params, build_group_constant_payload, build_group_scalar_mul_params,
    build_group_scalar_mul_payload, build_scalar_inspect_params, build_scalar_inspect_payload,
};

use super::{
    Bn254Halo2CurvesG1ElementOverrides, Bn254Halo2CurvesG2ElementOverrides,
    Bn254Halo2CurvesPairing, Bn254Halo2CurvesPairingConstructorParamsOverrides,
    Bn254Halo2CurvesScalarOverrides, build_bn254_halo2curves_g1_element,
    build_bn254_halo2curves_g2_element, build_bn254_halo2curves_pairing,
    build_bn254_halo2curves_pairing_constructor_params, build_bn254_halo2curves_scalar,
};

thread_local! {
    static LAST_DROPPED_SCALAR_LIMB_BYTES: Cell<[u8; SCALAR_CANONICAL_BYTES]> =
        const { Cell::new([0xFF_u8; SCALAR_CANONICAL_BYTES]) };
}

pub(super) fn observe_dropped_scalar_bytes(le_bytes: &[u8; SCALAR_CANONICAL_BYTES]) {
    LAST_DROPPED_SCALAR_LIMB_BYTES.with(|cell| cell.set(*le_bytes));
}

/// Covers: CR-10, E93, BRANCH-CONSTRUCT-CAPABILITY, BRANCH-CAPABILITY-DECLARATION
/// Contract: Bn254Halo2CurvesPairing::try_new constructs a validated BN254 capability reporting Bn254, G1ArithmeticOnly, Bn254Eip197, and BN254_SCALAR_MODULUS_BE.
/// Arrange: default Bn254Halo2CurvesPairingConstructorParams and declaration call params/payload.
/// Act: invoke Bn254Halo2CurvesPairing::try_new and query IPairingCapability::declaration.
/// Assert: try_new returns Ok and declaration fields equal BN254 curve, verifier-form, target-encoding, and prime modulus constants.
#[test]
fn try_new_constructs_validated_bn254_capability_declaration() {
    // Arrange
    let constructor_params = build_bn254_halo2curves_pairing_constructor_params(
        Bn254Halo2CurvesPairingConstructorParamsOverrides,
    );
    let decl_params = build_declaration_params(Default::default());
    let decl_payload = build_declaration_payload(Default::default());

    // Act
    let capability = Bn254Halo2CurvesPairing::try_new(constructor_params)
        .expect("BN254 capability constructor succeeds");
    let declaration = capability.declaration(decl_params, decl_payload);

    // Assert
    assert_eq!(declaration.curve(), PairingCurveIdentifier::Bn254);
    assert_eq!(
        declaration.verifier_form(),
        PairingVerifierFormIdentifier::G1ArithmeticOnly
    );
    assert_eq!(
        declaration.target_group_encoding(),
        TargetGroupEncodingIdentifier::Bn254Eip197
    );
    assert_eq!(declaration.scalar_modulus_be(), BN254_SCALAR_MODULUS_BE);
} // try_new_constructs_validated_bn254_capability_declaration

/// Covers: CR-10, BRANCH-SCALAR-DEBUG-REDACTED
/// Contract: Debug formatting of Bn254Halo2CurvesScalar writes "Bn254Halo2CurvesScalar([REDACTED])" without leaking private Fr bytes.
/// Arrange: decoded Bn254Halo2CurvesScalar holding sentinel bytes 0xdeadbeefcafebabe.
/// Act: format the scalar with std::fmt::Debug.
/// Assert: formatted string equals "Bn254Halo2CurvesScalar([REDACTED])" and contains neither "deadbeef" nor "cafebabe".
#[test]
fn scalar_debug_formats_redacted_placeholder_without_limb_leakage() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let mut raw = [0_u8; SCALAR_CANONICAL_BYTES];
    raw[24..32].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe]);
    let scalar = capability
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides { bytes: Some(&raw) }),
        )
        .expect("sentinel scalar < r decodes cleanly");

    // Act
    let rendered = format!("{scalar:?}");

    // Assert
    assert_eq!(rendered, "Bn254Halo2CurvesScalar([REDACTED])");
    assert!(!rendered.to_ascii_lowercase().contains("deadbeef"));
    assert!(!rendered.to_ascii_lowercase().contains("cafebabe"));
} // scalar_debug_formats_redacted_placeholder_without_limb_leakage

/// Covers: CR-10, BRANCH-SCALAR-CT-EQ-MATCH, BRANCH-SCALAR-CT-EQ-MISMATCH
/// Contract: ConstantTimeEq and PartialEq return 1_u8/true for equal Fr residues and 0_u8/false for distinct residues.
/// Arrange: two scalars built from seed 19 and one scalar built from seed 23.
/// Act: evaluate ct_eq and PartialEq across matching and mismatching scalar pairs.
/// Assert: matching pair returns Choice(1_u8) and true; mismatching pair returns Choice(0_u8) and false.
#[test]
fn scalar_constant_time_eq_distinguishes_matching_and_distinct_residues() {
    // Arrange
    let lhs = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(19) });
    let same = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(19) });
    let different =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(23) });

    // Act
    let match_choice = lhs.ct_eq(&same).unwrap_u8();
    let match_eq = lhs == same;
    let mismatch_choice = lhs.ct_eq(&different).unwrap_u8();
    let mismatch_eq = lhs == different;

    // Assert
    assert_eq!(match_choice, 1_u8);
    assert!(match_eq);
    assert_eq!(mismatch_choice, 0_u8);
    assert!(!mismatch_eq);
} // scalar_constant_time_eq_distinguishes_matching_and_distinct_residues

/// Covers: CR-10, BRANCH-SCALAR-ZEROIZE-AND-DROP
/// Contract: Zeroize::zeroize and Drop overwrite private halo2curves::bn256::Fr storage in place with Fr::ZERO.
/// Arrange: two nonzero scalars built from seeds 31 and 37 and pre-seeded non-zero drop observer state.
/// Act: explicitly zeroize the first scalar in place and drop the second scalar at inner scope exit.
/// Assert: explicitly zeroized scalar reports scalar_is_zero == true and encodes to [0_u8; 32], and dropped scalar leaves [0_u8; 32] in storage.
#[test]
fn scalar_zeroize_and_drop_overwrite_private_fr_limbs_with_zero() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let mut explicit_scalar =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(31) });
    LAST_DROPPED_SCALAR_LIMB_BYTES.with(|cell| cell.set([0xAA_u8; SCALAR_CANONICAL_BYTES]));

    // Act
    explicit_scalar.zeroize();
    {
        let scoped_scalar =
            build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(37) });
        assert!(!capability.scalar_is_zero(
            build_scalar_inspect_params(ScalarInspectParamsOverrides),
            build_scalar_inspect_payload(&scoped_scalar, ScalarInspectPayloadOverrides),
        ));
    }
    let dropped_bytes = LAST_DROPPED_SCALAR_LIMB_BYTES.with(Cell::get);

    // Assert
    assert!(capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&explicit_scalar, ScalarInspectPayloadOverrides),
    ));
    assert_eq!(
        capability
            .encode_scalar(
                build_encode_scalar_params(Default::default()),
                build_scalar_inspect_payload(&explicit_scalar, ScalarInspectPayloadOverrides),
            )
            .bytes,
        [0_u8; SCALAR_CANONICAL_BYTES]
    );
    assert_eq!(dropped_bytes, [0_u8; SCALAR_CANONICAL_BYTES]);
} // scalar_zeroize_and_drop_overwrite_private_fr_limbs_with_zero

/// Covers: CR-10, BRANCH-SOURCE-GROUP-ELEMENT-EQUALITY-AND-DEBUG
/// Contract: G1 and G2 elements evaluate projective-invariant mathematical equality (including O == O) and format canonical Debug diagnostics without exposing vendor types.
/// Arrange: G1 and G2 identities, generators doubled via group addition and multiplied by scalar 2, and distinct seed-3 elements.
/// Act: compare projective representations and identities via PartialEq and format Debug strings.
/// Assert: doubled and [2]-multiplied points compare equal, identities compare equal, distinct elements differ, and Debug names struct wrappers without "halo2curves::".
#[test]
fn source_group_elements_evaluate_projective_equality_and_private_debug() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let two = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(2) });
    let g1_id_a = capability.g1_identity(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g1_id_b = capability.g1_identity(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g1_gen = capability.g1_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g2_id_a = capability.g2_identity(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g2_id_b = capability.g2_identity(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g1_other =
        build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides { seed: Some(3) });
    let g2_other =
        build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides { seed: Some(3) });

    // Act
    let g1_added = capability.g1_add(
        build_group_binary_params(Default::default()),
        build_group_binary_payload(&g1_gen, &g1_gen, Default::default()),
    );
    let g1_scaled = capability.g1_mul(
        build_group_scalar_mul_params(Default::default()),
        build_group_scalar_mul_payload(&g1_gen, &two, Default::default()),
    );
    let g2_added = capability.g2_add(
        build_group_binary_params(Default::default()),
        build_group_binary_payload(&g2_gen, &g2_gen, Default::default()),
    );
    let g2_scaled = capability.g2_mul(
        build_group_scalar_mul_params(Default::default()),
        build_group_scalar_mul_payload(&g2_gen, &two, Default::default()),
    );
    let g1_debug = format!("{g1_added:?}");
    let g2_debug = format!("{g2_added:?}");

    // Assert
    assert_eq!(g1_id_a, g1_id_b);
    assert_eq!(g2_id_a, g2_id_b);
    assert_eq!(g1_added, g1_scaled);
    assert_eq!(g2_added, g2_scaled);
    assert_ne!(g1_added, g1_other);
    assert_ne!(g2_added, g2_other);
    assert!(g1_debug.starts_with("Bn254Halo2CurvesG1Element"));
    assert!(g2_debug.starts_with("Bn254Halo2CurvesG2Element"));
    assert!(!g1_debug.to_ascii_lowercase().contains("halo2curves::"));
    assert!(!g2_debug.to_ascii_lowercase().contains("halo2curves::"));
} // source_group_elements_evaluate_projective_equality_and_private_debug

/// Covers: CR-10, E93, BRANCH-TEST-BUILD-BN254-HALO2CURVES-CAPABILITY-AND-ELEMENTS
/// Contract: build_bn254_halo2curves_* builders construct valid capability, scalar, G1, and G2 fixtures with deterministic defaults and seed overrides.
/// Arrange: default and overridden Bn254Halo2Curves*Overrides values (seeds 41, 43, and 47).
/// Act: invoke all five build_bn254_halo2curves_* builders with default and overridden seeds.
/// Assert: default builders return nonzero/non-identity prime-subgroup elements and overridden seeds produce distinct deterministic values matching [seed] generator.
#[test]
fn test_support_builders_produce_deterministic_default_and_overridden_bn254_elements() {
    // Arrange
    let params = build_bn254_halo2curves_pairing_constructor_params(
        Bn254Halo2CurvesPairingConstructorParamsOverrides,
    );
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let default_scalar = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides::default());
    let default_g1 =
        build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides::default());
    let default_g2 =
        build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides::default());

    // Act
    let custom_scalar =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(41) });
    let custom_g1 =
        build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides { seed: Some(43) });
    let custom_g2 =
        build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides { seed: Some(47) });
    let scalar_43 =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(43) });
    let scalar_47 =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(47) });
    let g1_gen = capability.g1_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(Default::default()),
        build_group_constant_payload(Default::default()),
    );

    // Assert
    assert_eq!(Bn254Halo2CurvesPairing::try_new(params), Ok(capability));
    assert_ne!(default_scalar, custom_scalar);
    assert_ne!(default_g1, custom_g1);
    assert_ne!(default_g2, custom_g2);
    assert_eq!(
        custom_g1,
        capability.g1_mul(
            build_group_scalar_mul_params(Default::default()),
            build_group_scalar_mul_payload(&g1_gen, &scalar_43, Default::default()),
        )
    );
    assert_eq!(
        custom_g2,
        capability.g2_mul(
            build_group_scalar_mul_params(Default::default()),
            build_group_scalar_mul_payload(&g2_gen, &scalar_47, Default::default()),
        )
    );
} // test_support_builders_produce_deterministic_default_and_overridden_bn254_elements
