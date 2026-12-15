//! Unit tests proving `IPairingCapability` `BLS12-381` scalar field `Fr` arithmetic, inversion, and canonical `32`-byte public/secret codecs for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, DecodeScalarParams, DecodeScalarParamsOverrides,
    DecodeScalarPayload, DecodeScalarPayloadOverrides, DecodeSecretScalarPayloadOverrides,
    EncodeScalarParamsOverrides, IPairingCapability, PairingCapabilityError,
    PairingCurveIdentifier, SCALAR_CANONICAL_BYTES, ScalarBinaryParamsOverrides,
    ScalarBinaryPayloadOverrides, ScalarConstantParamsOverrides, ScalarConstantPayloadOverrides,
    ScalarInspectParamsOverrides, ScalarInspectPayloadOverrides, ScalarInvertParamsOverrides,
    ScalarUnaryParamsOverrides, ScalarUnaryPayloadOverrides, ScalarZeroPolicy,
    build_decode_scalar_params, build_decode_scalar_payload, build_decode_secret_scalar_payload,
    build_encode_scalar_params, build_scalar_binary_params, build_scalar_binary_payload,
    build_scalar_constant_params, build_scalar_constant_payload, build_scalar_inspect_params,
    build_scalar_inspect_payload, build_scalar_invert_params, build_scalar_unary_params,
    build_scalar_unary_payload,
};

use super::mock::{
    Bls12_381ArkworksConstructorParamsOverrides, Bls12_381ArkworksScalarOverrides,
    build_bls12_381_arkworks_capability, build_bls12_381_arkworks_scalar,
};

/// Covers: CR-10, BRANCH-SCALAR-CONSTANTS, BRANCH-SCALAR-IS-ZERO-TRUE, BRANCH-SCALAR-IS-ZERO-FALSE
/// Contract: scalar_zero and scalar_one return 0 mod r and 1 mod r, and scalar_is_zero returns true on 0 mod r and false on nonzero residues.
/// Arrange: Bls12_381ArkworksCapability, built ScalarConstantParams/Payload, ScalarInspectParams,EncodeScalarParams, and a built nonzero scalar (seed 7).
/// Act: construct scalar_zero and scalar_one, evaluate scalar_is_zero on zero, one, and seed-7 scalar, and encode zero and one to 32-byte canonical arrays.
/// Assert: zero != one, scalar_is_zero is true for zero and false for one and seed-7, zero encodes to [0_u8; 32], and one encodes to [0,..,1].
#[test]
fn scalar_constants_and_is_zero_distinguish_zero_and_nonzero_residues() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let const_params = build_scalar_constant_params(ScalarConstantParamsOverrides);
    let const_payload = build_scalar_constant_payload(ScalarConstantPayloadOverrides);
    let inspect_params = build_scalar_inspect_params(ScalarInspectParamsOverrides);
    let encode_params = build_encode_scalar_params(EncodeScalarParamsOverrides);
    let sample = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides::default());
    let mut expected_one_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    expected_one_bytes[31] = 1;

    // Act
    let zero = capability.scalar_zero(const_params, const_payload);
    let one = capability.scalar_one(const_params, const_payload);
    let zero_is_zero = capability.scalar_is_zero(
        inspect_params,
        build_scalar_inspect_payload(&zero, ScalarInspectPayloadOverrides),
    );
    let one_is_zero = capability.scalar_is_zero(
        inspect_params,
        build_scalar_inspect_payload(&one, ScalarInspectPayloadOverrides),
    );
    let sample_is_zero = capability.scalar_is_zero(
        inspect_params,
        build_scalar_inspect_payload(&sample, ScalarInspectPayloadOverrides),
    );
    let zero_encoded = capability.encode_scalar(
        encode_params,
        build_scalar_inspect_payload(&zero, ScalarInspectPayloadOverrides),
    );
    let one_encoded = capability.encode_scalar(
        encode_params,
        build_scalar_inspect_payload(&one, ScalarInspectPayloadOverrides),
    );

    // Assert
    assert_ne!(zero, one);
    assert!(zero_is_zero);
    assert!(!one_is_zero);
    assert!(!sample_is_zero);
    assert_eq!(zero_encoded.bytes, [0_u8; SCALAR_CANONICAL_BYTES]);
    assert_eq!(one_encoded.bytes, expected_one_bytes);
} // scalar_constants_and_is_zero_distinguish_zero_and_nonzero_residues

/// Covers: CR-10, BRANCH-SCALAR-RING-ARITHMETIC, BRANCH-SCALAR-INVERT-ZERO, BRANCH-SCALAR-INVERT-NONZERO
/// Contract: scalar_neg, scalar_add, scalar_sub, and scalar_mul satisfy Fr field ring laws modulo r, while scalar_invert refuses 0 mod r with ZeroScalarDisallowed and returns a^{-1} mod r for nonzero a.
/// Arrange: Bls12_381ArkworksCapability, zero, one, and deterministic scalars a = 17, b = 29, and c = 43.
/// Act: evaluate -a, a + (-a), (a + b) - b, a * (b + c), a*b + a*c, scalar_invert(0), and a * scalar_invert(a).
/// Assert: a + (-a) == 0, (a + b) - b == a, a * (b + c) == a*b + a*c, scalar_invert(0) returns Err(ZeroScalarDisallowed { curve: Bls12_381 }), and a * a^{-1} == 1.
#[test]
fn scalar_ring_arithmetic_and_inversion_enforce_prime_field_laws() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let a = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(17) });
    let b = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(29) });
    let c = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(43) });
    let unary_params = build_scalar_unary_params(ScalarUnaryParamsOverrides);
    let binary_params = build_scalar_binary_params(ScalarBinaryParamsOverrides);
    let invert_params = build_scalar_invert_params(ScalarInvertParamsOverrides);

    // Act
    let neg_a = capability.scalar_neg(
        unary_params,
        build_scalar_unary_payload(&a, ScalarUnaryPayloadOverrides),
    );
    let sum_zero = capability.scalar_add(
        binary_params,
        build_scalar_binary_payload(&a, &neg_a, ScalarBinaryPayloadOverrides),
    );
    let a_plus_b = capability.scalar_add(
        binary_params,
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );
    let sub_back = capability.scalar_sub(
        binary_params,
        build_scalar_binary_payload(&a_plus_b, &b, ScalarBinaryPayloadOverrides),
    );
    let b_plus_c = capability.scalar_add(
        binary_params,
        build_scalar_binary_payload(&b, &c, ScalarBinaryPayloadOverrides),
    );
    let dist_lhs = capability.scalar_mul(
        binary_params,
        build_scalar_binary_payload(&a, &b_plus_c, ScalarBinaryPayloadOverrides),
    );
    let ab = capability.scalar_mul(
        binary_params,
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );
    let ac = capability.scalar_mul(
        binary_params,
        build_scalar_binary_payload(&a, &c, ScalarBinaryPayloadOverrides),
    );
    let dist_rhs = capability.scalar_add(
        binary_params,
        build_scalar_binary_payload(&ab, &ac, ScalarBinaryPayloadOverrides),
    );
    let invert_zero = capability.scalar_invert(
        invert_params,
        build_scalar_unary_payload(&zero, ScalarUnaryPayloadOverrides),
    );
    let a_inv = capability
        .scalar_invert(
            invert_params,
            build_scalar_unary_payload(&a, ScalarUnaryPayloadOverrides),
        )
        .expect("nonzero scalar 17 is invertible modulo prime r");
    let inv_product = capability.scalar_mul(
        binary_params,
        build_scalar_binary_payload(&a, &a_inv, ScalarBinaryPayloadOverrides),
    );

    // Assert
    assert_eq!(sum_zero, zero);
    assert_eq!(sub_back, a);
    assert_eq!(dist_lhs, dist_rhs);
    assert_eq!(
        invert_zero,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bls12_381,
        })
    );
    assert_eq!(inv_product, one);
} // scalar_ring_arithmetic_and_inversion_enforce_prime_field_laws

struct DecodeScalarRefusalRow<'a> {
    case_name: &'static str,
    branch_tag: &'static str,
    params: DecodeScalarParams,
    payload: DecodeScalarPayload<'a>,
    expected_error: PairingCapabilityError,
}

/// Covers: CR-10, BRANCH-DECODE-SCALAR-INVALID-LENGTH, BRANCH-DECODE-SCALAR-NON-CANONICAL, BRANCH-DECODE-SCALAR-ZERO-DISALLOWED
/// Contract: decode_scalar refuses non-32-byte slices with InvalidScalarByteLength, unreduced >= r values with NonCanonicalScalar, and 0 under ScalarZeroPolicy::Reject with ZeroScalarDisallowed.
/// Arrange: Bls12_381ArkworksCapability and a table of wrong-length (31B, 33B), unreduced (r, 0xff..ff), and disallowed-zero rows built via build_decode_scalar_params and build_decode_scalar_payload.
/// Act: invoke decode_scalar on every staged refusal row.
/// Assert: every row returns Err equal to the exact expected whole PairingCapabilityError.
#[test]
fn decode_scalar_refuses_invalid_lengths_non_canonical_values_and_disallowed_zero() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let short = [0_u8; 31];
    let long = [0_u8; 33];
    let modulus = BLS12_381_SCALAR_MODULUS_BE;
    let max_bytes = [u8::MAX; SCALAR_CANONICAL_BYTES];
    let zero_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    let rows = [
        DecodeScalarRefusalRow {
            case_name: "short_31_bytes",
            branch_tag: "BRANCH-DECODE-SCALAR-INVALID-LENGTH",
            params: build_decode_scalar_params(DecodeScalarParamsOverrides::default()),
            payload: build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&short),
            }),
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 31,
            },
        },
        DecodeScalarRefusalRow {
            case_name: "long_33_bytes",
            branch_tag: "BRANCH-DECODE-SCALAR-INVALID-LENGTH",
            params: build_decode_scalar_params(DecodeScalarParamsOverrides::default()),
            payload: build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&long),
            }),
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 33,
            },
        },
        DecodeScalarRefusalRow {
            case_name: "equal_to_modulus_r",
            branch_tag: "BRANCH-DECODE-SCALAR-NON-CANONICAL",
            params: build_decode_scalar_params(DecodeScalarParamsOverrides::default()),
            payload: build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&modulus),
            }),
            expected_error: PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
        DecodeScalarRefusalRow {
            case_name: "all_ff_above_r",
            branch_tag: "BRANCH-DECODE-SCALAR-NON-CANONICAL",
            params: build_decode_scalar_params(DecodeScalarParamsOverrides::default()),
            payload: build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&max_bytes),
            }),
            expected_error: PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
        DecodeScalarRefusalRow {
            case_name: "zero_under_reject_policy",
            branch_tag: "BRANCH-DECODE-SCALAR-ZERO-DISALLOWED",
            params: build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            payload: build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&zero_bytes),
            }),
            expected_error: PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
    ];

    // Act
    let outcomes: Vec<_> = rows
        .iter()
        .map(|row| capability.decode_scalar(row.params, row.payload))
        .collect();

    // Assert
    for (row, outcome) in rows.into_iter().zip(outcomes) {
        assert_eq!(
            outcome,
            Err(row.expected_error),
            "{} ({})",
            row.case_name,
            row.branch_tag
        );
    }
} // decode_scalar_refuses_invalid_lengths_non_canonical_values_and_disallowed_zero

/// Covers: CR-10, BRANCH-DECODE-SCALAR-VALID, BRANCH-ENCODE-SCALAR
/// Contract: decode_scalar admits 0 under ScalarZeroPolicy::Allow and r - 1 under ScalarZeroPolicy::Reject, and encode_scalar serializes canonical 32-byte big-endian encodings matching -1 mod r.
/// Arrange: Bls12_381ArkworksCapability, zero bytes [0; 32], r - 1 bytes (BLS12_381_SCALAR_MODULUS_BE with low byte 0x00), scalar_zero, and -scalar_one.
/// Act: decode zero bytes under Allow, decode r - 1 bytes under Reject, and encode r - 1 via encode_scalar.
/// Assert: decoded zero equals scalar_zero, decoded r - 1 equals -scalar_one, and encode_scalar(r - 1).bytes equals r - 1 bytes.
#[test]
fn decode_scalar_and_encode_scalar_round_trip_canonical_boundary_residues() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let zero_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    let mut r_minus_one_bytes = BLS12_381_SCALAR_MODULUS_BE;
    r_minus_one_bytes[31] = 0x00;
    let expected_zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let expected_neg_one = capability.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&one, ScalarUnaryPayloadOverrides),
    );
    let allow_params = build_decode_scalar_params(DecodeScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Allow),
    });
    let reject_params = build_decode_scalar_params(DecodeScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });
    let encode_params = build_encode_scalar_params(EncodeScalarParamsOverrides);

    // Act
    let decoded_zero = capability
        .decode_scalar(
            allow_params,
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&zero_bytes),
            }),
        )
        .expect("0 is admitted under ScalarZeroPolicy::Allow");
    let decoded_r_minus_one = capability
        .decode_scalar(
            reject_params,
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&r_minus_one_bytes),
            }),
        )
        .expect("r - 1 is canonical and nonzero");
    let encoded_r_minus_one = capability.encode_scalar(
        encode_params,
        build_scalar_inspect_payload(&decoded_r_minus_one, ScalarInspectPayloadOverrides),
    );

    // Assert
    assert_eq!(decoded_zero, expected_zero);
    assert_eq!(decoded_r_minus_one, expected_neg_one);
    assert_eq!(encoded_r_minus_one.bytes, r_minus_one_bytes);
} // decode_scalar_and_encode_scalar_round_trip_canonical_boundary_residues

/// Covers: CR-10, BRANCH-DECODE-SECRET-SCALAR-REFUSED, BRANCH-DECODE-SECRET-SCALAR-VALID
/// Contract: decode_secret_scalar refuses wrong-length, unreduced >= r, and disallowed-zero SecretWrapper payloads and decodes valid 32-byte secret bytes into Fr matching public decode_scalar.
/// Arrange: Bls12_381ArkworksCapability, SecretWrappers holding 16-byte, modulus-r, zero, and valid r - 1 bytes, and Allow/Reject DecodeScalarParams.
/// Act: invoke decode_secret_scalar across all three refusal wrappers and the valid r - 1 wrapper.
/// Assert: the three invalid wrappers return InvalidScalarByteLength, NonCanonicalScalar, and ZeroScalarDisallowed respectively, and the valid wrapper decodes to r - 1 matching decode_scalar.
#[test]
fn decode_secret_scalar_enforces_canonicality_and_decodes_valid_secret_in_place() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let short_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x01_u8; 16]),
    });
    let non_canonical_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form()),
        secret_bytes: Some(BLS12_381_SCALAR_MODULUS_BE.to_vec()),
    });
    let zero_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form()),
        secret_bytes: Some(vec![0_u8; SCALAR_CANONICAL_BYTES]),
    });
    let mut valid_bytes = BLS12_381_SCALAR_MODULUS_BE;
    valid_bytes[31] = 0x00;
    let valid_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form()),
        secret_bytes: Some(valid_bytes.to_vec()),
    });
    let allow_params = build_decode_scalar_params(DecodeScalarParamsOverrides::default());
    let reject_params = build_decode_scalar_params(DecodeScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });
    let expected_scalar = capability
        .decode_scalar(
            reject_params,
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&valid_bytes),
            }),
        )
        .expect("r - 1 decodes cleanly");

    // Act
    let short_outcome = capability.decode_secret_scalar(
        allow_params,
        build_decode_secret_scalar_payload(&short_secret, DecodeSecretScalarPayloadOverrides),
    );
    let non_canonical_outcome = capability.decode_secret_scalar(
        allow_params,
        build_decode_secret_scalar_payload(
            &non_canonical_secret,
            DecodeSecretScalarPayloadOverrides,
        ),
    );
    let zero_outcome = capability.decode_secret_scalar(
        reject_params,
        build_decode_secret_scalar_payload(&zero_secret, DecodeSecretScalarPayloadOverrides),
    );
    let valid_outcome = capability.decode_secret_scalar(
        reject_params,
        build_decode_secret_scalar_payload(&valid_secret, DecodeSecretScalarPayloadOverrides),
    );

    // Assert
    assert_eq!(
        short_outcome,
        Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: SCALAR_CANONICAL_BYTES,
            actual_bytes: 16,
        })
    );
    assert_eq!(
        non_canonical_outcome,
        Err(PairingCapabilityError::NonCanonicalScalar {
            curve: PairingCurveIdentifier::Bls12_381,
        })
    );
    assert_eq!(
        zero_outcome,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bls12_381,
        })
    );
    assert_eq!(valid_outcome, Ok(expected_scalar));
} // decode_secret_scalar_enforces_canonicality_and_decodes_valid_secret_in_place
