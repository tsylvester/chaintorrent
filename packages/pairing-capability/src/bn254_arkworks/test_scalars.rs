//! Unit tests proving `IPairingCapability` scalar field `Fr` constants, ring operations, inversion, canonical codecs, secret custody, and `64`-byte wide reduction on [`super::Bn254ArkworksPairingCapability`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};

use crate::pairing_trait::{
    BN254_SCALAR_MODULUS_BE, DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides,
    DecodeSecretScalarPayloadOverrides, EncodeScalarParamsOverrides,
    EncodeSecretScalarParamsOverrides, IPairingCapability, PairingCapabilityError,
    PairingCurveIdentifier, ReduceSecretWideScalarPayloadOverrides, ReduceWideScalarParams,
    ReduceWideScalarParamsOverrides, ReduceWideScalarPayloadOverrides, SCALAR_CANONICAL_BYTES,
    ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides, ScalarConstantParamsOverrides,
    ScalarConstantPayloadOverrides, ScalarInspectParamsOverrides, ScalarInspectPayloadOverrides,
    ScalarInvertParamsOverrides, ScalarUnaryParamsOverrides, ScalarUnaryPayloadOverrides,
    ScalarZeroPolicy, WIDE_SCALAR_REDUCTION_BYTES, build_decode_scalar_params,
    build_decode_scalar_payload, build_decode_secret_scalar_payload, build_encode_scalar_params,
    build_encode_secret_scalar_params, build_reduce_secret_wide_scalar_payload,
    build_reduce_wide_scalar_params, build_reduce_wide_scalar_payload, build_scalar_binary_params,
    build_scalar_binary_payload, build_scalar_constant_params, build_scalar_constant_payload,
    build_scalar_inspect_params, build_scalar_inspect_payload, build_scalar_invert_params,
    build_scalar_unary_params, build_scalar_unary_payload,
};

use super::{
    Bn254ArkworksPairingCapabilityConstructorParamsOverrides, Bn254ArkworksScalar,
    Bn254ArkworksScalarOverrides, build_bn254_arkworks_pairing_capability,
    build_bn254_arkworks_scalar,
};

fn subtract_one_be_32(modulus: [u8; SCALAR_CANONICAL_BYTES]) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut out = modulus;
    for byte in out.iter_mut().rev() {
        if let Some(decremented) = byte.checked_sub(1) {
            *byte = decremented;
            break;
        }
        *byte = u8::MAX;
    }
    out
}

/// Covers: CR-10, BRANCH-SCALAR-CONSTANTS, BRANCH-SCALAR-IS-ZERO-TRUE, BRANCH-SCALAR-IS-ZERO-FALSE, BRANCH-ENCODE-SCALAR-PUBLIC
/// Contract: scalar_zero and scalar_one return 0 mod r and 1 mod r, scalar_is_zero classifies zero vs nonzero in constant time, and encode_scalar serializes canonical 32-byte big-endian representations.
/// Arrange: Bn254ArkworksPairingCapability and expected 32-byte encodings for 0 and 1.
/// Act: obtain scalar_zero and scalar_one, evaluate scalar_is_zero on both, and serialize both via encode_scalar.
/// Assert: scalar_is_zero is true on zero and false on one, zero != one, and encoded bytes match [0; 32] and [0..0, 1].
#[test]
fn bn254_arkworks_scalar_constants_zero_detection_and_public_encoding_hold() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let expected_zero = [0_u8; SCALAR_CANONICAL_BYTES];
    let mut expected_one = [0_u8; SCALAR_CANONICAL_BYTES];
    expected_one[31] = 1_u8;

    // Act
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let zero_is_zero = capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&zero, ScalarInspectPayloadOverrides),
    );
    let one_is_zero = capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&one, ScalarInspectPayloadOverrides),
    );
    let encoded_zero = capability.encode_scalar(
        build_encode_scalar_params(EncodeScalarParamsOverrides),
        build_scalar_inspect_payload(&zero, ScalarInspectPayloadOverrides),
    );
    let encoded_one = capability.encode_scalar(
        build_encode_scalar_params(EncodeScalarParamsOverrides),
        build_scalar_inspect_payload(&one, ScalarInspectPayloadOverrides),
    );

    // Assert
    assert!(zero_is_zero);
    assert!(!one_is_zero);
    assert_ne!(zero, one);
    assert_eq!(encoded_zero.bytes, expected_zero);
    assert_eq!(encoded_one.bytes, expected_one);
} // bn254_arkworks_scalar_constants_zero_detection_and_public_encoding_hold

/// Covers: CR-10, BRANCH-SCALAR-RING-ARITHMETIC, BRANCH-SCALAR-INVERT-ZERO-REFUSED, BRANCH-SCALAR-INVERT-NONZERO
/// Contract: scalar_neg, scalar_add, scalar_sub, and scalar_mul satisfy Fr ring laws modulo r, while scalar_invert refuses 0 mod r and computes a^{-1} mod r for nonzero residues.
/// Arrange: capability, zero and one constants, and distinct nonzero scalars a = 29, b = 41, c = 53.
/// Act: evaluate negation, wrap-around addition/subtraction, multiplication/distributivity, scalar_invert(0), and scalar_invert(a).
/// Assert: a + (-a) == 0, (a + b) - b == a, -1 encodes to r - 1, a * (b + c) == a*b + a*c, scalar_invert(0) returns Err(ZeroScalarDisallowed { curve: Bn254 }), and a * a^{-1} == 1.
#[test]
fn bn254_arkworks_scalar_ring_arithmetic_and_inversion_hold() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let a = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(29) });
    let b = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(41) });
    let c = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(53) });
    let expected_r_minus_one = subtract_one_be_32(BN254_SCALAR_MODULUS_BE);

    let bin_params = build_scalar_binary_params(ScalarBinaryParamsOverrides);
    let unary_params = build_scalar_unary_params(ScalarUnaryParamsOverrides);

    // Act
    let neg_a = capability.scalar_neg(
        unary_params,
        build_scalar_unary_payload(&a, ScalarUnaryPayloadOverrides),
    );
    let sum_cancel = capability.scalar_add(
        bin_params,
        build_scalar_binary_payload(&a, &neg_a, ScalarBinaryPayloadOverrides),
    );
    let a_plus_b = capability.scalar_add(
        bin_params,
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );
    let diff_back = capability.scalar_sub(
        bin_params,
        build_scalar_binary_payload(&a_plus_b, &b, ScalarBinaryPayloadOverrides),
    );
    let neg_one = capability.scalar_neg(
        unary_params,
        build_scalar_unary_payload(&one, ScalarUnaryPayloadOverrides),
    );
    let encoded_neg_one = capability.encode_scalar(
        build_encode_scalar_params(EncodeScalarParamsOverrides),
        build_scalar_inspect_payload(&neg_one, ScalarInspectPayloadOverrides),
    );
    let b_plus_c = capability.scalar_add(
        bin_params,
        build_scalar_binary_payload(&b, &c, ScalarBinaryPayloadOverrides),
    );
    let dist_lhs = capability.scalar_mul(
        bin_params,
        build_scalar_binary_payload(&a, &b_plus_c, ScalarBinaryPayloadOverrides),
    );
    let ab = capability.scalar_mul(
        bin_params,
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );
    let ac = capability.scalar_mul(
        bin_params,
        build_scalar_binary_payload(&a, &c, ScalarBinaryPayloadOverrides),
    );
    let dist_rhs = capability.scalar_add(
        bin_params,
        build_scalar_binary_payload(&ab, &ac, ScalarBinaryPayloadOverrides),
    );
    let invert_zero = capability.scalar_invert(
        build_scalar_invert_params(ScalarInvertParamsOverrides),
        build_scalar_unary_payload(&zero, ScalarUnaryPayloadOverrides),
    );
    let a_inv = capability
        .scalar_invert(
            build_scalar_invert_params(ScalarInvertParamsOverrides),
            build_scalar_unary_payload(&a, ScalarUnaryPayloadOverrides),
        )
        .expect("nonzero scalar 29 is invertible in Fr");
    let inv_product = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&a, &a_inv, ScalarBinaryPayloadOverrides),
    );

    // Assert
    assert_eq!(sum_cancel, zero);
    assert_eq!(diff_back, a);
    assert_eq!(encoded_neg_one.bytes, expected_r_minus_one);
    assert_eq!(dist_lhs, dist_rhs);
    assert_eq!(
        invert_zero,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert_eq!(inv_product, one);
} // bn254_arkworks_scalar_ring_arithmetic_and_inversion_hold

struct ScalarDecodeCase<'a> {
    case_name: &'static str,
    branch_tag: &'static str,
    zero_policy: ScalarZeroPolicy,
    bytes: &'a [u8],
    expected_error: Option<PairingCapabilityError>,
}

/// Covers: CR-10, BRANCH-DECODE-SCALAR-INVALID-LENGTH, BRANCH-DECODE-SCALAR-NON-CANONICAL, BRANCH-DECODE-SCALAR-ZERO-DISALLOWED, BRANCH-DECODE-SCALAR-VALID
/// Contract: decode_scalar and decode_secret_scalar refuse non-32-byte slices, unreduced >= r inputs, and disallowed zero scalars while admitting canonical < r residues across public and SecretWrapper paths.
/// Arrange: capability, boundary byte slices (31B, 33B, modulus r, r + 1, 0xff..ff, [0; 32], r - 1), and matching SecretWrapper instances.
/// Act: evaluate decode_scalar and decode_secret_scalar across all refusal and valid boundary cases.
/// Assert: every refusal case returns its exact PairingCapabilityError and valid zero (under Allow) and r - 1 (under Reject) decode identically across public and secret paths.
#[test]
fn bn254_arkworks_decode_scalar_and_secret_scalar_enforce_length_modulus_and_zero_policy() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let short_31 = [0_u8; 31];
    let long_33 = [0_u8; 33];
    let exact_r = BN254_SCALAR_MODULUS_BE;
    let mut r_plus_one = BN254_SCALAR_MODULUS_BE;
    r_plus_one[31] = 2_u8;
    let max_u256 = [u8::MAX; SCALAR_CANONICAL_BYTES];
    let zero_32 = [0_u8; SCALAR_CANONICAL_BYTES];
    let r_minus_one = subtract_one_be_32(BN254_SCALAR_MODULUS_BE);

    let cases = [
        ScalarDecodeCase {
            case_name: "short_31_bytes",
            branch_tag: "BRANCH-DECODE-SCALAR-INVALID-LENGTH",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &short_31,
            expected_error: Some(PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 31,
            }),
        },
        ScalarDecodeCase {
            case_name: "long_33_bytes",
            branch_tag: "BRANCH-DECODE-SCALAR-INVALID-LENGTH",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &long_33,
            expected_error: Some(PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 33,
            }),
        },
        ScalarDecodeCase {
            case_name: "unreduced_exact_modulus_r",
            branch_tag: "BRANCH-DECODE-SCALAR-NON-CANONICAL",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &exact_r,
            expected_error: Some(PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bn254,
            }),
        },
        ScalarDecodeCase {
            case_name: "unreduced_r_plus_one",
            branch_tag: "BRANCH-DECODE-SCALAR-NON-CANONICAL",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &r_plus_one,
            expected_error: Some(PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bn254,
            }),
        },
        ScalarDecodeCase {
            case_name: "unreduced_all_ff",
            branch_tag: "BRANCH-DECODE-SCALAR-NON-CANONICAL",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &max_u256,
            expected_error: Some(PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bn254,
            }),
        },
        ScalarDecodeCase {
            case_name: "zero_disallowed_under_reject",
            branch_tag: "BRANCH-DECODE-SCALAR-ZERO-DISALLOWED",
            zero_policy: ScalarZeroPolicy::Reject,
            bytes: &zero_32,
            expected_error: Some(PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }),
        },
        ScalarDecodeCase {
            case_name: "zero_admitted_under_allow",
            branch_tag: "BRANCH-DECODE-SCALAR-VALID",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &zero_32,
            expected_error: None,
        },
        ScalarDecodeCase {
            case_name: "r_minus_one_admitted_under_reject",
            branch_tag: "BRANCH-DECODE-SCALAR-VALID",
            zero_policy: ScalarZeroPolicy::Reject,
            bytes: &r_minus_one,
            expected_error: None,
        },
    ];

    // Act & Assert
    for case in cases {
        // Arrange
        let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: case.bytes.len(),
            }),
            secret_bytes: Some(case.bytes.to_vec()),
        });
        let params = build_decode_scalar_params(DecodeScalarParamsOverrides {
            zero_policy: Some(case.zero_policy),
        });

        // Act
        let public_outcome = capability.decode_scalar(
            params,
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(case.bytes),
            }),
        );
        let secret_outcome = capability.decode_secret_scalar(
            params,
            build_decode_secret_scalar_payload(&secret, DecodeSecretScalarPayloadOverrides),
        );

        // Assert
        let label = format!("{} ({})", case.case_name, case.branch_tag);
        match case.expected_error {
            Some(expected_err) => {
                assert_eq!(public_outcome, Err(expected_err), "{label}");
                assert_eq!(secret_outcome, Err(expected_err), "{label}");
            }
            None => {
                let decoded_pub = public_outcome.expect(&label);
                let decoded_sec = secret_outcome.expect(&label);
                assert_eq!(decoded_pub, decoded_sec, "{label}");
                let reencoded = capability.encode_scalar(
                    build_encode_scalar_params(EncodeScalarParamsOverrides),
                    build_scalar_inspect_payload(&decoded_pub, ScalarInspectPayloadOverrides),
                );
                assert_eq!(reencoded.bytes.as_slice(), case.bytes, "{label}");
            }
        }
    }
} // bn254_arkworks_decode_scalar_and_secret_scalar_enforce_length_modulus_and_zero_policy

struct WideScalarReduceCase<'a> {
    case_name: &'static str,
    branch_tag: &'static str,
    params: ReduceWideScalarParams,
    wide_bytes: &'a [u8],
    secret: SecretWrapper,
    expected_outcome: Result<Bn254ArkworksScalar, PairingCapabilityError>,
}

/// Covers: CR-10, BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH, BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED, BRANCH-REDUCE-WIDE-SCALAR-VALID
/// Contract: reduce_wide_scalar and reduce_secret_wide_scalar refuse non-64-byte slices and zero residues under ScalarZeroPolicy::Reject while reducing 64-byte big-endian integers modulo r consistently across public and SecretWrapper paths.
/// Arrange: capability, 63-byte and 65-byte invalid slices, 64-byte exact multiple of r, and 64-byte nonzero sample (hi = 17, lo = 31) with matching SecretWrapper instances and Fr reference values 0 and (17 * 2^256 + 31) mod r.
/// Act: evaluate reduce_wide_scalar and reduce_secret_wide_scalar across all five wrong-length, zero-multiple (Reject and Allow), and nonzero 64-byte cases.
/// Assert: 63B/65B return InvalidScalarByteLength, r under Reject returns ZeroScalarDisallowed, r under Allow returns 0, and (17 * 2^256 + 31) mod r matches Fr ring evaluation across both public and secret paths.
#[test]
fn bn254_arkworks_reduce_wide_scalar_and_secret_wide_scalar_enforce_bounds_and_modular_reduction() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let short_63 = [0_u8; 63];
    let long_65 = [0_u8; 65];
    let mut wide_r = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    wide_r[SCALAR_CANONICAL_BYTES..].copy_from_slice(&BN254_SCALAR_MODULUS_BE);
    let mut wide_nonzero = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    wide_nonzero[31] = 17_u8;
    wide_nonzero[63] = 31_u8;

    let mut two_pow_128_be = [0_u8; SCALAR_CANONICAL_BYTES];
    two_pow_128_be[15] = 1_u8;
    let two_pow_128 = capability
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides::default()),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&two_pow_128_be),
            }),
        )
        .expect("2^128 < r");
    let bin_params = build_scalar_binary_params(ScalarBinaryParamsOverrides);
    let two_pow_256 = capability.scalar_mul(
        bin_params,
        build_scalar_binary_payload(&two_pow_128, &two_pow_128, ScalarBinaryPayloadOverrides),
    );
    let hi_17 = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(17) });
    let lo_31 = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(31) });
    let hi_term = capability.scalar_mul(
        bin_params,
        build_scalar_binary_payload(&hi_17, &two_pow_256, ScalarBinaryPayloadOverrides),
    );
    let expected_reduced = capability.scalar_add(
        bin_params,
        build_scalar_binary_payload(&hi_term, &lo_31, ScalarBinaryPayloadOverrides),
    );
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );

    let cases = [
        WideScalarReduceCase {
            case_name: "short_63_bytes",
            branch_tag: "BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH",
            params: build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides::default()),
            wide_bytes: &short_63,
            secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: short_63.len(),
                }),
                secret_bytes: Some(short_63.to_vec()),
            }),
            expected_outcome: Err(PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
                actual_bytes: 63,
            }),
        },
        WideScalarReduceCase {
            case_name: "long_65_bytes",
            branch_tag: "BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH",
            params: build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides::default()),
            wide_bytes: &long_65,
            secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: long_65.len(),
                }),
                secret_bytes: Some(long_65.to_vec()),
            }),
            expected_outcome: Err(PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
                actual_bytes: 65,
            }),
        },
        WideScalarReduceCase {
            case_name: "multiple_of_r_disallowed_under_reject",
            branch_tag: "BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED",
            params: build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            wide_bytes: &wide_r,
            secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
                }),
                secret_bytes: Some(wide_r.to_vec()),
            }),
            expected_outcome: Err(PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }),
        },
        WideScalarReduceCase {
            case_name: "multiple_of_r_admitted_under_allow",
            branch_tag: "BRANCH-REDUCE-WIDE-SCALAR-VALID",
            params: build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides::default()),
            wide_bytes: &wide_r,
            secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
                }),
                secret_bytes: Some(wide_r.to_vec()),
            }),
            expected_outcome: Ok(zero),
        },
        WideScalarReduceCase {
            case_name: "nonzero_64_byte_hi_17_lo_31",
            branch_tag: "BRANCH-REDUCE-WIDE-SCALAR-VALID",
            params: build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            wide_bytes: &wide_nonzero,
            secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
                }),
                secret_bytes: Some(wide_nonzero.to_vec()),
            }),
            expected_outcome: Ok(expected_reduced),
        },
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|case| {
            let public_outcome = capability.reduce_wide_scalar(
                case.params,
                build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                    wide_bytes: Some(case.wide_bytes),
                }),
            );
            let secret_outcome = capability.reduce_secret_wide_scalar(
                case.params,
                build_reduce_secret_wide_scalar_payload(
                    &case.secret,
                    ReduceSecretWideScalarPayloadOverrides,
                ),
            );
            (case, public_outcome, secret_outcome)
        })
        .collect();

    // Assert
    for (case, public_outcome, secret_outcome) in outcomes {
        let label = format!("{} ({})", case.case_name, case.branch_tag);
        assert_eq!(public_outcome, case.expected_outcome, "{label} public");
        assert_eq!(secret_outcome, case.expected_outcome, "{label} secret");
    }
} // bn254_arkworks_reduce_wide_scalar_and_secret_wide_scalar_enforce_bounds_and_modular_reduction

/// Covers: CR-10, BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-REFUSED, BRANCH-ENCODE-SECRET-SCALAR-VALID
/// Contract: encode_secret_scalar maps SecretWrapper::try_new refusals (0, > MAX_SECRET_BYTE_LENGTH, != 32) unchanged with intact Error::source and wraps canonical 32-byte scalars when declared_byte_length == 32.
/// Arrange: capability, sample scalar (seed 73), invalid SecretFormDescriptors (0, MAX + 1, 48), and valid 32-byte EphemeralPairingSecret form descriptor.
/// Act: invoke encode_secret_scalar with each invalid form descriptor and with the valid 32-byte form descriptor.
/// Assert: invalid descriptors return Err(PairingCapabilityError::SecretWrapper { source }) whose Error::source downcasts to the exact SecretWrapperError, and the valid descriptor returns Ok(SecretWrapper) matching encode_scalar bytes.
#[test]
fn bn254_arkworks_encode_secret_scalar_maps_custody_refusals_and_emits_32_byte_wrapper() {
    // Arrange
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let sample = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(73) });
    let expected_public = capability.encode_scalar(
        build_encode_scalar_params(EncodeScalarParamsOverrides),
        build_scalar_inspect_payload(&sample, ScalarInspectPayloadOverrides),
    );
    let refusal_descriptors = [
        (
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 0,
            },
            SecretWrapperError::ZeroDeclaredByteLength,
        ),
        (
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: MAX_SECRET_BYTE_LENGTH + 1,
            },
            SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: MAX_SECRET_BYTE_LENGTH + 1,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
        ),
        (
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 48,
            },
            SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 48,
                actual_byte_length: SCALAR_CANONICAL_BYTES,
            },
        ),
    ];
    let valid_form = PairingCurveIdentifier::Bn254.ephemeral_scalar_secret_form();

    // Act
    let valid_wrapper = capability
        .encode_secret_scalar(
            build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides::default()),
            build_scalar_inspect_payload(&sample, ScalarInspectPayloadOverrides),
        )
        .expect("32-byte EphemeralPairingSecret succeeds");

    // Assert
    for (bad_form, expected_inner) in refusal_descriptors {
        let err = capability
            .encode_secret_scalar(
                build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                    form_descriptor: Some(bad_form),
                }),
                build_scalar_inspect_payload(&sample, ScalarInspectPayloadOverrides),
            )
            .expect_err("mismatched SecretFormDescriptor must fail");
        assert_eq!(
            err,
            PairingCapabilityError::SecretWrapper {
                source: expected_inner,
            }
        );
        let downcast = err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied();
        assert_eq!(downcast, Some(expected_inner));
    }
    assert_eq!(valid_wrapper.form_descriptor(), valid_form);
    assert_eq!(valid_wrapper.expose_secret_bytes(), expected_public.bytes);
} // bn254_arkworks_encode_secret_scalar_maps_custody_refusals_and_emits_32_byte_wrapper
