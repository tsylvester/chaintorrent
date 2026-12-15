//! Unit tests for `Bn254Halo2CurvesPairing` `Fr` scalar field arithmetic, canonical codecs, wide reduction, and `SecretWrapper` custody.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use crate::pairing_trait::{
    BN254_SCALAR_MODULUS_BE, DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides,
    DecodeSecretScalarPayloadOverrides, EncodeSecretScalarParamsOverrides, IPairingCapability,
    PairingCapabilityError, PairingCurveIdentifier, ReduceSecretWideScalarPayloadOverrides,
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
    Bn254Halo2CurvesPairingConstructorParamsOverrides, Bn254Halo2CurvesScalarOverrides,
    build_bn254_halo2curves_pairing, build_bn254_halo2curves_scalar,
};

/// Covers: CR-10, E93, BRANCH-SCALAR-CONSTANTS, BRANCH-SCALAR-IS-ZERO-TRUE, BRANCH-SCALAR-IS-ZERO-FALSE, BRANCH-SCALAR-RING-ARITHMETIC, BRANCH-SCALAR-INVERT-ZERO-REFUSED, BRANCH-SCALAR-INVERT-NONZERO
/// Contract: Fr constants, constant-time zero detection, ring operations (-a, a+b, a-b, a*b), and inversion refuse 0 mod r and satisfy field laws on nonzero residues.
/// Arrange: Bn254Halo2CurvesPairing adapter and built scalars for seeds 9 and 15.
/// Act: evaluate scalar_zero, scalar_one, scalar_is_zero, scalar_neg, scalar_add, scalar_sub, scalar_mul, and scalar_invert on zero and nonzero inputs.
/// Assert: zero/one constants satisfy additive/multiplicative identities, -9 + 9 == 0, (9 + 15) - 15 == 9, 9 * 15 encodes to 135, invert(0) returns ZeroScalarDisallowed, and 9 * invert(9) == 1.
#[test]
fn scalar_constants_ring_arithmetic_and_inversion_satisfy_fr_field_contract() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let nine = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(9) });
    let fifteen =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(15) });
    let expected_product =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(135) });

    // Act
    let zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let one = capability.scalar_one(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let zero_flag = capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&zero, ScalarInspectPayloadOverrides),
    );
    let nonzero_flag = capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&nine, ScalarInspectPayloadOverrides),
    );
    let neg_nine = capability.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&nine, ScalarUnaryPayloadOverrides),
    );
    let cancelled = capability.scalar_add(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&nine, &neg_nine, ScalarBinaryPayloadOverrides),
    );
    let sum = capability.scalar_add(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&nine, &fifteen, ScalarBinaryPayloadOverrides),
    );
    let difference = capability.scalar_sub(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&sum, &fifteen, ScalarBinaryPayloadOverrides),
    );
    let product = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&nine, &fifteen, ScalarBinaryPayloadOverrides),
    );
    let zero_inv = capability.scalar_invert(
        build_scalar_invert_params(ScalarInvertParamsOverrides),
        build_scalar_unary_payload(&zero, ScalarUnaryPayloadOverrides),
    );
    let nine_inv = capability
        .scalar_invert(
            build_scalar_invert_params(ScalarInvertParamsOverrides),
            build_scalar_unary_payload(&nine, ScalarUnaryPayloadOverrides),
        )
        .expect("nonzero scalar 9 is invertible in Fr");
    let inv_check = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&nine, &nine_inv, ScalarBinaryPayloadOverrides),
    );

    // Assert
    assert!(zero_flag);
    assert!(!nonzero_flag);
    assert_eq!(cancelled, zero);
    assert_eq!(difference, nine);
    assert_eq!(product, expected_product);
    assert_eq!(
        zero_inv,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert_eq!(inv_check, one);
} // scalar_constants_ring_arithmetic_and_inversion_satisfy_fr_field_contract

/// Covers: CR-10, BRANCH-DECODE-SCALAR-INVALID-LENGTH, BRANCH-DECODE-SCALAR-NON-CANONICAL, BRANCH-DECODE-SCALAR-ZERO-DISALLOWED, BRANCH-DECODE-SCALAR-VALID, BRANCH-ENCODE-SCALAR-PUBLIC
/// Contract: decode_scalar and decode_secret_scalar enforce 32-byte length, canonical < r bounds, and ScalarZeroPolicy, and encode_scalar round-trips canonical 32-byte big-endian bytes.
/// Arrange: 31-byte/33-byte inputs, BN254_SCALAR_MODULUS_BE, [0_u8; 32], and canonical r - 1 bytes across public slices and SecretWrapper instances.
/// Act: invoke decode_scalar, decode_secret_scalar, and encode_scalar across each boundary case.
/// Assert: wrong lengths return InvalidScalarByteLength, >= r returns NonCanonicalScalar, zero under Reject returns ZeroScalarDisallowed, and valid zero (Allow) and r - 1 round-trip identically.
#[test]
fn decode_and_encode_scalar_enforce_width_modulus_and_zero_policy_across_public_and_secret_paths() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let short_bytes = [0_u8; 31];
    let long_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 33,
        }),
        secret_bytes: Some(vec![0_u8; 33]),
    });
    let modulus_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bn254.ephemeral_scalar_secret_form()),
        secret_bytes: Some(BN254_SCALAR_MODULUS_BE.to_vec()),
    });
    let zero_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    let zero_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bn254.ephemeral_scalar_secret_form()),
        secret_bytes: Some(zero_bytes.to_vec()),
    });
    let mut r_minus_one = BN254_SCALAR_MODULUS_BE;
    r_minus_one[31] = 0x00;
    let valid_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bn254.ephemeral_scalar_secret_form()),
        secret_bytes: Some(r_minus_one.to_vec()),
    });
    let allow_params = build_decode_scalar_params(DecodeScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Allow),
    });
    let reject_params = build_decode_scalar_params(DecodeScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });

    // Act
    let short_err = capability.decode_scalar(
        allow_params,
        build_decode_scalar_payload(DecodeScalarPayloadOverrides {
            bytes: Some(&short_bytes),
        }),
    );
    let long_secret_err = capability.decode_secret_scalar(
        allow_params,
        build_decode_secret_scalar_payload(&long_secret, DecodeSecretScalarPayloadOverrides),
    );
    let non_canonical_public_err = capability.decode_scalar(
        allow_params,
        build_decode_scalar_payload(DecodeScalarPayloadOverrides {
            bytes: Some(&BN254_SCALAR_MODULUS_BE),
        }),
    );
    let non_canonical_secret_err = capability.decode_secret_scalar(
        allow_params,
        build_decode_secret_scalar_payload(&modulus_secret, DecodeSecretScalarPayloadOverrides),
    );
    let zero_public_err = capability.decode_scalar(
        reject_params,
        build_decode_scalar_payload(DecodeScalarPayloadOverrides {
            bytes: Some(&zero_bytes),
        }),
    );
    let zero_secret_err = capability.decode_secret_scalar(
        reject_params,
        build_decode_secret_scalar_payload(&zero_secret, DecodeSecretScalarPayloadOverrides),
    );
    let zero_allowed = capability
        .decode_scalar(
            allow_params,
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&zero_bytes),
            }),
        )
        .expect("zero scalar decodes under ScalarZeroPolicy::Allow");
    let decoded_public = capability
        .decode_scalar(
            reject_params,
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&r_minus_one),
            }),
        )
        .expect("r - 1 decodes cleanly");
    let decoded_secret = capability
        .decode_secret_scalar(
            reject_params,
            build_decode_secret_scalar_payload(&valid_secret, DecodeSecretScalarPayloadOverrides),
        )
        .expect("r - 1 secret wrapper decodes cleanly");
    let encoded = capability.encode_scalar(
        build_encode_scalar_params(Default::default()),
        build_scalar_inspect_payload(&decoded_public, ScalarInspectPayloadOverrides),
    );

    // Assert
    assert_eq!(
        short_err,
        Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: SCALAR_CANONICAL_BYTES,
            actual_bytes: 31,
        })
    );
    assert_eq!(
        long_secret_err,
        Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: SCALAR_CANONICAL_BYTES,
            actual_bytes: 33,
        })
    );
    assert_eq!(
        non_canonical_public_err,
        Err(PairingCapabilityError::NonCanonicalScalar {
            curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert_eq!(
        non_canonical_secret_err,
        Err(PairingCapabilityError::NonCanonicalScalar {
            curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert_eq!(
        zero_public_err,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert_eq!(
        zero_secret_err,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert!(capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&zero_allowed, ScalarInspectPayloadOverrides),
    ));
    assert_eq!(decoded_public, decoded_secret);
    assert_eq!(encoded.bytes, r_minus_one);
} // decode_and_encode_scalar_enforce_width_modulus_and_zero_policy_across_public_and_secret_paths

/// Covers: CR-10, E93, BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH, BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED, BRANCH-REDUCE-WIDE-SCALAR-VALID, BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-REFUSED, BRANCH-ENCODE-SECRET-SCALAR-VALID
/// Contract: 64-byte wide scalar reduction enforces width and zero_policy across public/secret inputs, and encode_secret_scalar wraps 32-byte canonical bytes or propagates SecretWrapperError unchanged.
/// Arrange: 63-byte/65-byte wide inputs, 64-byte exact multiple of r, 64-byte r + 5 sample, and zero/oversized/mismatched/valid SecretFormDescriptor values.
/// Act: invoke reduce_wide_scalar, reduce_secret_wide_scalar, and encode_secret_scalar.
/// Assert: non-64B inputs return InvalidScalarByteLength, r mod r under Reject returns ZeroScalarDisallowed, r + 5 reduces to 5, custody refusals surface exact SecretWrapperError via Error::source, and valid custody wraps exact 32B scalar bytes.
#[test]
fn wide_scalar_reduction_and_secret_scalar_custody_enforce_bounds_and_preserve_wrapper_errors() {
    // Arrange
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let short_wide = [0_u8; 63];
    let long_wide_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 65,
        }),
        secret_bytes: Some(vec![0_u8; 65]),
    });
    let mut wide_r = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    wide_r[SCALAR_CANONICAL_BYTES..].copy_from_slice(&BN254_SCALAR_MODULUS_BE);
    let wide_r_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(wide_r.to_vec()),
    });
    let mut wide_r_plus_five = wide_r;
    wide_r_plus_five[63] = 0x06;
    let wide_r_plus_five_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(wide_r_plus_five.to_vec()),
    });
    let expected_five =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(5) });
    let allow_wide = build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Allow),
    });
    let reject_wide = build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });
    let zero_len_descriptor = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: 0,
    };
    let over_max_len = MAX_SECRET_BYTE_LENGTH
        .checked_add(1)
        .expect("MAX_SECRET_BYTE_LENGTH + 1 fits in usize");
    let over_max_descriptor = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: over_max_len,
    };
    let mismatch_descriptor = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: 16,
    };

    // Act
    let short_err = capability.reduce_wide_scalar(
        allow_wide,
        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
            wide_bytes: Some(&short_wide),
        }),
    );
    let long_secret_err = capability.reduce_secret_wide_scalar(
        allow_wide,
        build_reduce_secret_wide_scalar_payload(
            &long_wide_secret,
            ReduceSecretWideScalarPayloadOverrides,
        ),
    );
    let zero_wide_err = capability.reduce_wide_scalar(
        reject_wide,
        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
            wide_bytes: Some(&wide_r),
        }),
    );
    let zero_wide_secret_err = capability.reduce_secret_wide_scalar(
        reject_wide,
        build_reduce_secret_wide_scalar_payload(
            &wide_r_secret,
            ReduceSecretWideScalarPayloadOverrides,
        ),
    );
    let reduced_public = capability
        .reduce_wide_scalar(
            reject_wide,
            build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                wide_bytes: Some(&wide_r_plus_five),
            }),
        )
        .expect("r + 5 reduces to 5 != 0");
    let reduced_secret = capability
        .reduce_secret_wide_scalar(
            reject_wide,
            build_reduce_secret_wide_scalar_payload(
                &wide_r_plus_five_secret,
                ReduceSecretWideScalarPayloadOverrides,
            ),
        )
        .expect("secret r + 5 reduces to 5 != 0");
    let custody_zero_err = capability
        .encode_secret_scalar(
            build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(zero_len_descriptor),
            }),
            build_scalar_inspect_payload(&expected_five, ScalarInspectPayloadOverrides),
        )
        .expect_err("0-byte secret descriptor must be refused");
    let custody_over_err = capability
        .encode_secret_scalar(
            build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(over_max_descriptor),
            }),
            build_scalar_inspect_payload(&expected_five, ScalarInspectPayloadOverrides),
        )
        .expect_err("oversized secret descriptor must be refused");
    let custody_mismatch_err = capability
        .encode_secret_scalar(
            build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(mismatch_descriptor),
            }),
            build_scalar_inspect_payload(&expected_five, ScalarInspectPayloadOverrides),
        )
        .expect_err("16-byte secret descriptor must refuse 32-byte scalar");
    let wrapped_five = capability
        .encode_secret_scalar(
            build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides::default()),
            build_scalar_inspect_payload(&expected_five, ScalarInspectPayloadOverrides),
        )
        .expect("32-byte EphemeralPairingSecret wraps scalar cleanly");

    // Assert
    assert_eq!(
        short_err,
        Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
            actual_bytes: 63,
        })
    );
    assert_eq!(
        long_secret_err,
        Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
            actual_bytes: 65,
        })
    );
    assert_eq!(
        zero_wide_err,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert_eq!(
        zero_wide_secret_err,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert_eq!(reduced_public, expected_five);
    assert_eq!(reduced_secret, expected_five);
    assert_eq!(
        custody_zero_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::ZeroDeclaredByteLength,
        }
    );
    assert_eq!(
        custody_zero_err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied(),
        Some(SecretWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        custody_over_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: over_max_len,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
        }
    );
    assert_eq!(
        custody_mismatch_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 16,
                actual_byte_length: SCALAR_CANONICAL_BYTES,
            },
        }
    );
    assert_eq!(
        custody_mismatch_err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied(),
        Some(SecretWrapperError::ByteLengthMismatch {
            declared_byte_length: 16,
            actual_byte_length: SCALAR_CANONICAL_BYTES,
        })
    );
    assert_eq!(
        wrapped_five.form_descriptor(),
        PairingCurveIdentifier::Bn254.ephemeral_scalar_secret_form()
    );
    assert_eq!(
        wrapped_five.expose_secret_bytes(),
        capability
            .encode_scalar(
                build_encode_scalar_params(Default::default()),
                build_scalar_inspect_payload(&expected_five, ScalarInspectPayloadOverrides),
            )
            .bytes
    );
} // wide_scalar_reduction_and_secret_scalar_custody_enforce_bounds_and_preserve_wrapper_errors
