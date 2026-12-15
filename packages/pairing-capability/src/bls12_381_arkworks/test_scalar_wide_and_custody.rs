//! Unit tests proving `64`-byte `reduce_wide_scalar`, `reduce_secret_wide_scalar`, and `encode_secret_scalar` `SecretWrapper` custody handling for [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use crate::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides,
    EncodeScalarParamsOverrides, EncodeSecretScalarParams, EncodeSecretScalarParamsOverrides,
    IPairingCapability, PairingCapabilityError, PairingCurveIdentifier,
    ReduceSecretWideScalarPayloadOverrides, ReduceWideScalarParams,
    ReduceWideScalarParamsOverrides, ReduceWideScalarPayload, ReduceWideScalarPayloadOverrides,
    SCALAR_CANONICAL_BYTES, ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides,
    ScalarConstantParamsOverrides, ScalarConstantPayloadOverrides, ScalarInspectPayloadOverrides,
    ScalarZeroPolicy, WIDE_SCALAR_REDUCTION_BYTES, build_decode_scalar_params,
    build_decode_scalar_payload, build_encode_scalar_params, build_encode_secret_scalar_params,
    build_reduce_secret_wide_scalar_payload, build_reduce_wide_scalar_params,
    build_reduce_wide_scalar_payload, build_scalar_binary_params, build_scalar_binary_payload,
    build_scalar_constant_params, build_scalar_constant_payload, build_scalar_inspect_payload,
};

use super::mock::{
    Bls12_381ArkworksConstructorParamsOverrides, Bls12_381ArkworksScalarOverrides,
    build_bls12_381_arkworks_capability, build_bls12_381_arkworks_scalar,
};

struct ReduceWideRefusalRow<'a> {
    case_name: &'static str,
    branch_tag: &'static str,
    params: ReduceWideScalarParams,
    payload: ReduceWideScalarPayload<'a>,
    expected_error: PairingCapabilityError,
}

/// Covers: CR-10, BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH, BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED, BRANCH-REDUCE-WIDE-SCALAR-VALID
/// Contract: reduce_wide_scalar refuses non-64-byte slices and multiples of r under ScalarZeroPolicy::Reject, admits multiples of r under Allow, and reduces 64-byte big-endian integers to (hi * 2^256 + lo) mod r.
/// Arrange: Bls12_381ArkworksCapability, 63-byte/65-byte slices, 64-byte modulus r slice, and 64-byte wide sample with hi = 5 and lo = 13 alongside algebraic reference hi * 2^256 + lo mod r.
/// Act: invoke reduce_wide_scalar across the refusal rows, the Allow-zero row, and the (5, 13) 64-byte wide integer.
/// Assert: refusal rows return exact InvalidScalarByteLength or ZeroScalarDisallowed, r under Allow returns scalar_zero, and (5, 13) reduces to hi * 2^256 + lo mod r.
#[test]
fn reduce_wide_scalar_enforces_64_byte_width_zero_policy_and_exact_mod_r_reduction() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let short_wide = [0_u8; 63];
    let long_wide = [0_u8; 65];
    let mut modulus_wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    modulus_wide[SCALAR_CANONICAL_BYTES..].copy_from_slice(&BLS12_381_SCALAR_MODULUS_BE);
    let mut wide_sample = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    wide_sample[31] = 5;
    wide_sample[63] = 13;
    let mut two_pow_128_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    two_pow_128_bytes[15] = 1;
    let reject_decode = build_decode_scalar_params(DecodeScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });
    let two_pow_128 = capability
        .decode_scalar(
            reject_decode,
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&two_pow_128_bytes),
            }),
        )
        .expect("2^128 < r decodes cleanly");
    let binary_params = build_scalar_binary_params(ScalarBinaryParamsOverrides);
    let two_pow_256 = capability.scalar_mul(
        binary_params,
        build_scalar_binary_payload(&two_pow_128, &two_pow_128, ScalarBinaryPayloadOverrides),
    );
    let hi = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(5) });
    let lo = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(13) });
    let hi_shifted = capability.scalar_mul(
        binary_params,
        build_scalar_binary_payload(&hi, &two_pow_256, ScalarBinaryPayloadOverrides),
    );
    let expected_reduced = capability.scalar_add(
        binary_params,
        build_scalar_binary_payload(&hi_shifted, &lo, ScalarBinaryPayloadOverrides),
    );
    let expected_zero = capability.scalar_zero(
        build_scalar_constant_params(ScalarConstantParamsOverrides),
        build_scalar_constant_payload(ScalarConstantPayloadOverrides),
    );
    let allow_wide = build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Allow),
    });
    let reject_wide = build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });
    let refusal_rows = [
        ReduceWideRefusalRow {
            case_name: "short_63_bytes",
            branch_tag: "BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH",
            params: allow_wide,
            payload: build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                wide_bytes: Some(&short_wide),
            }),
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
                actual_bytes: 63,
            },
        },
        ReduceWideRefusalRow {
            case_name: "long_65_bytes",
            branch_tag: "BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH",
            params: allow_wide,
            payload: build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                wide_bytes: Some(&long_wide),
            }),
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
                actual_bytes: 65,
            },
        },
        ReduceWideRefusalRow {
            case_name: "multiple_of_r_under_reject",
            branch_tag: "BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED",
            params: reject_wide,
            payload: build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                wide_bytes: Some(&modulus_wide),
            }),
            expected_error: PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_rows
        .iter()
        .map(|row| capability.reduce_wide_scalar(row.params, row.payload))
        .collect();
    let allowed_zero = capability.reduce_wide_scalar(
        allow_wide,
        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
            wide_bytes: Some(&modulus_wide),
        }),
    );
    let reduced_valid = capability.reduce_wide_scalar(
        reject_wide,
        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
            wide_bytes: Some(&wide_sample),
        }),
    );

    // Assert
    for (row, outcome) in refusal_rows.into_iter().zip(refusal_outcomes) {
        assert_eq!(
            outcome,
            Err(row.expected_error),
            "{} ({})",
            row.case_name,
            row.branch_tag
        );
    }
    assert_eq!(allowed_zero, Ok(expected_zero));
    assert_eq!(reduced_valid, Ok(expected_reduced));
} // reduce_wide_scalar_enforces_64_byte_width_zero_policy_and_exact_mod_r_reduction

/// Covers: CR-10, BRANCH-REDUCE-SECRET-WIDE-SCALAR-REFUSED, BRANCH-REDUCE-SECRET-WIDE-SCALAR-VALID
/// Contract: reduce_secret_wide_scalar refuses non-64-byte and disallowed-zero SecretWrappers and reduces valid 64-byte secret integers identically to reduce_wide_scalar.
/// Arrange: Bls12_381ArkworksCapability, 32-byte SecretWrapper, 64-byte modulus-r SecretWrapper, and 64-byte nonzero SecretWrapper (hi = 9, lo = 21).
/// Act: invoke reduce_secret_wide_scalar on both refusal wrappers and the valid 64-byte wrapper alongside public reduce_wide_scalar.
/// Assert: 32-byte wrapper returns InvalidScalarByteLength, modulus-r wrapper under Reject returns ZeroScalarDisallowed, and valid 64-byte wrapper matches reduce_wide_scalar.
#[test]
fn reduce_secret_wide_scalar_refuses_invalid_inputs_and_matches_public_reduction() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let short_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form()),
        secret_bytes: Some(vec![0x01_u8; SCALAR_CANONICAL_BYTES]),
    });
    let mut modulus_wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    modulus_wide[SCALAR_CANONICAL_BYTES..].copy_from_slice(&BLS12_381_SCALAR_MODULUS_BE);
    let modulus_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(modulus_wide.to_vec()),
    });
    let mut valid_wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    valid_wide[31] = 9;
    valid_wide[63] = 21;
    let valid_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(valid_wide.to_vec()),
    });
    let allow_params = build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides::default());
    let reject_params = build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });
    let expected = capability
        .reduce_wide_scalar(
            reject_params,
            build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                wide_bytes: Some(&valid_wide),
            }),
        )
        .expect("64-byte nonzero integer reduces cleanly");

    // Act
    let short_outcome = capability.reduce_secret_wide_scalar(
        allow_params,
        build_reduce_secret_wide_scalar_payload(
            &short_secret,
            ReduceSecretWideScalarPayloadOverrides,
        ),
    );
    let zero_outcome = capability.reduce_secret_wide_scalar(
        reject_params,
        build_reduce_secret_wide_scalar_payload(
            &modulus_secret,
            ReduceSecretWideScalarPayloadOverrides,
        ),
    );
    let valid_outcome = capability.reduce_secret_wide_scalar(
        reject_params,
        build_reduce_secret_wide_scalar_payload(
            &valid_secret,
            ReduceSecretWideScalarPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        short_outcome,
        Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
            actual_bytes: SCALAR_CANONICAL_BYTES,
        })
    );
    assert_eq!(
        zero_outcome,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bls12_381,
        })
    );
    assert_eq!(valid_outcome, Ok(expected));
} // reduce_secret_wide_scalar_refuses_invalid_inputs_and_matches_public_reduction

struct SecretCustodyFailureRow {
    case_name: &'static str,
    branch_tag: &'static str,
    params: EncodeSecretScalarParams,
    expected_inner: SecretWrapperError,
}

/// Covers: CR-10, BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-FAILURE, BRANCH-ENCODE-SECRET-SCALAR-VALID
/// Contract: encode_secret_scalar wraps SecretWrapperError refusals unchanged (recoverable via Error::source) when form_descriptor violates 32-byte bounds, and wraps canonical 32-byte big-endian bytes into SecretWrapper when valid.
/// Arrange: Bls12_381ArkworksCapability, built scalar (seed 31), three invalid EncodeSecretScalarParams rows (declared length 0, MAX + 1, and 16), and valid 32-byte BLS12-381 scalar EncodeSecretScalarParams.
/// Act: invoke encode_secret_scalar across all three custody-failure rows and the valid 32-byte form_descriptor alongside encode_scalar.
/// Assert: each invalid row returns PairingCapabilityError::SecretWrapper { source } with Error::source() downcasting to expected_inner, and valid output matches form_descriptor and encode_scalar bytes.
#[test]
fn encode_secret_scalar_surfaces_custody_refusals_and_wraps_valid_canonical_bytes() {
    // Arrange
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    let scalar =
        build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(31) });
    let over_max = MAX_SECRET_BYTE_LENGTH + 1;
    let failure_rows = [
        SecretCustodyFailureRow {
            case_name: "zero_declared_byte_length",
            branch_tag: "BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-FAILURE",
            params: build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: 0,
                }),
            }),
            expected_inner: SecretWrapperError::ZeroDeclaredByteLength,
        },
        SecretCustodyFailureRow {
            case_name: "declared_length_exceeds_maximum",
            branch_tag: "BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-FAILURE",
            params: build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: over_max,
                }),
            }),
            expected_inner: SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: over_max,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
        },
        SecretCustodyFailureRow {
            case_name: "byte_length_mismatch_16",
            branch_tag: "BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-FAILURE",
            params: build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                    declared_byte_length: 16,
                }),
            }),
            expected_inner: SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 16,
                actual_byte_length: SCALAR_CANONICAL_BYTES,
            },
        },
    ];
    let valid_descriptor = PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form();
    let valid_params = build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
        form_descriptor: Some(valid_descriptor),
    });
    let expected_public = capability.encode_scalar(
        build_encode_scalar_params(EncodeScalarParamsOverrides),
        build_scalar_inspect_payload(&scalar, ScalarInspectPayloadOverrides),
    );

    // Act
    let failure_outcomes: Vec<_> = failure_rows
        .iter()
        .map(|row| {
            capability.encode_secret_scalar(
                row.params,
                build_scalar_inspect_payload(&scalar, ScalarInspectPayloadOverrides),
            )
        })
        .collect();
    let valid_wrapper = capability
        .encode_secret_scalar(
            valid_params,
            build_scalar_inspect_payload(&scalar, ScalarInspectPayloadOverrides),
        )
        .expect("32-byte EphemeralPairingSecret form descriptor accepts canonical scalar bytes");

    // Assert
    for (row, outcome) in failure_rows.into_iter().zip(failure_outcomes) {
        let err = outcome.expect_err("invalid SecretFormDescriptor must fail custody check");
        assert_eq!(
            err,
            PairingCapabilityError::SecretWrapper {
                source: row.expected_inner,
            },
            "{} ({})",
            row.case_name,
            row.branch_tag
        );
        let recovered = err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied();
        assert_eq!(
            recovered,
            Some(row.expected_inner),
            "{} ({})",
            row.case_name,
            row.branch_tag
        );
    }
    assert_eq!(valid_wrapper.form_descriptor(), valid_descriptor);
    assert_eq!(valid_wrapper.expose_secret_bytes(), expected_public.bytes);
} // encode_secret_scalar_surfaces_custody_refusals_and_wraps_valid_canonical_bytes
