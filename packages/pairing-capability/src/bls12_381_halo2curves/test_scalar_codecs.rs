//! Unit tests proving canonical `32`-byte `decode_scalar` / `encode_scalar`, `SecretWrapper` scalar codecs, and `64`-byte wide modular reduction for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use num_bigint::BigUint;

use crate::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides,
    DecodeSecretScalarPayloadOverrides, EncodeScalarParamsOverrides,
    EncodeSecretScalarParamsOverrides, IPairingCapability, PairingCapabilityError,
    PairingCurveIdentifier, ReduceSecretWideScalarPayloadOverrides,
    ReduceWideScalarParamsOverrides, ReduceWideScalarPayloadOverrides, SCALAR_CANONICAL_BYTES,
    ScalarInspectParamsOverrides, ScalarInspectPayloadOverrides, ScalarZeroPolicy,
    WIDE_SCALAR_REDUCTION_BYTES, build_decode_scalar_params, build_decode_scalar_payload,
    build_decode_secret_scalar_payload, build_encode_scalar_params,
    build_encode_secret_scalar_params, build_reduce_secret_wide_scalar_payload,
    build_reduce_wide_scalar_params, build_reduce_wide_scalar_payload, build_scalar_inspect_params,
    build_scalar_inspect_payload,
};

use super::test::modulus_minus_one_be;
use super::{
    Bls12_381Halo2CurvesPairingConstructorParamsOverrides, build_bls12_381_halo2curves_pairing,
};

struct ScalarDecodeCase<'a> {
    label: &'static str,
    zero_policy: ScalarZeroPolicy,
    bytes: &'a [u8],
    expected_error: PairingCapabilityError,
}

/// Covers: CR-10, BRANCH-DECODE-SCALAR-INVALID-LENGTH, BRANCH-DECODE-SCALAR-NON-CANONICAL, BRANCH-DECODE-SCALAR-ZERO-DISALLOWED, BRANCH-DECODE-SCALAR-VALID, BRANCH-ENCODE-SCALAR
/// Contract: decode_scalar refuses non-32-byte inputs, unreduced >= r encodings, and zero under Reject, while round-tripping canonical [0, r - 1] big-endian scalars via encode_scalar.
/// Arrange: wrong-length 0B/31B/33B slices, modulus r and 0xff..ff slices, zero slice under Reject and Allow, and r - 1 slice.
/// Act: invoke decode_scalar across refusal and valid inputs and re-encode admitted scalars via encode_scalar.
/// Assert: every refusal matches its exact PairingCapabilityError variant and admitted 0 and r - 1 round-trip to exact 32-byte big-endian encodings.
#[test]
fn decode_scalar_and_encode_scalar_enforce_canonical_bounds_and_zero_policy() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let empty: [u8; 0] = [];
    let short = [0_u8; 31];
    let long = [0_u8; 33];
    let all_ff = [u8::MAX; SCALAR_CANONICAL_BYTES];
    let zero_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    let r_minus_one_bytes = modulus_minus_one_be();
    let mut r_plus_one_bytes = BLS12_381_SCALAR_MODULUS_BE;
    r_plus_one_bytes[31] = 0x02;
    let refusal_cases = [
        ScalarDecodeCase {
            label: "empty_slice",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &empty,
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 0,
            },
        },
        ScalarDecodeCase {
            label: "short_31_bytes",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &short,
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 31,
            },
        },
        ScalarDecodeCase {
            label: "long_33_bytes",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &long,
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 33,
            },
        },
        ScalarDecodeCase {
            label: "equal_to_modulus_r",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &BLS12_381_SCALAR_MODULUS_BE,
            expected_error: PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
        ScalarDecodeCase {
            label: "modulus_r_plus_one",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &r_plus_one_bytes,
            expected_error: PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
        ScalarDecodeCase {
            label: "all_ff_unreduced",
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &all_ff,
            expected_error: PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
        ScalarDecodeCase {
            label: "zero_rejected",
            zero_policy: ScalarZeroPolicy::Reject,
            bytes: &zero_bytes,
            expected_error: PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bls12_381,
            },
        },
    ];

    // Act & Assert
    for case in refusal_cases {
        // Act
        let outcome = capability.decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(case.zero_policy),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(case.bytes),
            }),
        );

        // Assert
        assert_eq!(outcome, Err(case.expected_error), "{}", case.label);
    }

    // Act
    let decoded_zero = capability
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Allow),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&zero_bytes),
            }),
        )
        .expect("zero admitted under Allow");
    let decoded_max = capability
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&r_minus_one_bytes),
            }),
        )
        .expect("r - 1 admitted under Reject");
    let encoded_zero = capability.encode_scalar(
        build_encode_scalar_params(EncodeScalarParamsOverrides),
        build_scalar_inspect_payload(&decoded_zero, ScalarInspectPayloadOverrides),
    );
    let encoded_max = capability.encode_scalar(
        build_encode_scalar_params(EncodeScalarParamsOverrides),
        build_scalar_inspect_payload(&decoded_max, ScalarInspectPayloadOverrides),
    );

    // Assert
    assert_eq!(encoded_zero.bytes, zero_bytes);
    assert_eq!(encoded_max.bytes, r_minus_one_bytes);
} // decode_scalar_and_encode_scalar_enforce_canonical_bounds_and_zero_policy

/// Covers: CR-10, BRANCH-DECODE-SECRET-SCALAR-REFUSED, BRANCH-DECODE-SECRET-SCALAR-VALID, BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-FAILURE, BRANCH-ENCODE-SECRET-SCALAR-VALID
/// Contract: decode_secret_scalar and encode_secret_scalar enforce canonical 32-byte scalar rules and surface SecretWrapper custody refusals unchanged without leaking secret material.
/// Arrange: SecretWrapper fixtures of 0xdeadbeef-seeded 31B, unreduced >= r 32B, zero 32B, and valid r - 1 32B, plus invalid 0B, > MAX, and 16B SecretFormDescriptor values.
/// Act: invoke decode_secret_scalar on refused and valid wrappers and invoke encode_secret_scalar with invalid and valid descriptors.
/// Assert: refusals match exact PairingCapabilityError variants with secret-free Display and downcastable SecretWrapperError sources, and valid round-trip preserves r - 1 bytes.
#[test]
fn secret_scalar_decode_and_encode_enforce_validation_and_custody_descriptors() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let mut short_canary_bytes = vec![0xaa_u8; 31];
    short_canary_bytes[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let short_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 31,
        }),
        secret_bytes: Some(short_canary_bytes),
    });
    let non_canonical_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form()),
        secret_bytes: Some(BLS12_381_SCALAR_MODULUS_BE.to_vec()),
    });
    let zero_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form()),
        secret_bytes: Some(vec![0_u8; SCALAR_CANONICAL_BYTES]),
    });
    let valid_bytes = modulus_minus_one_be();
    let valid_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form()),
        secret_bytes: Some(valid_bytes.to_vec()),
    });
    let over_max = MAX_SECRET_BYTE_LENGTH
        .checked_add(1)
        .expect("MAX_SECRET_BYTE_LENGTH + 1 fits in usize");

    // Act
    let short_refusal = capability.decode_secret_scalar(
        build_decode_scalar_params(DecodeScalarParamsOverrides {
            zero_policy: Some(ScalarZeroPolicy::Allow),
        }),
        build_decode_secret_scalar_payload(&short_secret, DecodeSecretScalarPayloadOverrides),
    );
    let non_canonical_refusal = capability.decode_secret_scalar(
        build_decode_scalar_params(DecodeScalarParamsOverrides {
            zero_policy: Some(ScalarZeroPolicy::Allow),
        }),
        build_decode_secret_scalar_payload(
            &non_canonical_secret,
            DecodeSecretScalarPayloadOverrides,
        ),
    );
    let zero_refusal = capability.decode_secret_scalar(
        build_decode_scalar_params(DecodeScalarParamsOverrides {
            zero_policy: Some(ScalarZeroPolicy::Reject),
        }),
        build_decode_secret_scalar_payload(&zero_secret, DecodeSecretScalarPayloadOverrides),
    );
    let decoded = capability
        .decode_secret_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_decode_secret_scalar_payload(&valid_secret, DecodeSecretScalarPayloadOverrides),
        )
        .expect("valid secret scalar decodes");
    let zero_len_refusal = capability.encode_secret_scalar(
        build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 0,
            }),
        }),
        build_scalar_inspect_payload(&decoded, ScalarInspectPayloadOverrides),
    );
    let over_max_refusal = capability.encode_secret_scalar(
        build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: over_max,
            }),
        }),
        build_scalar_inspect_payload(&decoded, ScalarInspectPayloadOverrides),
    );
    let mismatch_refusal = capability.encode_secret_scalar(
        build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 16,
            }),
        }),
        build_scalar_inspect_payload(&decoded, ScalarInspectPayloadOverrides),
    );
    let reencoded = capability
        .encode_secret_scalar(
            build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(
                    PairingCurveIdentifier::Bls12_381.ephemeral_scalar_secret_form(),
                ),
            }),
            build_scalar_inspect_payload(&decoded, ScalarInspectPayloadOverrides),
        )
        .expect("valid 32B form descriptor admits secret scalar");

    // Assert
    let short_err = short_refusal.expect_err("31B secret scalar must fail");
    let non_canonical_err = non_canonical_refusal.expect_err("unreduced modulus r must fail");
    let zero_err = zero_refusal.expect_err("zero secret scalar under Reject must fail");
    let zero_len_err = zero_len_refusal.expect_err("0B descriptor must fail");
    let over_max_err = over_max_refusal.expect_err("oversized descriptor must fail");
    let mismatch_err = mismatch_refusal.expect_err("16B descriptor must fail for 32B scalar");
    assert_eq!(
        short_err,
        PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: SCALAR_CANONICAL_BYTES,
            actual_bytes: 31,
        }
    );
    assert_eq!(
        non_canonical_err,
        PairingCapabilityError::NonCanonicalScalar {
            curve: PairingCurveIdentifier::Bls12_381,
        }
    );
    assert_eq!(
        zero_err,
        PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bls12_381,
        }
    );
    assert_eq!(
        zero_len_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::ZeroDeclaredByteLength,
        }
    );
    assert_eq!(
        over_max_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::DeclaredByteLengthExceedsMaximum {
                declared_byte_length: over_max,
                max_byte_length: MAX_SECRET_BYTE_LENGTH,
            },
        }
    );
    assert_eq!(
        mismatch_err,
        PairingCapabilityError::SecretWrapper {
            source: SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 16,
                actual_byte_length: SCALAR_CANONICAL_BYTES,
            },
        }
    );
    assert_eq!(
        zero_len_err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied(),
        Some(SecretWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        over_max_err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied(),
        Some(SecretWrapperError::DeclaredByteLengthExceedsMaximum {
            declared_byte_length: over_max,
            max_byte_length: MAX_SECRET_BYTE_LENGTH,
        })
    );
    assert_eq!(
        mismatch_err
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>())
            .copied(),
        Some(SecretWrapperError::ByteLengthMismatch {
            declared_byte_length: 16,
            actual_byte_length: SCALAR_CANONICAL_BYTES,
        })
    );
    for err in [
        &short_err,
        &non_canonical_err,
        &zero_err,
        &zero_len_err,
        &over_max_err,
        &mismatch_err,
    ] {
        let rendered = format!("{err}");
        assert!(!rendered.is_empty());
        let lower = rendered.to_ascii_lowercase();
        assert!(!lower.contains("deadbeef"));
        assert!(!lower.contains("73eda753"));
    }
    assert_eq!(reencoded.expose_secret_bytes(), &valid_bytes);
} // secret_scalar_decode_and_encode_enforce_validation_and_custody_descriptors

/// Covers: CR-10, BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH, BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED, BRANCH-REDUCE-WIDE-SCALAR-VALID, BRANCH-REDUCE-SECRET-WIDE-SCALAR-REFUSED, BRANCH-REDUCE-SECRET-WIDE-SCALAR-VALID
/// Contract: reduce_wide_scalar and reduce_secret_wide_scalar enforce 64-byte width and ScalarZeroPolicy and reduce 512-bit big-endian integers modulo r identically to BigUint mod r.
/// Arrange: 63B/65B slices, 64B multiple of r (0 || r), deterministic 512-bit integer sample, and SecretWrapper counterparts.
/// Act: invoke reduce_wide_scalar and reduce_secret_wide_scalar across invalid-length, zero-residue, and nonzero-residue inputs.
/// Assert: wrong lengths return InvalidScalarByteLength(64, actual), 0 || r under Reject returns ZeroScalarDisallowed and under Allow returns 0, and 512-bit reduction matches BigUint % r.
#[test]
fn wide_scalar_reduction_and_secret_wide_reduction_match_exact_512_bit_big_endian_mod_r() {
    // Arrange
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let short_wide = [0_u8; 63];
    let long_wide = [0_u8; 65];
    let mut modulus_multiple_wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    modulus_multiple_wide[SCALAR_CANONICAL_BYTES..].copy_from_slice(&BLS12_381_SCALAR_MODULUS_BE);
    let mut sample_wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    for (idx, slot) in sample_wide.iter_mut().enumerate() {
        let byte = u8::try_from(idx.saturating_mul(3).saturating_add(17)).unwrap_or(0xab);
        *slot = byte;
    }
    let modulus_big = BigUint::from_bytes_be(&BLS12_381_SCALAR_MODULUS_BE);
    let expected_big = std::ops::Rem::rem(BigUint::from_bytes_be(&sample_wide), &modulus_big);
    let expected_be_vec = expected_big.to_bytes_be();
    let mut expected_be = [0_u8; SCALAR_CANONICAL_BYTES];
    let start_offset = SCALAR_CANONICAL_BYTES
        .checked_sub(expected_be_vec.len())
        .expect("residue < r fits in 32 bytes");
    expected_be[start_offset..].copy_from_slice(&expected_be_vec);

    let short_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 63,
        }),
        secret_bytes: Some(short_wide.to_vec()),
    });
    let zero_residue_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(modulus_multiple_wide.to_vec()),
    });
    let valid_wide_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(sample_wide.to_vec()),
    });

    // Act
    let short_err = capability.reduce_wide_scalar(
        build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides::default()),
        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
            wide_bytes: Some(&short_wide),
        }),
    );
    let long_err = capability.reduce_wide_scalar(
        build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides::default()),
        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
            wide_bytes: Some(&long_wide),
        }),
    );
    let zero_rejected = capability.reduce_wide_scalar(
        build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
            zero_policy: Some(ScalarZeroPolicy::Reject),
        }),
        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
            wide_bytes: Some(&modulus_multiple_wide),
        }),
    );
    let zero_allowed = capability
        .reduce_wide_scalar(
            build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Allow),
            }),
            build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                wide_bytes: Some(&modulus_multiple_wide),
            }),
        )
        .expect("0 || r reduces to 0 under Allow");
    let reduced_public = capability
        .reduce_wide_scalar(
            build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                wide_bytes: Some(&sample_wide),
            }),
        )
        .expect("nonzero 512-bit sample reduces cleanly");
    let secret_short_err = capability.reduce_secret_wide_scalar(
        build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides::default()),
        build_reduce_secret_wide_scalar_payload(
            &short_secret,
            ReduceSecretWideScalarPayloadOverrides,
        ),
    );
    let secret_zero_err = capability.reduce_secret_wide_scalar(
        build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
            zero_policy: Some(ScalarZeroPolicy::Reject),
        }),
        build_reduce_secret_wide_scalar_payload(
            &zero_residue_secret,
            ReduceSecretWideScalarPayloadOverrides,
        ),
    );
    let reduced_secret = capability
        .reduce_secret_wide_scalar(
            build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_reduce_secret_wide_scalar_payload(
                &valid_wide_secret,
                ReduceSecretWideScalarPayloadOverrides,
            ),
        )
        .expect("secret 512-bit sample reduces cleanly");

    // Assert
    assert_eq!(
        short_err,
        Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
            actual_bytes: 63,
        })
    );
    assert_eq!(
        long_err,
        Err(PairingCapabilityError::InvalidScalarByteLength {
            expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
            actual_bytes: 65,
        })
    );
    assert_eq!(
        zero_rejected,
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bls12_381,
        })
    );
    assert!(capability.scalar_is_zero(
        build_scalar_inspect_params(ScalarInspectParamsOverrides),
        build_scalar_inspect_payload(&zero_allowed, ScalarInspectPayloadOverrides),
    ));
    assert_eq!(secret_short_err, short_err);
    assert_eq!(secret_zero_err, zero_rejected);
    assert_eq!(reduced_public, reduced_secret);
    assert_eq!(
        capability
            .encode_scalar(
                build_encode_scalar_params(EncodeScalarParamsOverrides),
                build_scalar_inspect_payload(&reduced_public, ScalarInspectPayloadOverrides),
            )
            .bytes,
        expected_be
    );
} // wide_scalar_reduction_and_secret_wide_reduction_match_exact_512_bit_big_endian_mod_r
