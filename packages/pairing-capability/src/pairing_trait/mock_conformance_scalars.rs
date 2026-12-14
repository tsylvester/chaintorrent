//! Scalar field `Fr` ring, inversion, canonical codec, secret custody, and `64`-byte wide-reduction checks for [`super::mock_conformance_runner`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
};
use subtle::ConstantTimeEq;

use super::interface::{
    PairingCapabilityError, PairingCurveIdentifier, SCALAR_CANONICAL_BYTES, ScalarZeroPolicy,
    WIDE_SCALAR_REDUCTION_BYTES,
};
use super::interface_capability::{
    DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload, EncodeScalarParams,
    EncodeSecretScalarParams, IPairingCapability, ReduceSecretWideScalarPayload,
    ReduceWideScalarParams, ReduceWideScalarPayload, ScalarBinaryParams, ScalarBinaryPayload,
    ScalarConstantParams, ScalarConstantPayload, ScalarInspectParams, ScalarInspectPayload,
    ScalarInvertParams, ScalarUnaryParams, ScalarUnaryPayload,
};
use super::mock_conformance::{PairingConformanceCheck, PairingConformanceError};
use super::mock_groups::scalar_seed_be_bytes;

fn subtract_one_be_32(modulus: [u8; SCALAR_CANONICAL_BYTES]) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut out = modulus;
    let mut index = SCALAR_CANONICAL_BYTES;
    while let Some(prev) = index.checked_sub(1) {
        index = prev;
        if let Some(decremented) = out[index].checked_sub(1) {
            out[index] = decremented;
            break;
        }
        out[index] = u8::MAX;
    }
    out
}

pub(super) fn decode_seed<P: IPairingCapability>(
    capability: &P,
    check: PairingConformanceCheck,
    seed: u64,
) -> Result<P::Scalar, PairingConformanceError> {
    let bytes = scalar_seed_be_bytes(seed);
    capability
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Allow,
            },
            DecodeScalarPayload { bytes: &bytes },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError { check, error })
}

pub(super) fn verify_scalar_field_and_codecs<P: IPairingCapability>(
    capability: &P,
    curve: PairingCurveIdentifier,
) -> Result<(), PairingConformanceError> {
    let zero = capability.scalar_zero(ScalarConstantParams, ScalarConstantPayload);
    let one = capability.scalar_one(ScalarConstantParams, ScalarConstantPayload);
    if zero == one
        || !capability.scalar_is_zero(ScalarInspectParams, ScalarInspectPayload { scalar: &zero })
        || capability.scalar_is_zero(ScalarInspectParams, ScalarInspectPayload { scalar: &one })
        || !bool::from(zero.ct_eq(&zero))
        || bool::from(zero.ct_eq(&one))
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarFieldLaws,
            detail: "scalar zero/one constants or constant-time equality failed",
        });
    }

    let canary_bytes = [
        0x00, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80, 0x91,
    ];
    let canary_scalar = capability
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload {
                bytes: &canary_bytes,
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarFieldLaws,
            error,
        })?;
    let debug_rendered = format!("{canary_scalar:?}").to_ascii_lowercase();
    if debug_rendered.contains("deadbeef") || debug_rendered.contains("cafebabe") {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarFieldLaws,
            detail: "Scalar Debug formatting leaked raw scalar bytes",
        });
    }

    let a = decode_seed(capability, PairingConformanceCheck::ScalarFieldLaws, 17)?;
    let b = decode_seed(capability, PairingConformanceCheck::ScalarFieldLaws, 29)?;
    let c = decode_seed(capability, PairingConformanceCheck::ScalarFieldLaws, 43)?;
    let a_plus_zero = capability.scalar_add(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &a,
            rhs: &zero,
        },
    );
    let a_mul_one = capability.scalar_mul(
        ScalarBinaryParams,
        ScalarBinaryPayload { lhs: &a, rhs: &one },
    );
    let neg_a = capability.scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: &a });
    let a_plus_neg_a = capability.scalar_add(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &a,
            rhs: &neg_a,
        },
    );
    let a_plus_b =
        capability.scalar_add(ScalarBinaryParams, ScalarBinaryPayload { lhs: &a, rhs: &b });
    let sub_back = capability.scalar_sub(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &a_plus_b,
            rhs: &b,
        },
    );
    let b_plus_c =
        capability.scalar_add(ScalarBinaryParams, ScalarBinaryPayload { lhs: &b, rhs: &c });
    let lhs_dist = capability.scalar_mul(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &a,
            rhs: &b_plus_c,
        },
    );
    let ab = capability.scalar_mul(ScalarBinaryParams, ScalarBinaryPayload { lhs: &a, rhs: &b });
    let ac = capability.scalar_mul(ScalarBinaryParams, ScalarBinaryPayload { lhs: &a, rhs: &c });
    let rhs_dist = capability.scalar_add(
        ScalarBinaryParams,
        ScalarBinaryPayload { lhs: &ab, rhs: &ac },
    );
    if a_plus_zero != a
        || a_mul_one != a
        || a_plus_neg_a != zero
        || sub_back != a
        || lhs_dist != rhs_dist
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarFieldLaws,
            detail: "Fr ring identity or distributivity law failed",
        });
    }

    if capability.scalar_invert(ScalarInvertParams, ScalarUnaryPayload { scalar: &zero })
        != Err(PairingCapabilityError::ZeroScalarDisallowed { curve })
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarInversion,
            detail: "scalar_invert did not refuse zero scalar",
        });
    }
    let a_inv = capability
        .scalar_invert(ScalarInvertParams, ScalarUnaryPayload { scalar: &a })
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarInversion,
            error,
        })?;
    let prod = capability.scalar_mul(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &a,
            rhs: &a_inv,
        },
    );
    if prod != one {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarInversion,
            detail: "a * scalar_invert(a) did not equal 1 mod r",
        });
    }

    verify_scalar_codec_and_wide_reduction(capability, curve, &zero, &one, &a)
}

struct ScalarDecodeRefusalCase<'a> {
    zero_policy: ScalarZeroPolicy,
    bytes: &'a [u8],
    expected_error: PairingCapabilityError,
    detail: &'static str,
}

fn verify_scalar_codec_and_wide_reduction<P: IPairingCapability>(
    capability: &P,
    curve: PairingCurveIdentifier,
    zero: &P::Scalar,
    one: &P::Scalar,
    sample: &P::Scalar,
) -> Result<(), PairingConformanceError> {
    let short = [0_u8; 31];
    let long = [0_u8; 33];
    let modulus = curve.scalar_modulus_be();
    let all_ff = [u8::MAX; SCALAR_CANONICAL_BYTES];
    let zero_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    let refusal_cases = [
        ScalarDecodeRefusalCase {
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &short,
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 31,
            },
            detail: "decode_scalar accepted 31-byte input",
        },
        ScalarDecodeRefusalCase {
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &long,
            expected_error: PairingCapabilityError::InvalidScalarByteLength {
                expected_bytes: SCALAR_CANONICAL_BYTES,
                actual_bytes: 33,
            },
            detail: "decode_scalar accepted 33-byte input",
        },
        ScalarDecodeRefusalCase {
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &modulus,
            expected_error: PairingCapabilityError::NonCanonicalScalar { curve },
            detail: "decode_scalar accepted scalar equal to modulus r",
        },
        ScalarDecodeRefusalCase {
            zero_policy: ScalarZeroPolicy::Allow,
            bytes: &all_ff,
            expected_error: PairingCapabilityError::NonCanonicalScalar { curve },
            detail: "decode_scalar accepted 0xff..ff >= r",
        },
        ScalarDecodeRefusalCase {
            zero_policy: ScalarZeroPolicy::Reject,
            bytes: &zero_bytes,
            expected_error: PairingCapabilityError::ZeroScalarDisallowed { curve },
            detail: "decode_scalar accepted zero under ScalarZeroPolicy::Reject",
        },
    ];
    for case in refusal_cases {
        let outcome = capability.decode_scalar(
            DecodeScalarParams {
                zero_policy: case.zero_policy,
            },
            DecodeScalarPayload { bytes: case.bytes },
        );
        if outcome != Err(case.expected_error) {
            return Err(PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::ScalarCanonicalCodec,
                detail: case.detail,
            });
        }
    }

    let r_minus_one_bytes = subtract_one_be_32(modulus);
    let r_minus_one = capability
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload {
                bytes: &r_minus_one_bytes,
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarCanonicalCodec,
            error,
        })?;
    let neg_one = capability.scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: one });
    let encoded_neg_one = capability.encode_scalar(
        EncodeScalarParams,
        ScalarInspectPayload {
            scalar: &r_minus_one,
        },
    );
    if r_minus_one != neg_one || encoded_neg_one.bytes != r_minus_one_bytes {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarCanonicalCodec,
            detail: "r - 1 boundary scalar decode/encode disagreed with -1 mod r",
        });
    }

    let bad_descriptor = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: 16,
    };
    if capability.encode_secret_scalar(
        EncodeSecretScalarParams {
            form_descriptor: bad_descriptor,
        },
        ScalarInspectPayload { scalar: sample },
    ) != Err(PairingCapabilityError::SecretWrapper {
        source: SecretWrapperError::ByteLengthMismatch {
            declared_byte_length: 16,
            actual_byte_length: SCALAR_CANONICAL_BYTES,
        },
    }) {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            detail: "encode_secret_scalar did not surface SecretWrapperError::ByteLengthMismatch",
        });
    }

    let secret_scalar = capability
        .encode_secret_scalar(
            EncodeSecretScalarParams {
                form_descriptor: curve.ephemeral_scalar_secret_form(),
            },
            ScalarInspectPayload { scalar: sample },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            error,
        })?;
    let public_encoded =
        capability.encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: sample });
    if secret_scalar.expose_secret_bytes() != public_encoded.bytes {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            detail: "encode_secret_scalar bytes differed from encode_scalar bytes",
        });
    }
    let decoded_from_secret = capability
        .decode_secret_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeSecretScalarPayload {
                secret: &secret_scalar,
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            error,
        })?;
    if &decoded_from_secret != sample {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            detail: "decode_secret_scalar did not round-trip encoded secret scalar",
        });
    }

    let short_wide = [0_u8; 63];
    if capability.reduce_wide_scalar(
        ReduceWideScalarParams {
            zero_policy: ScalarZeroPolicy::Allow,
        },
        ReduceWideScalarPayload {
            wide_bytes: &short_wide,
        },
    ) != Err(PairingCapabilityError::InvalidScalarByteLength {
        expected_bytes: WIDE_SCALAR_REDUCTION_BYTES,
        actual_bytes: 63,
    }) {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            detail: "reduce_wide_scalar accepted non-64-byte input",
        });
    }

    let mut modulus_wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    modulus_wide[SCALAR_CANONICAL_BYTES..WIDE_SCALAR_REDUCTION_BYTES].copy_from_slice(&modulus);
    if capability.reduce_wide_scalar(
        ReduceWideScalarParams {
            zero_policy: ScalarZeroPolicy::Reject,
        },
        ReduceWideScalarPayload {
            wide_bytes: &modulus_wide,
        },
    ) != Err(PairingCapabilityError::ZeroScalarDisallowed { curve })
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            detail: "reduce_wide_scalar accepted multiple of r under ScalarZeroPolicy::Reject",
        });
    }
    let reduced_zero = capability
        .reduce_wide_scalar(
            ReduceWideScalarParams {
                zero_policy: ScalarZeroPolicy::Allow,
            },
            ReduceWideScalarPayload {
                wide_bytes: &modulus_wide,
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            error,
        })?;
    if &reduced_zero != zero {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            detail: "reduce_wide_scalar on r did not reduce to 0 mod r",
        });
    }

    let hi_bytes = scalar_seed_be_bytes(5);
    let lo_bytes = scalar_seed_be_bytes(13);
    let mut wide_sample = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    wide_sample[..SCALAR_CANONICAL_BYTES].copy_from_slice(&hi_bytes);
    wide_sample[SCALAR_CANONICAL_BYTES..].copy_from_slice(&lo_bytes);
    let wide_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        },
        secret_bytes: wide_sample.to_vec(),
    })
    .expect("64-byte EphemeralPairingSecret satisfies SecretWrapper bounds");
    let reduced_public = capability
        .reduce_wide_scalar(
            ReduceWideScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            ReduceWideScalarPayload {
                wide_bytes: &wide_sample,
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            error,
        })?;
    let reduced_secret = capability
        .reduce_secret_wide_scalar(
            ReduceWideScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            ReduceSecretWideScalarPayload {
                secret: &wide_secret,
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            error,
        })?;
    let mut two_pow_128_bytes = [0_u8; SCALAR_CANONICAL_BYTES];
    two_pow_128_bytes[15] = 1;
    let two_pow_128 = capability
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload {
                bytes: &two_pow_128_bytes,
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            error,
        })?;
    let two_pow_256 = capability.scalar_mul(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &two_pow_128,
            rhs: &two_pow_128,
        },
    );
    let hi_scalar = decode_seed(
        capability,
        PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
        5,
    )?;
    let lo_scalar = decode_seed(
        capability,
        PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
        13,
    )?;
    let hi_shifted = capability.scalar_mul(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &hi_scalar,
            rhs: &two_pow_256,
        },
    );
    let expected_wide = capability.scalar_add(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &hi_shifted,
            rhs: &lo_scalar,
        },
    );
    if reduced_public != reduced_secret || reduced_public != expected_wide {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::ScalarSecretCustodyAndWideReduction,
            detail: "64-byte big-endian wide scalar reduction disagreed with hi * 2^256 + lo mod r",
        });
    }

    Ok(())
}
