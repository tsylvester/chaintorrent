//! Source-group arithmetic, MSM, point-codec/subgroup, and pairing-product obligations for [`super::mock_conformance_runner`].

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;

use super::interface::{
    IdentityPointPolicy, MAX_MSM_TERMS, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, SourceGroupEncodingFormat,
};
use super::interface_capability::{
    CheckSubgroupParams, CheckSubgroupSuccessReturn, DecodePointParams, EncodePointParams,
    EncodedPointPayload, GroupBinaryParams, GroupBinaryPayload, GroupConstantParams,
    GroupConstantPayload, GroupInspectParams, GroupInspectPayload, GroupMsmParams, GroupMsmPayload,
    GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload,
    IPairingCapability, MsmTerm, ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams,
    ScalarConstantPayload,
};
use super::mock_conformance::{
    PairingConformanceCheck, PairingConformanceError, PairingConformanceFixtures,
};
use super::mock_conformance_pairing::verify_curve_specific_point_refusals;
use super::mock_conformance_runner::decode_seed;

pub(super) fn verify_source_groups_and_msm<P: IPairingCapability>(
    capability: &P,
) -> Result<(), PairingConformanceError> {
    let zero = capability.scalar_zero(ScalarConstantParams, ScalarConstantPayload);
    let one = capability.scalar_one(ScalarConstantParams, ScalarConstantPayload);
    let a = decode_seed(capability, PairingConformanceCheck::SourceGroupLaws, 11)?;
    let b = decode_seed(capability, PairingConformanceCheck::SourceGroupLaws, 23)?;
    let a_plus_b =
        capability.scalar_add(ScalarBinaryParams, ScalarBinaryPayload { lhs: &a, rhs: &b });
    let a_mul_b =
        capability.scalar_mul(ScalarBinaryParams, ScalarBinaryPayload { lhs: &a, rhs: &b });

    let g1_id = capability.g1_identity(GroupConstantParams, GroupConstantPayload);
    let g1_gen = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g1_neg_gen = capability.g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &g1_gen });
    let g1_a = capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1_gen,
            scalar: &a,
        },
    );
    let g1_b = capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1_gen,
            scalar: &b,
        },
    );
    let g1_sum = capability.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &g1_a,
            rhs: &g1_b,
        },
    );
    let g1_expected_sum = capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1_gen,
            scalar: &a_plus_b,
        },
    );
    let g1_nested_mul = capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1_a,
            scalar: &b,
        },
    );
    let g1_expected_mul = capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1_gen,
            scalar: &a_mul_b,
        },
    );
    if !capability.g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &g1_id })
        || capability.g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &g1_gen })
        || capability.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &g1_gen,
                rhs: &g1_id,
            },
        ) != g1_gen
        || capability.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &g1_gen,
                rhs: &g1_neg_gen,
            },
        ) != g1_id
        || capability.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1_gen,
                scalar: &zero,
            },
        ) != g1_id
        || capability.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1_gen,
                scalar: &one,
            },
        ) != g1_gen
        || g1_sum != g1_expected_sum
        || g1_nested_mul != g1_expected_mul
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::SourceGroupLaws,
            detail: "G1 identity, inverse, or scalar-multiplication group law failed",
        });
    }

    let g2_id = capability.g2_identity(GroupConstantParams, GroupConstantPayload);
    let g2_gen = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
    let g2_neg_gen = capability.g2_neg(GroupUnaryParams, GroupUnaryPayload { element: &g2_gen });
    let g2_a = capability.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2_gen,
            scalar: &a,
        },
    );
    let g2_b = capability.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2_gen,
            scalar: &b,
        },
    );
    let g2_sum = capability.g2_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &g2_a,
            rhs: &g2_b,
        },
    );
    let g2_expected_sum = capability.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2_gen,
            scalar: &a_plus_b,
        },
    );
    if !capability.g2_is_identity(GroupInspectParams, GroupInspectPayload { element: &g2_id })
        || capability.g2_is_identity(GroupInspectParams, GroupInspectPayload { element: &g2_gen })
        || capability.g2_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &g2_gen,
                rhs: &g2_neg_gen,
            },
        ) != g2_id
        || capability.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2_gen,
                scalar: &zero,
            },
        ) != g2_id
        || capability.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2_gen,
                scalar: &one,
            },
        ) != g2_gen
        || g2_sum != g2_expected_sum
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::SourceGroupLaws,
            detail: "G2 identity, inverse, or scalar-multiplication group law failed",
        });
    }

    if capability.g1_msm(GroupMsmParams, GroupMsmPayload { terms: &[] })
        != Err(PairingCapabilityError::EmptyMsmTerms {
            group: PairingGroupIdentifier::G1,
        })
        || capability.g2_msm(GroupMsmParams, GroupMsmPayload { terms: &[] })
            != Err(PairingCapabilityError::EmptyMsmTerms {
                group: PairingGroupIdentifier::G2,
            })
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::MsmBoundsAndEquivalence,
            detail: "g1_msm or g2_msm accepted empty terms slice",
        });
    }

    let over_limit = MAX_MSM_TERMS
        .checked_add(1)
        .expect("MAX_MSM_TERMS + 1 fits in usize");
    let g1_over: Vec<MsmTerm<P::G1Element, P::Scalar>> = (0..over_limit)
        .map(|_| MsmTerm {
            base: g1_gen.clone(),
            scalar: one.clone(),
        })
        .collect();
    let g2_over: Vec<MsmTerm<P::G2Element, P::Scalar>> = (0..over_limit)
        .map(|_| MsmTerm {
            base: g2_gen.clone(),
            scalar: one.clone(),
        })
        .collect();
    if capability.g1_msm(GroupMsmParams, GroupMsmPayload { terms: &g1_over })
        != Err(PairingCapabilityError::MsmTermsExceedMaximum {
            group: PairingGroupIdentifier::G1,
            actual_terms: over_limit,
            max_terms: MAX_MSM_TERMS,
        })
        || capability.g2_msm(GroupMsmParams, GroupMsmPayload { terms: &g2_over })
            != Err(PairingCapabilityError::MsmTermsExceedMaximum {
                group: PairingGroupIdentifier::G2,
                actual_terms: over_limit,
                max_terms: MAX_MSM_TERMS,
            })
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::MsmBoundsAndEquivalence,
            detail: "g1_msm or g2_msm accepted terms exceeding MAX_MSM_TERMS",
        });
    }

    let g1_terms = [
        MsmTerm {
            base: g1_gen.clone(),
            scalar: a.clone(),
        },
        MsmTerm {
            base: g1_gen,
            scalar: b.clone(),
        },
    ];
    let g2_terms = [
        MsmTerm {
            base: g2_gen.clone(),
            scalar: a,
        },
        MsmTerm {
            base: g2_gen,
            scalar: b,
        },
    ];
    let g1_msm_out = capability
        .g1_msm(GroupMsmParams, GroupMsmPayload { terms: &g1_terms })
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::MsmBoundsAndEquivalence,
            error,
        })?;
    let g2_msm_out = capability
        .g2_msm(GroupMsmParams, GroupMsmPayload { terms: &g2_terms })
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::MsmBoundsAndEquivalence,
            error,
        })?;
    let g1_max_out = capability
        .g1_msm(
            GroupMsmParams,
            GroupMsmPayload {
                terms: &g1_over[..MAX_MSM_TERMS],
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::MsmBoundsAndEquivalence,
            error,
        })?;
    let max_scalar = decode_seed(
        capability,
        PairingConformanceCheck::MsmBoundsAndEquivalence,
        u64::try_from(MAX_MSM_TERMS).expect("MAX_MSM_TERMS fits in u64"),
    )?;
    let expected_g1_max = capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1_over[0].base,
            scalar: &max_scalar,
        },
    );
    if g1_msm_out != g1_expected_sum
        || g2_msm_out != g2_expected_sum
        || g1_max_out != expected_g1_max
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::MsmBoundsAndEquivalence,
            detail: "MSM accumulation disagreed with sequential scalar multiplication",
        });
    }

    Ok(())
}

pub(super) fn verify_point_codecs_and_subgroups<P: IPairingCapability>(
    capability: &P,
    curve: PairingCurveIdentifier,
    fixtures: &PairingConformanceFixtures<'_>,
) -> Result<(), PairingConformanceError> {
    let g1_id = capability.g1_identity(GroupConstantParams, GroupConstantPayload);
    let g1_gen = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g1_neg = capability.g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &g1_gen });
    let g2_id = capability.g2_identity(GroupConstantParams, GroupConstantPayload);
    let g2_gen = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
    let g2_neg = capability.g2_neg(GroupUnaryParams, GroupUnaryPayload { element: &g2_gen });

    for format in [
        SourceGroupEncodingFormat::EvmPrecompile,
        SourceGroupEncodingFormat::Compressed,
    ] {
        let expected_g1_len = curve.g1_encoded_byte_length(format);
        let expected_g2_len = curve.g2_encoded_byte_length(format);
        if format == SourceGroupEncodingFormat::EvmPrecompile
            && (expected_g1_len.checked_rem(EVM_ABI_WORD_BYTES) != Some(0)
                || expected_g2_len.checked_rem(EVM_ABI_WORD_BYTES) != Some(0))
        {
            return Err(PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                detail: "curve declared non-word-aligned EvmPrecompile byte length",
            });
        }

        for point in [&g1_id, &g1_gen, &g1_neg] {
            let encoded = capability.encode_g1(
                EncodePointParams { format },
                GroupInspectPayload { element: point },
            );
            if encoded.bytes.len() != expected_g1_len {
                return Err(PairingConformanceError::ObligationViolated {
                    check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                    detail: "encode_g1 emitted unexpected byte length",
                });
            }
            let subgroup = capability
                .check_g1_subgroup(
                    CheckSubgroupParams { format },
                    EncodedPointPayload {
                        bytes: &encoded.bytes,
                    },
                )
                .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                    check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                    error,
                })?;
            let decoded = capability
                .decode_g1(
                    DecodePointParams {
                        format,
                        identity_policy: IdentityPointPolicy::Allow,
                    },
                    EncodedPointPayload {
                        bytes: &encoded.bytes,
                    },
                )
                .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                    check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                    error,
                })?;
            if subgroup
                != (CheckSubgroupSuccessReturn {
                    in_prime_subgroup: true,
                })
                || &decoded != point
            {
                return Err(PairingConformanceError::ObligationViolated {
                    check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                    detail: "G1 encode/decode round trip or subgroup check failed",
                });
            }
        }

        for point in [&g2_id, &g2_gen, &g2_neg] {
            let encoded = capability.encode_g2(
                EncodePointParams { format },
                GroupInspectPayload { element: point },
            );
            if encoded.bytes.len() != expected_g2_len {
                return Err(PairingConformanceError::ObligationViolated {
                    check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                    detail: "encode_g2 emitted unexpected byte length",
                });
            }
            let subgroup = capability
                .check_g2_subgroup(
                    CheckSubgroupParams { format },
                    EncodedPointPayload {
                        bytes: &encoded.bytes,
                    },
                )
                .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                    check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                    error,
                })?;
            let decoded = capability
                .decode_g2(
                    DecodePointParams {
                        format,
                        identity_policy: IdentityPointPolicy::Allow,
                    },
                    EncodedPointPayload {
                        bytes: &encoded.bytes,
                    },
                )
                .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                    check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                    error,
                })?;
            if subgroup
                != (CheckSubgroupSuccessReturn {
                    in_prime_subgroup: true,
                })
                || &decoded != point
            {
                return Err(PairingConformanceError::ObligationViolated {
                    check: PairingConformanceCheck::SourceGroupWireAlignmentAndRoundTrip,
                    detail: "G2 encode/decode round trip or subgroup check failed",
                });
            }
        }

        let short_g1 = vec![
            0_u8;
            expected_g1_len
                .checked_sub(1)
                .expect("point byte length >= 32")
        ];
        let short_g2 = vec![
            0_u8;
            expected_g2_len
                .checked_sub(1)
                .expect("point byte length >= 64")
        ];
        if capability.decode_g1(
            DecodePointParams {
                format,
                identity_policy: IdentityPointPolicy::Allow,
            },
            EncodedPointPayload { bytes: &short_g1 },
        ) != Err(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group: PairingGroupIdentifier::G1,
            format,
            expected_bytes: expected_g1_len,
            actual_bytes: short_g1.len(),
        }) || capability.decode_g2(
            DecodePointParams {
                format,
                identity_policy: IdentityPointPolicy::Allow,
            },
            EncodedPointPayload { bytes: &short_g2 },
        ) != Err(PairingCapabilityError::InvalidPointByteLength {
            curve,
            group: PairingGroupIdentifier::G2,
            format,
            expected_bytes: expected_g2_len,
            actual_bytes: short_g2.len(),
        }) {
            return Err(PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::SourceGroupMalformedAndSubgroupRefusals,
                detail: "decode_g1 or decode_g2 accepted wrong-length point slice",
            });
        }

        let g1_id_bytes = capability
            .encode_g1(
                EncodePointParams { format },
                GroupInspectPayload { element: &g1_id },
            )
            .bytes;
        let g2_id_bytes = capability
            .encode_g2(
                EncodePointParams { format },
                GroupInspectPayload { element: &g2_id },
            )
            .bytes;
        if capability.decode_g1(
            DecodePointParams {
                format,
                identity_policy: IdentityPointPolicy::Reject,
            },
            EncodedPointPayload {
                bytes: &g1_id_bytes,
            },
        ) != Err(PairingCapabilityError::IdentityPointDisallowed {
            curve,
            group: PairingGroupIdentifier::G1,
        }) || capability.decode_g2(
            DecodePointParams {
                format,
                identity_policy: IdentityPointPolicy::Reject,
            },
            EncodedPointPayload {
                bytes: &g2_id_bytes,
            },
        ) != Err(PairingCapabilityError::IdentityPointDisallowed {
            curve,
            group: PairingGroupIdentifier::G2,
        }) {
            return Err(PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::SourceGroupMalformedAndSubgroupRefusals,
                detail: "decode_g1 or decode_g2 accepted identity point under IdentityPointPolicy::Reject",
            });
        }
    }

    verify_curve_specific_point_refusals(capability, curve, &g1_gen, &g1_neg, &g2_gen, &g2_neg)?;

    for sample in fixtures.g1_outside_subgroup_samples {
        if capability.check_g1_subgroup(
            CheckSubgroupParams {
                format: sample.format,
            },
            EncodedPointPayload {
                bytes: sample.bytes,
            },
        ) != Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: false,
        }) || capability.decode_g1(
            DecodePointParams {
                format: sample.format,
                identity_policy: IdentityPointPolicy::Allow,
            },
            EncodedPointPayload {
                bytes: sample.bytes,
            },
        ) != Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve,
            group: PairingGroupIdentifier::G1,
        }) {
            return Err(PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::SourceGroupMalformedAndSubgroupRefusals,
                detail: "G1 cofactor-coset fixture was not classified outside the prime subgroup",
            });
        }
    }

    for sample in fixtures.g2_outside_subgroup_samples {
        if capability.check_g2_subgroup(
            CheckSubgroupParams {
                format: sample.format,
            },
            EncodedPointPayload {
                bytes: sample.bytes,
            },
        ) != Ok(CheckSubgroupSuccessReturn {
            in_prime_subgroup: false,
        }) || capability.decode_g2(
            DecodePointParams {
                format: sample.format,
                identity_policy: IdentityPointPolicy::Allow,
            },
            EncodedPointPayload {
                bytes: sample.bytes,
            },
        ) != Err(PairingCapabilityError::PointOutsidePrimeSubgroup {
            curve,
            group: PairingGroupIdentifier::G2,
        }) {
            return Err(PairingConformanceError::ObligationViolated {
                check: PairingConformanceCheck::SourceGroupMalformedAndSubgroupRefusals,
                detail: "G2 cofactor-coset fixture was not classified outside the prime subgroup",
            });
        }
    }

    Ok(())
}
