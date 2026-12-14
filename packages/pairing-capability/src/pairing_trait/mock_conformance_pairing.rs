//! Curve-specific malformed-point refusals, pairing-product laws, and known-answer vector checks for [`super::mock_conformance_runner`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};

use super::interface::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_EVM_PADDED_FIELD_BYTES, BLS12_381_G1_COMPRESSED_BYTES,
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_COMPRESSED_BYTES, BLS12_381_G2_EVM_BYTES,
    BN254_G1_COMPRESSED_BYTES, BN254_G1_EVM_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES,
    IdentityPointPolicy, MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, SourceGroupEncodingFormat,
};
use super::interface_capability::{
    DecodePointParams, EncodePairingProductParams, EncodePointParams, EncodedPointPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectPayload, GroupScalarMulParams,
    GroupScalarMulPayload, IPairingCapability, PairingProductParams, PairingProductPayload,
    PairingTerm, ScalarBinaryParams, ScalarBinaryPayload, ScalarUnaryParams, ScalarUnaryPayload,
};
use super::mock_conformance::{
    PairingConformanceCheck, PairingConformanceError, PairingConformanceFixtures,
};
use super::mock_conformance_runner::decode_seed;

fn perturb_off_curve_evm_bytes(valid_gen: &[u8], valid_neg_gen: &[u8]) -> Vec<u8> {
    let mut candidate = valid_gen.to_vec();
    let last_idx = candidate
        .len()
        .checked_sub(1)
        .expect("EVM precompile point encoding is non-empty");
    let current = candidate[last_idx];
    candidate[last_idx] = if current > 2 {
        current.checked_sub(1).expect("current > 2")
    } else {
        current.checked_add(1).expect("current <= 2")
    };
    if candidate.as_slice() == valid_neg_gen {
        candidate[last_idx] = if current > 3 {
            current.checked_sub(2).expect("current > 3")
        } else {
            current.checked_add(2).expect("current <= 3")
        };
    }
    candidate
}

pub(super) fn verify_curve_specific_point_refusals<P: IPairingCapability>(
    capability: &P,
    curve: PairingCurveIdentifier,
    g1_gen: &P::G1Element,
    g1_neg: &P::G1Element,
    g2_gen: &P::G2Element,
    g2_neg: &P::G2Element,
) -> Result<(), PairingConformanceError> {
    let evm = SourceGroupEncodingFormat::EvmPrecompile;
    let comp = SourceGroupEncodingFormat::Compressed;
    let g1_evm = capability
        .encode_g1(
            EncodePointParams { format: evm },
            GroupInspectPayload { element: g1_gen },
        )
        .bytes;
    let g1_neg_evm = capability
        .encode_g1(
            EncodePointParams { format: evm },
            GroupInspectPayload { element: g1_neg },
        )
        .bytes;
    let g2_evm = capability
        .encode_g2(
            EncodePointParams { format: evm },
            GroupInspectPayload { element: g2_gen },
        )
        .bytes;
    let g2_neg_evm = capability
        .encode_g2(
            EncodePointParams { format: evm },
            GroupInspectPayload { element: g2_neg },
        )
        .bytes;

    let off_curve_g1 = perturb_off_curve_evm_bytes(&g1_evm, &g1_neg_evm);
    let off_twist_g2 = perturb_off_curve_evm_bytes(&g2_evm, &g2_neg_evm);
    if capability.decode_g1(
        DecodePointParams {
            format: evm,
            identity_policy: IdentityPointPolicy::Allow,
        },
        EncodedPointPayload {
            bytes: &off_curve_g1,
        },
    ) != Err(PairingCapabilityError::PointNotOnCurve {
        curve,
        group: PairingGroupIdentifier::G1,
    }) || capability.decode_g2(
        DecodePointParams {
            format: evm,
            identity_policy: IdentityPointPolicy::Allow,
        },
        EncodedPointPayload {
            bytes: &off_twist_g2,
        },
    ) != Err(PairingCapabilityError::PointNotOnCurve {
        curve,
        group: PairingGroupIdentifier::G2,
    }) {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::SourceGroupMalformedAndSubgroupRefusals,
            detail: "off-curve G1 or off-twist G2 point was not rejected with PointNotOnCurve",
        });
    }

    match curve {
        PairingCurveIdentifier::Bn254 => {
            let mut bad_g1_flags = [0_u8; BN254_G1_COMPRESSED_BYTES];
            bad_g1_flags[0] = 0xc0;
            let mut bad_g2_flags = [0_u8; BN254_G2_COMPRESSED_BYTES];
            bad_g2_flags[0] = 0xc0;
            let oof_g1 = [u8::MAX; BN254_G1_EVM_BYTES];
            let oof_g2 = [u8::MAX; BN254_G2_EVM_BYTES];
            if capability.decode_g1(
                DecodePointParams {
                    format: comp,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload {
                    bytes: &bad_g1_flags,
                },
            ) != Err(PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: comp,
            }) || capability.decode_g2(
                DecodePointParams {
                    format: comp,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload {
                    bytes: &bad_g2_flags,
                },
            ) != Err(PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G2,
                format: comp,
            }) || capability.decode_g1(
                DecodePointParams {
                    format: evm,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload { bytes: &oof_g1 },
            ) != Err(PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G1,
            }) || capability.decode_g2(
                DecodePointParams {
                    format: evm,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload { bytes: &oof_g2 },
            ) != Err(PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G2,
            }) {
                return Err(PairingConformanceError::ObligationViolated {
                    check: PairingConformanceCheck::SourceGroupMalformedAndSubgroupRefusals,
                    detail: "BN254 malformed flags or out-of-field coordinates were not rejected",
                });
            }
        }
        PairingCurveIdentifier::Bls12_381 => {
            let mut dirty_pad_g1 = g1_evm;
            dirty_pad_g1[0] = 0x01;
            let mut bad_g1_comp = [0_u8; BLS12_381_G1_COMPRESSED_BYTES];
            bad_g1_comp[0] = 0xe0;
            let mut bad_g2_comp = [0_u8; BLS12_381_G2_COMPRESSED_BYTES];
            bad_g2_comp[0] = 0xe0;
            let pad_bytes = BLS12_381_EVM_PADDED_FIELD_BYTES
                .checked_sub(BLS12_381_BASE_FIELD_BYTES)
                .expect("64 > 48");
            let mut oof_g1 = [0_u8; BLS12_381_G1_EVM_BYTES];
            for byte in &mut oof_g1[pad_bytes..BLS12_381_EVM_PADDED_FIELD_BYTES] {
                *byte = u8::MAX;
            }
            oof_g1[pad_bytes] = 0x1f;
            let mut oof_g2 = [0_u8; BLS12_381_G2_EVM_BYTES];
            for byte in &mut oof_g2[pad_bytes..BLS12_381_EVM_PADDED_FIELD_BYTES] {
                *byte = u8::MAX;
            }
            oof_g2[pad_bytes] = 0x1f;
            if capability.decode_g1(
                DecodePointParams {
                    format: evm,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload {
                    bytes: &dirty_pad_g1,
                },
            ) != Err(PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: evm,
            }) || capability.decode_g1(
                DecodePointParams {
                    format: comp,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload {
                    bytes: &bad_g1_comp,
                },
            ) != Err(PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G1,
                format: comp,
            }) || capability.decode_g2(
                DecodePointParams {
                    format: comp,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload {
                    bytes: &bad_g2_comp,
                },
            ) != Err(PairingCapabilityError::MalformedPointEncodingFlags {
                curve,
                group: PairingGroupIdentifier::G2,
                format: comp,
            }) || capability.decode_g1(
                DecodePointParams {
                    format: evm,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload { bytes: &oof_g1 },
            ) != Err(PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G1,
            }) || capability.decode_g2(
                DecodePointParams {
                    format: evm,
                    identity_policy: IdentityPointPolicy::Allow,
                },
                EncodedPointPayload { bytes: &oof_g2 },
            ) != Err(PairingCapabilityError::CoordinateOutOfField {
                curve,
                group: PairingGroupIdentifier::G2,
            }) {
                return Err(PairingConformanceError::ObligationViolated {
                    check: PairingConformanceCheck::SourceGroupMalformedAndSubgroupRefusals,
                    detail: "BLS12-381 malformed flags/padding or out-of-field coordinates were not rejected",
                });
            }
        }
    }
    Ok(())
}

pub(super) fn verify_pairing_products_and_vectors<P: IPairingCapability>(
    capability: &P,
    curve: PairingCurveIdentifier,
    fixtures: &PairingConformanceFixtures<'_>,
) -> Result<(), PairingConformanceError> {
    let gt_form = curve.ephemeral_target_group_secret_form();
    if capability.pairing_product_is_one(PairingProductParams, PairingProductPayload { terms: &[] })
        != Err(PairingCapabilityError::EmptyPairingTerms)
        || capability.encode_pairing_product(
            EncodePairingProductParams {
                form_descriptor: gt_form,
            },
            PairingProductPayload { terms: &[] },
        ) != Err(PairingCapabilityError::EmptyPairingTerms)
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::PairingArityAndBilinearity,
            detail: "pairing product accepted empty terms slice",
        });
    }

    let g1_id = capability.g1_identity(GroupConstantParams, GroupConstantPayload);
    let g1_gen = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2_gen = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
    let over_pairs = MAX_PAIRING_PRODUCT_PAIRS
        .checked_add(1)
        .expect("MAX_PAIRING_PRODUCT_PAIRS + 1 fits in usize");
    let many_terms: Vec<PairingTerm<P::G1Element, P::G2Element>> = (0..over_pairs)
        .map(|_| PairingTerm {
            g1: g1_gen.clone(),
            g2: g2_gen.clone(),
        })
        .collect();
    if capability.pairing_product_is_one(
        PairingProductParams,
        PairingProductPayload { terms: &many_terms },
    ) != Err(PairingCapabilityError::PairingTermsExceedMaximum {
        actual_pairs: over_pairs,
        max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
    }) || capability.encode_pairing_product(
        EncodePairingProductParams {
            form_descriptor: gt_form,
        },
        PairingProductPayload { terms: &many_terms },
    ) != Err(PairingCapabilityError::PairingTermsExceedMaximum {
        actual_pairs: over_pairs,
        max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
    }) {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::PairingArityAndBilinearity,
            detail: "pairing product accepted terms exceeding MAX_PAIRING_PRODUCT_PAIRS",
        });
    }

    let bad_gt_form = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: 16,
    };
    let generator_pair = [PairingTerm {
        g1: g1_gen.clone(),
        g2: g2_gen.clone(),
    }];
    if capability.encode_pairing_product(
        EncodePairingProductParams {
            form_descriptor: bad_gt_form,
        },
        PairingProductPayload {
            terms: &generator_pair,
        },
    ) != Err(PairingCapabilityError::SecretWrapper {
        source: SecretWrapperError::ByteLengthMismatch {
            declared_byte_length: 16,
            actual_byte_length: curve.target_group_byte_length(),
        },
    }) {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::PairingArityAndBilinearity,
            detail: "encode_pairing_product did not surface SecretWrapperError::ByteLengthMismatch",
        });
    }

    let a = decode_seed(
        capability,
        PairingConformanceCheck::PairingArityAndBilinearity,
        7,
    )?;
    let b = decode_seed(
        capability,
        PairingConformanceCheck::PairingArityAndBilinearity,
        19,
    )?;
    let ab = capability.scalar_mul(ScalarBinaryParams, ScalarBinaryPayload { lhs: &a, rhs: &b });
    let neg_ab = capability.scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: &ab });
    let g1_a = capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1_gen,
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
    let g1_neg_ab = capability.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1_gen,
            scalar: &neg_ab,
        },
    );
    let g2_ab = capability.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2_gen,
            scalar: &ab,
        },
    );
    let cancelling_terms = [
        PairingTerm {
            g1: g1_a.clone(),
            g2: g2_b.clone(),
        },
        PairingTerm {
            g1: g1_neg_ab,
            g2: g2_gen.clone(),
        },
    ];
    let identity_terms = [PairingTerm {
        g1: g1_id,
        g2: g2_gen.clone(),
    }];
    if capability.pairing_product_is_one(
        PairingProductParams,
        PairingProductPayload {
            terms: &generator_pair,
        },
    ) != Ok(false)
        || capability.pairing_product_is_one(
            PairingProductParams,
            PairingProductPayload {
                terms: &identity_terms,
            },
        ) != Ok(true)
        || capability.pairing_product_is_one(
            PairingProductParams,
            PairingProductPayload {
                terms: &cancelling_terms,
            },
        ) != Ok(true)
    {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::PairingArityAndBilinearity,
            detail: "pairing_product_is_one failed non-degeneracy, identity, or bilinearity check",
        });
    }

    let gt_lhs = capability
        .encode_pairing_product(
            EncodePairingProductParams {
                form_descriptor: gt_form,
            },
            PairingProductPayload {
                terms: &[PairingTerm { g1: g1_a, g2: g2_b }],
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::PairingArityAndBilinearity,
            error,
        })?;
    let gt_rhs = capability
        .encode_pairing_product(
            EncodePairingProductParams {
                form_descriptor: gt_form,
            },
            PairingProductPayload {
                terms: &[PairingTerm {
                    g1: g1_gen,
                    g2: g2_ab,
                }],
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::PairingArityAndBilinearity,
            error,
        })?;
    if gt_lhs.expose_secret_bytes() != gt_rhs.expose_secret_bytes() {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::PairingArityAndBilinearity,
            detail: "encode_pairing_product violated e([a]G1, [b]G2) == e(G1, [a*b]G2)",
        });
    }

    let generator_gt = capability
        .encode_pairing_product(
            EncodePairingProductParams {
                form_descriptor: gt_form,
            },
            PairingProductPayload {
                terms: &generator_pair,
            },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::GeneratorTargetGroupVector,
            error,
        })?;
    if generator_gt.expose_secret_bytes() != fixtures.expected_generator_pairing_gt_bytes {
        return Err(PairingConformanceError::ObligationViolated {
            check: PairingConformanceCheck::GeneratorTargetGroupVector,
            detail: "generator pairing target-group bytes differed from expected_generator_pairing_gt_bytes",
        });
    }

    for vector in fixtures.known_answer_vectors {
        let mut terms = Vec::with_capacity(vector.pairs.len());
        for pair in vector.pairs {
            let g1 = capability
                .decode_g1(
                    DecodePointParams {
                        format: vector.format,
                        identity_policy: IdentityPointPolicy::Allow,
                    },
                    EncodedPointPayload {
                        bytes: pair.g1_bytes,
                    },
                )
                .map_err(|_| PairingConformanceError::KnownAnswerFailed {
                    check: PairingConformanceCheck::KnownAnswerVector,
                    label: vector.label.to_owned(),
                    detail: "failed to decode G1 point in known-answer vector",
                })?;
            let g2 = capability
                .decode_g2(
                    DecodePointParams {
                        format: vector.format,
                        identity_policy: IdentityPointPolicy::Allow,
                    },
                    EncodedPointPayload {
                        bytes: pair.g2_bytes,
                    },
                )
                .map_err(|_| PairingConformanceError::KnownAnswerFailed {
                    check: PairingConformanceCheck::KnownAnswerVector,
                    label: vector.label.to_owned(),
                    detail: "failed to decode G2 point in known-answer vector",
                })?;
            terms.push(PairingTerm { g1, g2 });
        }
        let verdict = capability
            .pairing_product_is_one(
                PairingProductParams,
                PairingProductPayload { terms: &terms },
            )
            .map_err(|_| PairingConformanceError::KnownAnswerFailed {
                check: PairingConformanceCheck::KnownAnswerVector,
                label: vector.label.to_owned(),
                detail: "pairing_product_is_one returned error on known-answer vector",
            })?;
        if verdict != vector.expected_product_is_one {
            return Err(PairingConformanceError::KnownAnswerFailed {
                check: PairingConformanceCheck::KnownAnswerVector,
                label: vector.label.to_owned(),
                detail: "pairing_product_is_one verdict differed from expected_product_is_one",
            });
        }
        let encoded_gt = capability
            .encode_pairing_product(
                EncodePairingProductParams {
                    form_descriptor: gt_form,
                },
                PairingProductPayload { terms: &terms },
            )
            .map_err(|_| PairingConformanceError::KnownAnswerFailed {
                check: PairingConformanceCheck::KnownAnswerVector,
                label: vector.label.to_owned(),
                detail: "encode_pairing_product returned error on known-answer vector",
            })?;
        if let Some(expected_gt) = vector.expected_gt_bytes
            && encoded_gt.expose_secret_bytes() != expected_gt
        {
            return Err(PairingConformanceError::KnownAnswerFailed {
                check: PairingConformanceCheck::KnownAnswerVector,
                label: vector.label.to_owned(),
                detail: "encode_pairing_product target-group bytes differed from expected_gt_bytes",
            });
        }
    }

    Ok(())
}
