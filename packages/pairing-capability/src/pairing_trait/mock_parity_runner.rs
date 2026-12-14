//! Reusable cross-library byte-parity runner `run_cross_library_pairing_parity`.

#![allow(clippy::expect_used)]

use super::interface::{
    SCALAR_CANONICAL_BYTES, ScalarZeroPolicy, SourceGroupEncodingFormat,
    WIDE_SCALAR_REDUCTION_BYTES,
};
use super::interface_capability::{
    DeclarationParams, DeclarationPayload, EncodePairingProductParams, EncodePointParams,
    EncodeScalarParams, GroupConstantParams, GroupConstantPayload, GroupInspectPayload,
    GroupMsmParams, GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, MsmTerm, PairingProductParams, PairingProductPayload, PairingTerm,
    ReduceWideScalarParams, ReduceWideScalarPayload, ScalarBinaryParams, ScalarBinaryPayload,
    ScalarInspectPayload, ScalarInvertParams, ScalarUnaryParams, ScalarUnaryPayload,
};
use super::mock_conformance::{
    CrossLibraryPairingParityDeps, CrossLibraryPairingParityParams,
    CrossLibraryPairingParityPayload, CrossLibraryPairingParityReturn,
    CrossLibraryPairingParitySuccessReturn, PairingConformanceCheck, PairingConformanceError,
};
use super::mock_conformance_runner::decode_seed;
use super::mock_groups::scalar_seed_be_bytes;

/// Verifies bit-for-bit declaration, scalar, `G1`, `G2`, MSM, boolean pairing-product, and exact `(p^12 - 1) / r` `GT` parity across `deps.left` and `deps.right`.
pub fn run_cross_library_pairing_parity<L: IPairingCapability, R: IPairingCapability>(
    deps: &CrossLibraryPairingParityDeps<'_, L, R>,
    _params: CrossLibraryPairingParityParams,
    payload: CrossLibraryPairingParityPayload<'_>,
) -> CrossLibraryPairingParityReturn {
    let left = deps.left;
    let right = deps.right;
    let left_decl = left.declaration(DeclarationParams, DeclarationPayload);
    let right_decl = right.declaration(DeclarationParams, DeclarationPayload);
    if left_decl != right_decl {
        return Err(PairingConformanceError::DeclarationMismatch {
            expected: left_decl,
            actual: right_decl,
        });
    }
    let curve = left_decl.curve();
    let gt_form = curve.ephemeral_target_group_secret_form();

    let left_g1_id = left.g1_identity(GroupConstantParams, GroupConstantPayload);
    let right_g1_id = right.g1_identity(GroupConstantParams, GroupConstantPayload);
    let left_g1_gen = left.g1_generator(GroupConstantParams, GroupConstantPayload);
    let right_g1_gen = right.g1_generator(GroupConstantParams, GroupConstantPayload);
    let left_g2_id = left.g2_identity(GroupConstantParams, GroupConstantPayload);
    let right_g2_id = right.g2_identity(GroupConstantParams, GroupConstantPayload);
    let left_g2_gen = left.g2_generator(GroupConstantParams, GroupConstantPayload);
    let right_g2_gen = right.g2_generator(GroupConstantParams, GroupConstantPayload);

    verify_group_encoding_parity(
        deps,
        &left_g1_id,
        &right_g1_id,
        &left_g2_id,
        &right_g2_id,
        None,
    )?;
    verify_group_encoding_parity(
        deps,
        &left_g1_gen,
        &right_g1_gen,
        &left_g2_gen,
        &right_g2_gen,
        None,
    )?;

    verify_pairing_parity(
        deps,
        gt_form,
        &[PairingTerm {
            g1: left_g1_gen.clone(),
            g2: left_g2_gen.clone(),
        }],
        &[PairingTerm {
            g1: right_g1_gen.clone(),
            g2: right_g2_gen.clone(),
        }],
        None,
    )?;

    let mut left_msm_g1 = Vec::with_capacity(payload.scalar_seeds.len());
    let mut right_msm_g1 = Vec::with_capacity(payload.scalar_seeds.len());
    let mut left_msm_g2 = Vec::with_capacity(payload.scalar_seeds.len());
    let mut right_msm_g2 = Vec::with_capacity(payload.scalar_seeds.len());
    let mut left_pairs = Vec::new();
    let mut right_pairs = Vec::new();

    for &seed in payload.scalar_seeds {
        let alt_seed = seed.wrapping_mul(13).wrapping_add(5);
        let ls = decode_seed(
            left,
            PairingConformanceCheck::CrossLibraryScalarEncoding,
            seed,
        )?;
        let rs = decode_seed(
            right,
            PairingConformanceCheck::CrossLibraryScalarEncoding,
            seed,
        )?;
        let ls_alt = decode_seed(
            left,
            PairingConformanceCheck::CrossLibraryScalarEncoding,
            alt_seed,
        )?;
        let rs_alt = decode_seed(
            right,
            PairingConformanceCheck::CrossLibraryScalarEncoding,
            alt_seed,
        )?;

        let l_prod = left.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &ls,
                rhs: &ls_alt,
            },
        );
        let r_prod = right.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &rs,
                rhs: &rs_alt,
            },
        );
        let mut wide = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
        wide[..SCALAR_CANONICAL_BYTES].copy_from_slice(&scalar_seed_be_bytes(seed));
        wide[SCALAR_CANONICAL_BYTES..].copy_from_slice(&scalar_seed_be_bytes(alt_seed));
        let l_wide = left
            .reduce_wide_scalar(
                ReduceWideScalarParams {
                    zero_policy: ScalarZeroPolicy::Allow,
                },
                ReduceWideScalarPayload { wide_bytes: &wide },
            )
            .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                check: PairingConformanceCheck::CrossLibraryScalarEncoding,
                error,
            })?;
        let r_wide = right
            .reduce_wide_scalar(
                ReduceWideScalarParams {
                    zero_policy: ScalarZeroPolicy::Allow,
                },
                ReduceWideScalarPayload { wide_bytes: &wide },
            )
            .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                check: PairingConformanceCheck::CrossLibraryScalarEncoding,
                error,
            })?;
        if left
            .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &ls })
            .bytes
            != right
                .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &rs })
                .bytes
            || left
                .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &l_prod })
                .bytes
                != right
                    .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &r_prod })
                    .bytes
            || left
                .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &l_wide })
                .bytes
                != right
                    .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &r_wide })
                    .bytes
        {
            return Err(PairingConformanceError::CrossLibraryDivergence {
                check: PairingConformanceCheck::CrossLibraryScalarEncoding,
                seed: Some(seed),
                detail: "canonical 32-byte scalar encoding diverged across curve backends",
            });
        }
        if seed != 0 {
            let l_inv = left
                .scalar_invert(ScalarInvertParams, ScalarUnaryPayload { scalar: &ls })
                .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                    check: PairingConformanceCheck::CrossLibraryScalarEncoding,
                    error,
                })?;
            let r_inv = right
                .scalar_invert(ScalarInvertParams, ScalarUnaryPayload { scalar: &rs })
                .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                    check: PairingConformanceCheck::CrossLibraryScalarEncoding,
                    error,
                })?;
            if left
                .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &l_inv })
                .bytes
                != right
                    .encode_scalar(EncodeScalarParams, ScalarInspectPayload { scalar: &r_inv })
                    .bytes
            {
                return Err(PairingConformanceError::CrossLibraryDivergence {
                    check: PairingConformanceCheck::CrossLibraryScalarEncoding,
                    seed: Some(seed),
                    detail: "scalar_invert encoding diverged across curve backends",
                });
            }
        }

        let lg1 = left.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &left_g1_gen,
                scalar: &ls,
            },
        );
        let rg1 = right.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &right_g1_gen,
                scalar: &rs,
            },
        );
        let lg2 = left.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &left_g2_gen,
                scalar: &ls_alt,
            },
        );
        let rg2 = right.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &right_g2_gen,
                scalar: &rs_alt,
            },
        );
        verify_group_encoding_parity(deps, &lg1, &rg1, &lg2, &rg2, Some(seed))?;

        let l_neg_prod = left.scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: &l_prod });
        let r_neg_prod =
            right.scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: &r_prod });
        let lg1_cancel = left.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &left_g1_gen,
                scalar: &l_neg_prod,
            },
        );
        let rg1_cancel = right.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &right_g1_gen,
                scalar: &r_neg_prod,
            },
        );
        verify_pairing_parity(
            deps,
            gt_form,
            &[PairingTerm {
                g1: lg1.clone(),
                g2: lg2.clone(),
            }],
            &[PairingTerm {
                g1: rg1.clone(),
                g2: rg2.clone(),
            }],
            Some(seed),
        )?;
        verify_pairing_parity(
            deps,
            gt_form,
            &[
                PairingTerm {
                    g1: lg1.clone(),
                    g2: lg2.clone(),
                },
                PairingTerm {
                    g1: lg1_cancel,
                    g2: left_g2_gen.clone(),
                },
            ],
            &[
                PairingTerm {
                    g1: rg1.clone(),
                    g2: rg2.clone(),
                },
                PairingTerm {
                    g1: rg1_cancel,
                    g2: right_g2_gen.clone(),
                },
            ],
            Some(seed),
        )?;

        if left_pairs.len() < 8 {
            left_pairs.push(PairingTerm {
                g1: lg1.clone(),
                g2: lg2.clone(),
            });
            right_pairs.push(PairingTerm {
                g1: rg1.clone(),
                g2: rg2.clone(),
            });
        }
        if left_msm_g1.len() < 16 {
            left_msm_g1.push(MsmTerm {
                base: lg1,
                scalar: ls_alt.clone(),
            });
            right_msm_g1.push(MsmTerm {
                base: rg1,
                scalar: rs_alt.clone(),
            });
            left_msm_g2.push(MsmTerm {
                base: lg2,
                scalar: ls,
            });
            right_msm_g2.push(MsmTerm {
                base: rg2,
                scalar: rs,
            });
        }
    }

    if !left_msm_g1.is_empty() {
        let l_msm1 = left
            .g1_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &left_msm_g1,
                },
            )
            .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                check: PairingConformanceCheck::CrossLibrarySourceGroupEncoding,
                error,
            })?;
        let r_msm1 = right
            .g1_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &right_msm_g1,
                },
            )
            .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                check: PairingConformanceCheck::CrossLibrarySourceGroupEncoding,
                error,
            })?;
        let l_msm2 = left
            .g2_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &left_msm_g2,
                },
            )
            .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                check: PairingConformanceCheck::CrossLibrarySourceGroupEncoding,
                error,
            })?;
        let r_msm2 = right
            .g2_msm(
                GroupMsmParams,
                GroupMsmPayload {
                    terms: &right_msm_g2,
                },
            )
            .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
                check: PairingConformanceCheck::CrossLibrarySourceGroupEncoding,
                error,
            })?;
        verify_group_encoding_parity(deps, &l_msm1, &r_msm1, &l_msm2, &r_msm2, None)?;
    }

    if !left_pairs.is_empty() {
        verify_pairing_parity(deps, gt_form, &left_pairs, &right_pairs, None)?;
    }

    let samples_verified = payload
        .scalar_seeds
        .len()
        .checked_add(1)
        .expect("parity sample count fits in usize");
    Ok(CrossLibraryPairingParitySuccessReturn {
        curve,
        samples_verified,
    })
}

fn verify_group_encoding_parity<L: IPairingCapability, R: IPairingCapability>(
    deps: &CrossLibraryPairingParityDeps<'_, L, R>,
    lg1: &L::G1Element,
    rg1: &R::G1Element,
    lg2: &L::G2Element,
    rg2: &R::G2Element,
    seed: Option<u64>,
) -> Result<(), PairingConformanceError> {
    for format in [
        SourceGroupEncodingFormat::EvmPrecompile,
        SourceGroupEncodingFormat::Compressed,
    ] {
        let l_g1_bytes = deps
            .left
            .encode_g1(
                EncodePointParams { format },
                GroupInspectPayload { element: lg1 },
            )
            .bytes;
        let r_g1_bytes = deps
            .right
            .encode_g1(
                EncodePointParams { format },
                GroupInspectPayload { element: rg1 },
            )
            .bytes;
        let l_g2_bytes = deps
            .left
            .encode_g2(
                EncodePointParams { format },
                GroupInspectPayload { element: lg2 },
            )
            .bytes;
        let r_g2_bytes = deps
            .right
            .encode_g2(
                EncodePointParams { format },
                GroupInspectPayload { element: rg2 },
            )
            .bytes;
        if l_g1_bytes != r_g1_bytes || l_g2_bytes != r_g2_bytes {
            return Err(PairingConformanceError::CrossLibraryDivergence {
                check: PairingConformanceCheck::CrossLibrarySourceGroupEncoding,
                seed,
                detail: "G1 or G2 wire encoding diverged across curve backends",
            });
        }
    }
    Ok(())
}

fn verify_pairing_parity<L: IPairingCapability, R: IPairingCapability>(
    deps: &CrossLibraryPairingParityDeps<'_, L, R>,
    gt_form: boundary_wrappers::secret_wrapper::SecretFormDescriptor,
    left_terms: &[PairingTerm<L::G1Element, L::G2Element>],
    right_terms: &[PairingTerm<R::G1Element, R::G2Element>],
    seed: Option<u64>,
) -> Result<(), PairingConformanceError> {
    let l_verdict = deps
        .left
        .pairing_product_is_one(
            PairingProductParams,
            PairingProductPayload { terms: left_terms },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::CrossLibraryPairingVerdict,
            error,
        })?;
    let r_verdict = deps
        .right
        .pairing_product_is_one(
            PairingProductParams,
            PairingProductPayload { terms: right_terms },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::CrossLibraryPairingVerdict,
            error,
        })?;
    if l_verdict != r_verdict {
        return Err(PairingConformanceError::CrossLibraryDivergence {
            check: PairingConformanceCheck::CrossLibraryPairingVerdict,
            seed,
            detail: "pairing_product_is_one boolean verdict diverged across curve backends",
        });
    }

    let l_gt = deps
        .left
        .encode_pairing_product(
            EncodePairingProductParams {
                form_descriptor: gt_form,
            },
            PairingProductPayload { terms: left_terms },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::CrossLibraryTargetGroupEncoding,
            error,
        })?;
    let r_gt = deps
        .right
        .encode_pairing_product(
            EncodePairingProductParams {
                form_descriptor: gt_form,
            },
            PairingProductPayload { terms: right_terms },
        )
        .map_err(|error| PairingConformanceError::UnexpectedCapabilityError {
            check: PairingConformanceCheck::CrossLibraryTargetGroupEncoding,
            error,
        })?;
    if l_gt.expose_secret_bytes() != r_gt.expose_secret_bytes() {
        return Err(PairingConformanceError::CrossLibraryDivergence {
            check: PairingConformanceCheck::CrossLibraryTargetGroupEncoding,
            seed,
            detail: "encode_pairing_product exact (p^12 - 1) / r GT bytes diverged across curve backends",
        });
    }
    Ok(())
}
