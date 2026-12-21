//! Refusal conformance-law checks (`Alternative D` tamper & `Grant`, statement/category mutation, `E84` round chain
//! order & parallel repetition, and exact-norm/linear tamper) for [`super::mock_conformance_laws`].

#![allow(clippy::expect_used)]

use protocol_products::delivery_statements::{
    DeliveryProofConstructorParams, DeliveryProofProduct, DeliveryProofReceiptParams,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementConstructorParams,
    DeliveryStatementProduct, DeliveryStatementReceiptParams, DeliveryStatementView,
};

use crate::abdlop_commitment::{
    AbdlopModulusRingSource, AbdlopPolynomialRepresentation, AbdlopRingElement,
    AbdlopRingElementConstructorParams, SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use crate::lnp22_ve_prover::{
    EncodeProofTranscriptParams, EncodeProofTranscriptPayload, ILnp22VeProverCapability,
    Lnp22VeParameterPreset, Lnp22VeParameterSet, Lnp22VeProofTranscript,
    Lnp22VeProofTranscriptConstructorParams, Lnp22VeSeededDeliveryFixture,
    build_default_lnp22_ve_prover_engine,
};
use crate::ntt_ring::{
    CrtRingPolynomial, CrtRingPolynomialConstructorParams, RingPolynomial,
    RingPolynomialConstructorParams,
};

use super::interface::Lnp22VeVerifierError;
use super::interface_ops::{
    ILnp22VeVerifierCapability, VerifierDecodeTranscriptParams, VerifierDecodeTranscriptPayload,
    VerifyDeliveryProofProductParams, VerifyDeliveryProofProductPayload,
    VerifyUnchainedTranscriptParams, VerifyUnchainedTranscriptPayload,
};
use super::mock_conformance::{Lnp22VeVerifierConformanceCheck, Lnp22VeVerifierConformanceError};

pub(super) fn verify_alt_d_tamper_and_grant_refusal<C: ILnp22VeVerifierCapability>(
    cap: &C,
    fixture: &Lnp22VeSeededDeliveryFixture,
    sample_index: u64,
) -> Result<(), Lnp22VeVerifierConformanceError> {
    let check =
        Lnp22VeVerifierConformanceCheck::AlternativeDSharedT3ConjunctiveAcceptanceAndTamperRefusal;
    let preset = fixture.preset;
    let purpose = fixture.prepared_statement.purpose();

    let proof_form = fixture.delivery_proof_product.form_descriptor();
    let mut proof_view = fixture
        .delivery_proof_product
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: proof_form,
            expected_statement: None,
        })
        .expect("fixture proof decodes");
    match &mut proof_view {
        DeliveryProofView::AlternativeDConjunctiveRegimeBMint(v)
        | DeliveryProofView::AlternativeDConjunctiveRegimeAMint(v) => {
            v.shared_t3_context_digest[0] ^= 0xFF;
            if v.shared_t3_context_digest.iter().all(|&b| b == 0) {
                v.shared_t3_context_digest[1] = 1;
            }
        }
        DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(v)
        | DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(v) => {
            v.shared_t3_context_digest[0] ^= 0xFF;
            if v.shared_t3_context_digest.iter().all(|&b| b == 0) {
                v.shared_t3_context_digest[1] = 1;
            }
        }
        DeliveryProofView::SchnorrG2DirectMint(_)
        | DeliveryProofView::SchnorrG2DirectTransfer(_)
        | DeliveryProofView::SchnorrBn254G2FirstMessageMint(_)
        | DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(_)
        | DeliveryProofView::Lnp22VeCat5RegimeB(_)
        | DeliveryProofView::Lnp22VeCat5RegimeA(_)
        | DeliveryProofView::Lnp22VeCat3RegimeB(_)
        | DeliveryProofView::Lnp22VeCat3RegimeA(_) => {}
    }
    let tampered_proof = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
        form_descriptor: proof_form,
        view: proof_view,
    })
    .expect("mutated Alt D proof re-encodes");

    if cap
        .verify_delivery_proof_product(
            VerifyDeliveryProofProductParams {
                parameters: fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyDeliveryProofProductPayload {
                public_parameters: &fixture.public_parameters,
                statement_product: &fixture.statement_product,
                proof_product: &tampered_proof,
                transcript_context: &fixture.transcript_context,
            },
        )
        .is_ok()
    {
        return Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose,
            sample_index,
            actual_error: None,
        });
    }

    let grant_res = cap.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: fixture.prepared_statement.verifier_form(),
            purpose: DeliveryPurpose::Grant,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: *fixture.transcript.round_challenge_digests(),
            commitment_and_opening_bytes: fixture.transcript.commitment_and_opening_bytes(),
        },
    );
    match grant_res {
        Err(Lnp22VeVerifierError::HolderAssistedGrantRefusedForEntitlement {
            purpose: DeliveryPurpose::Grant,
        }) => Ok(()),
        Ok(_) => Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose: DeliveryPurpose::Grant,
            sample_index,
            actual_error: None,
        }),
        Err(other) => Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose: DeliveryPurpose::Grant,
            sample_index,
            actual_error: Some(Box::new(other)),
        }),
    }
}

pub(super) fn verify_statement_and_category_refusals<C: ILnp22VeVerifierCapability>(
    cap: &C,
    fixture: &Lnp22VeSeededDeliveryFixture,
    sample_index: u64,
) -> Result<(), Lnp22VeVerifierConformanceError> {
    let check = Lnp22VeVerifierConformanceCheck::StatementFieldAndCrossCategoryMutationRefusal;
    let preset = fixture.preset;
    let purpose = fixture.prepared_statement.purpose();

    let stmt_form = fixture.statement_product.form_descriptor();
    let mut stmt_view = fixture
        .statement_product
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: stmt_form,
        })
        .expect("fixture statement decodes");
    match &mut stmt_view {
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(v) => {
            v.common.chain_id = v.common.chain_id.saturating_add(1);
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(v) => {
            v.common.chain_id = v.common.chain_id.saturating_add(1);
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(v) => {
            v.common.chain_id = v.common.chain_id.saturating_add(1);
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(_) => {}
    }
    let mutated_stmt = DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
        form_descriptor: stmt_form,
        view: stmt_view,
    })
    .expect("mutated statement re-encodes");

    if cap
        .verify_delivery_proof_product(
            VerifyDeliveryProofProductParams {
                parameters: fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            VerifyDeliveryProofProductPayload {
                public_parameters: &fixture.public_parameters,
                statement_product: &mutated_stmt,
                proof_product: &fixture.delivery_proof_product,
                transcript_context: &fixture.transcript_context,
            },
        )
        .is_ok()
    {
        return Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose,
            sample_index,
            actual_error: None,
        });
    }

    let wrong_preset = match preset {
        Lnp22VeParameterPreset::SubgaussianCat3RegimeB => {
            Lnp22VeParameterPreset::SubgaussianCat5RegimeB
        }
        Lnp22VeParameterPreset::SubgaussianCat3RegimeA
        | Lnp22VeParameterPreset::CauchySchwarzCat3RegimeB
        | Lnp22VeParameterPreset::CauchySchwarzCat3RegimeA
        | Lnp22VeParameterPreset::SubgaussianCat5RegimeB
        | Lnp22VeParameterPreset::SubgaussianCat5RegimeA
        | Lnp22VeParameterPreset::CauchySchwarzCat5RegimeB
        | Lnp22VeParameterPreset::CauchySchwarzCat5RegimeA => {
            Lnp22VeParameterPreset::SubgaussianCat3RegimeB
        }
    };
    let wrong_ps = Lnp22VeParameterSet::from_preset(wrong_preset).expect("wrong preset valid");
    match cap.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: wrong_ps,
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &fixture.transcript,
            transcript_context: &fixture.transcript_context,
        },
    ) {
        Err(Lnp22VeVerifierError::ParameterSetMismatch) => Ok(()),
        Ok(_) => Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose,
            sample_index,
            actual_error: None,
        }),
        Err(other) => Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose,
            sample_index,
            actual_error: Some(Box::new(other)),
        }),
    }
}

pub(super) fn verify_e84_chain_and_parallel_refusals<C: ILnp22VeVerifierCapability>(
    cap: &C,
    fixture: &Lnp22VeSeededDeliveryFixture,
    sample_index: u64,
) -> Result<(), Lnp22VeVerifierConformanceError> {
    let check = Lnp22VeVerifierConformanceCheck::E84RoundChainOrderAndChallengeMutationRefusal;
    let preset = fixture.preset;
    let purpose = fixture.prepared_statement.purpose();

    match cap.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: 2,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &fixture.transcript,
            transcript_context: &fixture.transcript_context,
        },
    ) {
        Err(Lnp22VeVerifierError::ParallelRepetitionForbidden {
            requested_executions: 2,
        }) => {}
        Ok(_) => {
            return Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
                check,
                preset,
                purpose,
                sample_index,
                actual_error: None,
            });
        }
        Err(other) => {
            return Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
                check,
                preset,
                purpose,
                sample_index,
                actual_error: Some(Box::new(other)),
            });
        }
    }

    let mut swapped_digests = *fixture.transcript.round_challenge_digests();
    swapped_digests.swap(1, 2);
    match cap.decode_proof_transcript(
        VerifierDecodeTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            verifier_form: fixture.transcript.verifier_form(),
            purpose,
        },
        VerifierDecodeTranscriptPayload {
            round_challenge_digests: swapped_digests,
            commitment_and_opening_bytes: fixture.transcript.commitment_and_opening_bytes(),
        },
    ) {
        Err(Lnp22VeVerifierError::RoundChallengeStageOrderInvalid { round_index: 1, .. }) => {}
        Ok(_) => {
            return Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
                check,
                preset,
                purpose,
                sample_index,
                actual_error: None,
            });
        }
        Err(other) => {
            return Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
                check,
                preset,
                purpose,
                sample_index,
                actual_error: Some(Box::new(other)),
            });
        }
    }

    let mut bad_digests = *fixture.transcript.round_challenge_digests();
    bad_digests[3].bytes[0] ^= 0x01;
    let bad_h4_transcript =
        Lnp22VeProofTranscript::try_new(Lnp22VeProofTranscriptConstructorParams {
            parameter_set: fixture.parameter_set.clone(),
            verifier_form: fixture.transcript.verifier_form(),
            purpose,
            round_challenge_digests: bad_digests,
            commitment: fixture.transcript.commitment().clone(),
            projected_response: fixture.transcript.projected_response().to_vec(),
            trace_garbage_evaluations: fixture.transcript.trace_garbage_evaluations().to_vec(),
            quadratic_mask_difference: fixture.transcript.quadratic_mask_difference().clone(),
            w_high_in_regime_b: fixture.transcript.w_high_in_regime_b().map(<[_]>::to_vec),
            opening_response: fixture.transcript.opening_response().clone(),
            challenge: fixture.transcript.challenge().clone(),
            commitment_and_opening_bytes: fixture
                .transcript
                .commitment_and_opening_bytes()
                .to_vec(),
        })
        .expect("mutated h_4 transcript constructs");

    match cap.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &bad_h4_transcript,
            transcript_context: &fixture.transcript_context,
        },
    ) {
        Err(Lnp22VeVerifierError::QromRoundDigestMismatch { round_index: 3, .. }) => Ok(()),
        Ok(_) => Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose,
            sample_index,
            actual_error: None,
        }),
        Err(other) => Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose,
            sample_index,
            actual_error: Some(Box::new(other)),
        }),
    }
}

pub(super) fn tweak_crt_element_coeff0(el: &AbdlopRingElement) -> AbdlopRingElement {
    let mod_ring = el.modulus_ring().clone();
    let crt = match mod_ring.source() {
        AbdlopModulusRingSource::CompositeCrt(crt) => Some(crt),
        AbdlopModulusRingSource::SinglePrime(_) => None,
    }
    .expect("LNP22 uses composite CRT");
    let mut p_coeffs = el.primary_coefficients().to_vec();
    p_coeffs[0] = p_coeffs[0]
        .wrapping_add(1)
        .checked_rem(crt.primary_ring().modulus())
        .unwrap_or(0);
    let aux_coeffs = el
        .auxiliary_coefficients()
        .expect("composite CRT element has aux")
        .to_vec();
    let primary = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: crt.primary_ring().clone(),
        coefficients: p_coeffs,
    })
    .expect("tweaked primary valid");
    let auxiliary = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: crt.auxiliary_ring().clone(),
        coefficients: aux_coeffs,
    })
    .expect("aux valid");
    let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
        crt_ring: crt.clone(),
        primary,
        auxiliary,
    })
    .expect("crt valid");
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: mod_ring,
        polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly)),
    })
    .expect("element valid")
}

pub(super) fn verify_exact_norm_and_linear_tamper_refusals<C: ILnp22VeVerifierCapability>(
    cap: &C,
    fixture: &Lnp22VeSeededDeliveryFixture,
    sample_index: u64,
) -> Result<(), Lnp22VeVerifierConformanceError> {
    let check = Lnp22VeVerifierConformanceCheck::ExactZeroSlackNormAndLinearRelationTamperRefusal;
    let preset = fixture.preset;
    let purpose = fixture.prepared_statement.purpose();

    // Canonically re-encode a mutated quadratic_mask_difference d_1 so wire checks pass and algebraic QROM catches it.
    let prover = build_default_lnp22_ve_prover_engine();
    let mut d1_params = Lnp22VeProofTranscriptConstructorParams {
        parameter_set: fixture.parameter_set.clone(),
        verifier_form: fixture.transcript.verifier_form(),
        purpose,
        round_challenge_digests: *fixture.transcript.round_challenge_digests(),
        commitment: fixture.transcript.commitment().clone(),
        projected_response: fixture.transcript.projected_response().to_vec(),
        trace_garbage_evaluations: fixture.transcript.trace_garbage_evaluations().to_vec(),
        quadratic_mask_difference: tweak_crt_element_coeff0(
            fixture.transcript.quadratic_mask_difference(),
        ),
        w_high_in_regime_b: fixture.transcript.w_high_in_regime_b().map(<[_]>::to_vec),
        opening_response: fixture.transcript.opening_response().clone(),
        challenge: fixture.transcript.challenge().clone(),
        commitment_and_opening_bytes: fixture.transcript.commitment_and_opening_bytes().to_vec(),
    };
    let dummy = Lnp22VeProofTranscript::try_new(d1_params.clone()).expect("dummy constructs");
    d1_params.commitment_and_opening_bytes = prover
        .encode_proof_transcript(
            EncodeProofTranscriptParams {
                parameters: fixture.parameter_set.clone(),
            },
            EncodeProofTranscriptPayload { transcript: &dummy },
        )
        .expect("re-encoded d1 wire succeeds")
        .commitment_and_opening_bytes;
    let bad_d1_transcript =
        Lnp22VeProofTranscript::try_new(d1_params).expect("re-encoded d1 transcript constructs");

    match cap.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &bad_d1_transcript,
            transcript_context: &fixture.transcript_context,
        },
    ) {
        Err(Lnp22VeVerifierError::QromRoundDigestMismatch { round_index: 3, .. }) => {}
        Ok(_) => {
            return Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
                check,
                preset,
                purpose,
                sample_index,
                actual_error: None,
            });
        }
        Err(other) => {
            return Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
                check,
                preset,
                purpose,
                sample_index,
                actual_error: Some(Box::new(other)),
            });
        }
    }

    // Mutate transcript_context -> Stage-1 QROM digest fails closed.
    let mut alt_ctx = fixture.transcript_context.clone();
    alt_ctx.push(0xA5);
    match cap.verify_unchained_transcript(
        VerifyUnchainedTranscriptParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        VerifyUnchainedTranscriptPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            transcript: &fixture.transcript,
            transcript_context: &alt_ctx,
        },
    ) {
        Err(Lnp22VeVerifierError::QromRoundDigestMismatch { round_index: 0, .. }) => Ok(()),
        Ok(_) => Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose,
            sample_index,
            actual_error: None,
        }),
        Err(other) => Err(Lnp22VeVerifierConformanceError::RefusalContractBroken {
            check,
            preset,
            purpose,
            sample_index,
            actual_error: Some(Box::new(other)),
        }),
    }
}
