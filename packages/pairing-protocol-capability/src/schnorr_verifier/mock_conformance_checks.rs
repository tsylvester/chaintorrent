//! Single-backend `CR-09` and `CD-03` obligation checks backing [`super::run_schnorr_verifier_conformance`].

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    BN254_G2_EVM_BYTES, EncodePointParams, EncodeScalarParams, GroupElementBuilderOverrides,
    GroupInspectPayload, IPairingCapability, PairingCurveIdentifier, PairingScalarBuilderOverrides,
    ScalarBinaryParams, ScalarBinaryPayload, ScalarInspectParams, ScalarInspectPayload,
    SourceGroupEncodingFormat, build_g1_element, build_g2_element, build_pairing_scalar,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    build_envelope_product, build_envelope_public_key_product,
};

use crate::schnorr_prover::{
    SchnorrStatementContextConstructorParamsOverrides, SchnorrValidMintFixture,
    SchnorrValidTransferFixture, build_schnorr_statement_context,
};

use super::interface::SchnorrContractStateSlot;
use super::interface_capability::{
    DecodeSchnorrProofProductParams, DecodeSchnorrProofProductPayload, ISchnorrVerifierCapability,
    VerifyMintMaterialParams, VerifyMintMaterialPayload, VerifyTransferMaterialParams,
    VerifyTransferMaterialPayload, VerifyTransferProductsParams, VerifyTransferProductsPayload,
};
use super::interface_error::{
    InternalConformanceDecodedMintReturn, InternalConformanceDecodedTransferReturn,
    InternalConformanceUnitReturn, SchnorrVerifierConformanceCheck,
    SchnorrVerifierConformanceError, SchnorrVerifierError, SchnorrVerifierRegressionCase,
};
use super::interface_material::{
    SchnorrDecodedMintProof, SchnorrDecodedProof, SchnorrDecodedTransferProof,
    SchnorrVerifierCapability,
};
use super::mock::{SchnorrExpectedContractStateOverrides, build_schnorr_expected_contract_state};

pub(super) fn fail_check(
    failed_check: SchnorrVerifierConformanceCheck,
    detail: impl Into<String>,
    regression: Option<&SchnorrVerifierRegressionCase>,
) -> SchnorrVerifierConformanceError {
    SchnorrVerifierConformanceError {
        failed_check,
        detail: detail.into(),
        minimized_regression: regression.map(|case| Box::new(case.clone())),
    }
}

pub(super) fn mutate_nonzero_scalar<P: IPairingCapability>(
    pairing: &P,
    scalar: &P::Scalar,
    delta_seed: u8,
) -> P::Scalar {
    let delta = build_pairing_scalar(
        pairing,
        PairingScalarBuilderOverrides {
            seed: Some(u64::from(delta_seed).saturating_add(1_u64)),
        },
    );
    let candidate = pairing.scalar_add(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: scalar,
            rhs: &delta,
        },
    );
    if pairing.scalar_is_zero(
        ScalarInspectParams,
        ScalarInspectPayload { scalar: &candidate },
    ) {
        pairing.scalar_add(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &candidate,
                rhs: &delta,
            },
        )
    } else {
        candidate
    }
}

fn decode_mint_for_check<P: IPairingCapability, H: IHashToScalarCapability + 'static>(
    verifier: &SchnorrVerifierCapability<P, H>,
    fx: &SchnorrValidMintFixture<P::G1Element, P::G2Element, P::Scalar>,
    check: SchnorrVerifierConformanceCheck,
    case: Option<&SchnorrVerifierRegressionCase>,
) -> InternalConformanceDecodedMintReturn<P::G2Element, P::Scalar> {
    let params = DecodeSchnorrProofProductParams {
        accepted_form: Some(fx.statement_context.expected_proof_form()),
    };
    let payload = DecodeSchnorrProofProductPayload {
        proof_product: &fx.proof_product,
        expected_statement: Some(&fx.statement_product),
    };
    match verifier
        .decode_proof_product(params, payload)
        .map_err(|e| fail_check(check, e.to_string(), case))?
    {
        SchnorrDecodedProof::MintRelation(m) => Ok(m),
        SchnorrDecodedProof::ChainedTransfer(_) => Err(fail_check(
            check,
            "mint fixture proof decoded as ChainedTransfer",
            case,
        )),
    }
}

pub(super) fn decode_transfer_for_check<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    verifier: &SchnorrVerifierCapability<P, H>,
    fx: &SchnorrValidTransferFixture<P::G1Element, P::G2Element, P::Scalar>,
    check: SchnorrVerifierConformanceCheck,
    case: Option<&SchnorrVerifierRegressionCase>,
) -> InternalConformanceDecodedTransferReturn<P::G2Element, P::Scalar> {
    let params = DecodeSchnorrProofProductParams {
        accepted_form: Some(fx.statement_context.expected_proof_form()),
    };
    let payload = DecodeSchnorrProofProductPayload {
        proof_product: &fx.proof_product,
        expected_statement: Some(&fx.statement_product),
    };
    match verifier
        .decode_proof_product(params, payload)
        .map_err(|e| fail_check(check, e.to_string(), case))?
    {
        SchnorrDecodedProof::ChainedTransfer(t) => Ok(t),
        SchnorrDecodedProof::MintRelation(_) => Err(fail_check(
            check,
            "transfer fixture proof decoded as MintRelation",
            case,
        )),
    }
}

pub(super) fn mutate_decoded_mint_s_sigma<P: IPairingCapability>(
    pairing: &P,
    base: &SchnorrDecodedMintProof<P::G2Element, P::Scalar>,
    delta: u8,
) -> SchnorrDecodedMintProof<P::G2Element, P::Scalar> {
    let mutated_s_sigma = mutate_nonzero_scalar(pairing, &base.response_s_sigma, delta);
    let mut mutated = base.clone();
    mutated.scalars_be_bytes[4] = pairing
        .encode_scalar(
            EncodeScalarParams,
            ScalarInspectPayload {
                scalar: &mutated_s_sigma,
            },
        )
        .bytes;
    mutated.response_s_sigma = mutated_s_sigma;
    mutated
}

pub(super) fn mutate_decoded_transfer_s_y_s<P: IPairingCapability>(
    pairing: &P,
    base: &SchnorrDecodedTransferProof<P::G2Element, P::Scalar>,
    delta: u8,
) -> SchnorrDecodedTransferProof<P::G2Element, P::Scalar> {
    let mutated_s_y_s = mutate_nonzero_scalar(pairing, &base.response_s_y_s, delta);
    let mut mutated = base.clone();
    mutated.scalars_be_bytes[2] = pairing
        .encode_scalar(
            EncodeScalarParams,
            ScalarInspectPayload {
                scalar: &mutated_s_y_s,
            },
        )
        .bytes;
    mutated.response_s_y_s = mutated_s_y_s;
    mutated
}

pub(super) fn verify_mutation_and_contract_state_rejections<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    verifier: &SchnorrVerifierCapability<P, H>,
    curve: PairingCurveIdentifier,
    delta: u8,
    mint_fx: &SchnorrValidMintFixture<P::G1Element, P::G2Element, P::Scalar>,
    resale_fx: &SchnorrValidTransferFixture<P::G1Element, P::G2Element, P::Scalar>,
    case: &SchnorrVerifierRegressionCase,
) -> InternalConformanceUnitReturn {
    let pairing = verifier.pairing();
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let decoded_mint = decode_mint_for_check(
        verifier,
        mint_fx,
        SchnorrVerifierConformanceCheck::StatementAndTranscriptMutationRejection,
        Some(case),
    )?;
    let decoded_resale = decode_transfer_for_check(
        verifier,
        resale_fx,
        SchnorrVerifierConformanceCheck::StatementAndTranscriptMutationRejection,
        Some(case),
    )?;

    let mut mutated_anchor = mint_fx.anchor.clone();
    let alt_f_i = build_g1_element(
        pairing,
        GroupElementBuilderOverrides {
            seed: Some(u64::from(delta).saturating_add(101_u64)),
        },
    );
    mutated_anchor.target_point_f_i_g1_evm_bytes = pairing
        .encode_g1(fmt, GroupInspectPayload { element: &alt_f_i })
        .bytes;
    mutated_anchor.target_point_f_i_g1 = alt_f_i;

    let mut mutated_stmt = mint_fx.statement_material.clone();
    mutated_stmt.context =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(mint_fx.statement_context.verifier_form()),
            identity_scope: Some(mint_fx.statement_context.identity_scope()),
            purpose: Some(mint_fx.statement_context.purpose()),
            chain_id: Some(mint_fx.statement_context.chain_id().saturating_add(1)),
            parameter_set_digest_bytes: Some(
                mint_fx.statement_context.parameter_set_digest_bytes(),
            ),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });

    for (anchor_ref, stmt_ref, detail) in [
        (
            &mutated_anchor,
            &mint_fx.statement_material,
            "verifier failed to reject mutated anchor target_point_f_i_g1 with ChallengeScalarMismatch",
        ),
        (
            &mint_fx.anchor,
            &mutated_stmt,
            "verifier failed to reject mutated statement context with ChallengeScalarMismatch",
        ),
    ] {
        if verifier.verify_mint_material(
            VerifyMintMaterialParams {
                expected_context: None,
            },
            VerifyMintMaterialPayload {
                anchor: anchor_ref,
                statement: stmt_ref,
                proof: &decoded_mint,
            },
        ) != Err(SchnorrVerifierError::ChallengeScalarMismatch)
        {
            return Err(fail_check(
                SchnorrVerifierConformanceCheck::StatementAndTranscriptMutationRejection,
                detail,
                Some(case),
            ));
        }
    }

    let expected_pure_g2_err = match curve {
        PairingCurveIdentifier::Bn254 => SchnorrVerifierError::Bn254WeightedPairingEquationFailed,
        PairingCurveIdentifier::Bls12_381 => SchnorrVerifierError::ChallengeScalarMismatch,
    };
    let bad_mint_s_sigma = mutate_decoded_mint_s_sigma(pairing, &decoded_mint, delta);
    let bad_transfer_s_y_s = mutate_decoded_transfer_s_y_s(pairing, &decoded_resale, delta);
    if verifier.verify_mint_material(
        VerifyMintMaterialParams {
            expected_context: None,
        },
        VerifyMintMaterialPayload {
            anchor: &mint_fx.anchor,
            statement: &mint_fx.statement_material,
            proof: &bad_mint_s_sigma,
        },
    ) != Err(expected_pure_g2_err.clone())
        || verifier.verify_transfer_material(
            VerifyTransferMaterialParams {
                expected_context: None,
            },
            VerifyTransferMaterialPayload {
                anchor: &resale_fx.anchor,
                statement: &resale_fx.statement_material,
                proof: &bad_transfer_s_y_s,
            },
        ) != Err(expected_pure_g2_err)
    {
        return Err(fail_check(
            SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
            "mutated pure-G2 response scalar did not produce expected dual-form rejection",
            Some(case),
        ));
    }

    if let (Some(mut g2_pts), Some(mut g2_bytes)) = (
        decoded_mint.bn254_g2_first_messages.clone(),
        decoded_mint.bn254_g2_first_messages_evm_bytes,
    ) {
        let alt_g2 = build_g2_element(
            pairing,
            GroupElementBuilderOverrides {
                seed: Some(u64::from(delta).saturating_add(151_u64)),
            },
        );
        let alt_g2_vec = pairing
            .encode_g2(fmt, GroupInspectPayload { element: &alt_g2 })
            .bytes;
        if let Ok(alt_arr) = <[u8; BN254_G2_EVM_BYTES]>::try_from(alt_g2_vec.as_slice()) {
            g2_pts[0] = alt_g2;
            g2_bytes[0] = alt_arr;
            let mut bad_g2_proof = decoded_mint;
            bad_g2_proof.bn254_g2_first_messages = Some(g2_pts);
            bad_g2_proof.bn254_g2_first_messages_evm_bytes = Some(g2_bytes);
            if verifier.verify_mint_material(
                VerifyMintMaterialParams {
                    expected_context: None,
                },
                VerifyMintMaterialPayload {
                    anchor: &mint_fx.anchor,
                    statement: &mint_fx.statement_material,
                    proof: &bad_g2_proof,
                },
            ) != Err(SchnorrVerifierError::ChallengeScalarMismatch)
            {
                return Err(fail_check(
                    SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                    "mutated BN254 G2 first message was not rejected with ChallengeScalarMismatch",
                    Some(case),
                ));
            }
        }
    }

    let (pk_form, env_form) = match curve {
        PairingCurveIdentifier::Bn254 => (
            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
            EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal,
        ),
        PairingCurveIdentifier::Bls12_381 => (
            EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
        ),
    };
    let wrong_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(pk_form),
            ..EnvelopePublicKeyProductConstructorParamsOverrides::default()
        });
    let wrong_env = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(env_form),
        ..EnvelopeProductConstructorParamsOverrides::default()
    });
    let wrong_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(resale_fx.statement_context.verifier_form()),
            identity_scope: Some(resale_fx.statement_context.identity_scope()),
            purpose: Some(DeliveryPurpose::Resale),
            chain_id: Some(resale_fx.statement_context.chain_id().saturating_add(9)),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });

    for (slot, overrides) in [
        (
            SchnorrContractStateSlot::StatementContext,
            SchnorrExpectedContractStateOverrides {
                expected_context: Some(wrong_ctx),
                ..SchnorrExpectedContractStateOverrides::default()
            },
        ),
        (
            SchnorrContractStateSlot::AuthorPublicKey,
            SchnorrExpectedContractStateOverrides {
                expected_author_public_key: Some(&wrong_pk),
                ..SchnorrExpectedContractStateOverrides::default()
            },
        ),
        (
            SchnorrContractStateSlot::RecipientPublicKey,
            SchnorrExpectedContractStateOverrides {
                expected_recipient_public_key: Some(&wrong_pk),
                ..SchnorrExpectedContractStateOverrides::default()
            },
        ),
        (
            SchnorrContractStateSlot::PreviousSettledEnvelope,
            SchnorrExpectedContractStateOverrides {
                expected_previous_envelope: Some(&wrong_env),
                ..SchnorrExpectedContractStateOverrides::default()
            },
        ),
        (
            SchnorrContractStateSlot::NewDeliveredEnvelope,
            SchnorrExpectedContractStateOverrides {
                expected_new_envelope: Some(&wrong_env),
                ..SchnorrExpectedContractStateOverrides::default()
            },
        ),
    ] {
        let expected_state = build_schnorr_expected_contract_state(overrides);
        if verifier.verify_transfer_products(
            VerifyTransferProductsParams,
            VerifyTransferProductsPayload {
                anchor: &resale_fx.anchor,
                statement_product: &resale_fx.statement_product,
                proof_product: &resale_fx.proof_product,
                expected_contract_state: expected_state,
            },
        ) != Err(SchnorrVerifierError::ContractStateMismatch { slot })
        {
            return Err(fail_check(
                SchnorrVerifierConformanceCheck::ContractStateContradictionRejection,
                format!(
                    "failed to reject contradicting contract state on slot {}",
                    slot.name()
                ),
                Some(case),
            ));
        }
    }

    Ok(())
}
