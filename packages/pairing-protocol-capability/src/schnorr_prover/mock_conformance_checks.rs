//! Modular per-case algebraic, transcript-sensitivity, single-use recovery, and `Alternative D` pairing-half obligation checks [`verify_single_regression_case`] for [`super::run_schnorr_prover_conformance`].

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    GroupConstantParams, GroupConstantPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, PairingCurveIdentifier, SCALAR_CANONICAL_BYTES,
};
use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryPurpose, VerifierForm,
};

use crate::elgamal_envelope::{IElGamalEnvelopeCapability, SecretScalarMaterialInput};

use super::interface::{SchnorrIdentityScope, SchnorrMintEquationSlot, SchnorrSecretSlot};
use super::interface_capability::{
    BuildMintChallengeTranscriptParams, BuildMintChallengeTranscriptPayload,
    BuildTransferChallengeTranscriptParams, BuildTransferChallengeTranscriptPayload,
    DecodeMintWitnessProductsParams, DecodeMintWitnessProductsPayload, ISchnorrProverCapability,
    ProveClassicalMintParams, ProveClassicalMintPayload, ProveClassicalTransferParams,
    ProveClassicalTransferPayload,
};
use super::interface_error::{
    InternalConformanceUnitReturn, SchnorrProverConformanceCheck, SchnorrProverError,
    SchnorrProverRegressionCase,
};
use super::interface_material::{
    SchnorrMintNonceSeeds, SchnorrProverCapability, SchnorrTransferNonceSeeds,
};
use super::mock::{
    SchnorrStatementContextConstructorParamsOverrides, build_schnorr_statement_context,
    default_verifier_form_for_curve,
};
use super::mock_conformance_proxies::fail_check;
use super::mock_fixtures::{
    SchnorrValidMintFixtureOverrides, build_valid_schnorr_mint_fixture, decode_seed_scalar,
    encode_parameter_set_from_points, wrap_secret_for_slot,
};
use super::mock_product_helpers::{
    encode_mint_witness_product, encode_secret_key_product_for_suite,
    encode_transfer_witness_product, encode_wrap_coins_product,
};
use super::mock_transfer_fixture::{
    SchnorrValidTransferFixtureOverrides, build_valid_schnorr_transfer_fixture,
};

pub(super) fn verify_single_regression_case<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    capability: &SchnorrProverCapability<P, H>,
    curve: PairingCurveIdentifier,
    case: &SchnorrProverRegressionCase,
) -> InternalConformanceUnitReturn {
    let seed_byte = case.master_alpha_seed[SCALAR_CANONICAL_BYTES.saturating_sub(1)];
    let vf = default_verifier_form_for_curve(curve);

    // 1. Mint & Replacement + Transcript determinism & sensitivity
    let mint_fx = build_valid_schnorr_mint_fixture(
        capability,
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Mint),
            seed_byte: Some(seed_byte),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let repl_fx = build_valid_schnorr_mint_fixture(
        capability,
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Replacement),
            seed_byte: Some(seed_byte),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );

    let check_tr = SchnorrProverConformanceCheck::ChallengeTranscriptDeterminismAndSensitivity;
    let tr_1 = capability
        .build_mint_challenge_transcript(
            BuildMintChallengeTranscriptParams,
            BuildMintChallengeTranscriptPayload {
                anchor: &mint_fx.anchor,
                statement: &mint_fx.statement_material,
                first_messages: &mint_fx.proof_material.first_messages,
            },
        )
        .map_err(|e| fail_check(check_tr, e.to_string(), Some(case)))?;
    let tr_2 = capability
        .build_mint_challenge_transcript(
            BuildMintChallengeTranscriptParams,
            BuildMintChallengeTranscriptPayload {
                anchor: &mint_fx.anchor,
                statement: &mint_fx.statement_material,
                first_messages: &mint_fx.proof_material.first_messages,
            },
        )
        .map_err(|e| fail_check(check_tr, e.to_string(), Some(case)))?;
    if tr_1 != tr_2 || tr_1.challenge_c_be_bytes != mint_fx.proof_material.scalars_be_bytes[0] {
        return Err(fail_check(
            check_tr,
            "mint Fiat-Shamir challenge transcript was non-deterministic or disagreed with proof scalar c",
            Some(case),
        ));
    }

    let mut mutated_stmt = mint_fx.statement_material.clone();
    mutated_stmt.context =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Mint),
            chain_id: Some(mint_fx.statement_context.chain_id().saturating_add(1)),
            parameter_set_digest_bytes: Some(
                mint_fx.statement_context.parameter_set_digest_bytes(),
            ),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });
    let tr_mut = capability
        .build_mint_challenge_transcript(
            BuildMintChallengeTranscriptParams,
            BuildMintChallengeTranscriptPayload {
                anchor: &mint_fx.anchor,
                statement: &mutated_stmt,
                first_messages: &mint_fx.proof_material.first_messages,
            },
        )
        .map_err(|e| fail_check(check_tr, e.to_string(), Some(case)))?;
    if tr_mut.transcript_bytes == tr_1.transcript_bytes {
        return Err(fail_check(
            check_tr,
            "mint Fiat-Shamir transcript was insensitive to chain_id mutation",
            Some(case),
        ));
    }

    // 2. Mint relation enforcement (duplicate nonces and equation refusal)
    let check_mint = SchnorrProverConformanceCheck::MintAndReplacementRelationEnforcement;
    let cf_asset = mint_fx.statement_context.credential_form();
    let param_digest = mint_fx.statement_context.parameter_set_digest_bytes();
    let pairing = capability.pairing();
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let u0 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &decode_seed_scalar(pairing, case.author_x_seed),
        },
    );
    let ps_for_witness = encode_parameter_set_from_points(
        pairing,
        cf_asset,
        param_digest,
        &u0,
        &u0,
        &mint_fx.anchor.hpub_g2,
    );
    let bad_witness_prod = encode_mint_witness_product(
        cf_asset,
        param_digest,
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, case.nonce_seeds[0]),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, case.issuance_r_seed),
    );
    let valid_coins_prod = encode_wrap_coins_product(
        cf_asset,
        param_digest,
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, case.coin_rho_seed),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, case.coin_sigma_seed),
    );
    let bad_witness_res = capability.decode_mint_witness_products(
        DecodeMintWitnessProductsParams {
            verifier_form: vf,
            identity_scope: SchnorrIdentityScope::Asset,
        },
        DecodeMintWitnessProductsPayload {
            parameter_set_product: &ps_for_witness,
            reissue_witness_product: &bad_witness_prod,
            wrap_coins_product: &valid_coins_prod,
        },
    );
    if bad_witness_res
        != Err(SchnorrProverError::MintWitnessEquationViolation {
            equation: SchnorrMintEquationSlot::MasterPublicKeyHpub,
        })
    {
        return Err(fail_check(
            check_mint,
            "decode_mint_witness_products failed to reject mismatched master_scalar_alpha against hpub",
            Some(case),
        ));
    }
    let _ = repl_fx
        .proof_product
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: repl_fx.statement_context.expected_proof_form(),
            expected_statement: Some(&repl_fx.statement_product),
        })
        .map_err(|e| fail_check(check_mint, e.to_string(), Some(case)))?;

    // 3. Chained Resale & Asset Grant enforcement
    let check_xfer = SchnorrProverConformanceCheck::ChainedResaleAndAssetGrantEnforcement;
    let resale_fx = build_valid_schnorr_transfer_fixture(
        capability,
        SchnorrValidTransferFixtureOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            seed_byte: Some(seed_byte),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let grant_fx = build_valid_schnorr_transfer_fixture(
        capability,
        SchnorrValidTransferFixtureOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Grant),
            seed_byte: Some(seed_byte),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let xfer_tr = capability
        .build_transfer_challenge_transcript(
            BuildTransferChallengeTranscriptParams,
            BuildTransferChallengeTranscriptPayload {
                anchor: &resale_fx.anchor,
                statement: &resale_fx.statement_material,
                first_messages: &resale_fx.proof_material.first_messages,
            },
        )
        .map_err(|e| fail_check(check_xfer, e.to_string(), Some(case)))?;
    if xfer_tr.challenge_c_be_bytes != resale_fx.proof_material.scalars_be_bytes[0]
        || xfer_tr.transcript_bytes == tr_1.transcript_bytes
    {
        return Err(fail_check(
            check_xfer,
            "transfer Fiat-Shamir transcript disagreed with proof c or collided with mint transcript",
            Some(case),
        ));
    }
    let _ = grant_fx
        .proof_product
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: grant_fx.statement_context.expected_proof_form(),
            expected_statement: Some(&grant_fx.statement_product),
        })
        .map_err(|e| fail_check(check_xfer, e.to_string(), Some(case)))?;

    // 4. CD-08 Entitlement Grant Refusal & Pre-Commit Single-Use Move Recovery
    let check_rec = SchnorrProverConformanceCheck::EntitlementGrantRefusalAndSingleUseRecovery;
    let n0 = wrap_secret_for_slot(SchnorrSecretSlot::NonceAlpha, case.nonce_seeds[0]);
    let n1 = wrap_secret_for_slot(SchnorrSecretSlot::NonceIssuanceR, case.nonce_seeds[1]);
    let n2 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapRho, case.nonce_seeds[2]);
    let n3 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapSigma, case.nonce_seeds[3]);
    let n4 = wrap_secret_for_slot(
        SchnorrSecretSlot::NonceRerandomizationS,
        case.nonce_seeds[4],
    );

    let ent_cf = resale_fx.statement_context.credential_form();
    let ent_witness = encode_transfer_witness_product(
        ent_cf,
        param_digest,
        wrap_secret_for_slot(
            SchnorrSecretSlot::TransferRerandomizationS,
            case.rerandomization_s_seed,
        ),
    );
    let ent_coins = encode_wrap_coins_product(
        ent_cf,
        param_digest,
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, case.coin_rho_seed),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, case.coin_sigma_seed),
    );
    let grant_ctx_on_asset = grant_fx.statement_context;
    let author_kp = capability
        .elgamal()
        .derive_recipient_keypair(
            crate::elgamal_envelope::DeriveRecipientKeypairParams {
                envelope_algebra: resale_fx.statement_context.envelope_algebra(),
            },
            crate::elgamal_envelope::DeriveRecipientKeypairPayload {
                scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&wrap_secret_for_slot(
                    SchnorrSecretSlot::TransferAuthorScalarX,
                    case.author_x_seed,
                )),
                scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&wrap_secret_for_slot(
                    SchnorrSecretSlot::TransferAuthorScalarY,
                    case.author_y_seed,
                )),
            },
        )
        .map_err(|e| fail_check(check_rec, e.to_string(), Some(case)))?;
    let author_sk_prod = encode_secret_key_product_for_suite(
        resale_fx.statement_context.suite_id_bytes(),
        &author_kp.secret_key,
    );
    let refused_grant = capability.prove_classical_transfer(
        ProveClassicalTransferParams,
        ProveClassicalTransferPayload {
            context: grant_ctx_on_asset,
            parameter_set_product: &ps_for_witness,
            statement_product: &grant_fx.statement_product,
            author_secret_key_product: &author_sk_prod,
            reissue_witness_product: ent_witness,
            wrap_coins_product: ent_coins,
            nonces: SchnorrTransferNonceSeeds {
                nonce_x_s_seed: SecretScalarMaterialInput::CanonicalSecret(&n0),
                nonce_y_s_seed: SecretScalarMaterialInput::CanonicalSecret(&n1),
                nonce_s_seed: SecretScalarMaterialInput::CanonicalSecret(&n4),
                nonce_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&n2),
                nonce_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&n3),
            },
        },
    );
    match refused_grant {
        Ok(_) => {
            return Err(fail_check(
                check_rec,
                "prove_classical_transfer accepted entitlement-scoped single-use products under Grant",
                Some(case),
            ));
        }
        Err(recover_err) => {
            let recovered = recover_err.into_unconsumed_inputs();
            if recovered.unconsumed_reissue_witness.is_none() {
                return Err(fail_check(
                    check_rec,
                    "prove_classical_transfer failed to recover unconsumed_reissue_witness on CD-08 grant refusal",
                    Some(case),
                ));
            }
        }
    }

    // Also verify pre-commit refusal recovery on classical mint with bad witness
    let mint_bad_witness = encode_mint_witness_product(
        cf_asset,
        param_digest,
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, case.nonce_seeds[0]),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, case.issuance_r_seed),
    );
    let mint_coins = encode_wrap_coins_product(
        cf_asset,
        param_digest,
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, case.coin_rho_seed),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, case.coin_sigma_seed),
    );
    let refused_mint = capability.prove_classical_mint(
        ProveClassicalMintParams,
        ProveClassicalMintPayload {
            context: mint_fx.statement_context,
            parameter_set_product: &ps_for_witness,
            statement_product: &mint_fx.statement_product,
            reissue_witness_product: mint_bad_witness,
            wrap_coins_product: mint_coins,
            nonces: SchnorrMintNonceSeeds {
                nonce_alpha_seed: SecretScalarMaterialInput::CanonicalSecret(&n0),
                nonce_r_seed: SecretScalarMaterialInput::CanonicalSecret(&n1),
                nonce_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&n2),
                nonce_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&n3),
            },
        },
    );
    match refused_mint {
        Ok(_) => {
            return Err(fail_check(
                check_rec,
                "prove_classical_mint accepted mismatched mint witness",
                Some(case),
            ));
        }
        Err(recover_err) => {
            let recovered = recover_err.into_unconsumed_inputs();
            let Some(witness_back) = recovered.unconsumed_reissue_witness else {
                return Err(fail_check(
                    check_rec,
                    "prove_classical_mint lost unconsumed_reissue_witness on pre-commit refusal",
                    Some(case),
                ));
            };
            let _ = witness_back
                .commit(
                    boundary_wrappers::single_use_wrapper::SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    },
                )
                .map_err(|e| fail_check(check_rec, e.reason().to_string(), Some(case)))?;
            let _ = recovered
                .unconsumed_wrap_coins
                .commit(
                    boundary_wrappers::single_use_wrapper::SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    },
                )
                .map_err(|e| fail_check(check_rec, e.reason().to_string(), Some(case)))?;
        }
    }

    // 5. Alternative D non-consuming pairing-half borrow proving on BLS12-381
    if curve == PairingCurveIdentifier::Bls12_381 {
        let check_alt =
            SchnorrProverConformanceCheck::AlternativeDConjunctivePairingHalfBorrowProving;
        let alt_mint = build_valid_schnorr_mint_fixture(
            capability,
            SchnorrValidMintFixtureOverrides {
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                identity_scope: Some(SchnorrIdentityScope::Entitlement),
                purpose: Some(DeliveryPurpose::Mint),
                seed_byte: Some(seed_byte),
                ..SchnorrValidMintFixtureOverrides::default()
            },
        );
        let alt_xfer = build_valid_schnorr_transfer_fixture(
            capability,
            SchnorrValidTransferFixtureOverrides {
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                identity_scope: Some(SchnorrIdentityScope::Entitlement),
                purpose: Some(DeliveryPurpose::Resale),
                seed_byte: Some(seed_byte),
                ..SchnorrValidTransferFixtureOverrides::default()
            },
        );
        if alt_mint.proof_material.bn254_g2_first_messages.is_some()
            || alt_xfer.proof_material.bn254_g2_first_messages.is_some()
        {
            return Err(fail_check(
                check_alt,
                "Alternative D BLS12-381 proof populated BN254 G2 first messages",
                Some(case),
            ));
        }
    }

    Ok(())
}
