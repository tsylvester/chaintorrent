//! Reusable four-slot cross-library byte-, mode-receipt-, and verdict-parity runner [`run_cross_library_schnorr_verifier_parity`] for [`super`].

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{IPairingCapability, PairingCurveIdentifier};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::schnorr_prover::{
    SchnorrIdentityScope, SchnorrValidMintFixtureOverrides, SchnorrValidTransferFixtureOverrides,
    build_valid_schnorr_mint_fixture, build_valid_schnorr_transfer_fixture,
};

use super::interface_capability::{
    DecodeSchnorrProofProductParams, DecodeSchnorrProofProductPayload, ISchnorrVerifierCapability,
    VerifierSuiteDeclarationParams, VerifierSuiteDeclarationPayload, VerifyMintMaterialParams,
    VerifyMintMaterialPayload, VerifyMintProductsParams, VerifyMintProductsPayload,
    VerifyTransferMaterialParams, VerifyTransferMaterialPayload, VerifyTransferProductsParams,
    VerifyTransferProductsPayload,
};
use super::interface_error::{
    CrossLibrarySchnorrVerifierParityDeps, CrossLibrarySchnorrVerifierParityParams,
    CrossLibrarySchnorrVerifierParityPayload, CrossLibrarySchnorrVerifierParityReturn,
    CrossLibrarySchnorrVerifierParitySuccessReturn, InternalConformanceUnitReturn,
    SchnorrVerifierConformanceCheck, SchnorrVerifierConformanceError,
    SchnorrVerifierRegressionCase,
};
use super::interface_material::{SchnorrDecodedProof, SchnorrVerificationModeReceipt};
use super::mock::{
    SchnorrExpectedContractStateOverrides, build_schnorr_expected_contract_state,
    default_verifier_form_for_curve,
};
use super::mock_conformance_checks::{
    fail_check, mutate_decoded_mint_s_sigma, mutate_decoded_transfer_s_y_s,
};

fn parity_violation(
    check: SchnorrVerifierConformanceCheck,
    detail: impl Into<String>,
    fixture: Option<&SchnorrVerifierRegressionCase>,
) -> SchnorrVerifierConformanceError {
    fail_check(check, detail, fixture)
}

fn mode_receipts_match<SL, SR>(
    left: &SchnorrVerificationModeReceipt<SL>,
    right: &SchnorrVerificationModeReceipt<SR>,
) -> bool {
    match (left, right) {
        (
            SchnorrVerificationModeReceipt::G2DirectMsm {
                msm_count: l_msm,
                scalar_mul_count: l_sm,
            },
            SchnorrVerificationModeReceipt::G2DirectMsm {
                msm_count: r_msm,
                scalar_mul_count: r_sm,
            },
        ) => l_msm == r_msm && l_sm == r_sm,
        (
            SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(l),
            SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(r),
        ) => {
            l.weight_eta1_be_bytes == r.weight_eta1_be_bytes
                && l.weight_eta2_be_bytes == r.weight_eta2_be_bytes
                && l.g1_msm_count == r.g1_msm_count
                && l.pairing_term_count == r.pairing_term_count
        }
        (
            SchnorrVerificationModeReceipt::G2DirectMsm { .. },
            SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(_),
        )
        | (
            SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(_),
            SchnorrVerificationModeReceipt::G2DirectMsm { .. },
        ) => false,
    }
}

fn compare_mint_parity_case<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    deps: &CrossLibrarySchnorrVerifierParityDeps<PL, HL, PR, HR>,
    ov: SchnorrValidMintFixtureOverrides,
    delta: u8,
    fixture: &SchnorrVerifierRegressionCase,
) -> InternalConformanceUnitReturn {
    let left_fx = build_valid_schnorr_mint_fixture(deps.left.prover(), ov);
    let right_fx = build_valid_schnorr_mint_fixture(deps.right.prover(), ov);
    let empty_state =
        build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides::default());

    let left_res = deps.left.verify_mint_products(
        VerifyMintProductsParams,
        VerifyMintProductsPayload {
            anchor: &left_fx.anchor,
            statement_product: &left_fx.statement_product,
            proof_product: &left_fx.proof_product,
            expected_contract_state: empty_state,
        },
    );
    let right_res = deps.right.verify_mint_products(
        VerifyMintProductsParams,
        VerifyMintProductsPayload {
            anchor: &right_fx.anchor,
            statement_product: &right_fx.statement_product,
            proof_product: &right_fx.proof_product,
            expected_contract_state: empty_state,
        },
    );
    let (left_rcpt, right_rcpt) = match (left_res, right_res) {
        (Ok(l), Ok(r)) => (l, r),
        (l, r) => {
            return Err(parity_violation(
                SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
                format!(
                    "mint verification outcomes diverged across backends: left={l:?}, right={r:?}"
                ),
                Some(fixture),
            ));
        }
    };

    if left_rcpt.reconstructed_first_messages.r_c1_g1_evm_bytes
        != right_rcpt.reconstructed_first_messages.r_c1_g1_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_c2_g1_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_c2_g1_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_hpub_g2_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_hpub_g2_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_d1_g2_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_d1_g2_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_d2_g2_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_d2_g2_evm_bytes
        || left_rcpt.challenge_transcript.transcript_bytes
            != right_rcpt.challenge_transcript.transcript_bytes
        || left_rcpt.challenge_transcript.challenge_c_be_bytes
            != right_rcpt.challenge_transcript.challenge_c_be_bytes
        || !mode_receipts_match(&left_rcpt.mode_receipt, &right_rcpt.mode_receipt)
    {
        return Err(parity_violation(
            SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
            "mint reconstructed first messages, challenge transcript, or mode receipt diverged across backends",
            Some(fixture),
        ));
    }

    let left_dec = match deps
        .left
        .decode_proof_product(
            DecodeSchnorrProofProductParams {
                accepted_form: None,
            },
            DecodeSchnorrProofProductPayload {
                proof_product: &left_fx.proof_product,
                expected_statement: None,
            },
        )
        .map_err(|e| {
            parity_violation(
                SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                e.to_string(),
                Some(fixture),
            )
        })? {
        SchnorrDecodedProof::MintRelation(m) => m,
        SchnorrDecodedProof::ChainedTransfer(_) => {
            return Err(parity_violation(
                SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                "left mint proof decoded as ChainedTransfer",
                Some(fixture),
            ));
        }
    };
    let right_dec = match deps
        .right
        .decode_proof_product(
            DecodeSchnorrProofProductParams {
                accepted_form: None,
            },
            DecodeSchnorrProofProductPayload {
                proof_product: &right_fx.proof_product,
                expected_statement: None,
            },
        )
        .map_err(|e| {
            parity_violation(
                SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                e.to_string(),
                Some(fixture),
            )
        })? {
        SchnorrDecodedProof::MintRelation(m) => m,
        SchnorrDecodedProof::ChainedTransfer(_) => {
            return Err(parity_violation(
                SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                "right mint proof decoded as ChainedTransfer",
                Some(fixture),
            ));
        }
    };
    let left_bad = mutate_decoded_mint_s_sigma(deps.left.pairing(), &left_dec, delta);
    let right_bad = mutate_decoded_mint_s_sigma(deps.right.pairing(), &right_dec, delta);
    let left_err = deps.left.verify_mint_material(
        VerifyMintMaterialParams {
            expected_context: None,
        },
        VerifyMintMaterialPayload {
            anchor: &left_fx.anchor,
            statement: &left_fx.statement_material,
            proof: &left_bad,
        },
    );
    let right_err = deps.right.verify_mint_material(
        VerifyMintMaterialParams {
            expected_context: None,
        },
        VerifyMintMaterialPayload {
            anchor: &right_fx.anchor,
            statement: &right_fx.statement_material,
            proof: &right_bad,
        },
    );
    if left_err.is_ok() || left_err.err() != right_err.err() {
        return Err(parity_violation(
            SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
            "mutated mint s_sigma rejection error diverged across backends",
            Some(fixture),
        ));
    }

    Ok(())
}

fn compare_transfer_parity_case<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    deps: &CrossLibrarySchnorrVerifierParityDeps<PL, HL, PR, HR>,
    ov: SchnorrValidTransferFixtureOverrides,
    delta: u8,
    fixture: &SchnorrVerifierRegressionCase,
) -> InternalConformanceUnitReturn {
    let left_fx = build_valid_schnorr_transfer_fixture(deps.left.prover(), ov);
    let right_fx = build_valid_schnorr_transfer_fixture(deps.right.prover(), ov);
    let empty_state =
        build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides::default());

    let left_res = deps.left.verify_transfer_products(
        VerifyTransferProductsParams,
        VerifyTransferProductsPayload {
            anchor: &left_fx.anchor,
            statement_product: &left_fx.statement_product,
            proof_product: &left_fx.proof_product,
            expected_contract_state: empty_state,
        },
    );
    let right_res = deps.right.verify_transfer_products(
        VerifyTransferProductsParams,
        VerifyTransferProductsPayload {
            anchor: &right_fx.anchor,
            statement_product: &right_fx.statement_product,
            proof_product: &right_fx.proof_product,
            expected_contract_state: empty_state,
        },
    );
    let (left_rcpt, right_rcpt) = match (left_res, right_res) {
        (Ok(l), Ok(r)) => (l, r),
        (l, r) => {
            return Err(parity_violation(
                SchnorrVerifierConformanceCheck::ValidChainedResaleAndAssetGrantAcceptance,
                format!(
                    "transfer verification outcomes diverged across backends: left={l:?}, right={r:?}"
                ),
                Some(fixture),
            ));
        }
    };

    if left_rcpt.reconstructed_first_messages.r_pk1_g1_evm_bytes
        != right_rcpt.reconstructed_first_messages.r_pk1_g1_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_c1_g1_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_c1_g1_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_c2_g1_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_c2_g1_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_pk2_g2_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_pk2_g2_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_d1_g2_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_d1_g2_evm_bytes
        || left_rcpt.reconstructed_first_messages.r_d2_g2_evm_bytes
            != right_rcpt.reconstructed_first_messages.r_d2_g2_evm_bytes
        || left_rcpt.challenge_transcript.transcript_bytes
            != right_rcpt.challenge_transcript.transcript_bytes
        || left_rcpt.challenge_transcript.challenge_c_be_bytes
            != right_rcpt.challenge_transcript.challenge_c_be_bytes
        || !mode_receipts_match(&left_rcpt.mode_receipt, &right_rcpt.mode_receipt)
    {
        return Err(parity_violation(
            SchnorrVerifierConformanceCheck::ValidChainedResaleAndAssetGrantAcceptance,
            "transfer reconstructed first messages, challenge transcript, or mode receipt diverged across backends",
            Some(fixture),
        ));
    }

    let left_dec = match deps
        .left
        .decode_proof_product(
            DecodeSchnorrProofProductParams {
                accepted_form: None,
            },
            DecodeSchnorrProofProductPayload {
                proof_product: &left_fx.proof_product,
                expected_statement: None,
            },
        )
        .map_err(|e| {
            parity_violation(
                SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                e.to_string(),
                Some(fixture),
            )
        })? {
        SchnorrDecodedProof::ChainedTransfer(t) => t,
        SchnorrDecodedProof::MintRelation(_) => {
            return Err(parity_violation(
                SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                "left transfer proof decoded as MintRelation",
                Some(fixture),
            ));
        }
    };
    let right_dec = match deps
        .right
        .decode_proof_product(
            DecodeSchnorrProofProductParams {
                accepted_form: None,
            },
            DecodeSchnorrProofProductPayload {
                proof_product: &right_fx.proof_product,
                expected_statement: None,
            },
        )
        .map_err(|e| {
            parity_violation(
                SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                e.to_string(),
                Some(fixture),
            )
        })? {
        SchnorrDecodedProof::ChainedTransfer(t) => t,
        SchnorrDecodedProof::MintRelation(_) => {
            return Err(parity_violation(
                SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
                "right transfer proof decoded as MintRelation",
                Some(fixture),
            ));
        }
    };
    let left_bad = mutate_decoded_transfer_s_y_s(deps.left.pairing(), &left_dec, delta);
    let right_bad = mutate_decoded_transfer_s_y_s(deps.right.pairing(), &right_dec, delta);
    let left_err = deps.left.verify_transfer_material(
        VerifyTransferMaterialParams {
            expected_context: None,
        },
        VerifyTransferMaterialPayload {
            anchor: &left_fx.anchor,
            statement: &left_fx.statement_material,
            proof: &left_bad,
        },
    );
    let right_err = deps.right.verify_transfer_material(
        VerifyTransferMaterialParams {
            expected_context: None,
        },
        VerifyTransferMaterialPayload {
            anchor: &right_fx.anchor,
            statement: &right_fx.statement_material,
            proof: &right_bad,
        },
    );
    if left_err.is_ok() || left_err.err() != right_err.err() {
        return Err(parity_violation(
            SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
            "mutated transfer s_y_s rejection error diverged across backends",
            Some(fixture),
        ));
    }

    Ok(())
}

/// Compares two independent `(PL, HL)` and `(PR, HR)` curve backends for exact byte, mode-receipt, and verdict parity across valid and mutated `Mint`, `Replacement`, `Resale`, `Grant`, and (on `Bls12_381`) `AlternativeDConjunctive*` fixtures.
pub fn run_cross_library_schnorr_verifier_parity<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    deps: &CrossLibrarySchnorrVerifierParityDeps<PL, HL, PR, HR>,
    params: CrossLibrarySchnorrVerifierParityParams,
    payload: CrossLibrarySchnorrVerifierParityPayload,
) -> CrossLibrarySchnorrVerifierParityReturn {
    let left_decl = deps.left.suite_declaration(
        VerifierSuiteDeclarationParams,
        VerifierSuiteDeclarationPayload,
    );
    let right_decl = deps.right.suite_declaration(
        VerifierSuiteDeclarationParams,
        VerifierSuiteDeclarationPayload,
    );
    if left_decl != right_decl || left_decl.curve() != params.expected_curve {
        return Err(parity_violation(
            SchnorrVerifierConformanceCheck::CollaboratorAndSuiteAdmission,
            "left and right SchnorrVerifierSuiteDeclaration disagreed or mismatched expected_curve",
            None,
        ));
    }

    let vf = default_verifier_form_for_curve(params.expected_curve);
    let mut cases_verified = 0_usize;

    for fixture in &payload.fixtures {
        let seed_byte = fixture.seed_byte.clamp(1_u8, 200_u8);
        let delta = if fixture.mutation_delta == 0_u8 {
            1_u8
        } else {
            fixture.mutation_delta
        };

        for (purpose, scope) in [
            (DeliveryPurpose::Mint, SchnorrIdentityScope::Asset),
            (
                DeliveryPurpose::Replacement,
                SchnorrIdentityScope::Entitlement,
            ),
        ] {
            compare_mint_parity_case(
                deps,
                SchnorrValidMintFixtureOverrides {
                    verifier_form: Some(vf),
                    identity_scope: Some(scope),
                    purpose: Some(purpose),
                    use_protocol64_addressing: Some(fixture.use_protocol64_addressing),
                    seed_byte: Some(seed_byte),
                    ..SchnorrValidMintFixtureOverrides::default()
                },
                delta,
                fixture,
            )?;
            cases_verified = cases_verified.saturating_add(2);
        }

        for (purpose, scope) in [
            (DeliveryPurpose::Resale, SchnorrIdentityScope::Entitlement),
            (DeliveryPurpose::Grant, SchnorrIdentityScope::Asset),
        ] {
            compare_transfer_parity_case(
                deps,
                SchnorrValidTransferFixtureOverrides {
                    verifier_form: Some(vf),
                    identity_scope: Some(scope),
                    purpose: Some(purpose),
                    use_protocol64_addressing: Some(fixture.use_protocol64_addressing),
                    seed_byte: Some(seed_byte),
                    ..SchnorrValidTransferFixtureOverrides::default()
                },
                delta,
                fixture,
            )?;
            cases_verified = cases_verified.saturating_add(2);
        }

        if params.expected_curve == PairingCurveIdentifier::Bls12_381 {
            compare_mint_parity_case(
                deps,
                SchnorrValidMintFixtureOverrides {
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                    identity_scope: Some(SchnorrIdentityScope::Entitlement),
                    purpose: Some(DeliveryPurpose::Mint),
                    use_protocol64_addressing: Some(fixture.use_protocol64_addressing),
                    seed_byte: Some(seed_byte),
                    ..SchnorrValidMintFixtureOverrides::default()
                },
                delta,
                fixture,
            )?;
            compare_transfer_parity_case(
                deps,
                SchnorrValidTransferFixtureOverrides {
                    verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                    identity_scope: Some(SchnorrIdentityScope::Entitlement),
                    purpose: Some(DeliveryPurpose::Resale),
                    use_protocol64_addressing: Some(fixture.use_protocol64_addressing),
                    seed_byte: Some(seed_byte),
                    ..SchnorrValidTransferFixtureOverrides::default()
                },
                delta,
                fixture,
            )?;
            cases_verified = cases_verified.saturating_add(4);
        }
    }

    Ok(CrossLibrarySchnorrVerifierParitySuccessReturn { cases_verified })
}
