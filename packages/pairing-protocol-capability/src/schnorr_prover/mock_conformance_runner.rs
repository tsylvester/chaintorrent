//! Reusable four-slot `CR-09`, `CD-01`, and `CD-02` capability conformance runner [`run_schnorr_prover_conformance`] and cross-library byte-parity runner [`run_cross_library_schnorr_prover_parity`] for [`super`].

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{IPairingCapability, SCALAR_CANONICAL_BYTES};
use proptest::prelude::{Strategy, any};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};
use protocol_products::delivery_statements::{DeliveryProofReceiptParams, DeliveryPurpose};

use super::interface::SchnorrIdentityScope;
use super::interface_capability::{
    BuildMintChallengeTranscriptParams, BuildMintChallengeTranscriptPayload,
    BuildTransferChallengeTranscriptParams, BuildTransferChallengeTranscriptPayload,
    ISchnorrProverCapability, SchnorrSuiteDeclarationParams, SchnorrSuiteDeclarationPayload,
};
use super::interface_error::{
    CrossLibrarySchnorrProverParityDeps, CrossLibrarySchnorrProverParityParams,
    CrossLibrarySchnorrProverParityPayload, CrossLibrarySchnorrProverParityReturn,
    CrossLibrarySchnorrProverParitySuccessReturn, SchnorrProverConformanceCheck,
    SchnorrProverConformanceDeps, SchnorrProverConformanceError, SchnorrProverConformanceParams,
    SchnorrProverConformancePayload, SchnorrProverConformanceReturn,
    SchnorrProverConformanceSuccessReturn, SchnorrProverRegressionCase,
};
use super::mock::default_verifier_form_for_curve;
use super::mock_conformance_checks::verify_single_regression_case;
use super::mock_conformance_proxies::{fail_check, verify_admission_and_anchor_obligations};
use super::mock_fixtures::{
    SchnorrValidMintFixtureOverrides, build_valid_schnorr_mint_fixture, seed_bytes32,
};
use super::mock_transfer_fixture::{
    SchnorrValidTransferFixtureOverrides, build_valid_schnorr_transfer_fixture,
};

fn distinct_nonzero_sample(raw: [u8; 14]) -> SchnorrProverRegressionCase {
    let mut used = [0_u8; 14];
    for idx in 0..14 {
        let mut candidate = raw[idx]
            .checked_rem(220_u8)
            .unwrap_or(0_u8)
            .saturating_add(2_u8);
        while used[..idx].contains(&candidate) {
            candidate = if candidate >= 250 {
                2_u8
            } else {
                candidate.saturating_add(1_u8)
            };
        }
        used[idx] = candidate;
    }
    SchnorrProverRegressionCase {
        label: String::from("proptest_schnorr_prover_sample"),
        master_alpha_seed: seed_bytes32(used[0]),
        issuance_r_seed: seed_bytes32(used[1]),
        author_x_seed: seed_bytes32(used[2]),
        author_y_seed: seed_bytes32(used[3]),
        recipient_x_seed: seed_bytes32(used[4]),
        recipient_y_seed: seed_bytes32(used[5]),
        rerandomization_s_seed: seed_bytes32(used[6]),
        coin_rho_seed: seed_bytes32(used[7]),
        coin_sigma_seed: seed_bytes32(used[8]),
        nonce_seeds: [
            seed_bytes32(used[9]),
            seed_bytes32(used[10]),
            seed_bytes32(used[11]),
            seed_bytes32(used[12]),
            seed_bytes32(used[13]),
        ],
    }
}

/// Executes the reusable single-backend `CR-09`, `CD-01`, and `CD-02` Schnorr prover conformance suite over `deps.capability`.
pub fn run_schnorr_prover_conformance<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    deps: &SchnorrProverConformanceDeps<P, H>,
    params: SchnorrProverConformanceParams,
    payload: SchnorrProverConformancePayload,
) -> SchnorrProverConformanceReturn {
    verify_admission_and_anchor_obligations(&deps.capability, params)?;

    let mut cases_verified = 2_usize;
    for case in &payload.regression_cases {
        verify_single_regression_case(&deps.capability, params.expected_curve, case)?;
        cases_verified = cases_verified.saturating_add(1);
    }

    if params.proptest_cases > 0 {
        let config = Config {
            cases: params.proptest_cases,
            failure_persistence: None,
            ..Config::default()
        };
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
        let mut runner = TestRunner::new_with_rng(config, rng);
        let strategy = any::<[u8; 14]>().prop_map(distinct_nonzero_sample);
        let captured_err: std::cell::RefCell<Option<SchnorrProverConformanceError>> =
            std::cell::RefCell::new(None);
        let run_outcome = runner.run(&strategy, |sample| {
            match verify_single_regression_case(&deps.capability, params.expected_curve, &sample) {
                Ok(()) => Ok(()),
                Err(err) => {
                    let detail = err.detail.clone();
                    *captured_err.borrow_mut() = Some(err);
                    Err(TestCaseError::fail(detail))
                }
            }
        });
        match run_outcome {
            Ok(()) => {
                cases_verified = cases_verified
                    .saturating_add(usize::try_from(params.proptest_cases).unwrap_or(0));
            }
            Err(TestError::Abort(reason)) => {
                return Err(captured_err.into_inner().unwrap_or_else(|| {
                    fail_check(
                        SchnorrProverConformanceCheck::MintAndReplacementRelationEnforcement,
                        format!("proptest aborted: {reason}"),
                        None,
                    )
                }));
            }
            Err(TestError::Fail(reason, minimal_case)) => {
                let mut err = captured_err.into_inner().unwrap_or_else(|| {
                    fail_check(
                        SchnorrProverConformanceCheck::MintAndReplacementRelationEnforcement,
                        format!("proptest failed: {reason}"),
                        Some(&minimal_case),
                    )
                });
                err.minimized_regression = Some(Box::new(minimal_case));
                return Err(err);
            }
        }
    }

    Ok(SchnorrProverConformanceSuccessReturn { cases_verified })
}

fn parity_violation(
    detail: impl Into<String>,
    fixture: Option<&SchnorrProverRegressionCase>,
) -> SchnorrProverConformanceError {
    fail_check(
        SchnorrProverConformanceCheck::CrossLibraryByteParity,
        detail,
        fixture,
    )
}

/// Compares two independent `(PL, HL)` and `(PR, HR)` curve backends for bit-for-bit byte parity across mint, replacement, resale, and `Asset`-scoped grant proving.
pub fn run_cross_library_schnorr_prover_parity<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    deps: &CrossLibrarySchnorrProverParityDeps<PL, HL, PR, HR>,
    params: CrossLibrarySchnorrProverParityParams,
    payload: CrossLibrarySchnorrProverParityPayload,
) -> CrossLibrarySchnorrProverParityReturn {
    let left_decl = deps.left.suite_declaration(
        SchnorrSuiteDeclarationParams,
        SchnorrSuiteDeclarationPayload,
    );
    let right_decl = deps.right.suite_declaration(
        SchnorrSuiteDeclarationParams,
        SchnorrSuiteDeclarationPayload,
    );
    if left_decl != right_decl || left_decl.curve() != params.expected_curve {
        return Err(parity_violation(
            "left and right SchnorrProverSuiteDeclaration disagreed or mismatched expected_curve",
            None,
        ));
    }

    let vf = default_verifier_form_for_curve(params.expected_curve);
    let mut cases_verified = 0_usize;

    for fixture in &payload.fixtures {
        let seed_byte = fixture.master_alpha_seed[SCALAR_CANONICAL_BYTES.saturating_sub(1)];

        for (purpose, scope) in [
            (DeliveryPurpose::Mint, SchnorrIdentityScope::Asset),
            (
                DeliveryPurpose::Replacement,
                SchnorrIdentityScope::Entitlement,
            ),
        ] {
            let ov = SchnorrValidMintFixtureOverrides {
                verifier_form: Some(vf),
                identity_scope: Some(scope),
                purpose: Some(purpose),
                seed_byte: Some(seed_byte),
                ..SchnorrValidMintFixtureOverrides::default()
            };
            let left_fx = build_valid_schnorr_mint_fixture(&deps.left, ov);
            let right_fx = build_valid_schnorr_mint_fixture(&deps.right, ov);

            if left_fx.anchor.g1_evm_bytes != right_fx.anchor.g1_evm_bytes
                || left_fx.anchor.g2_evm_bytes != right_fx.anchor.g2_evm_bytes
                || left_fx.anchor.hpub_g2_evm_bytes != right_fx.anchor.hpub_g2_evm_bytes
                || left_fx.anchor.target_point_f_i_g1_evm_bytes
                    != right_fx.anchor.target_point_f_i_g1_evm_bytes
            {
                return Err(parity_violation(
                    "mint SchnorrVerificationAnchor EvmPrecompile bytes diverged across backends",
                    Some(fixture),
                ));
            }

            let left_tr = deps
                .left
                .build_mint_challenge_transcript(
                    BuildMintChallengeTranscriptParams,
                    BuildMintChallengeTranscriptPayload {
                        anchor: &left_fx.anchor,
                        statement: &left_fx.statement_material,
                        first_messages: &left_fx.proof_material.first_messages,
                    },
                )
                .map_err(|e| parity_violation(e.to_string(), Some(fixture)))?;
            let right_tr = deps
                .right
                .build_mint_challenge_transcript(
                    BuildMintChallengeTranscriptParams,
                    BuildMintChallengeTranscriptPayload {
                        anchor: &right_fx.anchor,
                        statement: &right_fx.statement_material,
                        first_messages: &right_fx.proof_material.first_messages,
                    },
                )
                .map_err(|e| parity_violation(e.to_string(), Some(fixture)))?;

            if left_tr.transcript_bytes != right_tr.transcript_bytes
                || left_tr.challenge_c_be_bytes != right_tr.challenge_c_be_bytes
                || left_fx.proof_material.scalars_be_bytes
                    != right_fx.proof_material.scalars_be_bytes
                || left_fx.proof_material.bn254_g2_first_messages
                    != right_fx.proof_material.bn254_g2_first_messages
            {
                return Err(parity_violation(
                    "mint transcript, challenge, scalars, or BN254 G2 first messages diverged across backends",
                    Some(fixture),
                ));
            }

            let left_view = left_fx
                .proof_product
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: left_fx.statement_context.expected_proof_form(),
                    expected_statement: Some(&left_fx.statement_product),
                })
                .map_err(|e| parity_violation(e.to_string(), Some(fixture)))?;
            let right_view = right_fx
                .proof_product
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: right_fx.statement_context.expected_proof_form(),
                    expected_statement: Some(&right_fx.statement_product),
                })
                .map_err(|e| parity_violation(e.to_string(), Some(fixture)))?;
            if left_view != right_view || left_fx.proof_product != right_fx.proof_product {
                return Err(parity_violation(
                    "mint DeliveryProofProduct receipt diverged across backends",
                    Some(fixture),
                ));
            }
            cases_verified = cases_verified.saturating_add(1);
        }

        for (purpose, scope) in [
            (DeliveryPurpose::Resale, SchnorrIdentityScope::Entitlement),
            (DeliveryPurpose::Grant, SchnorrIdentityScope::Asset),
        ] {
            let ov = SchnorrValidTransferFixtureOverrides {
                verifier_form: Some(vf),
                identity_scope: Some(scope),
                purpose: Some(purpose),
                seed_byte: Some(seed_byte),
                ..SchnorrValidTransferFixtureOverrides::default()
            };
            let left_fx = build_valid_schnorr_transfer_fixture(&deps.left, ov);
            let right_fx = build_valid_schnorr_transfer_fixture(&deps.right, ov);

            if left_fx.anchor.g1_evm_bytes != right_fx.anchor.g1_evm_bytes
                || left_fx.anchor.g2_evm_bytes != right_fx.anchor.g2_evm_bytes
                || left_fx.anchor.hpub_g2_evm_bytes != right_fx.anchor.hpub_g2_evm_bytes
                || left_fx.anchor.target_point_f_i_g1_evm_bytes
                    != right_fx.anchor.target_point_f_i_g1_evm_bytes
            {
                return Err(parity_violation(
                    "transfer SchnorrVerificationAnchor EvmPrecompile bytes diverged across backends",
                    Some(fixture),
                ));
            }

            let left_tr = deps
                .left
                .build_transfer_challenge_transcript(
                    BuildTransferChallengeTranscriptParams,
                    BuildTransferChallengeTranscriptPayload {
                        anchor: &left_fx.anchor,
                        statement: &left_fx.statement_material,
                        first_messages: &left_fx.proof_material.first_messages,
                    },
                )
                .map_err(|e| parity_violation(e.to_string(), Some(fixture)))?;
            let right_tr = deps
                .right
                .build_transfer_challenge_transcript(
                    BuildTransferChallengeTranscriptParams,
                    BuildTransferChallengeTranscriptPayload {
                        anchor: &right_fx.anchor,
                        statement: &right_fx.statement_material,
                        first_messages: &right_fx.proof_material.first_messages,
                    },
                )
                .map_err(|e| parity_violation(e.to_string(), Some(fixture)))?;

            if left_tr.transcript_bytes != right_tr.transcript_bytes
                || left_tr.challenge_c_be_bytes != right_tr.challenge_c_be_bytes
                || left_fx.proof_material.scalars_be_bytes
                    != right_fx.proof_material.scalars_be_bytes
                || left_fx.proof_material.bn254_g2_first_messages
                    != right_fx.proof_material.bn254_g2_first_messages
            {
                return Err(parity_violation(
                    "transfer transcript, challenge, scalars, or BN254 G2 first messages diverged across backends",
                    Some(fixture),
                ));
            }

            let left_view = left_fx
                .proof_product
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: left_fx.statement_context.expected_proof_form(),
                    expected_statement: Some(&left_fx.statement_product),
                })
                .map_err(|e| parity_violation(e.to_string(), Some(fixture)))?;
            let right_view = right_fx
                .proof_product
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: right_fx.statement_context.expected_proof_form(),
                    expected_statement: Some(&right_fx.statement_product),
                })
                .map_err(|e| parity_violation(e.to_string(), Some(fixture)))?;
            if left_view != right_view || left_fx.proof_product != right_fx.proof_product {
                return Err(parity_violation(
                    "transfer DeliveryProofProduct receipt diverged across backends",
                    Some(fixture),
                ));
            }
            cases_verified = cases_verified.saturating_add(1);
        }
    }

    Ok(CrossLibrarySchnorrProverParitySuccessReturn { cases_verified })
}
