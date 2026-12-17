//! Reusable four-slot `CR-09` and `CD-03` capability conformance runner [`run_schnorr_verifier_conformance`] for [`super`].

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{IPairingCapability, PairingCurveIdentifier};
use proptest::prelude::{Strategy, any};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryPurpose,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor, VerifierForm,
    build_delivery_proof_product, build_delivery_statement_product,
};

use crate::schnorr_prover::{
    SchnorrIdentityScope, SchnorrStatementContextConstructorParamsOverrides,
    SchnorrValidMintFixtureOverrides, SchnorrValidTransferFixtureOverrides,
    build_schnorr_statement_context, build_valid_schnorr_mint_fixture,
    build_valid_schnorr_transfer_fixture,
};

use super::interface::{
    BN254_WEIGHTED_MINT_G1_MSM_COUNT, BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
    BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT, BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
    G2_DIRECT_MINT_MSM_COUNT, G2_DIRECT_MINT_SCALAR_MUL_COUNT, G2_DIRECT_TRANSFER_MSM_COUNT,
    G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT, SchnorrVerificationForm,
};
use super::interface_capability::{
    DecodeSchnorrProofProductParams, DecodeSchnorrProofProductPayload, ISchnorrVerifierCapability,
    VerifierSuiteDeclarationParams, VerifierSuiteDeclarationPayload, VerifyDeliveryProductsParams,
    VerifyDeliveryProductsPayload, VerifyMintProductsParams, VerifyMintProductsPayload,
    VerifyTransferMaterialParams, VerifyTransferMaterialPayload, VerifyTransferProductsParams,
    VerifyTransferProductsPayload,
};
use super::interface_error::{
    InternalConformanceUnitReturn, SchnorrVerifierConformanceCheck, SchnorrVerifierConformanceDeps,
    SchnorrVerifierConformanceError, SchnorrVerifierConformanceParams,
    SchnorrVerifierConformancePayload, SchnorrVerifierConformanceReturn,
    SchnorrVerifierConformanceSuccessReturn, SchnorrVerifierError, SchnorrVerifierRegressionCase,
};
use super::interface_material::{
    SchnorrDeliveryVerificationReceipt, SchnorrVerificationModeReceipt, SchnorrVerifierCapability,
};
use super::mock::{
    SchnorrExpectedContractStateOverrides, build_schnorr_expected_contract_state,
    default_verifier_form_for_curve,
};
use super::mock_conformance_checks::{
    decode_transfer_for_check, fail_check, verify_mutation_and_contract_state_rejections,
};

fn verify_admission_and_scope_obligations<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    verifier: &SchnorrVerifierCapability<P, H>,
    params: SchnorrVerifierConformanceParams,
) -> InternalConformanceUnitReturn {
    let decl = verifier.suite_declaration(
        VerifierSuiteDeclarationParams,
        VerifierSuiteDeclarationPayload,
    );
    let expected_vf =
        SchnorrVerificationForm::from_pairing_verifier_form(params.expected_curve.verifier_form());
    if decl.curve() != params.expected_curve
        || decl.scalar_hash_algorithm() != params.expected_scalar_hash_algorithm
        || decl.verification_form() != expected_vf
    {
        return Err(fail_check(
            SchnorrVerifierConformanceCheck::CollaboratorAndSuiteAdmission,
            "suite_declaration disagreed with expected_curve, verification_form, or scalar_hash_algorithm",
            None,
        ));
    }
    let cross_vf = match params.expected_curve {
        PairingCurveIdentifier::Bn254 => VerifierForm::SchnorrG2Direct,
        PairingCurveIdentifier::Bls12_381 => VerifierForm::SchnorrBn254G2FirstMessage,
    };
    if decl.admits_verifier_form(VerifierForm::Lnp22VeCat5RegimeB)
        || decl.admits_verifier_form(cross_vf)
    {
        return Err(fail_check(
            SchnorrVerifierConformanceCheck::CollaboratorAndSuiteAdmission,
            "suite_declaration admitted Lnp22Ve* or cross-curve pairing VerifierForm",
            None,
        ));
    }

    let lnp_stmt = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        ..DeliveryStatementConstructorParamsOverrides::default()
    });
    let lnp_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        ..DeliveryProofConstructorParamsOverrides::default()
    });
    let base_fx = build_valid_schnorr_mint_fixture(
        verifier.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let empty_state =
        build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides::default());
    let lnp_dec = verifier.decode_proof_product(
        DecodeSchnorrProofProductParams {
            accepted_form: None,
        },
        DecodeSchnorrProofProductPayload {
            proof_product: &lnp_proof,
            expected_statement: None,
        },
    );
    let lnp_ver = verifier.verify_delivery_products(
        VerifyDeliveryProductsParams,
        VerifyDeliveryProductsPayload {
            anchor: &base_fx.anchor,
            statement_product: &lnp_stmt,
            proof_product: &lnp_proof,
            expected_contract_state: empty_state,
        },
    );
    if lnp_dec.is_ok() || lnp_ver.is_ok() {
        return Err(fail_check(
            SchnorrVerifierConformanceCheck::CollaboratorAndSuiteAdmission,
            "verifier failed to refuse pure-lattice Lnp22Ve* statement or proof product",
            None,
        ));
    }

    let transfer_fx = build_valid_schnorr_transfer_fixture(
        verifier.prover(),
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Grant),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let ent_resale_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(default_verifier_form_for_curve(params.expected_curve)),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });
    let ent_stmt_fx = build_valid_schnorr_transfer_fixture(
        verifier.prover(),
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let grant_decoded = decode_transfer_for_check(
        verifier,
        &transfer_fx,
        SchnorrVerifierConformanceCheck::EntitlementScopeGrantRefusal,
        None,
    )?;
    if verifier.verify_transfer_material(
        VerifyTransferMaterialParams {
            expected_context: Some(ent_resale_ctx),
        },
        VerifyTransferMaterialPayload {
            anchor: &ent_stmt_fx.anchor,
            statement: &ent_stmt_fx.statement_material,
            proof: &grant_decoded,
        },
    ) != Err(SchnorrVerifierError::HolderAssistedGrantRefusedForScope {
        identity_scope: SchnorrIdentityScope::Entitlement,
    }) {
        return Err(fail_check(
            SchnorrVerifierConformanceCheck::EntitlementScopeGrantRefusal,
            "verifier failed to refuse Grant proof under Entitlement identity scope with HolderAssistedGrantRefusedForScope",
            None,
        ));
    }

    Ok(())
}

fn check_mode_receipt<S>(
    curve: PairingCurveIdentifier,
    is_transfer: bool,
    mode_receipt: &SchnorrVerificationModeReceipt<S>,
) -> bool {
    let (exp_g2_msm, exp_g2_sm, exp_bn_msm, exp_bn_pairs) = if is_transfer {
        (
            G2_DIRECT_TRANSFER_MSM_COUNT,
            G2_DIRECT_TRANSFER_SCALAR_MUL_COUNT,
            BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT,
            BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
        )
    } else {
        (
            G2_DIRECT_MINT_MSM_COUNT,
            G2_DIRECT_MINT_SCALAR_MUL_COUNT,
            BN254_WEIGHTED_MINT_G1_MSM_COUNT,
            BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
        )
    };
    match (curve, mode_receipt) {
        (
            PairingCurveIdentifier::Bls12_381,
            SchnorrVerificationModeReceipt::G2DirectMsm {
                msm_count,
                scalar_mul_count,
            },
        ) => *msm_count == exp_g2_msm && *scalar_mul_count == exp_g2_sm,
        (
            PairingCurveIdentifier::Bn254,
            SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(r),
        ) => r.g1_msm_count == exp_bn_msm && r.pairing_term_count == exp_bn_pairs,
        (
            PairingCurveIdentifier::Bls12_381,
            SchnorrVerificationModeReceipt::Bn254HashWeightedPairing(_),
        )
        | (PairingCurveIdentifier::Bn254, SchnorrVerificationModeReceipt::G2DirectMsm { .. }) => {
            false
        }
    }
}

fn verify_single_regression_case<P: IPairingCapability, H: IHashToScalarCapability + 'static>(
    verifier: &SchnorrVerifierCapability<P, H>,
    curve: PairingCurveIdentifier,
    case: &SchnorrVerifierRegressionCase,
) -> InternalConformanceUnitReturn {
    let vf = default_verifier_form_for_curve(curve);
    let seed_byte = case.seed_byte.clamp(1_u8, 200_u8);
    let delta = if case.mutation_delta == 0_u8 {
        1_u8
    } else {
        case.mutation_delta
    };
    let empty_state =
        build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides::default());

    let mint_fx = build_valid_schnorr_mint_fixture(
        verifier.prover(),
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Mint),
            use_protocol64_addressing: Some(case.use_protocol64_addressing),
            seed_byte: Some(seed_byte),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let repl_fx = build_valid_schnorr_mint_fixture(
        verifier.prover(),
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Replacement),
            use_protocol64_addressing: Some(case.use_protocol64_addressing),
            seed_byte: Some(seed_byte),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    for fx in [&mint_fx, &repl_fx] {
        let full_state =
            build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides {
                expected_context: Some(fx.statement_context),
                expected_recipient_public_key: Some(&fx.recipient_public_key_product),
                expected_new_envelope: Some(&fx.new_envelope_product),
                ..SchnorrExpectedContractStateOverrides::default()
            });
        let receipt = verifier
            .verify_mint_products(
                VerifyMintProductsParams,
                VerifyMintProductsPayload {
                    anchor: &fx.anchor,
                    statement_product: &fx.statement_product,
                    proof_product: &fx.proof_product,
                    expected_contract_state: full_state,
                },
            )
            .map_err(|e| {
                fail_check(
                    SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
                    e.to_string(),
                    Some(case),
                )
            })?;
        if !check_mode_receipt(curve, false, &receipt.mode_receipt)
            || receipt.reconstructed_first_messages != fx.proof_material.first_messages
        {
            return Err(fail_check(
                SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
                "mint/replacement receipt disagreed with expected dual-form counts or first messages",
                Some(case),
            ));
        }
        let dispatched = verifier
            .verify_delivery_products(
                VerifyDeliveryProductsParams,
                VerifyDeliveryProductsPayload {
                    anchor: &fx.anchor,
                    statement_product: &fx.statement_product,
                    proof_product: &fx.proof_product,
                    expected_contract_state: empty_state,
                },
            )
            .map_err(|e| {
                fail_check(
                    SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
                    e.to_string(),
                    Some(case),
                )
            })?;
        if dispatched != SchnorrDeliveryVerificationReceipt::MintRelation(receipt) {
            return Err(fail_check(
                SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
                "verify_delivery_products receipt differed from verify_mint_products",
                Some(case),
            ));
        }
    }

    let resale_fx = build_valid_schnorr_transfer_fixture(
        verifier.prover(),
        SchnorrValidTransferFixtureOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            use_protocol64_addressing: Some(case.use_protocol64_addressing),
            seed_byte: Some(seed_byte),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let grant_fx = build_valid_schnorr_transfer_fixture(
        verifier.prover(),
        SchnorrValidTransferFixtureOverrides {
            verifier_form: Some(vf),
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Grant),
            use_protocol64_addressing: Some(case.use_protocol64_addressing),
            seed_byte: Some(seed_byte),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    for fx in [&resale_fx, &grant_fx] {
        let full_state =
            build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides {
                expected_context: Some(fx.statement_context),
                expected_author_public_key: Some(&fx.author_public_key_product),
                expected_recipient_public_key: Some(&fx.recipient_public_key_product),
                expected_previous_envelope: Some(&fx.previous_envelope_product),
                expected_new_envelope: Some(&fx.new_envelope_product),
            });
        let receipt = verifier
            .verify_transfer_products(
                VerifyTransferProductsParams,
                VerifyTransferProductsPayload {
                    anchor: &fx.anchor,
                    statement_product: &fx.statement_product,
                    proof_product: &fx.proof_product,
                    expected_contract_state: full_state,
                },
            )
            .map_err(|e| {
                fail_check(
                    SchnorrVerifierConformanceCheck::ValidChainedResaleAndAssetGrantAcceptance,
                    e.to_string(),
                    Some(case),
                )
            })?;
        if !check_mode_receipt(curve, true, &receipt.mode_receipt)
            || receipt.reconstructed_first_messages != fx.proof_material.first_messages
        {
            return Err(fail_check(
                SchnorrVerifierConformanceCheck::ValidChainedResaleAndAssetGrantAcceptance,
                "resale/grant receipt disagreed with expected dual-form counts or first messages",
                Some(case),
            ));
        }
    }

    if curve == PairingCurveIdentifier::Bls12_381 {
        let alt_mint = build_valid_schnorr_mint_fixture(
            verifier.prover(),
            SchnorrValidMintFixtureOverrides {
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                identity_scope: Some(SchnorrIdentityScope::Entitlement),
                purpose: Some(DeliveryPurpose::Mint),
                seed_byte: Some(seed_byte),
                ..SchnorrValidMintFixtureOverrides::default()
            },
        );
        let alt_resale = build_valid_schnorr_transfer_fixture(
            verifier.prover(),
            SchnorrValidTransferFixtureOverrides {
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                identity_scope: Some(SchnorrIdentityScope::Entitlement),
                purpose: Some(DeliveryPurpose::Resale),
                seed_byte: Some(seed_byte),
                ..SchnorrValidTransferFixtureOverrides::default()
            },
        );
        let alt_mint_res = verifier.verify_delivery_products(
            VerifyDeliveryProductsParams,
            VerifyDeliveryProductsPayload {
                anchor: &alt_mint.anchor,
                statement_product: &alt_mint.statement_product,
                proof_product: &alt_mint.proof_product,
                expected_contract_state: empty_state,
            },
        );
        let alt_resale_res = verifier.verify_delivery_products(
            VerifyDeliveryProductsParams,
            VerifyDeliveryProductsPayload {
                anchor: &alt_resale.anchor,
                statement_product: &alt_resale.statement_product,
                proof_product: &alt_resale.proof_product,
                expected_contract_state: empty_state,
            },
        );
        if alt_mint_res.is_err() || alt_resale_res.is_err() {
            return Err(fail_check(
                SchnorrVerifierConformanceCheck::AlternativeDConjunctivePairingHalfAcceptance,
                "BLS12-381 verifier rejected valid Alternative D pairing-half proof",
                Some(case),
            ));
        }
    }

    verify_mutation_and_contract_state_rejections(
        verifier, curve, delta, &mint_fx, &resale_fx, case,
    )
}

const DETERMINISTIC_PROPTEST_MAX_LOCAL_REJECTS: u32 = 65_536;
const DETERMINISTIC_PROPTEST_MAX_GLOBAL_REJECTS: u32 = 1_024;
const DETERMINISTIC_PROPTEST_MAX_FLAT_MAP_REGENS: u32 = 1_000_000;
const DETERMINISTIC_PROPTEST_MAX_SHRINK_ITERS: u32 = 128;

fn sample_from_bytes(raw: [u8; 3]) -> SchnorrVerifierRegressionCase {
    let seed_byte = raw[0]
        .checked_rem(199_u8)
        .unwrap_or(0_u8)
        .saturating_add(1_u8);
    let use_protocol64_addressing = (raw[1] & 1_u8) != 0_u8;
    let mutation_delta = if raw[2] == 0_u8 { 1_u8 } else { raw[2] };
    SchnorrVerifierRegressionCase {
        label: String::from("proptest_schnorr_verifier_sample"),
        seed_byte,
        use_protocol64_addressing,
        mutation_delta,
    }
}

/// Executes the reusable single-backend `CR-09` and `CD-03` dual-form Schnorr reference-verifier conformance suite over `deps.capability`.
pub fn run_schnorr_verifier_conformance<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    deps: &SchnorrVerifierConformanceDeps<P, H>,
    params: SchnorrVerifierConformanceParams,
    payload: SchnorrVerifierConformancePayload,
) -> SchnorrVerifierConformanceReturn {
    verify_admission_and_scope_obligations(&deps.capability, params)?;

    let mut cases_verified = 2_usize;
    for case in &payload.regression_cases {
        verify_single_regression_case(&deps.capability, params.expected_curve, case)?;
        cases_verified = cases_verified.saturating_add(1);
    }

    if params.proptest_cases > 0 {
        let config = Config {
            cases: params.proptest_cases,
            max_local_rejects: DETERMINISTIC_PROPTEST_MAX_LOCAL_REJECTS,
            max_global_rejects: DETERMINISTIC_PROPTEST_MAX_GLOBAL_REJECTS,
            max_flat_map_regens: DETERMINISTIC_PROPTEST_MAX_FLAT_MAP_REGENS,
            failure_persistence: None,
            source_file: None,
            test_name: None,
            max_shrink_time: 0,
            max_shrink_iters: DETERMINISTIC_PROPTEST_MAX_SHRINK_ITERS,
            verbose: 0,
            ..Config::default()
        };
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
        let mut runner = TestRunner::new_with_rng(config, rng);
        let strategy = any::<[u8; 3]>().prop_map(sample_from_bytes);
        let captured_err: std::cell::RefCell<Option<SchnorrVerifierConformanceError>> =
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
                        SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
                        format!("proptest aborted: {reason}"),
                        None,
                    )
                }));
            }
            Err(TestError::Fail(reason, minimal_case)) => {
                verify_single_regression_case(
                    &deps.capability,
                    params.expected_curve,
                    &minimal_case,
                )?;
                let mut err = captured_err.into_inner().unwrap_or_else(|| {
                    fail_check(
                        SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
                        format!("proptest failed: {reason}"),
                        Some(&minimal_case),
                    )
                });
                err.minimized_regression = Some(Box::new(minimal_case));
                return Err(err);
            }
        }
    }

    Ok(SchnorrVerifierConformanceSuccessReturn { cases_verified })
}
