//! Unit tests for `test-support` builders, function mocks, [`run_schnorr_verifier_conformance`], and [`run_cross_library_schnorr_verifier_parity`].

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::PairingCurveIdentifier;
use protocol_products::delivery_statements::VerifierForm;

use crate::schnorr_prover::{
    SchnorrValidMintFixtureOverrides, SchnorrValidTransferFixtureOverrides,
    build_valid_schnorr_mint_fixture, build_valid_schnorr_transfer_fixture,
};

use super::test_support_hash_model::{SyntheticScalarHashBackend, SyntheticScalarHashFault};
use super::test_support_models::{SyntheticPairingBackend, SyntheticPairingFault};
use super::{
    CrossLibrarySchnorrVerifierParityDepsOverrides, CrossLibrarySchnorrVerifierParityFn,
    CrossLibrarySchnorrVerifierParityParamsOverrides,
    CrossLibrarySchnorrVerifierParityPayloadOverrides,
    CrossLibrarySchnorrVerifierParitySuccessReturn,
    CrossLibrarySchnorrVerifierParitySuccessReturnOverrides,
    DecodeSchnorrProofProductParamsOverrides, DecodeSchnorrProofProductPayloadOverrides,
    SchnorrBn254WeightedPairingReceiptOverrides, SchnorrDecodedMintProofOverrides,
    SchnorrDecodedTransferProofOverrides, SchnorrExpectedContractStateOverrides,
    SchnorrMintVerificationReceiptOverrides, SchnorrTransferVerificationReceiptOverrides,
    SchnorrVerifierCapability, SchnorrVerifierCapabilityConstructorParamsOverrides,
    SchnorrVerifierCapabilityFromProverParamsOverrides, SchnorrVerifierConformanceCheck,
    SchnorrVerifierConformanceDepsOverrides, SchnorrVerifierConformanceError,
    SchnorrVerifierConformanceErrorOverrides, SchnorrVerifierConformanceFn,
    SchnorrVerifierConformanceParamsOverrides, SchnorrVerifierConformancePayloadOverrides,
    SchnorrVerifierConformanceSuccessReturn, SchnorrVerifierConformanceSuccessReturnOverrides,
    SchnorrVerifierRegressionCase, SchnorrVerifierRegressionCaseOverrides,
    SchnorrVerifierSuiteDeclarationOverrides, VerifierDecodeAnchorParamsOverrides,
    VerifierDecodeAnchorPayloadOverrides, VerifierSuiteDeclarationParams,
    VerifierSuiteDeclarationParamsOverrides, VerifierSuiteDeclarationPayload,
    VerifierSuiteDeclarationPayloadOverrides, VerifyDeliveryProductsParams,
    VerifyDeliveryProductsParamsOverrides, VerifyDeliveryProductsPayloadOverrides,
    VerifyMintMaterialParamsOverrides, VerifyMintMaterialPayloadOverrides,
    VerifyMintProductsParams, VerifyMintProductsParamsOverrides,
    VerifyMintProductsPayloadOverrides, VerifyTransferMaterialParamsOverrides,
    VerifyTransferMaterialPayloadOverrides, VerifyTransferProductsParams,
    VerifyTransferProductsParamsOverrides, VerifyTransferProductsPayloadOverrides,
    build_cross_library_schnorr_verifier_parity_deps,
    build_cross_library_schnorr_verifier_parity_params,
    build_cross_library_schnorr_verifier_parity_payload,
    build_cross_library_schnorr_verifier_parity_success_return,
    build_decode_schnorr_proof_product_params, build_decode_schnorr_proof_product_payload,
    build_schnorr_bn254_weighted_pairing_receipt, build_schnorr_decoded_mint_proof,
    build_schnorr_decoded_transfer_proof, build_schnorr_expected_contract_state,
    build_schnorr_mint_verification_receipt, build_schnorr_transfer_verification_receipt,
    build_schnorr_verifier_capability, build_schnorr_verifier_capability_constructor_params,
    build_schnorr_verifier_capability_from_prover_params, build_schnorr_verifier_conformance_deps,
    build_schnorr_verifier_conformance_error, build_schnorr_verifier_conformance_params,
    build_schnorr_verifier_conformance_payload, build_schnorr_verifier_conformance_success_return,
    build_schnorr_verifier_regression_case, build_schnorr_verifier_suite_declaration,
    build_verifier_decode_anchor_params, build_verifier_decode_anchor_payload,
    build_verifier_suite_declaration_params, build_verifier_suite_declaration_payload,
    build_verify_delivery_products_params, build_verify_delivery_products_payload,
    build_verify_mint_material_params, build_verify_mint_material_payload,
    build_verify_mint_products_params, build_verify_mint_products_payload,
    build_verify_transfer_material_params, build_verify_transfer_material_payload,
    build_verify_transfer_products_params, build_verify_transfer_products_payload,
    mock_run_cross_library_schnorr_verifier_parity, mock_run_schnorr_verifier_conformance,
    run_cross_library_schnorr_verifier_parity, run_schnorr_verifier_conformance,
};

/// Covers: CR-09, CD-03, BRANCH-TEST-BUILDERS-AND-CHECK-IDENTIFIER
/// Contract: every test-support builder and function mock constructs valid owned values and conforms to its production four-slot signature without Default bounds on generic capability types.
/// Arrange: healthy BN254 pairing and cSHAKE256-wide hash collaborators alongside valid mint and transfer fixtures.
/// Act: invoke every build_* builder and mock_run_* function mock exported by schnorr_verifier.
/// Assert: all built params, payloads, capabilities, decoded proofs, receipts, conformance types, and function mocks succeed and satisfy their type invariants.
#[test]
fn all_test_support_builders_and_function_mocks_construct_valid_values() {
    // Arrange
    let pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);

    // Act
    let decl = build_schnorr_verifier_suite_declaration(
        SchnorrVerifierSuiteDeclarationOverrides::default(),
    );
    let expected_state =
        build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides::default());
    let ctor_params = build_schnorr_verifier_capability_constructor_params(
        pair,
        hash,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let from_prover_params = build_schnorr_verifier_capability_from_prover_params(
        pair,
        hash,
        SchnorrVerifierCapabilityFromProverParamsOverrides::default(),
    );
    let cap_from_prover = SchnorrVerifierCapability::from_prover(from_prover_params);
    let cap = build_schnorr_verifier_capability(
        pair,
        hash,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );

    let mint_fx =
        build_valid_schnorr_mint_fixture(cap.prover(), SchnorrValidMintFixtureOverrides::default());
    let transfer_fx = build_valid_schnorr_transfer_fixture(
        cap.prover(),
        SchnorrValidTransferFixtureOverrides::default(),
    );

    let p_sd = build_verifier_suite_declaration_params(VerifierSuiteDeclarationParamsOverrides);
    let pl_sd = build_verifier_suite_declaration_payload(VerifierSuiteDeclarationPayloadOverrides);
    let p_da = build_verifier_decode_anchor_params(VerifierDecodeAnchorParamsOverrides::default());
    let pl_da = build_verifier_decode_anchor_payload(
        &mint_fx.anchor.hpub_g2_evm_bytes,
        &mint_fx.anchor.target_point_f_i_g1_evm_bytes,
        VerifierDecodeAnchorPayloadOverrides::default(),
    );
    let p_dp = build_decode_schnorr_proof_product_params(
        DecodeSchnorrProofProductParamsOverrides::default(),
    );
    let pl_dp = build_decode_schnorr_proof_product_payload(
        &mint_fx.proof_product,
        DecodeSchnorrProofProductPayloadOverrides::default(),
    );
    let dec_mint =
        build_schnorr_decoded_mint_proof(&cap, SchnorrDecodedMintProofOverrides::default());
    let dec_transfer =
        build_schnorr_decoded_transfer_proof(&cap, SchnorrDecodedTransferProofOverrides::default());
    let p_vmm = build_verify_mint_material_params(VerifyMintMaterialParamsOverrides::default());
    let pl_vmm = build_verify_mint_material_payload(
        &mint_fx.anchor,
        &mint_fx.statement_material,
        &dec_mint,
        VerifyMintMaterialPayloadOverrides,
    );
    let p_vtm =
        build_verify_transfer_material_params(VerifyTransferMaterialParamsOverrides::default());
    let pl_vtm = build_verify_transfer_material_payload(
        &transfer_fx.anchor,
        &transfer_fx.statement_material,
        &dec_transfer,
        VerifyTransferMaterialPayloadOverrides,
    );
    let p_vmp = build_verify_mint_products_params(VerifyMintProductsParamsOverrides);
    let pl_vmp = build_verify_mint_products_payload(
        &mint_fx.anchor,
        &mint_fx.statement_product,
        &mint_fx.proof_product,
        VerifyMintProductsPayloadOverrides::default(),
    );
    let p_vtp = build_verify_transfer_products_params(VerifyTransferProductsParamsOverrides);
    let pl_vtp = build_verify_transfer_products_payload(
        &transfer_fx.anchor,
        &transfer_fx.statement_product,
        &transfer_fx.proof_product,
        VerifyTransferProductsPayloadOverrides::default(),
    );
    let p_vdp = build_verify_delivery_products_params(VerifyDeliveryProductsParamsOverrides);
    let pl_vdp = build_verify_delivery_products_payload(
        &mint_fx.anchor,
        &mint_fx.statement_product,
        &mint_fx.proof_product,
        VerifyDeliveryProductsPayloadOverrides::default(),
    );

    let wt_rcpt = build_schnorr_bn254_weighted_pairing_receipt(
        &pair,
        SchnorrBn254WeightedPairingReceiptOverrides::default(),
    );
    let mint_rcpt = build_schnorr_mint_verification_receipt(
        &cap,
        SchnorrMintVerificationReceiptOverrides::default(),
    );
    let transfer_rcpt = build_schnorr_transfer_verification_receipt(
        &cap,
        SchnorrTransferVerificationReceiptOverrides::default(),
    );

    let reg =
        build_schnorr_verifier_regression_case(SchnorrVerifierRegressionCaseOverrides::default());
    let conf_deps = build_schnorr_verifier_conformance_deps(
        pair,
        hash,
        SchnorrVerifierConformanceDepsOverrides::default(),
    );
    let conf_params = build_schnorr_verifier_conformance_params(
        SchnorrVerifierConformanceParamsOverrides::default(),
    );
    let conf_payload = build_schnorr_verifier_conformance_payload(
        SchnorrVerifierConformancePayloadOverrides::default(),
    );
    let conf_ok = build_schnorr_verifier_conformance_success_return(
        SchnorrVerifierConformanceSuccessReturnOverrides::default(),
    );
    let conf_err = build_schnorr_verifier_conformance_error(
        SchnorrVerifierConformanceErrorOverrides::default(),
    );
    let conf_fn: SchnorrVerifierConformanceFn<_, _> = mock_run_schnorr_verifier_conformance;
    let mock_conf_res = conf_fn(&conf_deps, conf_params, conf_payload);

    let par_deps = build_cross_library_schnorr_verifier_parity_deps(
        pair,
        hash,
        pair,
        hash,
        CrossLibrarySchnorrVerifierParityDepsOverrides::default(),
    );
    let par_params = build_cross_library_schnorr_verifier_parity_params(
        CrossLibrarySchnorrVerifierParityParamsOverrides::default(),
    );
    let par_payload = build_cross_library_schnorr_verifier_parity_payload(
        CrossLibrarySchnorrVerifierParityPayloadOverrides::default(),
    );
    let par_ok = build_cross_library_schnorr_verifier_parity_success_return(
        CrossLibrarySchnorrVerifierParitySuccessReturnOverrides::default(),
    );
    let par_fn: CrossLibrarySchnorrVerifierParityFn<_, _, _, _> =
        mock_run_cross_library_schnorr_verifier_parity;
    let mock_par_res = par_fn(&par_deps, par_params, par_payload);

    // Assert
    assert_eq!(decl.curve(), PairingCurveIdentifier::Bn254);
    assert!(expected_state.expected_context.is_none());
    assert_eq!(ctor_params.expected_curve, PairingCurveIdentifier::Bn254);
    assert_eq!(cap_from_prover, cap);
    assert_eq!(p_sd, VerifierSuiteDeclarationParams);
    assert_eq!(pl_sd, VerifierSuiteDeclarationPayload);
    assert_eq!(p_da.verifier_form, VerifierForm::SchnorrBn254G2FirstMessage);
    assert_eq!(
        pl_da.hpub_g2_evm_bytes,
        mint_fx.anchor.hpub_g2_evm_bytes.as_slice()
    );
    assert!(p_dp.accepted_form.is_none());
    assert!(pl_dp.expected_statement.is_none());
    assert!(p_vmm.expected_context.is_none());
    assert_eq!(pl_vmm.proof, &dec_mint);
    assert!(p_vtm.expected_context.is_none());
    assert_eq!(pl_vtm.proof, &dec_transfer);
    assert_eq!(p_vmp, VerifyMintProductsParams);
    assert!(pl_vmp.expected_contract_state.expected_context.is_none());
    assert_eq!(p_vtp, VerifyTransferProductsParams);
    assert!(pl_vtp.expected_contract_state.expected_context.is_none());
    assert_eq!(p_vdp, VerifyDeliveryProductsParams);
    assert!(pl_vdp.expected_contract_state.expected_context.is_none());
    assert_eq!(wt_rcpt.pairing_term_count, 8);
    assert_eq!(mint_rcpt.curve, PairingCurveIdentifier::Bn254);
    assert_eq!(transfer_rcpt.curve, PairingCurveIdentifier::Bn254);
    assert!(!reg.label.is_empty());
    assert!(!conf_err.to_string().is_empty());
    assert_eq!(mock_conf_res, Ok(conf_ok));
    assert_eq!(mock_par_res, Ok(par_ok));
} // all_test_support_builders_and_function_mocks_construct_valid_values

/// Covers: CR-09, CD-03, BRANCH-CONFORMANCE-RUNNER-PASS, BRANCH-CONFORMANCE-RUNNER-VIOLATION, BRANCH-CROSS-LIBRARY-PARITY-MISMATCH-OR-PASS
/// Contract: run_schnorr_verifier_conformance and run_cross_library_schnorr_verifier_parity pass on healthy BN254 and BLS12-381 backends and return SchnorrVerifierConformanceError on faulty or diverging backends.
/// Arrange: healthy BN254 and BLS12-381 backends, FalsePairingProduct and TruePairingProduct faulty pairing backends, and DivergeWeightDomainTag faulty hash backend.
/// Act: execute single-backend conformance and cross-library parity across healthy, faulty, and diverging backend configurations.
/// Assert: healthy BN254 and BLS12-381 conformance and parity runs return exact verified case counts, while curve mismatch, FalsePairingProduct, TruePairingProduct, and DivergeWeightDomainTag equal their whole expected SchnorrVerifierConformanceError values.
#[test]
fn conformance_and_cross_library_parity_runners_pass_healthy_and_detect_violations() {
    // Arrange
    let bn_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let cshake = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);

    let bn_deps = build_schnorr_verifier_conformance_deps(
        bn_pair,
        cshake,
        SchnorrVerifierConformanceDepsOverrides::default(),
    );
    let bls_deps = build_schnorr_verifier_conformance_deps(
        bls_pair,
        cshake,
        SchnorrVerifierConformanceDepsOverrides::default(),
    );
    let false_pair_deps = build_schnorr_verifier_conformance_deps(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::FalsePairingProduct,
        ),
        cshake,
        SchnorrVerifierConformanceDepsOverrides::default(),
    );
    let true_pair_deps = build_schnorr_verifier_conformance_deps(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::TruePairingProduct,
        ),
        cshake,
        SchnorrVerifierConformanceDepsOverrides::default(),
    );

    let bn_parity_ok_deps = build_cross_library_schnorr_verifier_parity_deps(
        bn_pair,
        cshake,
        bn_pair,
        cshake,
        CrossLibrarySchnorrVerifierParityDepsOverrides::default(),
    );
    let bls_parity_ok_deps = build_cross_library_schnorr_verifier_parity_deps(
        bls_pair,
        cshake,
        bls_pair,
        cshake,
        CrossLibrarySchnorrVerifierParityDepsOverrides::default(),
    );
    let bn_parity_diverge_deps = build_cross_library_schnorr_verifier_parity_deps(
        bn_pair,
        cshake,
        bn_pair,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::DivergeWeightDomainTag,
        ),
        CrossLibrarySchnorrVerifierParityDepsOverrides::default(),
    );

    // Act
    let bn_conf = run_schnorr_verifier_conformance(
        &bn_deps,
        build_schnorr_verifier_conformance_params(SchnorrVerifierConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bn254),
            proptest_cases: Some(2),
            ..SchnorrVerifierConformanceParamsOverrides::default()
        }),
        build_schnorr_verifier_conformance_payload(
            SchnorrVerifierConformancePayloadOverrides::default(),
        ),
    );
    let bls_conf = run_schnorr_verifier_conformance(
        &bls_deps,
        build_schnorr_verifier_conformance_params(SchnorrVerifierConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            proptest_cases: Some(2),
            ..SchnorrVerifierConformanceParamsOverrides::default()
        }),
        build_schnorr_verifier_conformance_payload(
            SchnorrVerifierConformancePayloadOverrides::default(),
        ),
    );
    let admit_fail = run_schnorr_verifier_conformance(
        &bn_deps,
        build_schnorr_verifier_conformance_params(SchnorrVerifierConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            proptest_cases: Some(0),
            ..SchnorrVerifierConformanceParamsOverrides::default()
        }),
        build_schnorr_verifier_conformance_payload(
            SchnorrVerifierConformancePayloadOverrides::default(),
        ),
    );
    let false_pair_fail = run_schnorr_verifier_conformance(
        &false_pair_deps,
        build_schnorr_verifier_conformance_params(SchnorrVerifierConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bn254),
            proptest_cases: Some(0),
            ..SchnorrVerifierConformanceParamsOverrides::default()
        }),
        build_schnorr_verifier_conformance_payload(
            SchnorrVerifierConformancePayloadOverrides::default(),
        ),
    );
    let true_pair_fail = run_schnorr_verifier_conformance(
        &true_pair_deps,
        build_schnorr_verifier_conformance_params(SchnorrVerifierConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bn254),
            proptest_cases: Some(1),
            ..SchnorrVerifierConformanceParamsOverrides::default()
        }),
        build_schnorr_verifier_conformance_payload(SchnorrVerifierConformancePayloadOverrides {
            regression_cases: Some(Vec::new()),
        }),
    );

    let bn_parity_ok = run_cross_library_schnorr_verifier_parity(
        &bn_parity_ok_deps,
        build_cross_library_schnorr_verifier_parity_params(
            CrossLibrarySchnorrVerifierParityParamsOverrides {
                expected_curve: Some(PairingCurveIdentifier::Bn254),
            },
        ),
        build_cross_library_schnorr_verifier_parity_payload(
            CrossLibrarySchnorrVerifierParityPayloadOverrides::default(),
        ),
    );
    let bls_parity_ok = run_cross_library_schnorr_verifier_parity(
        &bls_parity_ok_deps,
        build_cross_library_schnorr_verifier_parity_params(
            CrossLibrarySchnorrVerifierParityParamsOverrides {
                expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            },
        ),
        build_cross_library_schnorr_verifier_parity_payload(
            CrossLibrarySchnorrVerifierParityPayloadOverrides::default(),
        ),
    );
    let bn_parity_fail = run_cross_library_schnorr_verifier_parity(
        &bn_parity_diverge_deps,
        build_cross_library_schnorr_verifier_parity_params(
            CrossLibrarySchnorrVerifierParityParamsOverrides {
                expected_curve: Some(PairingCurveIdentifier::Bn254),
            },
        ),
        build_cross_library_schnorr_verifier_parity_payload(
            CrossLibrarySchnorrVerifierParityPayloadOverrides::default(),
        ),
    );

    // Assert
    let default_regression =
        build_schnorr_verifier_regression_case(SchnorrVerifierRegressionCaseOverrides::default());
    assert_eq!(
        bn_conf,
        Ok(SchnorrVerifierConformanceSuccessReturn { cases_verified: 5 })
    );
    assert_eq!(
        bls_conf,
        Ok(SchnorrVerifierConformanceSuccessReturn { cases_verified: 5 })
    );
    assert_eq!(
        admit_fail,
        Err(SchnorrVerifierConformanceError {
            failed_check: SchnorrVerifierConformanceCheck::CollaboratorAndSuiteAdmission,
            detail: String::from(
                "suite_declaration disagreed with expected_curve, verification_form, or scalar_hash_algorithm",
            ),
            minimized_regression: None,
        })
    );
    assert_eq!(
        false_pair_fail,
        Err(SchnorrVerifierConformanceError {
            failed_check: SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
            detail: String::from(
                "single-call BN254 hash-weighted pairing product did not equal 1_GT",
            ),
            minimized_regression: Some(Box::new(default_regression.clone())),
        })
    );
    assert_eq!(
        true_pair_fail,
        Err(SchnorrVerifierConformanceError {
            failed_check: SchnorrVerifierConformanceCheck::FirstMessageAndResponseMutationRejection,
            detail: String::from(
                "mutated pure-G2 response scalar did not produce expected dual-form rejection",
            ),
            minimized_regression: Some(Box::new(SchnorrVerifierRegressionCase {
                label: String::from("proptest_schnorr_verifier_sample"),
                seed_byte: 1_u8,
                use_protocol64_addressing: false,
                mutation_delta: 1_u8,
            })),
        })
    );

    assert_eq!(
        bn_parity_ok,
        Ok(CrossLibrarySchnorrVerifierParitySuccessReturn { cases_verified: 8 })
    );
    assert_eq!(
        bls_parity_ok,
        Ok(CrossLibrarySchnorrVerifierParitySuccessReturn { cases_verified: 12 })
    );
    assert_eq!(
        bn_parity_fail,
        Err(SchnorrVerifierConformanceError {
            failed_check: SchnorrVerifierConformanceCheck::ValidMintAndReplacementAcceptance,
            detail: String::from(
                "mint reconstructed first messages, challenge transcript, or mode receipt diverged across backends",
            ),
            minimized_regression: Some(Box::new(default_regression)),
        })
    );
} // conformance_and_cross_library_parity_runners_pass_healthy_and_detect_violations
