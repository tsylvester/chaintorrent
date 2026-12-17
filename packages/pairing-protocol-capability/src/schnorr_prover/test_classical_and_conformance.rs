//! Unit tests for standalone classical single-use-committing proving (`prove_classical_mint`, `prove_classical_transfer`), `test-support` builders/equality, and conformance/parity runners.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    GroupConstantParams, GroupConstantPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, PairingCurveIdentifier,
};
use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryPurpose, VerifierForm,
};
use subtle::ConstantTimeEq;

use crate::elgamal_envelope::{
    DeriveRecipientKeypairParams, DeriveRecipientKeypairPayload, ElGamalSecretSlot,
    IElGamalEnvelopeCapability, SecretScalarMaterialInput,
};

use super::mock_fixtures::{
    SchnorrValidMintFixtureOverrides, build_valid_schnorr_mint_fixture, decode_seed_scalar,
    encode_parameter_set_from_points, seed_bytes32, wrap_secret_for_slot,
};
use super::mock_product_helpers::{
    encode_mint_witness_product, encode_secret_key_product_for_suite,
    encode_transfer_witness_product, encode_wrap_coins_product,
};
use super::mock_transfer_fixture::{
    SchnorrValidTransferFixtureOverrides, build_valid_schnorr_transfer_fixture,
};
use super::test_support_models::{
    SyntheticPairingBackend, SyntheticScalarHashBackend, SyntheticScalarHashFault,
};
use super::{
    CrossLibrarySchnorrProverParityDepsOverrides, CrossLibrarySchnorrProverParityFn,
    CrossLibrarySchnorrProverParityParamsOverrides,
    CrossLibrarySchnorrProverParityPayloadOverrides, CrossLibrarySchnorrProverParitySuccessReturn,
    ISchnorrProverCapability, ProveClassicalMintParams, ProveClassicalMintPayload,
    ProveClassicalTransferParams, ProveClassicalTransferPayload,
    SchnorrClassicalProveErrorOverrides, SchnorrIdentityScope, SchnorrMintNonceSeedsOverrides,
    SchnorrMintWitnessMaterialOverrides, SchnorrProverCapabilityConstructorParamsOverrides,
    SchnorrProverConformanceCheck, SchnorrProverConformanceDepsOverrides,
    SchnorrProverConformanceError, SchnorrProverConformanceFn,
    SchnorrProverConformanceParamsOverrides, SchnorrProverConformancePayloadOverrides,
    SchnorrProverConformanceSuccessReturn, SchnorrProverError, SchnorrProverIdentifierDomain,
    SchnorrProverRegressionCaseOverrides, SchnorrSecretSlot, SchnorrTransferNonceSeedsOverrides,
    SchnorrTransferWitnessMaterialOverrides, SchnorrUnconsumedSingleUseInputsOverrides,
    build_cross_library_schnorr_prover_parity_deps,
    build_cross_library_schnorr_prover_parity_params,
    build_cross_library_schnorr_prover_parity_payload, build_schnorr_classical_prove_error,
    build_schnorr_mint_nonce_seeds, build_schnorr_mint_witness_material,
    build_schnorr_prover_capability, build_schnorr_prover_conformance_deps,
    build_schnorr_prover_conformance_params, build_schnorr_prover_conformance_payload,
    build_schnorr_prover_regression_case, build_schnorr_transfer_nonce_seeds,
    build_schnorr_transfer_witness_material, build_schnorr_unconsumed_single_use_inputs,
    mock_run_cross_library_schnorr_prover_parity, mock_run_schnorr_prover_conformance,
    run_cross_library_schnorr_prover_parity, run_schnorr_prover_conformance,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-PROVE-CLASSICAL-PRE-COMMIT-REFUSAL-RECOVERED, BRANCH-PROVE-CLASSICAL-COMMIT-AND-EMIT-VALID
/// Contract: prove_classical_mint and prove_classical_transfer reject conjunctive Alternative D forms and pre-commit failures while recovering all unconsumed single-use products intact by move, and commit both single-use products under OutputEmission or HolderAssistedGrantEmission on valid classical emission.
/// Arrange: BLS12-381 prover with valid classical Mint, Asset Grant, and Alternative D Mint products plus whole expected SchnorrClassicalProveError.
/// Act: invoke prove_classical_mint on Alternative D and classical Mint, and invoke prove_classical_transfer on valid Asset Grant.
/// Assert: Alternative D refusal equals the whole expected SchnorrClassicalProveError and recovers unconsumed single-use inputs that commit cleanly afterward, while valid classical calls return DeliveryProofProduct receipts and OutputEmission / HolderAssistedGrantEmission commit receipts.
#[test]
fn prove_classical_mint_and_transfer_recover_unconsumed_inputs_on_refusal_and_commit_on_emission() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let scalar_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let prover = build_schnorr_prover_capability(
        pairing,
        scalar_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );

    let mint_fx = build_valid_schnorr_mint_fixture(
        &prover,
        SchnorrValidMintFixtureOverrides {
            seed_byte: Some(0x11),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let alt_fx = build_valid_schnorr_mint_fixture(
        &prover,
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            seed_byte: Some(0x11),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let u0 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &decode_seed_scalar(&pairing, seed_bytes32(0x13)),
        },
    );
    let u1 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &decode_seed_scalar(&pairing, seed_bytes32(0x14)),
        },
    );
    let ps_mint = encode_parameter_set_from_points(
        &pairing,
        mint_fx.statement_context.credential_form(),
        mint_fx.statement_context.parameter_set_digest_bytes(),
        &u0,
        &u1,
        &mint_fx.anchor.hpub_g2,
    );
    let mint_w_1 = encode_mint_witness_product(
        mint_fx.statement_context.credential_form(),
        mint_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, seed_bytes32(0x15)),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, seed_bytes32(0x16)),
    );
    let mint_c_1 = encode_wrap_coins_product(
        mint_fx.statement_context.credential_form(),
        mint_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, seed_bytes32(0x19)),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, seed_bytes32(0x1A)),
    );
    let mint_w_2 = encode_mint_witness_product(
        mint_fx.statement_context.credential_form(),
        mint_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, seed_bytes32(0x15)),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, seed_bytes32(0x16)),
    );
    let mint_c_2 = encode_wrap_coins_product(
        mint_fx.statement_context.credential_form(),
        mint_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, seed_bytes32(0x19)),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, seed_bytes32(0x1A)),
    );
    let expected_alt_refusal =
        build_schnorr_classical_prove_error(SchnorrClassicalProveErrorOverrides {
            reason: Some(
                SchnorrProverError::ClassicalProofOperationRejectsConjunctiveForm {
                    verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
                },
            ),
            unconsumed: Some(build_schnorr_unconsumed_single_use_inputs(
                SchnorrUnconsumedSingleUseInputsOverrides {
                    unconsumed_reissue_witness: Some(Some(encode_mint_witness_product(
                        mint_fx.statement_context.credential_form(),
                        mint_fx.statement_context.parameter_set_digest_bytes(),
                        wrap_secret_for_slot(
                            SchnorrSecretSlot::MintMasterAlpha,
                            seed_bytes32(0x15),
                        ),
                        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, seed_bytes32(0x16)),
                    ))),
                    unconsumed_wrap_coins: Some(encode_wrap_coins_product(
                        mint_fx.statement_context.credential_form(),
                        mint_fx.statement_context.parameter_set_digest_bytes(),
                        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, seed_bytes32(0x19)),
                        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, seed_bytes32(0x1A)),
                    )),
                },
            )),
        });
    let mint_w_expected = encode_mint_witness_product(
        mint_fx.statement_context.credential_form(),
        mint_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, seed_bytes32(0x15)),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, seed_bytes32(0x16)),
    );
    let mint_c_expected = encode_wrap_coins_product(
        mint_fx.statement_context.credential_form(),
        mint_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, seed_bytes32(0x19)),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, seed_bytes32(0x1A)),
    );

    let n1 = wrap_secret_for_slot(SchnorrSecretSlot::NonceAlpha, seed_bytes32(71));
    let n2 = wrap_secret_for_slot(SchnorrSecretSlot::NonceIssuanceR, seed_bytes32(73));
    let n3 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapRho, seed_bytes32(79));
    let n4 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapSigma, seed_bytes32(83));
    let n5 = wrap_secret_for_slot(SchnorrSecretSlot::NonceRerandomizationS, seed_bytes32(89));
    let mint_nonces = build_schnorr_mint_nonce_seeds(
        SecretScalarMaterialInput::CanonicalSecret(&n1),
        SecretScalarMaterialInput::CanonicalSecret(&n2),
        SecretScalarMaterialInput::CanonicalSecret(&n3),
        SecretScalarMaterialInput::CanonicalSecret(&n4),
        SchnorrMintNonceSeedsOverrides,
    );

    let grant_fx = build_valid_schnorr_transfer_fixture(
        &prover,
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Grant),
            seed_byte: Some(0x21),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let ps_grant = encode_parameter_set_from_points(
        &pairing,
        grant_fx.statement_context.credential_form(),
        grant_fx.statement_context.parameter_set_digest_bytes(),
        &pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1,
                scalar: &decode_seed_scalar(&pairing, seed_bytes32(0x23)),
            },
        ),
        &pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1,
                scalar: &decode_seed_scalar(&pairing, seed_bytes32(0x24)),
            },
        ),
        &pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2,
                scalar: &decode_seed_scalar(&pairing, seed_bytes32(0x25)),
            },
        ),
    );
    let grant_author_kp = prover
        .elgamal()
        .derive_recipient_keypair(
            DeriveRecipientKeypairParams {
                envelope_algebra: grant_fx.statement_context.envelope_algebra(),
            },
            DeriveRecipientKeypairPayload {
                scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
                        ),
                        secret_bytes: Some(seed_bytes32(0x28).to_vec()),
                    },
                )),
                scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            ElGamalSecretSlot::RecipientScalarY.canonical_secret_form(),
                        ),
                        secret_bytes: Some(seed_bytes32(0x29).to_vec()),
                    },
                )),
            },
        )
        .expect("grant author keypair derives");
    let grant_author_sk = encode_secret_key_product_for_suite(
        grant_fx.statement_context.suite_id_bytes(),
        &grant_author_kp.secret_key,
    );
    let grant_w = encode_transfer_witness_product(
        grant_fx.statement_context.credential_form(),
        grant_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(
            SchnorrSecretSlot::TransferRerandomizationS,
            seed_bytes32(0x27),
        ),
    );
    let grant_c = encode_wrap_coins_product(
        grant_fx.statement_context.credential_form(),
        grant_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, seed_bytes32(0x2E)),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, seed_bytes32(0x2F)),
    );

    // Act
    let alt_refusal = prover.prove_classical_mint(
        ProveClassicalMintParams,
        ProveClassicalMintPayload {
            context: alt_fx.statement_context,
            parameter_set_product: &ps_mint,
            statement_product: &alt_fx.statement_product,
            reissue_witness_product: mint_w_1,
            wrap_coins_product: mint_c_1,
            nonces: mint_nonces,
        },
    );
    let mint_out = prover
        .prove_classical_mint(
            ProveClassicalMintParams,
            ProveClassicalMintPayload {
                context: mint_fx.statement_context,
                parameter_set_product: &ps_mint,
                statement_product: &mint_fx.statement_product,
                reissue_witness_product: mint_w_2,
                wrap_coins_product: mint_c_2,
                nonces: mint_nonces,
            },
        )
        .expect("valid single-use products emit classical mint proof");

    let grant_out = prover
        .prove_classical_transfer(
            ProveClassicalTransferParams,
            ProveClassicalTransferPayload {
                context: grant_fx.statement_context,
                parameter_set_product: &ps_grant,
                statement_product: &grant_fx.statement_product,
                author_secret_key_product: &grant_author_sk,
                reissue_witness_product: grant_w,
                wrap_coins_product: grant_c,
                nonces: build_schnorr_transfer_nonce_seeds(
                    SecretScalarMaterialInput::CanonicalSecret(&n1),
                    SecretScalarMaterialInput::CanonicalSecret(&n2),
                    SecretScalarMaterialInput::CanonicalSecret(&n5),
                    SecretScalarMaterialInput::CanonicalSecret(&n3),
                    SecretScalarMaterialInput::CanonicalSecret(&n4),
                    SchnorrTransferNonceSeedsOverrides,
                ),
            },
        )
        .expect("classical Asset Grant emits proof and commits under HolderAssistedGrantEmission");

    // Assert
    let alt_err =
        alt_refusal.expect_err("classical mint must refuse Alternative D conjunctive form");
    assert_eq!(alt_err, expected_alt_refusal);
    let recovered = alt_err.into_unconsumed_inputs();
    let recovered_witness = recovered
        .unconsumed_reissue_witness
        .expect("witness recovered");
    assert_eq!(recovered_witness, mint_w_expected);
    assert_eq!(recovered.unconsumed_wrap_coins, mint_c_expected);
    assert!(
        recovered_witness
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .is_ok()
    );
    assert!(
        recovered
            .unconsumed_wrap_coins
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .is_ok()
    );
    assert_eq!(
        mint_out.reissue_witness_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        mint_out.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert!(
        mint_out
            .proof_product
            .decode_receipt(DeliveryProofReceiptParams {
                accepted_form: mint_fx.statement_context.expected_proof_form(),
                expected_statement: Some(&mint_fx.statement_product),
            })
            .is_ok()
    );
    assert_eq!(
        grant_out.reissue_witness_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        grant_out.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert!(
        grant_out
            .proof_product
            .decode_receipt(DeliveryProofReceiptParams {
                accepted_form: grant_fx.statement_context.expected_proof_form(),
                expected_statement: Some(&grant_fx.statement_product),
            })
            .is_ok()
    );
} // prove_classical_mint_and_transfer_recover_unconsumed_inputs_on_refusal_and_commit_on_emission

/// Covers: CD-01, CD-02, CR-09, BRANCH-TEST-CT-EQ-AND-BUILDERS, BRANCH-CONFORMANCE-RUNNER-PASS, BRANCH-CONFORMANCE-RUNNER-VIOLATION, BRANCH-CROSS-LIBRARY-PARITY-MISMATCH-OR-PASS
/// Contract: ConstantTimeEq/PartialEq on witness structs, SchnorrProverConformanceCheck admissions, function mocks, run_schnorr_prover_conformance, and run_cross_library_schnorr_prover_parity satisfy pass and violation/divergence contracts across BN254 and BLS12-381.
/// Arrange: healthy and divergent BN254 and BLS12-381 provers, witness materials, conformance/parity deps/params/payloads, and production-typed function mocks.
/// Act: compare witnesses via ct_eq/eq, test conformance check spellings, invoke mock_run_* and real run_schnorr_prover_conformance / run_cross_library_schnorr_prover_parity on matching and mismatched/divergent inputs.
/// Assert: ct_eq distinguishes differing witnesses, conformance-check spellings admit known variants and refuse unknown text with whole UnknownIdentifierName equality, mock_run_* return built summaries, conformance passes on BN254 and BLS12-381 and fails with whole SchnorrProverConformanceError equality on mismatched expected_curve, and parity passes on identical backends and fails with whole CrossLibraryByteParity SchnorrProverConformanceError equality on DivergeHashOutput.
#[test]
fn witness_ct_eq_builders_conformance_runner_and_cross_library_parity_pass_and_detect_violations() {
    // Arrange
    let bn_p = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_p = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let healthy_h = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let diverge_h = SyntheticScalarHashBackend::with_fault(
        HashToScalarAlgorithmId::CShake256Wide,
        SyntheticScalarHashFault::DivergeHashOutput,
    );

    let mw_a =
        build_schnorr_mint_witness_material(&bn_p, SchnorrMintWitnessMaterialOverrides::default());
    let mw_b =
        build_schnorr_mint_witness_material(&bn_p, SchnorrMintWitnessMaterialOverrides::default());
    let mw_diff = build_schnorr_mint_witness_material(
        &bn_p,
        SchnorrMintWitnessMaterialOverrides {
            curve: Some(PairingCurveIdentifier::Bls12_381),
            ..SchnorrMintWitnessMaterialOverrides::default()
        },
    );
    let tw_a = build_schnorr_transfer_witness_material(
        &bn_p,
        SchnorrTransferWitnessMaterialOverrides::default(),
    );
    let tw_b = build_schnorr_transfer_witness_material(
        &bn_p,
        SchnorrTransferWitnessMaterialOverrides::default(),
    );
    let tw_diff = build_schnorr_transfer_witness_material(
        &bn_p,
        SchnorrTransferWitnessMaterialOverrides {
            curve: Some(PairingCurveIdentifier::Bls12_381),
            ..SchnorrTransferWitnessMaterialOverrides::default()
        },
    );

    let conf_fn: SchnorrProverConformanceFn<SyntheticPairingBackend, SyntheticScalarHashBackend> =
        mock_run_schnorr_prover_conformance;
    let parity_fn: CrossLibrarySchnorrProverParityFn<
        SyntheticPairingBackend,
        SyntheticScalarHashBackend,
        SyntheticPairingBackend,
        SyntheticScalarHashBackend,
    > = mock_run_cross_library_schnorr_prover_parity;

    let bn_deps = build_schnorr_prover_conformance_deps(
        bn_p,
        healthy_h,
        SchnorrProverConformanceDepsOverrides::default(),
    );
    let bls_deps = build_schnorr_prover_conformance_deps(
        bls_p,
        healthy_h,
        SchnorrProverConformanceDepsOverrides::default(),
    );
    let parity_ok_deps = build_cross_library_schnorr_prover_parity_deps(
        bn_p,
        healthy_h,
        bn_p,
        healthy_h,
        CrossLibrarySchnorrProverParityDepsOverrides::default(),
    );
    let parity_bad_deps = build_cross_library_schnorr_prover_parity_deps(
        bn_p,
        healthy_h,
        bn_p,
        diverge_h,
        CrossLibrarySchnorrProverParityDepsOverrides::default(),
    );

    // Act
    let mock_conf_res = conf_fn(
        &bn_deps,
        build_schnorr_prover_conformance_params(SchnorrProverConformanceParamsOverrides::default()),
        build_schnorr_prover_conformance_payload(
            SchnorrProverConformancePayloadOverrides::default(),
        ),
    );
    let mock_parity_res = parity_fn(
        &parity_ok_deps,
        build_cross_library_schnorr_prover_parity_params(
            CrossLibrarySchnorrProverParityParamsOverrides::default(),
        ),
        build_cross_library_schnorr_prover_parity_payload(
            CrossLibrarySchnorrProverParityPayloadOverrides::default(),
        ),
    );

    let bn_conf_pass = run_schnorr_prover_conformance(
        &bn_deps,
        build_schnorr_prover_conformance_params(SchnorrProverConformanceParamsOverrides {
            proptest_cases: Some(2),
            ..SchnorrProverConformanceParamsOverrides::default()
        }),
        build_schnorr_prover_conformance_payload(
            SchnorrProverConformancePayloadOverrides::default(),
        ),
    );
    let bls_conf_pass = run_schnorr_prover_conformance(
        &bls_deps,
        build_schnorr_prover_conformance_params(SchnorrProverConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            proptest_cases: Some(2),
            ..SchnorrProverConformanceParamsOverrides::default()
        }),
        build_schnorr_prover_conformance_payload(
            SchnorrProverConformancePayloadOverrides::default(),
        ),
    );
    let conf_violation = run_schnorr_prover_conformance(
        &bn_deps,
        build_schnorr_prover_conformance_params(SchnorrProverConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            proptest_cases: Some(1),
            ..SchnorrProverConformanceParamsOverrides::default()
        }),
        build_schnorr_prover_conformance_payload(
            SchnorrProverConformancePayloadOverrides::default(),
        ),
    );

    let parity_pass = run_cross_library_schnorr_prover_parity(
        &parity_ok_deps,
        build_cross_library_schnorr_prover_parity_params(
            CrossLibrarySchnorrProverParityParamsOverrides::default(),
        ),
        build_cross_library_schnorr_prover_parity_payload(
            CrossLibrarySchnorrProverParityPayloadOverrides::default(),
        ),
    );
    let parity_mismatch = run_cross_library_schnorr_prover_parity(
        &parity_bad_deps,
        build_cross_library_schnorr_prover_parity_params(
            CrossLibrarySchnorrProverParityParamsOverrides::default(),
        ),
        build_cross_library_schnorr_prover_parity_payload(
            CrossLibrarySchnorrProverParityPayloadOverrides::default(),
        ),
    );

    // Assert
    assert!(bool::from(mw_a.ct_eq(&mw_b)));
    assert!(!bool::from(mw_a.ct_eq(&mw_diff)));
    assert_eq!(mw_a, mw_b);
    assert_ne!(mw_a, mw_diff);
    assert!(bool::from(tw_a.ct_eq(&tw_b)));
    assert!(!bool::from(tw_a.ct_eq(&tw_diff)));
    assert_eq!(tw_a, tw_b);
    assert_ne!(tw_a, tw_diff);
    for check in SchnorrProverConformanceCheck::ALL {
        assert_eq!(
            SchnorrProverConformanceCheck::try_from_name(check.name()),
            Ok(check)
        );
    }
    assert_eq!(
        SchnorrProverConformanceCheck::try_from_name("unknown_check"),
        Err(SchnorrProverError::UnknownIdentifierName {
            domain: SchnorrProverIdentifierDomain::ConformanceCheck,
            unrecognized_name: String::from("unknown_check"),
        })
    );
    assert_eq!(
        mock_conf_res,
        Ok(SchnorrProverConformanceSuccessReturn { cases_verified: 8 })
    );
    assert_eq!(
        mock_parity_res,
        Ok(CrossLibrarySchnorrProverParitySuccessReturn { cases_verified: 4 })
    );

    let bn_summary = bn_conf_pass.expect("BN254 conformance passes");
    let bls_summary = bls_conf_pass.expect("BLS12-381 conformance passes");
    assert_eq!(bn_summary.cases_verified, 5);
    assert_eq!(bls_summary.cases_verified, 5);

    let expected_conf_err = SchnorrProverConformanceError {
        failed_check: SchnorrProverConformanceCheck::CollaboratorAndSuiteAdmission,
        detail: String::from(
            "suite_declaration disagreed with expected_curve or expected_scalar_hash_algorithm",
        ),
        minimized_regression: None,
    };
    let conf_err =
        conf_violation.expect_err("wrong expected_curve must trigger conformance violation");
    assert_eq!(conf_err, expected_conf_err);
    assert!(!conf_err.to_string().is_empty());

    let parity_summary = parity_pass.expect("identical backends achieve bit-for-bit parity");
    assert_eq!(parity_summary.cases_verified, 4);

    assert_eq!(
        parity_mismatch,
        Err(SchnorrProverConformanceError {
            failed_check: SchnorrProverConformanceCheck::CrossLibraryByteParity,
            detail: String::from(
                "mint SchnorrVerificationAnchor EvmPrecompile bytes diverged across backends",
            ),
            minimized_regression: Some(Box::new(build_schnorr_prover_regression_case(
                SchnorrProverRegressionCaseOverrides::default(),
            ))),
        })
    );
} // witness_ct_eq_builders_conformance_runner_and_cross_library_parity_pass_and_detect_violations
