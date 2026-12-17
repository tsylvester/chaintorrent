//! Unit tests for [`ISchnorrVerifierCapability::verify_mint_products`], [`ISchnorrVerifierCapability::verify_transfer_products`], and [`ISchnorrVerifierCapability::verify_delivery_products`].

#![allow(clippy::expect_used)]

use std::error::Error;

use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::PairingCurveIdentifier;
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofView,
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementsError, SchnorrBn254G2FirstMessageMintProofViewOverrides, VerifierForm,
    build_delivery_proof_product, build_delivery_statement_product,
    build_schnorr_bn254_g2_first_message_mint_proof_view,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeFormsError, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    build_envelope_product, build_envelope_public_key_product,
};

use crate::schnorr_prover::{
    SchnorrIdentityScope, SchnorrProverError, SchnorrStatementContextConstructorParamsOverrides,
    SchnorrValidMintFixtureOverrides, SchnorrValidTransferFixtureOverrides,
    build_schnorr_statement_context, build_valid_schnorr_mint_fixture,
    build_valid_schnorr_transfer_fixture,
};

use super::test_support_hash_model::SyntheticScalarHashBackend;
use super::test_support_models::SyntheticPairingBackend;
use super::{
    ISchnorrVerifierCapability, SchnorrContractStateSlot, SchnorrDeliveryVerificationReceipt,
    SchnorrExpectedContractStateOverrides, SchnorrVerifierCapabilityConstructorParamsOverrides,
    SchnorrVerifierError, VerifyDeliveryProductsParamsOverrides,
    VerifyDeliveryProductsPayloadOverrides, VerifyMintProductsParamsOverrides,
    VerifyMintProductsPayloadOverrides, VerifyTransferProductsParamsOverrides,
    VerifyTransferProductsPayloadOverrides, build_schnorr_expected_contract_state,
    build_schnorr_verifier_capability, build_verify_delivery_products_params,
    build_verify_delivery_products_payload, build_verify_mint_products_params,
    build_verify_mint_products_payload, build_verify_transfer_products_params,
    build_verify_transfer_products_payload,
};

/// Covers: CR-09, CD-03, BRANCH-VERIFY-PRODUCTS-SUITE-RELATION-OR-UNEXPECTED-STATE-REFUSAL, BRANCH-VERIFY-PRODUCTS-STATEMENT-OR-PROOF-DECODE-REFUSAL
/// Contract: product verification entrypoints refuse non-pairing and cross-curve statement forms, relation-mode and proof-form mismatches, unexpected chained contract-state expectations on mint, and anchor/statement/proof decode refusals.
/// Arrange: BN254 and BLS12-381 verifiers, Lnp22VeCat5RegimeB products, valid BN254/BLS12-381 mint and transfer fixtures, and mismatched anchor/proof combinations.
/// Act: invoke verify_mint_products, verify_transfer_products, and verify_delivery_products across each invalid product configuration.
/// Assert: each refusal returns its exact typed SchnorrVerifierError variant (with Error::source downcast on SchnorrProver and DeliveryStatements errors).
#[test]
fn product_verifiers_refuse_suite_relation_unexpected_mint_state_and_decode_failures() {
    // Arrange
    let bn_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let cshake = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_ver = build_schnorr_verifier_capability(
        bn_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let bls_ver = build_schnorr_verifier_capability(
        bls_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );

    let bn_mint = build_valid_schnorr_mint_fixture(
        bn_ver.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let bn_repl = build_valid_schnorr_mint_fixture(
        bn_ver.prover(),
        SchnorrValidMintFixtureOverrides {
            purpose: Some(DeliveryPurpose::Replacement),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let bn_transfer = build_valid_schnorr_transfer_fixture(
        bn_ver.prover(),
        SchnorrValidTransferFixtureOverrides::default(),
    );
    let bls_mint = build_valid_schnorr_mint_fixture(
        bls_ver.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );

    let lnp_stmt = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        ..DeliveryStatementConstructorParamsOverrides::default()
    });
    let lnp_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        ..DeliveryProofConstructorParamsOverrides::default()
    });
    let mut bad_digest_anchor = bn_mint.anchor.clone();
    bad_digest_anchor.parameter_set_digest_bytes = [0xEE_u8; 64];
    let p_mint = build_verify_mint_products_params(VerifyMintProductsParamsOverrides);
    let p_xfer = build_verify_transfer_products_params(VerifyTransferProductsParamsOverrides);
    let p_deliv = build_verify_delivery_products_params(VerifyDeliveryProductsParamsOverrides);
    let empty_mint_ov = VerifyMintProductsPayloadOverrides::default();
    let empty_xfer_ov = VerifyTransferProductsPayloadOverrides::default();
    let empty_deliv_ov = VerifyDeliveryProductsPayloadOverrides::default();
    let (a_m, s_m, pr_m) = (
        &bn_mint.anchor,
        &bn_mint.statement_product,
        &bn_mint.proof_product,
    );
    let (a_t, s_t, pr_t) = (
        &bn_transfer.anchor,
        &bn_transfer.statement_product,
        &bn_transfer.proof_product,
    );
    let def_st = SchnorrExpectedContractStateOverrides::default();
    let author_on_mint_ov = VerifyMintProductsPayloadOverrides {
        expected_contract_state: Some(build_schnorr_expected_contract_state(
            SchnorrExpectedContractStateOverrides {
                expected_author_public_key: Some(&bn_mint.recipient_public_key_product),
                ..def_st
            },
        )),
    };
    let prev_on_mint_ov = VerifyDeliveryProductsPayloadOverrides {
        expected_contract_state: Some(build_schnorr_expected_contract_state(
            SchnorrExpectedContractStateOverrides {
                expected_previous_envelope: Some(&bn_mint.new_envelope_product),
                ..def_st
            },
        )),
    };
    let mint_refusal_rows = [
        (
            "BRANCH-VERIFY-PRODUCTS-SUITE-RELATION-OR-UNEXPECTED-STATE-REFUSAL/cross_curve_statement",
            build_verify_mint_products_payload(
                a_m,
                &bls_mint.statement_product,
                &bls_mint.proof_product,
                empty_mint_ov,
            ),
            SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
                verifier_form: VerifierForm::SchnorrG2Direct,
            },
        ),
        (
            "BRANCH-VERIFY-PRODUCTS-SUITE-RELATION-OR-UNEXPECTED-STATE-REFUSAL/transfer_form_in_mint",
            build_verify_mint_products_payload(a_t, s_t, pr_t, empty_mint_ov),
            SchnorrVerifierError::StatementFormDisagreesWithRelation {
                expected_chained_transfer: false,
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer,
            },
        ),
        (
            "BRANCH-VERIFY-PRODUCTS-SUITE-RELATION-OR-UNEXPECTED-STATE-REFUSAL/proof_form_mismatch",
            build_verify_mint_products_payload(a_m, s_m, pr_t, empty_mint_ov),
            SchnorrVerifierError::ProofFormDisagreesWithExpected {
                expected_form: DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint,
                actual_form: DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer,
            },
        ),
        (
            "BRANCH-VERIFY-PRODUCTS-SUITE-RELATION-OR-UNEXPECTED-STATE-REFUSAL/unexpected_author_on_mint",
            build_verify_mint_products_payload(a_m, s_m, pr_m, author_on_mint_ov),
            SchnorrVerifierError::UnexpectedChainedContractStateOnMint {
                slot: SchnorrContractStateSlot::AuthorPublicKey,
            },
        ),
    ];

    // Act
    let non_pairing_res = bn_ver.verify_delivery_products(
        p_deliv,
        build_verify_delivery_products_payload(a_m, &lnp_stmt, &lnp_proof, empty_deliv_ov),
    );
    let mint_refusal_outcomes: Vec<_> = mint_refusal_rows
        .into_iter()
        .map(|(name, pl, exp)| (name, bn_ver.verify_mint_products(p_mint, pl), exp))
        .collect();
    let mint_in_transfer_res = bn_ver.verify_transfer_products(
        p_xfer,
        build_verify_transfer_products_payload(a_m, s_m, pr_m, empty_xfer_ov),
    );
    let unexpected_prev_env_res = bn_ver.verify_delivery_products(
        p_deliv,
        build_verify_delivery_products_payload(a_m, s_m, pr_m, prev_on_mint_ov),
    );
    let stmt_err = bn_ver
        .verify_mint_products(
            p_mint,
            build_verify_mint_products_payload(&bad_digest_anchor, s_m, pr_m, empty_mint_ov),
        )
        .expect_err("anchor digest mismatch must fail");
    let proof_rel_err = bn_ver
        .verify_mint_products(
            p_mint,
            build_verify_mint_products_payload(a_m, s_m, &bn_repl.proof_product, empty_mint_ov),
        )
        .expect_err("Mint statement with Replacement proof must fail");

    // Assert
    assert_eq!(
        non_pairing_res,
        Err(SchnorrVerifierError::NonPairingVerifierForm {
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        })
    );
    for (name, outcome, expected_err) in mint_refusal_outcomes {
        assert_eq!(
            outcome,
            Err(expected_err),
            "mint product refusal {name} failed"
        );
    }
    assert_eq!(
        mint_in_transfer_res,
        Err(SchnorrVerifierError::StatementFormDisagreesWithRelation {
            expected_chained_transfer: true,
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
        })
    );
    assert_eq!(
        unexpected_prev_env_res,
        Err(SchnorrVerifierError::UnexpectedChainedContractStateOnMint {
            slot: SchnorrContractStateSlot::PreviousSettledEnvelope,
        })
    );
    assert_eq!(
        stmt_err,
        SchnorrVerifierError::SchnorrProver(SchnorrProverError::ParameterSetDigestDisagreement)
    );
    assert_eq!(
        stmt_err
            .source()
            .and_then(|s| s.downcast_ref::<SchnorrProverError>()),
        Some(&SchnorrProverError::ParameterSetDigestDisagreement)
    );
    assert_eq!(
        proof_rel_err,
        SchnorrVerifierError::DeliveryStatements(
            DeliveryStatementsError::StatementProofRelationMismatch
        )
    );
    assert_eq!(
        proof_rel_err
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryStatementsError>()),
        Some(&DeliveryStatementsError::StatementProofRelationMismatch)
    );
} // product_verifiers_refuse_suite_relation_unexpected_mint_state_and_decode_failures

/// Covers: CR-09, CD-03, BRANCH-VERIFY-PRODUCTS-CONTRACT-STATE-CONTRADICTION-REFUSAL, BRANCH-VERIFY-PRODUCTS-EQUATION-REJECTION-OR-ACCEPTANCE
/// Contract: product verifiers validate caller-supplied expected_contract_state product receipts, reject contradictions across all 5 SchnorrContractStateSlot slots, propagate equation rejections, and accept valid classical and Alternative D proofs.
/// Arrange: BN254 and BLS12-381 verifiers, valid BN254 mint/transfer and BLS12-381 Alternative D fixtures, wrong-form and wrong-value key/envelope products, and mutated proof scalars.
/// Act: evaluate verify_mint_products, verify_transfer_products, and verify_delivery_products across wrong-form, contradicting, mutated-equation, and valid contract states.
/// Assert: wrong-form state products surface EnvelopeFormsError intact via Error::source, contradicting slots return ContractStateMismatch, mutated scalars fail equations, and valid products return Ok receipts.
#[test]
fn product_verifiers_enforce_contract_state_bindings_and_accept_valid_classical_and_alt_d_proofs() {
    // Arrange
    let bn_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let cshake = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_ver = build_schnorr_verifier_capability(
        bn_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let bls_ver = build_schnorr_verifier_capability(
        bls_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );

    let bn_mint = build_valid_schnorr_mint_fixture(
        bn_ver.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let bn_transfer = build_valid_schnorr_transfer_fixture(
        bn_ver.prover(),
        SchnorrValidTransferFixtureOverrides::default(),
    );
    let alt_d_mint = build_valid_schnorr_mint_fixture(
        bls_ver.prover(),
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Mint),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let alt_d_transfer = build_valid_schnorr_transfer_fixture(
        bls_ver.prover(),
        SchnorrValidTransferFixtureOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );

    // Wrong-form EnvelopePublicKeyProduct (BLS12-381 key supplied on BN254 statement)
    let bls_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
            ..EnvelopePublicKeyProductConstructorParamsOverrides::default()
        });
    // Same-form but contradicting BN254 key and envelope
    let other_bn_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient),
            ..EnvelopePublicKeyProductConstructorParamsOverrides::default()
        });
    let other_bn_env = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal),
        ..EnvelopeProductConstructorParamsOverrides::default()
    });
    let wrong_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
            purpose: Some(DeliveryPurpose::Mint),
            chain_id: Some(12_345),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });
    let cross_ctx =
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            purpose: Some(DeliveryPurpose::Mint),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        });

    let mut bad_scalars = bn_mint.proof_material.scalars_be_bytes;
    bad_scalars[4] = bad_scalars[1];
    let bad_proof_product = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint),
        view: Some(DeliveryProofView::SchnorrBn254G2FirstMessageMint(
            build_schnorr_bn254_g2_first_message_mint_proof_view(
                SchnorrBn254G2FirstMessageMintProofViewOverrides {
                    purpose: Some(DeliveryPurpose::Mint),
                    schnorr_scalars: Some(bad_scalars),
                    g2_first_messages: Some(
                        bn_mint
                            .proof_material
                            .bn254_g2_first_messages
                            .expect("BN254 G2 messages"),
                    ),
                },
            ),
        )),
    });

    let p_mint = build_verify_mint_products_params(VerifyMintProductsParamsOverrides);
    let p_xfer = build_verify_transfer_products_params(VerifyTransferProductsParamsOverrides);
    let p_deliv = build_verify_delivery_products_params(VerifyDeliveryProductsParamsOverrides);
    let a_m = &bn_mint.anchor;
    let s_m = &bn_mint.statement_product;
    let pr_m = &bn_mint.proof_product;
    let a_t = &bn_transfer.anchor;
    let s_t = &bn_transfer.statement_product;
    let pr_t = &bn_transfer.proof_product;

    let def_st = SchnorrExpectedContractStateOverrides::default();
    let (a_am, s_am, pr_am) = (
        &alt_d_mint.anchor,
        &alt_d_mint.statement_product,
        &alt_d_mint.proof_product,
    );
    let (a_at, s_at, pr_at) = (
        &alt_d_transfer.anchor,
        &alt_d_transfer.statement_product,
        &alt_d_transfer.proof_product,
    );
    let mint_rows = [
        (
            "BRANCH-VERIFY-PRODUCTS-CONTRACT-STATE-CONTRADICTION-REFUSAL/cross_curve_expected_context",
            SchnorrExpectedContractStateOverrides {
                expected_context: Some(cross_ctx),
                ..def_st
            },
            SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: PairingCurveIdentifier::Bn254,
                verifier_form: VerifierForm::SchnorrG2Direct,
            },
        ),
        (
            "BRANCH-VERIFY-PRODUCTS-CONTRACT-STATE-CONTRADICTION-REFUSAL/contradicting_statement_context",
            SchnorrExpectedContractStateOverrides {
                expected_context: Some(wrong_ctx),
                ..def_st
            },
            SchnorrVerifierError::ContractStateMismatch {
                slot: SchnorrContractStateSlot::StatementContext,
            },
        ),
        (
            "BRANCH-VERIFY-PRODUCTS-CONTRACT-STATE-CONTRADICTION-REFUSAL/contradicting_recipient_public_key",
            SchnorrExpectedContractStateOverrides {
                expected_recipient_public_key: Some(&other_bn_pk),
                ..def_st
            },
            SchnorrVerifierError::ContractStateMismatch {
                slot: SchnorrContractStateSlot::RecipientPublicKey,
            },
        ),
        (
            "BRANCH-VERIFY-PRODUCTS-CONTRACT-STATE-CONTRADICTION-REFUSAL/contradicting_new_delivered_envelope",
            SchnorrExpectedContractStateOverrides {
                expected_new_envelope: Some(&other_bn_env),
                ..def_st
            },
            SchnorrVerifierError::ContractStateMismatch {
                slot: SchnorrContractStateSlot::NewDeliveredEnvelope,
            },
        ),
    ];

    let bls_pk_st = build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides {
        expected_recipient_public_key: Some(&bls_pk),
        ..def_st
    });
    let transfer_rows = [
        (
            "BRANCH-VERIFY-PRODUCTS-CONTRACT-STATE-CONTRADICTION-REFUSAL/author_public_key",
            SchnorrContractStateSlot::AuthorPublicKey,
            SchnorrExpectedContractStateOverrides {
                expected_author_public_key: Some(&other_bn_pk),
                ..def_st
            },
        ),
        (
            "BRANCH-VERIFY-PRODUCTS-CONTRACT-STATE-CONTRADICTION-REFUSAL/previous_settled_envelope",
            SchnorrContractStateSlot::PreviousSettledEnvelope,
            SchnorrExpectedContractStateOverrides {
                expected_previous_envelope: Some(&other_bn_env),
                ..def_st
            },
        ),
    ];
    let bn_m_st = build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides {
        expected_context: Some(bn_mint.statement_context),
        expected_recipient_public_key: Some(&bn_mint.recipient_public_key_product),
        expected_new_envelope: Some(&bn_mint.new_envelope_product),
        ..def_st
    });
    let bn_t_st = build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides {
        expected_context: Some(bn_transfer.statement_context),
        expected_author_public_key: Some(&bn_transfer.author_public_key_product),
        expected_recipient_public_key: Some(&bn_transfer.recipient_public_key_product),
        expected_previous_envelope: Some(&bn_transfer.previous_envelope_product),
        expected_new_envelope: Some(&bn_transfer.new_envelope_product),
    });
    let alt_m_st = build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides {
        expected_context: Some(alt_d_mint.statement_context),
        expected_recipient_public_key: Some(&alt_d_mint.recipient_public_key_product),
        expected_new_envelope: Some(&alt_d_mint.new_envelope_product),
        ..def_st
    });
    let alt_t_st = build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides {
        expected_context: Some(alt_d_transfer.statement_context),
        expected_author_public_key: Some(&alt_d_transfer.author_public_key_product),
        expected_recipient_public_key: Some(&alt_d_transfer.recipient_public_key_product),
        expected_previous_envelope: Some(&alt_d_transfer.previous_envelope_product),
        expected_new_envelope: Some(&alt_d_transfer.new_envelope_product),
    });
    let bad_eq_pl = build_verify_delivery_products_payload(
        a_m,
        s_m,
        &bad_proof_product,
        VerifyDeliveryProductsPayloadOverrides::default(),
    );
    let bls_pk_pl = build_verify_mint_products_payload(
        a_m,
        s_m,
        pr_m,
        VerifyMintProductsPayloadOverrides {
            expected_contract_state: Some(bls_pk_st),
        },
    );

    // Act
    let env_form_err = bn_ver
        .verify_mint_products(p_mint, bls_pk_pl)
        .expect_err("wrong-form expected_recipient_public_key must fail");

    let mint_state_cases: Vec<_> = mint_rows
        .into_iter()
        .map(|(name, ov, exp)| {
            let st = Some(build_schnorr_expected_contract_state(ov));
            let pl = build_verify_mint_products_payload(
                a_m,
                s_m,
                pr_m,
                VerifyMintProductsPayloadOverrides {
                    expected_contract_state: st,
                },
            );
            (name, bn_ver.verify_mint_products(p_mint, pl), exp)
        })
        .collect();

    let transfer_state_cases: Vec<_> = transfer_rows
        .into_iter()
        .map(|(name, slot, ov)| {
            let st = Some(build_schnorr_expected_contract_state(ov));
            let pl = build_verify_transfer_products_payload(
                a_t,
                s_t,
                pr_t,
                VerifyTransferProductsPayloadOverrides {
                    expected_contract_state: st,
                },
            );
            (name, bn_ver.verify_transfer_products(p_xfer, pl), slot)
        })
        .collect();
    let bad_eq_res = bn_ver.verify_delivery_products(p_deliv, bad_eq_pl);

    let accepted_rcpts: Vec<_> = [
        (&bn_ver, a_m, s_m, pr_m, bn_m_st),
        (&bn_ver, a_t, s_t, pr_t, bn_t_st),
        (&bls_ver, a_am, s_am, pr_am, alt_m_st),
        (&bls_ver, a_at, s_at, pr_at, alt_t_st),
    ]
    .into_iter()
    .map(|(ver, anchor, stmt_p, proof_p, st)| {
        let ov = VerifyDeliveryProductsPayloadOverrides {
            expected_contract_state: Some(st),
        };
        ver.verify_delivery_products(
            p_deliv,
            build_verify_delivery_products_payload(anchor, stmt_p, proof_p, ov),
        )
        .expect("valid product pair with matching contract state verifies")
    })
    .collect();

    // Assert
    let expected_pk_mismatch = EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
        expected_form: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
        actual_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
    };
    assert_eq!(
        env_form_err,
        SchnorrVerifierError::EnvelopeForms(expected_pk_mismatch.clone())
    );
    assert_eq!(
        env_form_err
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeFormsError>()),
        Some(&expected_pk_mismatch)
    );

    for (case_name, outcome, expected_err) in mint_state_cases {
        assert_eq!(outcome, Err(expected_err), "case {case_name} failed");
    }
    for (case_name, outcome, slot) in transfer_state_cases {
        assert_eq!(
            outcome,
            Err(SchnorrVerifierError::ContractStateMismatch { slot }),
            "case {case_name} failed"
        );
    }
    assert_eq!(
        bad_eq_res,
        Err(SchnorrVerifierError::Bn254WeightedPairingEquationFailed)
    );

    assert_eq!(accepted_rcpts.len(), 4);
    for (rcpt, exp_first) in [
        (&accepted_rcpts[0], &bn_mint.proof_material.first_messages),
        (
            &accepted_rcpts[2],
            &alt_d_mint.proof_material.first_messages,
        ),
    ] {
        match rcpt {
            SchnorrDeliveryVerificationReceipt::MintRelation(r) => {
                assert_eq!(&r.reconstructed_first_messages, exp_first);
            }
            SchnorrDeliveryVerificationReceipt::ChainedTransfer(_) => panic!("expected Mint"),
        }
    }
    for (rcpt, exp_first) in [
        (
            &accepted_rcpts[1],
            &bn_transfer.proof_material.first_messages,
        ),
        (
            &accepted_rcpts[3],
            &alt_d_transfer.proof_material.first_messages,
        ),
    ] {
        match rcpt {
            SchnorrDeliveryVerificationReceipt::ChainedTransfer(r) => {
                assert_eq!(&r.reconstructed_first_messages, exp_first);
            }
            SchnorrDeliveryVerificationReceipt::MintRelation(_) => panic!("expected Transfer"),
        }
    }
} // product_verifiers_enforce_contract_state_bindings_and_accept_valid_classical_and_alt_d_proofs
