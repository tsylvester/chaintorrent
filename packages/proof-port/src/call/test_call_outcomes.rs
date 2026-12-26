//! Unit tests for `call_delivery_proof` `ProveMint`, `ProveTransfer`, and `Verify` dispatch success.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryProofReceiptParams, DeliveryPurpose,
    DeliveryStatementFormDescriptor, DeliveryStatementReceiptParams, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofOperationKind, DeliveryProofStagePlanParamsOverrides,
    build_delivery_proof_stage_plan_params,
};
use crate::port::{
    DeliveryProofInvocationEnvelope, DeliveryProofOperationOutput, VerifiedDeliveryBinding,
};

use super::mock::block_on_future;
use super::{
    DeliveryProofCallCaseOverrides, DeliveryProofCallDepsOverrides,
    DeliveryProofCallParamsOverrides, build_delivery_proof_call_case,
    build_delivery_proof_call_deps, build_delivery_proof_call_params, call_delivery_proof,
};

/// Covers: CD-01@v3, CR-09@v3, BRANCH-CALL-PROVE-MINT-SUCCESS@v3
/// Contract: call_delivery_proof dispatches ProveMint (Mint and Replacement) to the registered member port, verifies post-dispatch output forms and OutputEmission commit receipts, and returns Ok(MintProof).
/// Arrange: canonical build_delivery_proof_call_deps registry alongside Lnp22VeCat5 Mint and SchnorrBls12_381Arkworks Replacement ProveMint call cases.
/// Act: invoke call_delivery_proof on both ProveMint stages.
/// Assert: both resolve to Ok(DeliveryProofOperationOutput::MintProof) with OutputEmission commit receipts and relationally valid DeliveryProofProduct encodings.
#[test]
fn call_delivery_proof_prove_mint_succeeds_for_mint_and_replacement_stages() {
    // Arrange
    let deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default());
    let lnp_mint_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let lnp_stmt = match &lnp_mint_case.payload.envelope {
        DeliveryProofInvocationEnvelope::ProveMint(i) => i.statement.clone(),
        DeliveryProofInvocationEnvelope::ProveTransfer(i) => i.statement.clone(),
        DeliveryProofInvocationEnvelope::Verify(i) => i.statement.clone(),
    };

    let bls_replacement_params =
        build_delivery_proof_call_params(DeliveryProofCallParamsOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
            plan_params: Some(build_delivery_proof_stage_plan_params(
                DeliveryProofStagePlanParamsOverrides {
                    operation: Some(DeliveryProofOperationKind::ProveMint),
                    purpose: Some(DeliveryPurpose::Replacement),
                    verifier_form: Some(VerifierForm::SchnorrG2Direct),
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                },
            )),
        });
    let bls_replacement_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(bls_replacement_params),
        payload: None,
    });
    let bls_stmt = match &bls_replacement_case.payload.envelope {
        DeliveryProofInvocationEnvelope::ProveMint(i) => i.statement.clone(),
        DeliveryProofInvocationEnvelope::ProveTransfer(i) => i.statement.clone(),
        DeliveryProofInvocationEnvelope::Verify(i) => i.statement.clone(),
    };

    // Act
    let lnp_out = block_on_future(call_delivery_proof(
        &deps,
        lnp_mint_case.params,
        lnp_mint_case.payload,
    ))
    .expect("Lnp22VeCat5 ProveMint Mint succeeds");
    let bls_out = block_on_future(call_delivery_proof(
        &deps,
        bls_replacement_case.params,
        bls_replacement_case.payload,
    ))
    .expect("SchnorrBls12_381Arkworks ProveMint Replacement succeeds");

    // Assert
    assert_eq!(
        lnp_out.operation_kind(),
        DeliveryProofOperationKind::ProveMint
    );
    if let DeliveryProofOperationOutput::MintProof(mint) = lnp_out {
        assert_eq!(
            mint.proof_form(),
            DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
        );
        assert_eq!(
            mint.statement_form,
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
        );
        assert_eq!(
            mint.witness_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            mint.wrap_coins_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert!(
            mint.proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                    expected_statement: Some(&lnp_stmt),
                })
                .is_ok()
        );
    }
    assert_eq!(
        bls_out.operation_kind(),
        DeliveryProofOperationKind::ProveMint
    );
    if let DeliveryProofOperationOutput::MintProof(mint) = bls_out {
        assert_eq!(
            mint.proof_form(),
            DeliveryProofFormDescriptor::SchnorrG2DirectMint
        );
        assert_eq!(
            mint.witness_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            mint.wrap_coins_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert!(
            mint.proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
                    expected_statement: Some(&bls_stmt),
                })
                .is_ok()
        );
    }
} // call_delivery_proof_prove_mint_succeeds_for_mint_and_replacement_stages

/// Covers: CD-02@v3, CR-09@v3, BRANCH-CALL-PROVE-TRANSFER-SUCCESS@v3
/// Contract: call_delivery_proof dispatches ProveTransfer across 1-step unchained LNP22 (Asset Grant, used_author_envelope_secret_key: None), conjunctive Alternative D (Resale, Some(AlternativeDDualRecipient)), and E_o-chained Schnorr (Resale, Some(ElGamalBls12_381Recipient)), verifying output forms, OutputEmission commit receipts, and author-secret usage.
/// Arrange: canonical build_delivery_proof_call_deps registry alongside Lnp22VeCat5 Grant, DualLnp22SchnorrBls12_381 Resale, and SchnorrBls12_381Arkworks Resale ProveTransfer call cases.
/// Act: invoke call_delivery_proof on all three ProveTransfer stages.
/// Assert: all three resolve to Ok(TransferProof) with OutputEmission receipts and exact used_author_envelope_secret_key provenance (None on LNP22, Some on Dual and Schnorr).
#[test]
fn call_delivery_proof_prove_transfer_succeeds_across_unchained_conjunctive_and_chained_members() {
    // Arrange
    let deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default());
    let lnp_grant_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::ProveTransfer),
                        purpose: Some(DeliveryPurpose::Grant),
                        verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
                        credential_form: Some(CredentialForm::C12MpCat5Asset),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    },
                )),
            },
        )),
        payload: None,
    });
    let dual_resale_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::ProveTransfer),
                        purpose: Some(DeliveryPurpose::Resale),
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    },
                )),
            },
        )),
        payload: None,
    });
    let schnorr_resale_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::ProveTransfer),
                        purpose: Some(DeliveryPurpose::Resale),
                        verifier_form: Some(VerifierForm::SchnorrG2Direct),
                        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    },
                )),
            },
        )),
        payload: None,
    });

    // Act
    let lnp_out = block_on_future(call_delivery_proof(
        &deps,
        lnp_grant_case.params,
        lnp_grant_case.payload,
    ))
    .expect("Lnp22VeCat5 Asset Grant ProveTransfer succeeds");
    let dual_out = block_on_future(call_delivery_proof(
        &deps,
        dual_resale_case.params,
        dual_resale_case.payload,
    ))
    .expect("DualLnp22SchnorrBls12_381 Resale ProveTransfer succeeds");
    let schnorr_out = block_on_future(call_delivery_proof(
        &deps,
        schnorr_resale_case.params,
        schnorr_resale_case.payload,
    ))
    .expect("SchnorrBls12_381Arkworks Resale ProveTransfer succeeds");

    // Assert
    assert_eq!(
        lnp_out.operation_kind(),
        DeliveryProofOperationKind::ProveTransfer
    );
    if let DeliveryProofOperationOutput::TransferProof(transfer) = lnp_out {
        assert_eq!(transfer.used_author_envelope_secret_key, None);
        assert_eq!(
            transfer.witness_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            transfer.wrap_coins_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
    }
    assert_eq!(
        dual_out.operation_kind(),
        DeliveryProofOperationKind::ProveTransfer
    );
    if let DeliveryProofOperationOutput::TransferProof(transfer) = dual_out {
        assert_eq!(
            transfer.used_author_envelope_secret_key,
            Some(EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient)
        );
        assert_eq!(
            transfer.witness_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            transfer.wrap_coins_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
    }
    assert_eq!(
        schnorr_out.operation_kind(),
        DeliveryProofOperationKind::ProveTransfer
    );
    if let DeliveryProofOperationOutput::TransferProof(transfer) = schnorr_out {
        assert_eq!(
            transfer.used_author_envelope_secret_key,
            Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient)
        );
        assert_eq!(
            transfer.witness_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            transfer.wrap_coins_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
    }
} // call_delivery_proof_prove_transfer_succeeds_across_unchained_conjunctive_and_chained_members

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-VERIFY-SUCCESS@v3
/// Contract: call_delivery_proof dispatches stateless Verify to the registered member port, verifies output form and VerifiedDeliveryBinding against accepted_forms, and returns Ok(VerifiedDelivery).
/// Arrange: canonical build_delivery_proof_call_deps registry alongside Lnp22VeCat3 Resale and DualLnp22SchnorrBls12_381 Mint Verify call cases and their expected decoded statement views.
/// Act: invoke call_delivery_proof on both Verify stages.
/// Assert: both resolve to Ok(VerifiedDelivery) whose VerifiedDeliveryBinding equals VerifiedDeliveryBinding::from_statement_view over the arranged statement.
#[test]
fn call_delivery_proof_verify_succeeds_and_returns_canonical_verified_binding() {
    // Arrange
    let deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides::default());
    let cat3_verify_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::Verify),
                        purpose: Some(DeliveryPurpose::Resale),
                        verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeB),
                        credential_form: Some(CredentialForm::C12MpCat3Asset),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    },
                )),
            },
        )),
        payload: None,
    });
    let expected_cat3_binding = match &cat3_verify_case.payload.envelope {
        DeliveryProofInvocationEnvelope::Verify(i) => {
            Some(VerifiedDeliveryBinding::from_statement_view(
                i.statement
                    .decode_receipt(DeliveryStatementReceiptParams {
                        accepted_form: i.statement.form_descriptor(),
                    })
                    .expect("valid statement decodes cleanly"),
            ))
        }
        DeliveryProofInvocationEnvelope::ProveMint(_)
        | DeliveryProofInvocationEnvelope::ProveTransfer(_) => None,
    };
    let dual_verify_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::Verify),
                        purpose: Some(DeliveryPurpose::Mint),
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    },
                )),
            },
        )),
        payload: None,
    });
    let expected_dual_binding = match &dual_verify_case.payload.envelope {
        DeliveryProofInvocationEnvelope::Verify(i) => {
            Some(VerifiedDeliveryBinding::from_statement_view(
                i.statement
                    .decode_receipt(DeliveryStatementReceiptParams {
                        accepted_form: i.statement.form_descriptor(),
                    })
                    .expect("valid statement decodes cleanly"),
            ))
        }
        DeliveryProofInvocationEnvelope::ProveMint(_)
        | DeliveryProofInvocationEnvelope::ProveTransfer(_) => None,
    };

    // Act
    let cat3_out = block_on_future(call_delivery_proof(
        &deps,
        cat3_verify_case.params,
        cat3_verify_case.payload,
    ))
    .expect("Lnp22VeCat3 Verify Resale succeeds");
    let dual_out = block_on_future(call_delivery_proof(
        &deps,
        dual_verify_case.params,
        dual_verify_case.payload,
    ))
    .expect("DualLnp22SchnorrBls12_381 Verify Mint succeeds");

    // Assert
    assert_eq!(
        cat3_out.operation_kind(),
        DeliveryProofOperationKind::Verify
    );
    if let DeliveryProofOperationOutput::VerifiedDelivery(verified) = cat3_out {
        assert_eq!(
            verified.statement_form,
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset
        );
        assert_eq!(
            verified.proof_form,
            DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
        );
        assert_eq!(Some(*verified.binding), expected_cat3_binding);
    }
    assert_eq!(
        dual_out.operation_kind(),
        DeliveryProofOperationKind::Verify
    );
    if let DeliveryProofOperationOutput::VerifiedDelivery(verified) = dual_out {
        assert_eq!(
            verified.statement_form,
            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
        );
        assert_eq!(
            verified.proof_form,
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
        );
        assert_eq!(Some(*verified.binding), expected_dual_binding);
    }
} // call_delivery_proof_verify_succeeds_and_returns_canonical_verified_binding
