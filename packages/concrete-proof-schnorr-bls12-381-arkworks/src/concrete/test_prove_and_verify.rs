//! Unit tests covering every `prove_transfer` and `verify` branch on [`super::SchnorrBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::port_substitute::EntropySubstituteInitialState;
use proof_port::declaration::{DeliveryProofOperationKind, DeliveryProofStagePlanParams};
use proof_port::error::DeliveryProofDisposition;
use proof_port::port::{
    IDeliveryProofPort, ProveTransferParams, ProveTransferPayload, VerifyDeliveryInput,
    VerifyDeliveryParams, VerifyDeliveryPayload,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    build_parameter_set_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParams, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementFormDescriptor,
    SchnorrG2DirectMintProofView, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::error::SchnorrBls12_381ArkworksError;

use super::test::{default_exec_context, deps_with_entropy_state, poll_ready};
use super::test_prove_mint::{default_concrete, sample_transfer_input, sample_verify_input};
use super::{
    SchnorrBls12_381ArkworksConcreteParamsOverrides, build_schnorr_bls12_381_arkworks_concrete,
};

/// Covers: CD-02, CD-08, CR-09, BRANCH-PROVE-TRANSFER-PRE-DECODE-ACCEPTANCE-OR-GRANT-SCOPE-REFUSAL
/// Contract: prove_transfer refuses DeliveryPurpose::Grant under BonehBoyenBls12_381Entitlement pre-decode with ValueRefusal, preserving DeliveryProofDeclarationError and recovering single-use inputs.
/// Arrange: valid Entitlement Resale transfer input paired with ProveTransferParams requesting DeliveryPurpose::Grant under BonehBoyenBls12_381Entitlement.
/// Act: poll concrete.prove_transfer(...) to completion.
/// Assert: returns ValueRefusal with SchnorrBls12_381ArkworksError::ProofDeclaration(_) and both witness and wrap_coins recovered.
#[test]
fn prove_transfer_refuses_entitlement_grant_and_recovers_inputs() {
    // Arrange
    let concrete = default_concrete();
    let input = sample_transfer_input(
        DeliveryPurpose::Resale,
        CredentialForm::BonehBoyenBls12_381Entitlement,
        30,
    );
    let entitlement_grant_params = ProveTransferParams {
        plan_params: DeliveryProofStagePlanParams {
            operation: DeliveryProofOperationKind::ProveTransfer,
            purpose: DeliveryPurpose::Grant,
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
    };

    // Act
    let err = poll_ready(concrete.prove_transfer(
        entitlement_grant_params,
        ProveTransferPayload {
            context: default_exec_context(30),
            input,
        },
    ))
    .expect_err("entitlement-scoped Grant must fail closed (CD-08)");

    // Assert
    assert_eq!(err.disposition(), DeliveryProofDisposition::ValueRefusal);
    let member_err = err
        .downcast_member_source::<SchnorrBls12_381ArkworksError>()
        .expect("member error downcasts");
    assert!(member_err.proof_declaration_error().is_some());
    let unconsumed = err.into_unconsumed_inputs();
    assert!(unconsumed.witness.is_some());
    assert!(unconsumed.wrap_coins.is_some());
} // prove_transfer_refuses_entitlement_grant_and_recovers_inputs

/// Covers: CD-02, CR-09, BRANCH-PROVE-TRANSFER-ANCHOR-OR-STATEMENT-REFUSAL, BRANCH-PROVE-TRANSFER-ENTROPY-COLLABORATOR-FAILURE, BRANCH-PROVE-TRANSFER-WITNESS-AUTHOR-SECRET-OR-ARITHMETIC-REFUSAL
/// Contract: prove_transfer fails closed on invalid parameter set anchor, faulted entropy source, and mismatched author secret key while recovering witness and wrap_coins intact in all three cases.
/// Arrange: three Resale transfer inputs — one with a placeholder non-curve parameter set, one against an AlwaysUnavailable entropy substitute, and one with an author secret key from a different seed.
/// Act: poll concrete.prove_transfer(...) on all three inputs.
/// Assert: anchor and author-secret refusals return ValueRefusal, entropy failure returns PreEffectFailure with EntropyError, and all three recover both single-use wrappers.
#[test]
fn prove_transfer_anchor_entropy_and_witness_refusals_recover_inputs() {
    // Arrange
    let healthy = default_concrete();
    let faulted = build_schnorr_bls12_381_arkworks_concrete(
        deps_with_entropy_state(EntropySubstituteInitialState::AlwaysUnavailable),
        SchnorrBls12_381ArkworksConcreteParamsOverrides::default(),
    );
    let params = ProveTransferParams {
        plan_params: DeliveryProofStagePlanParams {
            operation: DeliveryProofOperationKind::ProveTransfer,
            purpose: DeliveryPurpose::Resale,
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
    };
    let mut bad_anchor = sample_transfer_input(
        DeliveryPurpose::Resale,
        CredentialForm::BonehBoyenBls12_381Asset,
        40,
    );
    bad_anchor.parameter_set =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        });
    let for_faulted = sample_transfer_input(
        DeliveryPurpose::Resale,
        CredentialForm::BonehBoyenBls12_381Asset,
        41,
    );
    let mut bad_author = sample_transfer_input(
        DeliveryPurpose::Resale,
        CredentialForm::BonehBoyenBls12_381Asset,
        42,
    );
    let other_transfer = sample_transfer_input(
        DeliveryPurpose::Resale,
        CredentialForm::BonehBoyenBls12_381Asset,
        43,
    );
    bad_author.author_envelope_secret_key = other_transfer.author_envelope_secret_key;

    // Act
    let err_anchor = poll_ready(healthy.prove_transfer(
        params,
        ProveTransferPayload {
            context: default_exec_context(40),
            input: bad_anchor,
        },
    ))
    .expect_err("bad transfer anchor must fail");
    let err_entropy = poll_ready(faulted.prove_transfer(
        params,
        ProveTransferPayload {
            context: default_exec_context(41),
            input: for_faulted,
        },
    ))
    .expect_err("faulted entropy must fail");
    let err_author = poll_ready(healthy.prove_transfer(
        params,
        ProveTransferPayload {
            context: default_exec_context(42),
            input: bad_author,
        },
    ))
    .expect_err("mismatched author secret must fail");

    // Assert
    assert_eq!(
        err_anchor.disposition(),
        DeliveryProofDisposition::ValueRefusal
    );
    assert_eq!(
        err_entropy.disposition(),
        DeliveryProofDisposition::PreEffectFailure
    );
    assert!(
        err_entropy
            .downcast_member_source::<SchnorrBls12_381ArkworksError>()
            .and_then(SchnorrBls12_381ArkworksError::entropy_error)
            .is_some()
    );
    assert_eq!(
        err_author.disposition(),
        DeliveryProofDisposition::ValueRefusal
    );
    for err in [err_anchor, err_entropy, err_author] {
        let u = err.into_unconsumed_inputs();
        assert!(u.witness.is_some());
        assert!(u.wrap_coins.is_some());
    }
} // prove_transfer_anchor_entropy_and_witness_refusals_recover_inputs

/// Covers: CD-02, CD-03, CD-08, CR-09, E93, BRANCH-PROVE-TRANSFER-SUCCESS, BRANCH-VERIFY-SUCCESS
/// Contract: prove_transfer emits a SchnorrG2DirectTransfer proof with OutputEmission receipts and ElGamalBls12_381Recipient author-key provenance across Resale and Asset-scoped Grant, and verify accepts the emitted proof.
/// Arrange: concrete instance and valid Resale (Entitlement) and Grant (Asset) transfer inputs.
/// Act: run prove_transfer and then verify on each emitted proof.
/// Assert: prove_transfer reports OutputEmission receipts and Some(ElGamalBls12_381Recipient); verify accepts both proofs and projects matching bindings.
#[test]
fn prove_transfer_and_verify_round_trip_across_resale_and_asset_grant() {
    // Arrange
    let concrete = default_concrete();
    let cases = [
        (
            DeliveryPurpose::Resale,
            CredentialForm::BonehBoyenBls12_381Entitlement,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
            50_u64,
        ),
        (
            DeliveryPurpose::Grant,
            CredentialForm::BonehBoyenBls12_381Asset,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            51_u64,
        ),
    ];

    for (purpose, credential_form, expected_stmt_form, seed) in cases {
        let input = sample_transfer_input(purpose, credential_form, seed);
        let parameter_set = input.parameter_set.clone();
        let statement = input.statement.clone();
        let addressing_forms = input.addressing_forms;
        let prove_params = ProveTransferParams {
            plan_params: DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::ProveTransfer,
                purpose,
                verifier_form: VerifierForm::SchnorrG2Direct,
                credential_form,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        };
        let verify_params = VerifyDeliveryParams {
            plan_params: DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::Verify,
                ..prove_params.plan_params
            },
        };

        // Act
        let transfer_out = poll_ready(concrete.prove_transfer(
            prove_params,
            ProveTransferPayload {
                context: default_exec_context(50),
                input,
            },
        ))
        .expect("valid prove_transfer succeeds");
        let verify_out = poll_ready(concrete.verify(
            verify_params,
            VerifyDeliveryPayload {
                context: default_exec_context(51),
                input: VerifyDeliveryInput {
                    parameter_set,
                    statement,
                    addressing_forms,
                    proof: transfer_out.proof.clone(),
                },
            },
        ))
        .expect("emitted transfer proof verifies cleanly");

        // Assert
        assert_eq!(transfer_out.statement_form, expected_stmt_form);
        assert_eq!(transfer_out.credential_form, credential_form);
        assert_eq!(
            transfer_out.witness_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            transfer_out.wrap_coins_commit_receipt.commit_mode,
            SingleUseCommitMode::OutputEmission
        );
        assert_eq!(
            transfer_out.used_author_envelope_secret_key,
            Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient)
        );
        assert_eq!(
            transfer_out.proof.form_descriptor(),
            DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
        );
        assert_eq!(verify_out.statement_form, expected_stmt_form);
        assert_eq!(
            verify_out.proof_form,
            DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
        );
        assert_eq!(verify_out.binding.purpose, purpose);
        assert_eq!(verify_out.binding.credential_form, credential_form);
        assert!(verify_out.binding.previous_envelope.is_some());
    }
} // prove_transfer_and_verify_round_trip_across_resale_and_asset_grant

/// Covers: CD-03, CD-08, CR-09, BRANCH-VERIFY-PRE-DECODE-ACCEPTANCE-OR-GRANT-SCOPE-REFUSAL, BRANCH-VERIFY-ANCHOR-OR-STATEMENT-REFUSAL, BRANCH-VERIFY-PROOF-DECODE-OR-EQUATION-REFUSAL
/// Contract: verify fails closed with ValueRefusal and empty unconsumed inputs on entitlement-scope Grant plans, invalid anchor parameter sets, and tampered Schnorr proof scalars.
/// Arrange: valid Mint VerifyDeliveryInput, an entitlement-scope Grant VerifyDeliveryParams, a placeholder non-curve parameter set, and a tampered SchnorrG2DirectMint proof.
/// Act: poll concrete.verify(...) on all three negative cases.
/// Assert: all three return ValueRefusal with recoverable SchnorrBls12_381ArkworksError and empty unconsumed inputs.
#[test]
fn verify_refuses_pre_decode_grant_scope_bad_anchor_and_tampered_proof() {
    // Arrange
    let concrete = default_concrete();
    let valid = sample_verify_input(
        DeliveryPurpose::Mint,
        CredentialForm::BonehBoyenBls12_381Asset,
        60,
    );
    let mint_verify_params = VerifyDeliveryParams {
        plan_params: DeliveryProofStagePlanParams {
            operation: DeliveryProofOperationKind::Verify,
            purpose: DeliveryPurpose::Mint,
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
    };
    let grant_entitlement_params = VerifyDeliveryParams {
        plan_params: DeliveryProofStagePlanParams {
            operation: DeliveryProofOperationKind::Verify,
            purpose: DeliveryPurpose::Grant,
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
    };
    let mut bad_anchor = valid.clone();
    bad_anchor.parameter_set =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        });
    let mut tampered = valid.clone();
    let mut bad_scalar = [0_u8; 32];
    bad_scalar[31] = 0x7F;
    tampered.proof = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
        form_descriptor: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        view: DeliveryProofView::SchnorrG2DirectMint(SchnorrG2DirectMintProofView {
            purpose: DeliveryPurpose::Mint,
            schnorr_scalars: [bad_scalar; 5],
        }),
    })
    .expect("syntactically valid tampered proof");

    // Act
    let err_grant = poll_ready(concrete.verify(
        grant_entitlement_params,
        VerifyDeliveryPayload {
            context: default_exec_context(60),
            input: valid,
        },
    ))
    .expect_err("entitlement-scoped Grant verify must fail");
    let err_anchor = poll_ready(concrete.verify(
        mint_verify_params,
        VerifyDeliveryPayload {
            context: default_exec_context(61),
            input: bad_anchor,
        },
    ))
    .expect_err("bad anchor verify must fail");
    let err_tampered = poll_ready(concrete.verify(
        mint_verify_params,
        VerifyDeliveryPayload {
            context: default_exec_context(62),
            input: tampered,
        },
    ))
    .expect_err("tampered proof verify must fail");

    // Assert
    for err in [err_grant, err_anchor, err_tampered] {
        assert_eq!(err.disposition(), DeliveryProofDisposition::ValueRefusal);
        assert!(
            err.downcast_member_source::<SchnorrBls12_381ArkworksError>()
                .is_some()
        );
        assert!(err.into_unconsumed_inputs().is_empty());
    }
} // verify_refuses_pre_decode_grant_scope_bad_anchor_and_tampered_proof
