//! Unit tests proving `VerifiedDeliveryBinding::from_statement_view` across all `16` `DeliveryStatementView` variants and output projections / `matches_output_form` across `ProveMintOutput`, `ProveTransferOutput`, `VerifyDeliveryOutput`, and `DeliveryProofOperationOutput`.

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    AlternativeDConjunctiveTransferStatementViewOverrides,
    ChainedSchnorrTransferStatementViewOverrides, DeliveryProofConstructorParamsOverrides,
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementCommonContextOverrides,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, DeliveryStatementView, VerifierForm,
    build_alternative_d_conjunctive_transfer_statement_view,
    build_chained_schnorr_transfer_statement_view, build_delivery_proof_product,
    build_delivery_statement_common_context, build_delivery_statement_constructor_params,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{DeliveryProofOperationKind, DeliveryProofOutputForm};

use super::{
    DeliveryProofOperationOutput, ProveMintOutputOverrides, ProveTransferOutputOverrides,
    VerifiedDeliveryBinding, VerifyDeliveryOutputOverrides, build_prove_mint_output,
    build_prove_transfer_output, build_verify_delivery_output,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-VERIFIED-BINDING-UNCHAINED-OR-MINT
/// Contract: VerifiedDeliveryBinding::from_statement_view unpacks all eight UnchainedLnp22* and ChainedSchnorr*Mint statement view variants with None across author_envelope_public_key, previous_envelope_digest, previous_envelope, and shared_t3_context_digest.
/// Arrange: the eight unchained-or-mint DeliveryStatementFormDescriptor variants constructed via build_delivery_statement_constructor_params.
/// Act: project VerifiedDeliveryBinding::from_statement_view for each of the eight variants.
/// Assert: each binding carries the variant's exact statement_version, verifier_form, credential_form, identity_scope, common context fields, recipient_envelope_public_key, and new_envelope, with all four chaining and conjunctive T3 fields set to None.
#[test]
fn verified_delivery_binding_from_statement_view_unpacks_all_unchained_and_mint_variants() {
    // Arrange
    let forms = [
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
    ];

    // Act & Assert
    for form in forms {
        // Arrange
        let view = build_delivery_statement_constructor_params(
            DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        )
        .view;

        // Act
        let binding = VerifiedDeliveryBinding::from_statement_view(view);

        // Assert
        assert_eq!(binding.statement_version, form.statement_version());
        assert_eq!(binding.verifier_form, form.verifier_form());
        assert_eq!(binding.credential_form, form.credential_form());
        assert_eq!(binding.identity_scope, form.identity_scope());
        assert_eq!(binding.purpose, DeliveryPurpose::Mint);
        assert_eq!(binding.chain_id, 8_453);
        assert_eq!(binding.expiry_unix_seconds, 1_900_000_000);
        assert_eq!(
            binding.recipient_envelope_public_key.form_descriptor(),
            form.recipient_public_key_form()
        );
        assert_eq!(binding.new_envelope.form_descriptor(), form.envelope_form());
        assert_eq!(binding.author_envelope_public_key, None);
        assert_eq!(binding.previous_envelope_digest, None);
        assert_eq!(binding.previous_envelope, None);
        assert_eq!(binding.shared_t3_context_digest, None);
    }
} // verified_delivery_binding_from_statement_view_unpacks_all_unchained_and_mint_variants

/// Covers: CD-02, CR-09, BRANCH-VERIFIED-BINDING-CHAINED-SCHNORR-TRANSFER
/// Contract: VerifiedDeliveryBinding::from_statement_view unpacks all four ChainedSchnorr*Transfer statement view variants with Some(...) across all three E_o-chaining fields and shared_t3_context_digest set to None.
/// Arrange: all four ChainedSchnorr*Transfer descriptors plus an explicit ChainedSchnorrBls12_381AssetTransfer view carrying custom chain_id 42_161, expiry 1_950_000_777, and previous_envelope_digest [0xC7; 64].
/// Act: project VerifiedDeliveryBinding::from_statement_view across all four forms and the custom transfer view.
/// Assert: every transfer binding populates author_envelope_public_key, previous_envelope_digest, and previous_envelope with Some(...), leaves shared_t3_context_digest as None, and preserves the custom chain_id, expiry, and previous_envelope_digest literals.
#[test]
fn verified_delivery_binding_from_statement_view_unpacks_all_chained_schnorr_transfer_variants() {
    // Arrange
    let transfer_forms = [
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer,
    ];
    let custom_view = DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(
        build_chained_schnorr_transfer_statement_view(
            ChainedSchnorrTransferStatementViewOverrides {
                common: Some(build_delivery_statement_common_context(
                    DeliveryStatementCommonContextOverrides {
                        purpose: Some(DeliveryPurpose::Resale),
                        chain_id: Some(42_161),
                        expiry_unix_seconds: Some(1_950_000_777),
                        ..DeliveryStatementCommonContextOverrides::default()
                    },
                )),
                previous_envelope_digest: Some([0xC7_u8; BYTES64_IDENTIFIER_BYTES]),
                ..ChainedSchnorrTransferStatementViewOverrides::default()
            },
        ),
    );

    // Act
    let custom_binding = VerifiedDeliveryBinding::from_statement_view(custom_view);

    // Assert
    assert_eq!(custom_binding.purpose, DeliveryPurpose::Resale);
    assert_eq!(
        custom_binding.statement_version,
        DeliveryStatementVersion::ChainedSchnorr
    );
    assert_eq!(custom_binding.verifier_form, VerifierForm::SchnorrG2Direct);
    assert_eq!(
        custom_binding.credential_form,
        CredentialForm::BonehBoyenBls12_381Asset
    );
    assert_eq!(custom_binding.identity_scope, IdentityScope::Asset);
    assert_eq!(custom_binding.chain_id, 42_161);
    assert_eq!(custom_binding.expiry_unix_seconds, 1_950_000_777);
    assert_eq!(
        custom_binding.previous_envelope_digest,
        Some([0xC7_u8; BYTES64_IDENTIFIER_BYTES])
    );
    assert!(custom_binding.author_envelope_public_key.is_some());
    assert!(custom_binding.previous_envelope.is_some());
    assert_eq!(custom_binding.shared_t3_context_digest, None);

    for form in transfer_forms {
        let view = build_delivery_statement_constructor_params(
            DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        )
        .view;
        let binding = VerifiedDeliveryBinding::from_statement_view(view);
        assert_eq!(binding.verifier_form, form.verifier_form());
        assert_eq!(binding.credential_form, form.credential_form());
        assert_eq!(binding.identity_scope, form.identity_scope());
        assert!(binding.author_envelope_public_key.is_some());
        assert!(binding.previous_envelope_digest.is_some());
        assert!(binding.previous_envelope.is_some());
        assert_eq!(binding.shared_t3_context_digest, None);
    }
} // verified_delivery_binding_from_statement_view_unpacks_all_chained_schnorr_transfer_variants

/// Covers: CD-01, CD-02, CR-09, BRANCH-VERIFIED-BINDING-CONJUNCTIVE-ALTERNATIVE-D
/// Contract: VerifiedDeliveryBinding::from_statement_view unpacks all four AlternativeDConjunctive* statement view variants with Some(shared_t3_context_digest), leaving E_o-chaining fields None on *Mint and Some(...) on *Transfer.
/// Arrange: AlternativeDConjunctiveRegimeBMint, AlternativeDConjunctiveRegimeAMint, AlternativeDConjunctiveRegimeBTransfer, and an explicit AlternativeDConjunctiveRegimeATransfer carrying shared_t3_context_digest [0xD4; 64] and previous_envelope_digest [0xE5; 64].
/// Act: project VerifiedDeliveryBinding::from_statement_view across both conjunctive mint variants and both conjunctive transfer variants.
/// Assert: both mint variants report Some(shared_t3_context_digest) and None chaining fields; both transfer variants report Some(shared_t3_context_digest) and Some(...) across all three chaining fields.
#[test]
fn verified_delivery_binding_from_statement_view_unpacks_conjunctive_alternative_d_mint_and_transfer()
 {
    // Arrange
    let mint_forms = [
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint,
    ];
    let regime_b_transfer =
        build_delivery_statement_constructor_params(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            ),
            view: None,
        })
        .view;
    let regime_a_transfer = DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(
        build_alternative_d_conjunctive_transfer_statement_view(
            AlternativeDConjunctiveTransferStatementViewOverrides {
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                shared_t3_context_digest: Some([0xD4_u8; BYTES64_IDENTIFIER_BYTES]),
                previous_envelope_digest: Some([0xE5_u8; BYTES64_IDENTIFIER_BYTES]),
                ..AlternativeDConjunctiveTransferStatementViewOverrides::default()
            },
        ),
    );

    // Act
    let binding_b_transfer = VerifiedDeliveryBinding::from_statement_view(regime_b_transfer);
    let binding_a_transfer = VerifiedDeliveryBinding::from_statement_view(regime_a_transfer);

    // Assert
    for form in mint_forms {
        let view = build_delivery_statement_constructor_params(
            DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        )
        .view;
        let binding = VerifiedDeliveryBinding::from_statement_view(view);
        assert_eq!(
            binding.statement_version,
            DeliveryStatementVersion::AlternativeDConjunctive
        );
        assert_eq!(binding.verifier_form, form.verifier_form());
        assert_eq!(
            binding.credential_form,
            CredentialForm::AlternativeDDualEntitlement
        );
        assert_eq!(binding.identity_scope, IdentityScope::Entitlement);
        assert!(binding.shared_t3_context_digest.is_some());
        assert_eq!(binding.author_envelope_public_key, None);
        assert_eq!(binding.previous_envelope_digest, None);
        assert_eq!(binding.previous_envelope, None);
    }

    assert!(binding_b_transfer.shared_t3_context_digest.is_some());
    assert!(binding_b_transfer.author_envelope_public_key.is_some());
    assert!(binding_b_transfer.previous_envelope_digest.is_some());
    assert!(binding_b_transfer.previous_envelope.is_some());

    assert_eq!(
        binding_a_transfer.verifier_form,
        VerifierForm::AlternativeDConjunctiveRegimeA
    );
    assert_eq!(
        binding_a_transfer.shared_t3_context_digest,
        Some([0xD4_u8; BYTES64_IDENTIFIER_BYTES])
    );
    assert_eq!(
        binding_a_transfer.previous_envelope_digest,
        Some([0xE5_u8; BYTES64_IDENTIFIER_BYTES])
    );
    assert!(binding_a_transfer.author_envelope_public_key.is_some());
    assert!(binding_a_transfer.previous_envelope.is_some());
} // verified_delivery_binding_from_statement_view_unpacks_conjunctive_alternative_d_mint_and_transfer

/// Covers: CD-01, CD-02, CR-09, BRANCH-OUTPUT-PROJECTIONS-AND-FORM-MATCH, BRANCH-OUTPUT-FORM-MISMATCH
/// Contract: ProveMintOutput, ProveTransferOutput, VerifyDeliveryOutput, and DeliveryProofOperationOutput project exact operation_kind, statement_form, proof_form, and credential_form descriptors and return true from matches_output_form strictly when the arm and (proof_form, statement_form, credential_form) match.
/// Arrange: ProveMintOutput, ProveTransferOutput, VerifyDeliveryOutput, and all three DeliveryProofOperationOutput variants alongside matching and arm/descriptor-mismatched DeliveryProofOutputForm candidates.
/// Act: evaluate proof_form, statement_form, credential_form, operation_kind, and matches_output_form across matching and mismatched candidates.
/// Assert: descriptor and operation projections match exact closed identifiers; matches_output_form returns true on exact arm and descriptor alignment and false whenever the arm, proof_form, statement_form, or credential_form disagrees.
#[test]
fn operation_outputs_project_descriptors_and_detect_output_form_matches_and_mismatches() {
    // Arrange
    let mint_output = build_prove_mint_output(ProveMintOutputOverrides::default());
    let transfer_output = build_prove_transfer_output(ProveTransferOutputOverrides {
        proof: Some(build_delivery_proof_product(
            DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectTransfer),
                view: None,
            },
        )),
        statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer),
        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
        used_author_envelope_secret_key: Some(Some(
            EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
        )),
        ..ProveTransferOutputOverrides::default()
    });
    let verify_output = build_verify_delivery_output(VerifyDeliveryOutputOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset),
        proof_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA),
        binding: None,
    });

    let mint_union = DeliveryProofOperationOutput::MintProof(mint_output.clone());
    let transfer_union = DeliveryProofOperationOutput::TransferProof(transfer_output.clone());
    let verify_union = DeliveryProofOperationOutput::VerifiedDelivery(verify_output.clone());

    let expected_mint_form = DeliveryProofOutputForm::EmittedDeliveryProof {
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        credential_form: CredentialForm::C12MpCat5Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };
    let expected_transfer_form = DeliveryProofOutputForm::EmittedDeliveryProof {
        proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
        statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    let expected_verify_form = DeliveryProofOutputForm::VerifiedDelivery {
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
        credential_form: CredentialForm::C12MpCat3Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };

    let wrong_proof_mint_form = DeliveryProofOutputForm::EmittedDeliveryProof {
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        credential_form: CredentialForm::C12MpCat5Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };
    let wrong_statement_mint_form = DeliveryProofOutputForm::EmittedDeliveryProof {
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
        credential_form: CredentialForm::C12MpCat5Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };
    let wrong_credential_mint_form = DeliveryProofOutputForm::EmittedDeliveryProof {
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        credential_form: CredentialForm::C12MpCat3Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };
    let wrong_proof_verify_form = DeliveryProofOutputForm::VerifiedDelivery {
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
        credential_form: CredentialForm::C12MpCat3Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };
    let wrong_statement_verify_form = DeliveryProofOutputForm::VerifiedDelivery {
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
        credential_form: CredentialForm::C12MpCat3Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };
    let wrong_credential_verify_form = DeliveryProofOutputForm::VerifiedDelivery {
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
        credential_form: CredentialForm::C12MpCat5Asset,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };

    // Act
    let mint_proof_form = mint_output.proof_form();
    let transfer_proof_form = transfer_output.proof_form();
    let verify_credential_form = verify_output.credential_form();
    let mint_union_op = mint_union.operation_kind();
    let mint_union_statement = mint_union.statement_form();
    let mint_union_proof = mint_union.proof_form();
    let mint_union_credential = mint_union.credential_form();
    let transfer_union_op = transfer_union.operation_kind();
    let transfer_union_statement = transfer_union.statement_form();
    let transfer_union_proof = transfer_union.proof_form();
    let transfer_union_credential = transfer_union.credential_form();
    let verify_union_op = verify_union.operation_kind();
    let verify_union_statement = verify_union.statement_form();
    let verify_union_proof = verify_union.proof_form();
    let verify_union_credential = verify_union.credential_form();
    let matching_outcomes = [
        mint_output.matches_output_form(expected_mint_form),
        mint_union.matches_output_form(expected_mint_form),
        transfer_output.matches_output_form(expected_transfer_form),
        transfer_union.matches_output_form(expected_transfer_form),
        verify_output.matches_output_form(expected_verify_form),
        verify_union.matches_output_form(expected_verify_form),
    ];
    let mismatching_outcomes = [
        mint_output.matches_output_form(expected_verify_form),
        mint_output.matches_output_form(wrong_proof_mint_form),
        mint_output.matches_output_form(wrong_statement_mint_form),
        mint_output.matches_output_form(wrong_credential_mint_form),
        mint_union.matches_output_form(expected_verify_form),
        transfer_output.matches_output_form(expected_verify_form),
        transfer_output.matches_output_form(expected_mint_form),
        transfer_union.matches_output_form(expected_mint_form),
        verify_output.matches_output_form(expected_mint_form),
        verify_output.matches_output_form(wrong_proof_verify_form),
        verify_output.matches_output_form(wrong_statement_verify_form),
        verify_output.matches_output_form(wrong_credential_verify_form),
        verify_union.matches_output_form(expected_mint_form),
    ];

    // Assert
    assert_eq!(
        mint_proof_form,
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
    );
    assert_eq!(
        transfer_proof_form,
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
    );
    assert_eq!(verify_credential_form, CredentialForm::C12MpCat3Asset);

    assert_eq!(mint_union_op, DeliveryProofOperationKind::ProveMint);
    assert_eq!(
        mint_union_statement,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
    );
    assert_eq!(
        mint_union_proof,
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
    );
    assert_eq!(mint_union_credential, CredentialForm::C12MpCat5Asset);

    assert_eq!(transfer_union_op, DeliveryProofOperationKind::ProveTransfer);
    assert_eq!(
        transfer_union_statement,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
    );
    assert_eq!(
        transfer_union_proof,
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
    );
    assert_eq!(
        transfer_union_credential,
        CredentialForm::BonehBoyenBls12_381Asset
    );

    assert_eq!(verify_union_op, DeliveryProofOperationKind::Verify);
    assert_eq!(
        verify_union_statement,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset
    );
    assert_eq!(
        verify_union_proof,
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA
    );
    assert_eq!(verify_union_credential, CredentialForm::C12MpCat3Asset);

    assert_eq!(matching_outcomes, [true; 6]);
    assert_eq!(mismatching_outcomes, [false; 13]);
} // operation_outputs_project_descriptors_and_detect_output_form_matches_and_mismatches
