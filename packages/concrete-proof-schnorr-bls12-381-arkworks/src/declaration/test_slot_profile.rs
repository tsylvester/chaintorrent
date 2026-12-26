//! Unit tests proving `resolve_slot_profile` admission/refusal cases and `SchnorrBls12_381ArkworksDeclarationError` `Display`/`Error::source` in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides, build_entropy_draw_bounds,
};
use proof_port::declaration::{
    DeliveryProofCollaboratorExpectation, DeliveryProofCollaboratorRole,
    DeliveryProofCrashRepetitionPolicy, DeliveryProofCrossSlotConstraint,
    DeliveryProofCrossSlotRelation, DeliveryProofDeclarationError, DeliveryProofIdentifier,
    DeliveryProofInputSlot, DeliveryProofOperationKind, DeliveryProofOutputForm,
    DeliveryProofStagePlanParams,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES, BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES,
    CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, ELGAMAL_WRAP_COINS_ENCODED_BYTES,
    EnvelopeSecretKeyFormDescriptor,
};

use super::{
    MAX_PROVER_MASKING_ENTROPY_BYTES, MIN_PROVER_MASKING_ENTROPY_BYTES,
    SchnorrBls12_381ArkworksDeclarationError, SchnorrBls12_381ArkworksDeclarationOverrides,
    build_schnorr_bls12_381_arkworks_declaration,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CD-01, CD-03, CR-09, BRANCH-SLOT-PROFILE-ADMIT-PROVE-MINT
/// Contract: resolve_slot_profile admits ProveMint across Mint and Replacement purposes for BonehBoyenBls12_381Asset and BonehBoyenBls12_381Entitlement under SchnorrG2Direct and Evm, resolving 225B witness and 193B wrap-coins single-use slots, no author secret key slot, required ProverMaskingEntropy, FreshSingleUseInputsAfterCrash, and EmittedDeliveryProof.
/// Arrange: a validated declaration and ProveMint plans for (Mint, Asset) and (Replacement, Entitlement).
/// Act: call resolve_slot_profile on both plans.
/// Assert: both return Ok profiles with chains_previous_envelope == false, author_secret_key_slot == None, witness/wrap-coins ceilings 225B/193B, MemoryOnly/OutputEmission custody, ProverMaskingEntropy required, FreshSingleUseInputsAfterCrash, and EmittedDeliveryProof(SchnorrG2DirectMint).
#[test]
fn resolve_slot_profile_admits_prove_mint_for_asset_and_entitlement() {
    // Arrange
    let declaration = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let asset_mint = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveMint,
        purpose: DeliveryPurpose::Mint,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    let entitlement_replacement = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveMint,
        purpose: DeliveryPurpose::Replacement,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };

    // Act
    let asset_profile = declaration
        .resolve_slot_profile(asset_mint)
        .expect("Asset Mint ProveMint must succeed");
    let entitlement_profile = declaration
        .resolve_slot_profile(entitlement_replacement)
        .expect("Entitlement Replacement ProveMint must succeed");

    // Assert
    assert!(!asset_profile.chains_previous_envelope);
    assert!(asset_profile.author_secret_key_slot.is_none());
    assert!(asset_profile.delivery_proof_input_form.is_none());
    assert_eq!(
        asset_profile.statement_form,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
    );
    assert_eq!(
        asset_profile.crash_repetition_policy,
        DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
    );
    let asset_witness = asset_profile
        .witness_slot
        .expect("ProveMint must require witness slot");
    assert_eq!(
        asset_witness.max_encoded_bytes,
        BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES
    );
    assert_eq!(asset_witness.single_use_scope, SingleUseScope::AssetScope);
    assert_eq!(asset_witness.custody_class, SecretCustodyClass::MemoryOnly);
    assert_eq!(
        asset_witness.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    let asset_wrap_coins = asset_profile
        .wrap_coins_slot
        .expect("ProveMint must require wrap-coins slot");
    assert_eq!(
        asset_wrap_coins.max_encoded_bytes,
        ELGAMAL_WRAP_COINS_ENCODED_BYTES
    );
    assert!(asset_profile.collaborator_expectations.contains(
        &DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
            required_for_operation: true,
        }
    ));
    assert_eq!(
        asset_profile.output_form,
        DeliveryProofOutputForm::EmittedDeliveryProof {
            proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        }
    );
    assert!(!entitlement_profile.chains_previous_envelope);
    assert!(entitlement_profile.author_secret_key_slot.is_none());
    assert_eq!(
        entitlement_profile.statement_form,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint
    );
    assert_eq!(
        entitlement_profile
            .witness_slot
            .expect("Entitlement ProveMint must require witness slot")
            .single_use_scope,
        SingleUseScope::EntitlementScope
    );
} // resolve_slot_profile_admits_prove_mint_for_asset_and_entitlement

/// Covers: CD-02, CD-03, CD-08, CR-09, BRANCH-SLOT-PROFILE-ADMIT-PROVE-TRANSFER
/// Contract: resolve_slot_profile admits E_o-chained ProveTransfer for Resale across Asset/Entitlement and for Asset-only Grant, resolving 193B witness and wrap-coins slots, 161B custody-protected author_secret_key_slot paired with AuthorSecretPreviousEnvelopeConsistency, required ProverMaskingEntropy, FreshSingleUseInputsAfterCrash, and EmittedDeliveryProof(SchnorrG2DirectTransfer).
/// Arrange: a validated declaration and ProveTransfer plans for (Resale, Asset), (Resale, Entitlement), and (Grant, Asset).
/// Act: invoke resolve_slot_profile on all three plans.
/// Assert: all three return Ok with chains_previous_envelope == true, 193B witness/wrap-coins slots, 161B CustodyProtected ElGamalBls12_381Recipient author_secret_key_slot, AuthorSecretPreviousEnvelopeConsistency constraint, ProverMaskingEntropy required, and EmittedDeliveryProof(SchnorrG2DirectTransfer).
#[test]
fn resolve_slot_profile_admits_prove_transfer_for_resale_and_asset_grant() {
    // Arrange
    let declaration = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let asset_resale = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveTransfer,
        purpose: DeliveryPurpose::Resale,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    let entitlement_resale = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveTransfer,
        purpose: DeliveryPurpose::Resale,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };
    let asset_grant = DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveTransfer,
        purpose: DeliveryPurpose::Grant,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    };

    // Act
    let asset_resale_profile = declaration
        .resolve_slot_profile(asset_resale)
        .expect("Asset Resale ProveTransfer must succeed");
    let entitlement_resale_profile = declaration
        .resolve_slot_profile(entitlement_resale)
        .expect("Entitlement Resale ProveTransfer must succeed");
    let asset_grant_profile = declaration
        .resolve_slot_profile(asset_grant)
        .expect("Asset Grant ProveTransfer must succeed");

    // Assert
    for (profile, expected_statement, expected_cred) in [
        (
            asset_resale_profile,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            CredentialForm::BonehBoyenBls12_381Asset,
        ),
        (
            entitlement_resale_profile,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
            CredentialForm::BonehBoyenBls12_381Entitlement,
        ),
        (
            asset_grant_profile,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            CredentialForm::BonehBoyenBls12_381Asset,
        ),
    ] {
        assert!(profile.chains_previous_envelope);
        assert_eq!(profile.statement_form, expected_statement);
        assert_eq!(
            profile
                .witness_slot
                .expect("ProveTransfer must require witness slot")
                .max_encoded_bytes,
            BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES
        );
        assert_eq!(
            profile
                .wrap_coins_slot
                .expect("ProveTransfer must require wrap-coins slot")
                .max_encoded_bytes,
            ELGAMAL_WRAP_COINS_ENCODED_BYTES
        );
        let author_slot = profile
            .author_secret_key_slot
            .expect("E_o-chained ProveTransfer must require author_secret_key_slot");
        assert_eq!(
            author_slot.secret_key_form,
            EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
        );
        assert_eq!(
            author_slot.material_kind,
            SecretMaterialKind::RecipientEnvelopeSecret
        );
        assert_eq!(
            author_slot.custody_class,
            SecretCustodyClass::CustodyProtected
        );
        assert_eq!(
            author_slot.max_encoded_bytes,
            ELGAMAL_SECRET_KEY_ENCODED_BYTES
        );
        assert!(
            profile
                .cross_slot_constraints
                .contains(&DeliveryProofCrossSlotConstraint {
                    relation:
                        DeliveryProofCrossSlotRelation::AuthorSecretPreviousEnvelopeConsistency,
                    primary_slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                    secondary_slot: DeliveryProofInputSlot::DeliveryStatement,
                })
        );
        assert!(profile.collaborator_expectations.contains(
            &DeliveryProofCollaboratorExpectation {
                role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
                required_for_operation: true,
            }
        ));
        assert_eq!(
            profile.crash_repetition_policy,
            DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
        );
        assert_eq!(
            profile.output_form,
            DeliveryProofOutputForm::EmittedDeliveryProof {
                proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
                statement_form: expected_statement,
                credential_form: expected_cred,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            }
        );
    }
} // resolve_slot_profile_admits_prove_transfer_for_resale_and_asset_grant

/// Covers: CD-01, CD-02, CD-03, CD-08, CR-09, BRANCH-SLOT-PROFILE-ADMIT-VERIFY
/// Contract: resolve_slot_profile admits stateless Verify for Mint, Replacement, Resale across both scopes and Grant for Asset only, omitting witness/wrap-coins/author-secret slots, requiring delivery_proof_input_form with StatementAndProofBinding, marking ProverMaskingEntropy not required, SafeStatelessReplay, and VerifiedDelivery.
/// Arrange: a validated declaration and Verify plans for (Mint, Entitlement), (Resale, Entitlement), and (Grant, Asset).
/// Act: invoke resolve_slot_profile on all three plans.
/// Assert: all three return Ok profiles with witness_slot == None, wrap_coins_slot == None, author_secret_key_slot == None, expected SchnorrG2Direct{Mint,Transfer} input form, StatementAndProofBinding constraint, ProverMaskingEntropy not required, SafeStatelessReplay, and VerifiedDelivery output form.
#[test]
fn resolve_slot_profile_admits_verify_across_valid_purposes() {
    // Arrange
    let declaration = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let cases = [
        (
            DeliveryPurpose::Mint,
            CredentialForm::BonehBoyenBls12_381Entitlement,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
            DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        ),
        (
            DeliveryPurpose::Resale,
            CredentialForm::BonehBoyenBls12_381Entitlement,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
            DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
        ),
        (
            DeliveryPurpose::Grant,
            CredentialForm::BonehBoyenBls12_381Asset,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(purpose, credential_form, expected_statement, expected_proof)| {
                let profile = declaration
                    .resolve_slot_profile(DeliveryProofStagePlanParams {
                        operation: DeliveryProofOperationKind::Verify,
                        purpose,
                        verifier_form: VerifierForm::SchnorrG2Direct,
                        credential_form,
                        chain_forms: SuiteChainFormsIdentifier::Evm,
                    })
                    .expect("valid Verify stage plan must succeed");
                (profile, credential_form, expected_statement, expected_proof)
            },
        )
        .collect();

    // Assert
    for (profile, credential_form, expected_statement, expected_proof) in results {
        assert!(profile.witness_slot.is_none());
        assert!(profile.wrap_coins_slot.is_none());
        assert!(profile.author_secret_key_slot.is_none());
        assert_eq!(profile.delivery_proof_input_form, Some(expected_proof));
        assert!(
            profile
                .cross_slot_constraints
                .contains(&DeliveryProofCrossSlotConstraint {
                    relation: DeliveryProofCrossSlotRelation::StatementAndProofBinding,
                    primary_slot: DeliveryProofInputSlot::DeliveryStatement,
                    secondary_slot: DeliveryProofInputSlot::DeliveryProof,
                })
        );
        assert!(profile.collaborator_expectations.contains(
            &DeliveryProofCollaboratorExpectation {
                role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
                required_for_operation: false,
            }
        ));
        assert_eq!(
            profile.crash_repetition_policy,
            DeliveryProofCrashRepetitionPolicy::SafeStatelessReplay
        );
        assert_eq!(
            profile.output_form,
            DeliveryProofOutputForm::VerifiedDelivery {
                statement_form: expected_statement,
                proof_form: expected_proof,
                credential_form,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            }
        );
    }
} // resolve_slot_profile_admits_verify_across_valid_purposes

/// Covers: CD-08, BRANCH-SLOT-PROFILE-REFUSE-ENTITLEMENT-GRANT
/// Contract: resolve_slot_profile refuses holder-assisted Grant under IdentityScope::Entitlement on both ProveTransfer and Verify, preserving HolderAssistedGrantRefusedForEntitlementScope unchanged inside ProofDeclaration.
/// Arrange: a validated declaration and Grant stage plans for BonehBoyenBls12_381Entitlement under both ProveTransfer and Verify.
/// Act: invoke resolve_slot_profile on both plans.
/// Assert: both return Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope { credential_form: BonehBoyenBls12_381Entitlement, identity_scope: Entitlement })).
#[test]
fn resolve_slot_profile_refuses_entitlement_grant_on_transfer_and_verify() {
    // Arrange
    let declaration = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let expected = Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(
        DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
            credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
            identity_scope: IdentityScope::Entitlement,
        },
    ));

    // Act
    let transfer_result = declaration.resolve_slot_profile(DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::ProveTransfer,
        purpose: DeliveryPurpose::Grant,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    });
    let verify_result = declaration.resolve_slot_profile(DeliveryProofStagePlanParams {
        operation: DeliveryProofOperationKind::Verify,
        purpose: DeliveryPurpose::Grant,
        verifier_form: VerifierForm::SchnorrG2Direct,
        credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        chain_forms: SuiteChainFormsIdentifier::Evm,
    });

    // Assert
    assert_eq!(transfer_result, expected);
    assert_eq!(verify_result, expected);
} // resolve_slot_profile_refuses_entitlement_grant_on_transfer_and_verify

/// Covers: CD-01, CD-02, CD-03, CR-09, BRANCH-SLOT-PROFILE-REFUSE-UNADMITTED-FORM-OR-PURPOSE
/// Contract: resolve_slot_profile fails closed and preserves exact upstream DeliveryProofDeclarationError variants unchanged inside ProofDeclaration for unadmitted verifier form, credential form, chain forms, and disallowed (operation, purpose) pairs.
/// Arrange: a validated declaration and five invalid stage plans exercising UnadmittedVerifierForm, UnadmittedCredentialForm, UnadmittedChainForms, ProveMint+Resale, and ProveTransfer+Mint.
/// Act: invoke resolve_slot_profile on all five invalid stage plans.
/// Assert: each call returns the exact expected ProofDeclaration(DeliveryProofDeclarationError::...) variant.
#[test]
fn resolve_slot_profile_refuses_unadmitted_forms_and_disallowed_purposes() {
    // Arrange
    let declaration = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let cases = [
        (
            "unadmitted_verifier_form",
            "BRANCH-SLOT-PROFILE-REFUSE-UNADMITTED-FORM-OR-PURPOSE",
            DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose: DeliveryPurpose::Mint,
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(
                DeliveryProofDeclarationError::UnadmittedVerifierForm {
                    identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                    verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                },
            )),
        ),
        (
            "unadmitted_credential_form",
            "BRANCH-SLOT-PROFILE-REFUSE-UNADMITTED-FORM-OR-PURPOSE",
            DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose: DeliveryPurpose::Mint,
                verifier_form: VerifierForm::SchnorrG2Direct,
                credential_form: CredentialForm::C12MpCat5Asset,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(
                DeliveryProofDeclarationError::UnadmittedCredentialForm {
                    identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                    credential_form: CredentialForm::C12MpCat5Asset,
                },
            )),
        ),
        (
            "unadmitted_chain_forms",
            "BRANCH-SLOT-PROFILE-REFUSE-UNADMITTED-FORM-OR-PURPOSE",
            DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose: DeliveryPurpose::Mint,
                verifier_form: VerifierForm::SchnorrG2Direct,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(
                DeliveryProofDeclarationError::UnadmittedChainForms {
                    identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                    chain_forms: SuiteChainFormsIdentifier::ChainPq,
                },
            )),
        ),
        (
            "prove_mint_with_resale",
            "BRANCH-SLOT-PROFILE-REFUSE-UNADMITTED-FORM-OR-PURPOSE",
            DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose: DeliveryPurpose::Resale,
                verifier_form: VerifierForm::SchnorrG2Direct,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(
                DeliveryProofDeclarationError::DisallowedPurposeForOperation {
                    operation: DeliveryProofOperationKind::ProveMint,
                    purpose: DeliveryPurpose::Resale,
                },
            )),
        ),
        (
            "prove_transfer_with_mint",
            "BRANCH-SLOT-PROFILE-REFUSE-UNADMITTED-FORM-OR-PURPOSE",
            DeliveryProofStagePlanParams {
                operation: DeliveryProofOperationKind::ProveTransfer,
                purpose: DeliveryPurpose::Mint,
                verifier_form: VerifierForm::SchnorrG2Direct,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            Err(SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(
                DeliveryProofDeclarationError::DisallowedPurposeForOperation {
                    operation: DeliveryProofOperationKind::ProveTransfer,
                    purpose: DeliveryPurpose::Mint,
                },
            )),
        ),
    ];

    // Act & Assert
    for (case_name, branch_tag, plan_params, expected) in cases {
        let actual = declaration.resolve_slot_profile(plan_params);
        assert_eq!(
            actual, expected,
            "case `{case_name}` ({branch_tag}) must return the exact expected refusal error"
        );
    }
} // resolve_slot_profile_refuses_unadmitted_forms_and_disallowed_purposes

/// Covers: CR-09, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: SchnorrBls12_381ArkworksDeclarationError is Send + Sync + 'static, renders a secret-free Display prefix naming "schnorr_bls12_381_arkworks" plus the inner error's Display text across both ProofDeclaration and EntropyScope variants, and exposes Some(inner) via std::error::Error::source().
/// Arrange: one ProofDeclaration error and one EntropyScope error.
/// Act: format both variants via Display and downcast std::error::Error::source() on each.
/// Assert: both variants render "schnorr_bls12_381_arkworks" and the inner Display text, source() downcasts to the exact inner error on each variant, and the error type satisfies Send + Sync + 'static.
#[test]
fn declaration_error_display_and_source_preserve_upstream_errors() {
    // Arrange
    assert_send_sync_static::<SchnorrBls12_381ArkworksDeclarationError>();
    let inner_proof = DeliveryProofDeclarationError::UnadmittedChainForms {
        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
    };
    let allowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(MIN_PROVER_MASKING_ENTROPY_BYTES),
        max_draw_byte_length: Some(MAX_PROVER_MASKING_ENTROPY_BYTES),
    });
    let requested_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(384),
    });
    let inner_entropy = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds,
        requested_bounds,
    };
    let proof_err = SchnorrBls12_381ArkworksDeclarationError::ProofDeclaration(inner_proof.clone());
    let entropy_err = SchnorrBls12_381ArkworksDeclarationError::EntropyScope(inner_entropy);

    // Act
    let proof_text = proof_err.to_string();
    let entropy_text = entropy_err.to_string();
    let proof_source = proof_err
        .source()
        .and_then(|src| src.downcast_ref::<DeliveryProofDeclarationError>());
    let entropy_source = entropy_err
        .source()
        .and_then(|src| src.downcast_ref::<EntropyDeclarationError>());

    // Assert
    assert!(proof_text.contains(DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()));
    assert!(proof_text.contains(&inner_proof.to_string()));
    assert_eq!(proof_source, Some(&inner_proof));
    assert!(entropy_text.contains(DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()));
    assert!(entropy_text.contains(&inner_entropy.to_string()));
    assert_eq!(entropy_source, Some(&inner_entropy));
} // declaration_error_display_and_source_preserve_upstream_errors
