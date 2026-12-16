//! Unit tests for `DeliveryProofMemberDeclaration::resolve_slot_profile` and `DeliveryProofOutputForm` projections.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES,
    BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES, CredentialForm, IdentityScope,
    MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES, MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES,
    MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, ELGAMAL_WRAP_COINS_ENCODED_BYTES, EnvelopeAlgebraIdentifier,
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_WRAP_COINS_ENCODED_BYTES, MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
    WrapCoinsFormDescriptor,
};

use super::{
    DeliveryProofCollaboratorExpectation, DeliveryProofCollaboratorRole,
    DeliveryProofCrashRepetitionPolicy, DeliveryProofCrossSlotConstraint,
    DeliveryProofCrossSlotRelation, DeliveryProofDeclarationError, DeliveryProofIdentifier,
    DeliveryProofInheritedProperty, DeliveryProofInputSlot,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofOperationKind, DeliveryProofOutputForm,
    DeliveryProofOutputInheritance, DeliveryProofStagePlanParamsOverrides,
    build_delivery_proof_member_declaration, build_delivery_proof_stage_plan_params,
};

/// Covers: CD-01, CD-02, CR-09, S32, BRANCH-RESOLVE-SLOT-PROFILE-UNADMITTED-VERIFIER-FORM, BRANCH-RESOLVE-SLOT-PROFILE-UNADMITTED-CREDENTIAL-FORM, BRANCH-RESOLVE-SLOT-PROFILE-INCOMPATIBLE-VERIFIER-AND-CREDENTIAL, BRANCH-RESOLVE-SLOT-PROFILE-UNADMITTED-CHAIN-FORMS, BRANCH-RESOLVE-SLOT-PROFILE-GRANT-ENTITLEMENT-SCOPE-REFUSED, BRANCH-RESOLVE-SLOT-PROFILE-DISALLOWED-PURPOSE-FOR-OPERATION
/// Contract: resolve_slot_profile refuses unadmitted verifier forms, unadmitted credential forms, incompatible (verifier_form, credential_form) pairs, unadmitted ChainPq on classical members, holder-assisted Grant under IdentityScope::Entitlement, and operation/purpose mismatches in exact precedence order.
/// Arrange: canonical Lnp22VeCat5, DualLnp22SchnorrBls12_381, and SchnorrBls12_381Arkworks declarations plus a defense-in-depth declaration holding cross-category Cat5/Cat3 forms.
/// Act: invoke resolve_slot_profile on stage plan parameters exercising each refusal branch.
/// Assert: each call returns the exact expected DeliveryProofDeclarationError variant.
#[test]
fn resolve_slot_profile_refuses_unadmitted_forms_chain_pq_on_classical_entitlement_grant_and_purpose_mismatches()
 {
    // Arrange
    let cat5_decl = build_delivery_proof_member_declaration(Default::default());
    let dual_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
            ..Default::default()
        });
    let bls_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
            ..Default::default()
        });
    let cross_cat_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            admitted_credential_forms: Some(BTreeSet::from([
                CredentialForm::C12MpCat5Asset,
                CredentialForm::C12MpCat3Asset,
            ])),
            ..Default::default()
        });

    let unadmitted_verifier_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeB),
            ..Default::default()
        });
    let unadmitted_credential_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            credential_form: Some(CredentialForm::C12MpCat3Asset),
            ..Default::default()
        });
    let incompatible_pair_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
            credential_form: Some(CredentialForm::C12MpCat3Asset),
            ..Default::default()
        });
    let chain_pq_classical_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            ..Default::default()
        });
    let transfer_entitlement_grant_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::ProveTransfer),
            purpose: Some(DeliveryPurpose::Grant),
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
        });
    let verify_entitlement_grant_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::Verify),
            purpose: Some(DeliveryPurpose::Grant),
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        });
    let mint_resale_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::ProveMint),
            purpose: Some(DeliveryPurpose::Resale),
            ..Default::default()
        });
    let mint_grant_on_entitlement_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::ProveMint),
            purpose: Some(DeliveryPurpose::Grant),
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
        });
    let transfer_replacement_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::ProveTransfer),
            purpose: Some(DeliveryPurpose::Replacement),
            ..Default::default()
        });

    // Act
    // Assert
    assert_eq!(
        cat5_decl.resolve_slot_profile(unadmitted_verifier_plan),
        Err(DeliveryProofDeclarationError::UnadmittedVerifierForm {
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        })
    );
    assert_eq!(
        cat5_decl.resolve_slot_profile(unadmitted_credential_plan),
        Err(DeliveryProofDeclarationError::UnadmittedCredentialForm {
            identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            credential_form: CredentialForm::C12MpCat3Asset,
        })
    );
    assert_eq!(
        cross_cat_decl.resolve_slot_profile(incompatible_pair_plan),
        Err(
            DeliveryProofDeclarationError::IncompatibleVerifierAndCredentialForm {
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                credential_form: CredentialForm::C12MpCat3Asset,
            }
        )
    );
    assert_eq!(
        bls_decl.resolve_slot_profile(chain_pq_classical_plan),
        Err(DeliveryProofDeclarationError::UnadmittedChainForms {
            identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
        })
    );
    assert_eq!(
        dual_decl.resolve_slot_profile(transfer_entitlement_grant_plan),
        Err(
            DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
    assert_eq!(
        bls_decl.resolve_slot_profile(verify_entitlement_grant_plan),
        Err(
            DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
    assert_eq!(
        cat5_decl.resolve_slot_profile(mint_resale_plan),
        Err(
            DeliveryProofDeclarationError::DisallowedPurposeForOperation {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose: DeliveryPurpose::Resale,
            }
        )
    );
    assert_eq!(
        dual_decl.resolve_slot_profile(mint_grant_on_entitlement_plan),
        Err(
            DeliveryProofDeclarationError::DisallowedPurposeForOperation {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose: DeliveryPurpose::Grant,
            }
        )
    );
    assert_eq!(
        cat5_decl.resolve_slot_profile(transfer_replacement_plan),
        Err(
            DeliveryProofDeclarationError::DisallowedPurposeForOperation {
                operation: DeliveryProofOperationKind::ProveTransfer,
                purpose: DeliveryPurpose::Replacement,
            }
        )
    );
} // resolve_slot_profile_refuses_unadmitted_forms_chain_pq_on_classical_entitlement_grant_and_purpose_mismatches

/// Covers: CD-01, CD-02, CR-09, S32, X31, BRANCH-RESOLVE-SLOT-PROFILE-PROVE-UNCHAINED-LNP22, BRANCH-RESOLVE-SLOT-PROFILE-PROVE-CHAINED-OR-CONJUNCTIVE, BRANCH-RESOLVE-SLOT-PROFILE-VERIFY-AND-OUTPUT-PROJECTIONS
/// Contract: resolve_slot_profile resolves deterministic witness, wrap-coins, author-secret, proof-input, constraint, collaborator, posture, and output inheritance records across unchained LNP22, conjunctive Alternative D, classical E_o-chained Schnorr, and Verify stages, and DeliveryProofOutputForm projects exact properties.
/// Arrange: canonical Lnp22VeCat3, DualLnp22SchnorrBls12_381, and SchnorrBn254Halo2curves declarations across ProveMint, ProveTransfer, and Verify plans.
/// Act: resolve slot profiles for unchained LNP22 ProveTransfer, conjunctive Alternative D ProveMint and ProveTransfer, classical BN254 ProveMint and ProveTransfer (Grant), and conjunctive Alternative D Verify, and query all DeliveryProofOutputForm getters.
/// Assert: unchained LNP22 omits author_secret_key_slot on ProveTransfer; conjunctive/classical ProveMint omits author_secret_key_slot while ProveTransfer requires CustodyProtected RecipientEnvelopeSecret and AuthorSecretPreviousEnvelopeConsistency; Verify omits single-use/secret inputs, requires StatementAndProofBinding without ProverMaskingEntropy, and projects VerifiedDelivery fields.
#[test]
fn resolve_slot_profile_resolves_unchained_chained_conjunctive_and_verify_profiles_and_output_projections()
 {
    // Arrange
    let cat3_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
            ..Default::default()
        });
    let dual_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
            ..Default::default()
        });
    let bn254_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides {
            identifier: Some(DeliveryProofIdentifier::SchnorrBn254Halo2curves),
            ..Default::default()
        });

    // Act
    let cat3_transfer = cat3_decl
        .resolve_slot_profile(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                purpose: Some(DeliveryPurpose::Grant),
                verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeA),
                credential_form: Some(CredentialForm::C12MpCat3Asset),
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            },
        ))
        .expect("Lnp22VeCat3 ProveTransfer Grant resolves");
    let dual_mint = dual_decl
        .resolve_slot_profile(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveMint),
                purpose: Some(DeliveryPurpose::Mint),
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            },
        ))
        .expect("Dual ProveMint resolves");
    let dual_transfer = dual_decl
        .resolve_slot_profile(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                purpose: Some(DeliveryPurpose::Resale),
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            },
        ))
        .expect("Dual ProveTransfer Resale resolves");
    let bn254_mint = bn254_decl
        .resolve_slot_profile(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveMint),
                purpose: Some(DeliveryPurpose::Replacement),
                verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
                credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            },
        ))
        .expect("BN254 ProveMint Replacement resolves");
    let bn254_transfer = bn254_decl
        .resolve_slot_profile(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                purpose: Some(DeliveryPurpose::Grant),
                verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
                credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            },
        ))
        .expect("BN254 ProveTransfer Grant resolves");
    let dual_verify = dual_decl
        .resolve_slot_profile(build_delivery_proof_stage_plan_params(
            DeliveryProofStagePlanParamsOverrides {
                operation: Some(DeliveryProofOperationKind::Verify),
                purpose: Some(DeliveryPurpose::Resale),
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            },
        ))
        .expect("Dual Verify Resale resolves");

    // Assert
    assert!(!cat3_transfer.chains_previous_envelope);
    assert!(!cat3_transfer.carries_shared_t3_context_digest);
    assert!(cat3_transfer.author_secret_key_slot.is_none());
    assert!(cat3_transfer.delivery_proof_input_form.is_none());
    assert_eq!(
        cat3_transfer.parameter_set_form,
        ParameterSetFormDescriptor::C12MpCat3Asset
    );
    assert_eq!(
        cat3_transfer.recipient_public_key_form,
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient
    );
    assert_eq!(
        cat3_transfer.envelope_form,
        EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe
    );
    let cat3_witness = cat3_transfer.witness_slot.expect("witness_slot present");
    assert_eq!(
        cat3_witness.witness_form,
        ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer
    );
    assert_eq!(cat3_witness.single_use_scope, SingleUseScope::AssetScope);
    assert_eq!(cat3_witness.payload_kind, SingleUsePayloadKind::Secret);
    assert_eq!(
        cat3_witness.material_kind,
        SecretMaterialKind::ProtocolWitness
    );
    assert_eq!(cat3_witness.custody_class, SecretCustodyClass::MemoryOnly);
    assert_eq!(
        cat3_witness.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        cat3_witness.max_encoded_bytes,
        MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES
    );
    let cat3_coins = cat3_transfer
        .wrap_coins_slot
        .expect("wrap_coins_slot present");
    assert_eq!(
        cat3_coins.wrap_coins_form,
        WrapCoinsFormDescriptor::C12MpCat3AssetMlwe
    );
    assert_eq!(
        cat3_coins.max_encoded_bytes,
        MAX_MLWE_WRAP_COINS_ENCODED_BYTES
    );
    assert!(cat3_transfer.collaborator_expectations.contains(
        &DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
            required_for_operation: true,
        }
    ));
    assert_eq!(
        cat3_transfer.output_inheritance.len(),
        DeliveryProofInheritedProperty::ALL.len()
    );
    assert!(
        cat3_transfer
            .output_inheritance
            .contains(&DeliveryProofOutputInheritance {
                property: DeliveryProofInheritedProperty::CredentialForm,
                source_slot: DeliveryProofInputSlot::ParameterSet,
            })
    );

    assert!(!dual_mint.chains_previous_envelope);
    assert!(dual_mint.carries_shared_t3_context_digest);
    assert!(dual_mint.author_secret_key_slot.is_none());
    assert_eq!(
        dual_mint
            .witness_slot
            .expect("dual mint witness")
            .max_encoded_bytes,
        MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES
    );
    assert_eq!(
        dual_mint
            .wrap_coins_slot
            .expect("dual mint coins")
            .max_encoded_bytes,
        MAX_ALTERNATIVE_D_WRAP_COINS_ENCODED_BYTES
    );

    assert!(dual_transfer.chains_previous_envelope);
    assert!(dual_transfer.carries_shared_t3_context_digest);
    let dual_secret = dual_transfer
        .author_secret_key_slot
        .expect("dual transfer author secret required");
    assert_eq!(
        dual_secret.secret_key_form,
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient
    );
    assert_eq!(
        dual_secret.material_kind,
        SecretMaterialKind::RecipientEnvelopeSecret
    );
    assert_eq!(
        dual_secret.custody_class,
        SecretCustodyClass::CustodyProtected
    );
    assert_eq!(
        dual_secret.max_encoded_bytes,
        MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES
    );
    assert_eq!(
        dual_transfer
            .witness_slot
            .expect("dual transfer witness")
            .max_encoded_bytes,
        MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES
    );
    assert!(
        dual_transfer
            .cross_slot_constraints
            .contains(&DeliveryProofCrossSlotConstraint {
                relation: DeliveryProofCrossSlotRelation::AuthorSecretPreviousEnvelopeConsistency,
                primary_slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                secondary_slot: DeliveryProofInputSlot::DeliveryStatement,
            })
    );

    assert!(bn254_mint.author_secret_key_slot.is_none());
    assert_eq!(
        bn254_mint
            .witness_slot
            .expect("bn254 mint witness")
            .max_encoded_bytes,
        BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES
    );
    assert_eq!(
        bn254_transfer
            .witness_slot
            .expect("bn254 transfer witness")
            .max_encoded_bytes,
        BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES
    );
    assert_eq!(
        bn254_transfer
            .wrap_coins_slot
            .expect("bn254 transfer coins")
            .max_encoded_bytes,
        ELGAMAL_WRAP_COINS_ENCODED_BYTES
    );
    let bn254_secret = bn254_transfer
        .author_secret_key_slot
        .expect("bn254 transfer author secret");
    assert_eq!(
        bn254_secret.secret_key_form,
        EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient
    );
    assert_eq!(
        bn254_secret.max_encoded_bytes,
        ELGAMAL_SECRET_KEY_ENCODED_BYTES
    );

    assert!(dual_verify.witness_slot.is_none());
    assert!(dual_verify.wrap_coins_slot.is_none());
    assert!(dual_verify.author_secret_key_slot.is_none());
    assert_eq!(
        dual_verify.delivery_proof_input_form,
        Some(DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer)
    );
    assert!(
        dual_verify
            .cross_slot_constraints
            .contains(&DeliveryProofCrossSlotConstraint {
                relation: DeliveryProofCrossSlotRelation::StatementAndProofBinding,
                primary_slot: DeliveryProofInputSlot::DeliveryStatement,
                secondary_slot: DeliveryProofInputSlot::DeliveryProof,
            })
    );
    assert!(dual_verify.collaborator_expectations.contains(
        &DeliveryProofCollaboratorExpectation {
            role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
            required_for_operation: false,
        }
    ));
    assert_eq!(
        dual_verify.crash_repetition_policy,
        DeliveryProofCrashRepetitionPolicy::SafeStatelessReplay
    );

    let emitted_out = cat3_transfer.output_form;
    assert!(matches!(
        emitted_out,
        DeliveryProofOutputForm::EmittedDeliveryProof { .. }
    ));
    assert!(emitted_out.operation_produces_proof_product());
    assert_eq!(
        emitted_out.statement_form(),
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset
    );
    assert_eq!(
        emitted_out.proof_form(),
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA
    );
    assert_eq!(
        emitted_out.verifier_form(),
        VerifierForm::Lnp22VeCat3RegimeA
    );
    assert_eq!(
        emitted_out.statement_version(),
        DeliveryStatementVersion::UnchainedLnp22
    );
    assert_eq!(
        emitted_out.credential_form(),
        CredentialForm::C12MpCat3Asset
    );
    assert_eq!(emitted_out.identity_scope(), IdentityScope::Asset);
    assert_eq!(
        emitted_out.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat3
    );
    assert_eq!(
        emitted_out.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ModuleLweCat3
    );
    assert_eq!(
        emitted_out.chain_forms(),
        SuiteChainFormsIdentifier::ChainPq
    );
    assert_eq!(
        emitted_out.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        emitted_out.entitlement_form(),
        EntitlementIdFormDescriptor::ProtocolBytes64
    );
    assert!(!emitted_out.carries_shared_t3_context_digest());

    let verified_out = dual_verify.output_form;
    assert!(matches!(
        verified_out,
        DeliveryProofOutputForm::VerifiedDelivery { .. }
    ));
    assert!(!verified_out.operation_produces_proof_product());
    assert_eq!(
        verified_out.statement_form(),
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer
    );
    assert_eq!(
        verified_out.proof_form(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
    );
    assert_eq!(
        verified_out.verifier_form(),
        VerifierForm::AlternativeDConjunctiveRegimeA
    );
    assert_eq!(
        verified_out.statement_version(),
        DeliveryStatementVersion::AlternativeDConjunctive
    );
    assert_eq!(
        verified_out.credential_form(),
        CredentialForm::AlternativeDDualEntitlement
    );
    assert_eq!(verified_out.identity_scope(), IdentityScope::Entitlement);
    assert_eq!(
        verified_out.capability_choice(),
        AlgebraicCapabilityChoice::DualModuleLweBls12_381
    );
    assert_eq!(
        verified_out.envelope_algebra(),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
    );
    assert_eq!(
        verified_out.chain_forms(),
        SuiteChainFormsIdentifier::ChainPq
    );
    assert!(verified_out.carries_shared_t3_context_digest());
} // resolve_slot_profile_resolves_unchained_chained_conjunctive_and_verify_profiles_and_output_projections
