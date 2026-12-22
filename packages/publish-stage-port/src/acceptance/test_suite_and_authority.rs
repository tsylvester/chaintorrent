//! Unit tests for publisher-seed, cryptographic-suite, sidecar-wrap, mint delivery-statement, signed-intent, authority-proof, claim-voucher, and key-commitment checks in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    PublishKeyHierarchyFormOverrides, PublishStageInputFormsOverrides,
    PublishStageMemberDeclarationOverrides, PublishStageOperationKind,
    PublishStagePlanParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_stage_input_forms, build_publish_stage_member_declaration,
    build_publish_stage_plan_params,
};

use super::{PublishStageCompositionRefusal, admit_publish_stage_composition};

/// Covers: IC-05, PC-01, PC-02, R10, BRANCH-ACCEPT-PUBLISHER-SEED-MISMATCH, BRANCH-ACCEPT-CREDENTIAL-FORM-MISMATCH, BRANCH-ACCEPT-SIDECAR-WRAP-SUITE-MISMATCH, BRANCH-ACCEPT-DELIVERY-STATEMENT-DISALLOWS-MINT
/// Contract: admit_publish_stage_composition refuses publisher-seed mismatch, input credential-form mismatch, sidecar wrap-suite mismatch, and transfer-only delivery statements that disallow DeliveryPurpose::Mint.
/// Arrange: (1) 64-byte seed plan with 32-byte input seed; (2) C12MpCat5Asset plan with C12MpCat3Asset coherent cryptographic inputs; (3) Eip155 BonehBoyenBls12_381Asset Kmac256OptionH1 plan with Blake3KeyedClassical sidecar inputs; (4) Eip155 BonehBoyenBls12_381Asset Kmac256OptionH1 plan with ChainedSchnorrBls12_381AssetTransfer delivery statement.
/// Act: invoke admit_publish_stage_composition on each of the four suite/delivery refusal fixtures.
/// Assert: returns PublisherSeedFormMismatch, CredentialFormMismatch, SidecarWrapSuiteMismatch, and DeliveryStatementDisallowsMintIssuance respectively.
#[test]
fn refuses_seed_credential_wrap_suite_and_transfer_only_delivery_mismatches() {
    // Arrange
    let declaration = build_publish_stage_member_declaration(Default::default());
    let pq_plan = build_publish_stage_plan_params(Default::default());
    let shorter_seed = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    };
    let expected_seed = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 64,
    };
    let seed_mismatch_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        publisher_seed_form: Some(Some(shorter_seed)),
        ..Default::default()
    });
    let cat3_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        parameter_set_form: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
        issuance_secret_form: Some(IssuanceSecretFormDescriptor::C12MpCat3Asset),
        capsule_form: Some(CapsuleFormDescriptor::C12MpCat3Asset),
        encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
        sidecar_entry_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
        envelope_public_key_form: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient),
        envelope_product_form: Some(EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe),
        pop_statement_form: Some(PopStatementFormDescriptor::MlweCat3T1ShortKeyPop),
        delivery_statement_form: Some(
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
        ),
        delivery_proof_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB),
        ..Default::default()
    });
    let classical_kmac_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        chain_namespace: Some(Caip2ChainNamespace::Eip155),
        catalog_pricing_tier: Some(CatalogPricingTier::ExplicitZeroPricePublic),
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        ),
        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
        require_day_one_pq_key_commitment: Some(true),
        ..Default::default()
    });
    let wrap_mismatch_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        ),
        release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        payment_asset_form: Some(None),
        parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
        issuance_secret_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
        capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
        encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
        wrapped_piece_group_key_form: Some(
            WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
        ),
        sidecar_entry_form: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed),
        envelope_public_key_form: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
        envelope_product_form: Some(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal),
        pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
        delivery_statement_form: Some(
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        ),
        delivery_proof_form: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
        ..Default::default()
    });
    let transfer_delivery_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            payment_asset_form: Some(None),
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            issuance_secret_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
            encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
            sidecar_entry_form: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256),
            envelope_public_key_form: Some(
                EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            ),
            envelope_product_form: Some(
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            ),
            pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
            delivery_statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            delivery_proof_form: Some(DeliveryProofFormDescriptor::SchnorrG2DirectTransfer),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
            ..Default::default()
        });

    // Act
    let seed_err = admit_publish_stage_composition(&declaration, &pq_plan, &seed_mismatch_inputs);
    let cred_err = admit_publish_stage_composition(&declaration, &pq_plan, &cat3_inputs);
    let wrap_err =
        admit_publish_stage_composition(&declaration, &classical_kmac_plan, &wrap_mismatch_inputs);
    let delivery_err = admit_publish_stage_composition(
        &declaration,
        &classical_kmac_plan,
        &transfer_delivery_inputs,
    );

    // Assert
    assert_eq!(
        seed_err,
        Err(PublishStageCompositionRefusal::PublisherSeedFormMismatch {
            expected_form: Some(expected_seed),
            actual_form: Some(shorter_seed),
        })
    );
    assert_eq!(
        cred_err,
        Err(PublishStageCompositionRefusal::CredentialFormMismatch {
            expected_form: CredentialForm::C12MpCat5Asset,
            actual_form: CredentialForm::C12MpCat3Asset,
        })
    );
    assert_eq!(
        wrap_err,
        Err(PublishStageCompositionRefusal::SidecarWrapSuiteMismatch {
            expected_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            actual_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );
    assert_eq!(
        delivery_err,
        Err(
            PublishStageCompositionRefusal::DeliveryStatementDisallowsMintIssuance {
                delivery_statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            }
        )
    );
} // refuses_seed_credential_wrap_suite_and_transfer_only_delivery_mismatches

/// Covers: IC-05, LC-03, PC-01, PC-02, PC-03, BRANCH-ACCEPT-SIGNED-INTENT-MISMATCH, BRANCH-ACCEPT-SIGNED-INTENT-NOT-ACCEPTED, BRANCH-ACCEPT-AUTHORITY-PROOF-MISSING, BRANCH-ACCEPT-AUTHORITY-PROOF-NOT-ACCEPTED
/// Contract: admit_publish_stage_composition refuses mismatched or unaccepted signed-intent forms and refuses missing or unaccepted publisher authority proofs on explicit-publisher operations.
/// Arrange: default ChainPq explicit-publisher plan paired with (1) EvmEip712 signed intent; (2) member declaration accepting only EvmEip712 signed intent; (3) None authority_proof_class; (4) member declaration accepting only MaintainerOauth while inputs supply Provenance.
/// Act: invoke admit_publish_stage_composition across all four intent and authority-proof fixtures.
/// Assert: returns SignedIntentFormMismatch, SignedIntentFormNotAccepted, MissingPublisherAuthorityProofClass, and AuthorityProofClassNotAccepted respectively.
#[test]
fn refuses_invalid_signed_intent_and_explicit_authority_proof_slots() {
    // Arrange
    let default_decl = build_publish_stage_member_declaration(Default::default());
    let plan = build_publish_stage_plan_params(Default::default());
    let default_inputs = build_publish_stage_input_forms(Default::default());
    let mismatched_intent_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        });
    let decl_without_pq_intent =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
            ])),
            ..Default::default()
        });
    let missing_proof_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        authority_proof_class: Some(None),
        ..Default::default()
    });
    let decl_without_provenance =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            accepted_proof_classes: Some(BTreeSet::from([
                ClaimProofClassIdentifier::MaintainerOauth,
            ])),
            ..Default::default()
        });

    // Act
    let intent_mismatch =
        admit_publish_stage_composition(&default_decl, &plan, &mismatched_intent_inputs);
    let intent_unaccepted =
        admit_publish_stage_composition(&decl_without_pq_intent, &plan, &default_inputs);
    let proof_missing =
        admit_publish_stage_composition(&default_decl, &plan, &missing_proof_inputs);
    let proof_unaccepted =
        admit_publish_stage_composition(&decl_without_provenance, &plan, &default_inputs);

    // Assert
    assert_eq!(
        intent_mismatch,
        Err(PublishStageCompositionRefusal::SignedIntentFormMismatch {
            expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            actual_form: SignedIntentFormDescriptor::EvmEip712,
        })
    );
    assert_eq!(
        intent_unaccepted,
        Err(
            PublishStageCompositionRefusal::SignedIntentFormNotAccepted {
                form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            }
        )
    );
    assert_eq!(
        proof_missing,
        Err(
            PublishStageCompositionRefusal::MissingPublisherAuthorityProofClass {
                operation: PublishStageOperationKind::PublishDeployment,
            }
        )
    );
    assert_eq!(
        proof_unaccepted,
        Err(
            PublishStageCompositionRefusal::AuthorityProofClassNotAccepted {
                proof_class: ClaimProofClassIdentifier::Provenance,
            }
        )
    );
} // refuses_invalid_signed_intent_and_explicit_authority_proof_slots

/// Covers: IC-05, PC-02, PC-03, LC-03, FF-09, BRANCH-ACCEPT-AUTHORITY-PROOF-UNEXPECTED-ESCROW, BRANCH-ACCEPT-CLAIM-VOUCHER-UNEXPECTED-ESCROW, BRANCH-ACCEPT-CLAIM-VOUCHER-MISMATCH, BRANCH-ACCEPT-CLAIM-VOUCHER-NOT-ACCEPTED
/// Contract: admit_publish_stage_composition forbids authority proofs and claim vouchers on FirstFinderEscrow bootstrap, and on ExplicitPublisher refuses mismatched or unaccepted optional claim vouchers.
/// Arrange: (1) escrow plan with Some(Provenance) authority proof; (2) escrow plan with None authority proof and Some(PqPureMlDsa87) voucher; (3) ChainPq explicit plan with Some(BaseDualSigned) voucher; (4) ChainPq explicit plan with Some(PqPureMlDsa87) voucher against declaration accepting only BaseDualSigned.
/// Act: invoke admit_publish_stage_composition across all four escrow and voucher refusal fixtures.
/// Assert: returns UnexpectedPublisherAuthorityProofForEscrow, UnexpectedClaimVoucherForEscrow, ClaimVoucherFormMismatch, and ClaimVoucherFormNotAccepted respectively.
#[test]
fn refuses_escrow_authority_or_voucher_and_mismatched_or_unaccepted_explicit_vouchers() {
    // Arrange
    let default_decl = build_publish_stage_member_declaration(Default::default());
    let escrow_hierarchy = build_publish_key_hierarchy_form(PublishKeyHierarchyFormOverrides {
        lineage: Some(KeyDerivationLineage::FirstFinderRandom),
        publisher_seed_form: Some(None),
        ..Default::default()
    });
    let escrow_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
        catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
        key_hierarchy_form: Some(escrow_hierarchy),
        dependency_closure_mode: Some(
            DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
        ),
        declared_closure_dependency_count: Some(2),
        ..Default::default()
    });
    let escrow_with_proof_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            payment_asset_form: Some(None),
            publisher_seed_form: Some(None),
            authority_proof_class: Some(Some(ClaimProofClassIdentifier::Provenance)),
            claim_voucher_form: Some(None),
            ..Default::default()
        });
    let escrow_with_voucher_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            payment_asset_form: Some(None),
            publisher_seed_form: Some(None),
            authority_proof_class: Some(None),
            claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::PqPureMlDsa87)),
            ..Default::default()
        });
    let explicit_plan = build_publish_stage_plan_params(Default::default());
    let voucher_mismatch_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
            ..Default::default()
        });
    let decl_without_pq_voucher =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            accepted_claim_voucher_forms: Some(BTreeSet::from([
                ClaimVoucherFormDescriptor::BaseDualSigned,
            ])),
            ..Default::default()
        });
    let default_inputs = build_publish_stage_input_forms(Default::default());

    // Act
    let escrow_proof_err =
        admit_publish_stage_composition(&default_decl, &escrow_plan, &escrow_with_proof_inputs);
    let escrow_voucher_err =
        admit_publish_stage_composition(&default_decl, &escrow_plan, &escrow_with_voucher_inputs);
    let voucher_mismatch_err =
        admit_publish_stage_composition(&default_decl, &explicit_plan, &voucher_mismatch_inputs);
    let voucher_unaccepted_err =
        admit_publish_stage_composition(&decl_without_pq_voucher, &explicit_plan, &default_inputs);

    // Assert
    assert_eq!(
        escrow_proof_err,
        Err(
            PublishStageCompositionRefusal::UnexpectedPublisherAuthorityProofForEscrow {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
                proof_class: ClaimProofClassIdentifier::Provenance,
            }
        )
    );
    assert_eq!(
        escrow_voucher_err,
        Err(
            PublishStageCompositionRefusal::UnexpectedClaimVoucherForEscrow {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            }
        )
    );
    assert_eq!(
        voucher_mismatch_err,
        Err(PublishStageCompositionRefusal::ClaimVoucherFormMismatch {
            expected_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            actual_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        })
    );
    assert_eq!(
        voucher_unaccepted_err,
        Err(
            PublishStageCompositionRefusal::ClaimVoucherFormNotAccepted {
                form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            }
        )
    );
} // refuses_escrow_authority_or_voucher_and_mismatched_or_unaccepted_explicit_vouchers

/// Covers: IC-05, LC-03, PC-01, BRANCH-ACCEPT-NON-INITIAL-PQ-COMMITMENT, BRANCH-ACCEPT-HANDSHAKE-KEY-DISALLOWED
/// Contract: admit_publish_stage_composition refuses RotationGuardedMlDsa87 PQ key commitments, refuses AnySchemeSigner handshake commitments across all chains, and refuses LaunchStageHandshake on ChainPq.
/// Arrange: default ChainPq plan paired with (1) RotationGuardedMlDsa87, (2) AnySchemeSigner, and (3) LaunchStageHandshake, plus an Eip155 explicit zero-price plan paired with (4) AnySchemeSigner.
/// Act: invoke admit_publish_stage_composition across all four key-commitment refusal fixtures.
/// Assert: case (1) returns NonInitialPqKeyCommitmentForm and cases (2), (3), and (4) return HandshakeKeyCommitmentDisallowedForChain with the exact chain_namespace and actual_form.
#[test]
fn refuses_non_initial_pq_commitment_and_disallowed_handshake_key_commitments() {
    // Arrange
    let declaration = build_publish_stage_member_declaration(Default::default());
    let chain_pq_plan = build_publish_stage_plan_params(Default::default());
    let eip155_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        chain_namespace: Some(Caip2ChainNamespace::Eip155),
        catalog_pricing_tier: Some(CatalogPricingTier::ExplicitZeroPricePublic),
        require_day_one_pq_key_commitment: Some(true),
        ..Default::default()
    });
    let rotated_pq_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        pq_key_commitment_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        ..Default::default()
    });
    let pq_any_signer_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        handshake_key_commitment_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
        ..Default::default()
    });
    let pq_launch_handshake_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            handshake_key_commitment_form: Some(
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ),
            ..Default::default()
        });
    let eip155_any_signer_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            payment_asset_form: Some(None),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
            handshake_key_commitment_form: Some(
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            ),
            ..Default::default()
        });

    // Act
    let rotated_err =
        admit_publish_stage_composition(&declaration, &chain_pq_plan, &rotated_pq_inputs);
    let pq_any_err =
        admit_publish_stage_composition(&declaration, &chain_pq_plan, &pq_any_signer_inputs);
    let pq_launch_err =
        admit_publish_stage_composition(&declaration, &chain_pq_plan, &pq_launch_handshake_inputs);
    let eip155_any_err =
        admit_publish_stage_composition(&declaration, &eip155_plan, &eip155_any_signer_inputs);

    // Assert
    assert_eq!(
        rotated_err,
        Err(
            PublishStageCompositionRefusal::NonInitialPqKeyCommitmentForm {
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            }
        )
    );
    assert_eq!(
        pq_any_err,
        Err(
            PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            }
        )
    );
    assert_eq!(
        pq_launch_err,
        Err(
            PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain {
                chain_namespace: Caip2ChainNamespace::ChainPq,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            }
        )
    );
    assert_eq!(
        eip155_any_err,
        Err(
            PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain {
                chain_namespace: Caip2ChainNamespace::Eip155,
                actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            }
        )
    );
} // refuses_non_initial_pq_commitment_and_disallowed_handshake_key_commitments
