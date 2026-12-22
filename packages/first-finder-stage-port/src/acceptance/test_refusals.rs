//! Unit tests for compatibility-suite and commitment-scheme refusals in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarEntryFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialForm,
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    DeploymentBootstrapInputFormOverrides, EscrowKemAndDeliveryInputFormOverrides,
    FirstFinderStageMemberDeclaration, FirstFinderStageMemberDeclarationOverrides,
    FirstFinderStagePlanParametersOverrides, RegistrationAndSeedingInputFormOverrides,
    build_deployment_bootstrap_input_form, build_escrow_kem_and_delivery_input_form,
    build_first_finder_stage_member_declaration, build_first_finder_stage_plan_parameters,
    build_registration_and_seeding_input_form,
};

use super::admit_first_finder_stage_composition;
use super::interface::FirstFinderStageCompositionRefusal;
use super::mock::{
    FirstFinderStageAcceptanceParamsOverrides, FirstFinderStageInputFormBundleOverrides,
    build_first_finder_stage_acceptance_params, build_first_finder_stage_input_form_bundle,
};

/// Covers: IC-05, FF-04, FF-06, CR-05, BRANCH-ACCEPT-COMPATIBILITY-SUITE-MISMATCH
/// Contract: admit_first_finder_stage_composition refuses bootstrap statement conflicts, credential-derived statement incompatibilities (including HybridDualCombiner plans), and ChainPq refusal of classical capability choices.
/// Arrange: canonical declaration with ClassicalPairingLaunch bootstrap under PurePostQuantumLattice plan, BLS12-381 escrow under PurePostQuantumLattice plan, HybridDualCombiner plan/bootstrap under C12MpCat5Asset escrow, and ClassicalPairingLaunch + ChainPq plan with BLS12-381 escrow.
/// Act: invoke admit_first_finder_stage_composition on all four mismatch cases.
/// Assert: returns exact CompatibilityStatementConflict, CredentialStatementIncompatibility (twice), and ChainFormsCapabilityRefusal errors.
#[test]
fn admit_composition_refuses_compatibility_statement_credential_and_chain_capability_mismatches() {
    // Arrange
    let canonical = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let classical_bootstrap =
        build_deployment_bootstrap_input_form(DeploymentBootstrapInputFormOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            trapdoor_intermediate_secret_form: Some(None),
            ..Default::default()
        });
    let classical_escrow =
        build_escrow_kem_and_delivery_input_form(EscrowKemAndDeliveryInputFormOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            issuance_secret_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            issuance_secret_custody_form: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
                },
            }),
            credential_product_form: Some(
                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            ),
            reissue_witness_form: Some(ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint),
            capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
            encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
            wrapped_piece_group_key_form: Some(
                WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
            ),
            sidecar_entry_form: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256),
            finder_envelope_public_key_form: Some(
                EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            ),
            self_grant_envelope_form: Some(
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            ),
            self_grant_wrap_coins_form: Some(
                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            ),
            self_grant_statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            self_grant_proof_form: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
            ..Default::default()
        });

    let stmt_conflict_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    deployment_bootstrap: Some(classical_bootstrap),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let cred_mismatch_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    escrow_kem_and_delivery: Some(classical_escrow),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let hybrid_bootstrap =
        build_deployment_bootstrap_input_form(DeploymentBootstrapInputFormOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::HybridDualCombiner,
            ),
            ..Default::default()
        });
    let hybrid_declaration =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            accepted_deployment_bootstrap_forms: Some(BTreeSet::from([hybrid_bootstrap])),
            ..Default::default()
        });
    let hybrid_mismatch_params = build_first_finder_stage_acceptance_params(
        &hybrid_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides {
                    compatibility_statement_form: Some(
                        CompatibilityStatementFormDescriptor::HybridDualCombiner,
                    ),
                    ..Default::default()
                },
            )),
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    deployment_bootstrap: Some(hybrid_bootstrap),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let chain_capability_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides {
                    compatibility_statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..Default::default()
                },
            )),
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    deployment_bootstrap: Some(classical_bootstrap),
                    escrow_kem_and_delivery: Some(classical_escrow),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let stmt_result = admit_first_finder_stage_composition(stmt_conflict_params);
    let cred_result = admit_first_finder_stage_composition(cred_mismatch_params);
    let hybrid_result = admit_first_finder_stage_composition(hybrid_mismatch_params);
    let chain_cap_result = admit_first_finder_stage_composition(chain_capability_params);

    // Assert
    assert_eq!(
        stmt_result,
        Err(
            FirstFinderStageCompositionRefusal::CompatibilityStatementConflict {
                plan_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                bootstrap_statement_form:
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(
        cred_result,
        Err(
            FirstFinderStageCompositionRefusal::CredentialStatementIncompatibility {
                plan_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                derived_statement_form:
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(
        hybrid_result,
        Err(
            FirstFinderStageCompositionRefusal::CredentialStatementIncompatibility {
                plan_statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                credential_form: CredentialForm::C12MpCat5Asset,
                derived_statement_form:
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            }
        )
    );
    assert_eq!(
        chain_cap_result,
        Err(
            FirstFinderStageCompositionRefusal::ChainFormsCapabilityRefusal {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
} // admit_composition_refuses_compatibility_statement_credential_and_chain_capability_mismatches

/// Covers: FF-04, FF-07, FF-08, BRANCH-ACCEPT-COMMITMENT-SCHEME-MISMATCH
/// Contract: admit_first_finder_stage_composition enforces Option C1 commitment-scheme alignment for deployment bootstrap roots and registration swarm locators against plan_parameters.
/// Arrange: canonical declaration with CtMerkle512_4kV1 plan paired first with Blake3Bao1k deployment bootstrap roots and second with Blake3Bao1k registration swarm locators.
/// Act: invoke admit_first_finder_stage_composition on both cases.
/// Assert: returns exact BootstrapCommitmentSchemeConflict and LocatorCommitmentSchemeConflict refusals.
#[test]
fn admit_composition_refuses_bootstrap_and_locator_commitment_scheme_conflicts() {
    // Arrange
    let canonical = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let bootstrap_conflict_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    deployment_bootstrap: Some(build_deployment_bootstrap_input_form(
                        DeploymentBootstrapInputFormOverrides {
                            ciphertext_root_form: Some(MerkleRootForm::Ciphertext {
                                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                                codec_kind: MerkleCodecKind::EvmAbi,
                            }),
                            sidecar_root_form: Some(MerkleRootForm::Sidecar {
                                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                                codec_kind: MerkleCodecKind::EvmAbi,
                            }),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let locator_conflict_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    registration_and_seeding: Some(build_registration_and_seeding_input_form(
                        RegistrationAndSeedingInputFormOverrides {
                            ciphertext_locator_form: Some(
                                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                                    codec_kind: SwarmCodecKind::EvmAbi,
                                },
                            ),
                            sidecar_locator_form: Some(
                                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                                    codec_kind: SwarmCodecKind::EvmAbi,
                                },
                            ),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let bootstrap_result = admit_first_finder_stage_composition(bootstrap_conflict_params);
    let locator_result = admit_first_finder_stage_composition(locator_conflict_params);

    // Assert
    assert_eq!(
        bootstrap_result,
        Err(
            FirstFinderStageCompositionRefusal::BootstrapCommitmentSchemeConflict {
                plan_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                slot_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        locator_result,
        Err(
            FirstFinderStageCompositionRefusal::LocatorCommitmentSchemeConflict {
                plan_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
} // admit_composition_refuses_bootstrap_and_locator_commitment_scheme_conflicts
