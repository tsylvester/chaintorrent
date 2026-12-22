//! Unit tests for counter-layout/sidecar-wrap and chain/intent/entitlement/tier refusals in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialProductFormDescriptor,
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{
    DeploymentBootstrapInputFormOverrides, EscrowKemAndDeliveryInputFormOverrides,
    FirstFinderDeclaredSlotKind, FirstFinderStageMemberDeclaration,
    FirstFinderStageMemberDeclarationOverrides, FirstFinderStagePlanParametersOverrides,
    RegistrationAndSeedingInputFormOverrides, build_deployment_bootstrap_input_form,
    build_escrow_kem_and_delivery_input_form, build_first_finder_stage_member_declaration,
    build_first_finder_stage_plan_parameters, build_registration_and_seeding_input_form,
};

use super::admit_first_finder_stage_composition;
use super::interface::FirstFinderStageCompositionRefusal;
use super::mock::{
    FirstFinderStageAcceptanceParamsOverrides, FirstFinderStageInputFormBundleOverrides,
    build_first_finder_stage_acceptance_params, build_first_finder_stage_input_form_bundle,
};

/// Covers: FF-04, CR-05, BRANCH-ACCEPT-LAYOUT-OR-WRAP-MISMATCH
/// Contract: admit_first_finder_stage_composition enforces counter-layout parity across deployment bootstrap and escrow KEM slots and enforces sidecar wrap-suite parity against plan_parameters.
/// Arrange: canonical declaration with NinetySixIvThirtyTwo deployment bootstrap under SixtyFourIvSixtyFour plan, NinetySixIvThirtyTwo escrow wrapped key under SixtyFourIvSixtyFour plan, and ClassicalPairingLaunch/Evm Kmac256OptionH1 plan with Blake3KeyedClassical escrow slot.
/// Act: invoke admit_first_finder_stage_composition on all three cases.
/// Assert: returns CounterLayoutConflict for DeploymentBootstrap, CounterLayoutConflict for EscrowKemAndDelivery, and SidecarWrapSuiteConflict.
#[test]
fn admit_composition_refuses_counter_layout_and_sidecar_wrap_suite_conflicts() {
    // Arrange
    let canonical = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let bootstrap_layout_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    deployment_bootstrap: Some(build_deployment_bootstrap_input_form(
                        DeploymentBootstrapInputFormOverrides {
                            piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                                extent_width: ExtentWireWidth::SixtyFour,
                            }),
                            piece_group_key_form: Some(
                                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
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
    let escrow_layout_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    escrow_kem_and_delivery: Some(build_escrow_kem_and_delivery_input_form(
                        EscrowKemAndDeliveryInputFormOverrides {
                            wrapped_piece_group_key_form: Some(
                                WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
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

    let wrap_conflict_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides {
                    compatibility_statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
                    ..Default::default()
                },
            )),
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    deployment_bootstrap: Some(build_deployment_bootstrap_input_form(
                        DeploymentBootstrapInputFormOverrides {
                            compatibility_statement_form: Some(
                                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                            ),
                            trapdoor_intermediate_secret_form: Some(None),
                            ..Default::default()
                        },
                    )),
                    escrow_kem_and_delivery: Some(build_escrow_kem_and_delivery_input_form(
                        EscrowKemAndDeliveryInputFormOverrides {
                            parameter_set_form: Some(
                                ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            issuance_secret_form: Some(
                                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            issuance_secret_custody_form: Some(
                                SingleUseFormDescriptor::AssetScoped {
                                    secret_form: SecretFormDescriptor::IssuanceSecret {
                                        declared_byte_length:
                                            BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
                                    },
                                },
                            ),
                            credential_product_form: Some(
                                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            reissue_witness_form: Some(
                                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                            ),
                            capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
                            encapsulated_key_form: Some(
                                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            wrapped_piece_group_key_form: Some(
                                WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
                            ),
                            sidecar_entry_form: Some(
                                SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
                            ),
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
                            self_grant_proof_form: Some(
                                DeliveryProofFormDescriptor::SchnorrG2DirectMint,
                            ),
                            ..Default::default()
                        },
                    )),
                    registration_and_seeding: Some(build_registration_and_seeding_input_form(
                        RegistrationAndSeedingInputFormOverrides {
                            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
                            handshake_key_commitment_form: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
                            caip2_namespace: Some(Caip2ChainNamespace::Eip155),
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
    let bootstrap_layout_result = admit_first_finder_stage_composition(bootstrap_layout_params);
    let escrow_layout_result = admit_first_finder_stage_composition(escrow_layout_params);
    let wrap_conflict_result = admit_first_finder_stage_composition(wrap_conflict_params);

    // Assert
    assert_eq!(
        bootstrap_layout_result,
        Err(FirstFinderStageCompositionRefusal::CounterLayoutConflict {
            slot_kind: FirstFinderDeclaredSlotKind::DeploymentBootstrap,
            plan_layout: CounterLayout::SixtyFourIvSixtyFour,
            slot_layout: CounterLayout::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(
        escrow_layout_result,
        Err(FirstFinderStageCompositionRefusal::CounterLayoutConflict {
            slot_kind: FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
            plan_layout: CounterLayout::SixtyFourIvSixtyFour,
            slot_layout: CounterLayout::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(
        wrap_conflict_result,
        Err(
            FirstFinderStageCompositionRefusal::SidecarWrapSuiteConflict {
                plan_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                slot_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            }
        )
    );
} // admit_composition_refuses_counter_layout_and_sidecar_wrap_suite_conflicts

/// Covers: FF-04, FF-05, FF-07, BRANCH-ACCEPT-CHAIN-INTENT-OR-TIER-MISMATCH
/// Contract: admit_first_finder_stage_composition enforces signed-intent parity, chain-forms entitlement-form parity, and minimum settlement-tier finality depth.
/// Arrange: canonical declaration with EvmEip712 registration under PqNativeMlDsa87 plan, custom declaration admitting a PqNativeMlDsa87 registration with EvmUint256 entitlement form under ChainPq plan, and canonical declaration with Hard registration tier under Settled plan minimum.
/// Act: invoke admit_first_finder_stage_composition on all three cases.
/// Assert: returns exact SignedIntentFormConflict, EntitlementFormConflict, and SettlementTierBelowMinimum errors.
#[test]
fn admit_composition_refuses_signed_intent_entitlement_and_settlement_tier_mismatches() {
    // Arrange
    let canonical = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let intent_conflict_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    registration_and_seeding: Some(build_registration_and_seeding_input_form(
                        RegistrationAndSeedingInputFormOverrides {
                            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
                            handshake_key_commitment_form: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
                            caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let mismatched_entitlement_slot =
        build_registration_and_seeding_input_form(RegistrationAndSeedingInputFormOverrides {
            entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
            ..Default::default()
        });
    let entitlement_declaration =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            accepted_registration_and_seeding_forms: Some(BTreeSet::from([
                mismatched_entitlement_slot,
            ])),
            ..Default::default()
        });
    let entitlement_conflict_params = build_first_finder_stage_acceptance_params(
        &entitlement_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    registration_and_seeding: Some(mismatched_entitlement_slot),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let tier_conflict_params = build_first_finder_stage_acceptance_params(
        &canonical,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(build_first_finder_stage_plan_parameters(
                FirstFinderStagePlanParametersOverrides {
                    min_settlement_tier: Some(SettlementTierIdentifier::Settled),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let intent_result = admit_first_finder_stage_composition(intent_conflict_params);
    let entitlement_result = admit_first_finder_stage_composition(entitlement_conflict_params);
    let tier_result = admit_first_finder_stage_composition(tier_conflict_params);

    // Assert
    assert_eq!(
        intent_result,
        Err(
            FirstFinderStageCompositionRefusal::SignedIntentFormConflict {
                plan_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                slot_intent_form: SignedIntentFormDescriptor::EvmEip712,
            }
        )
    );
    assert_eq!(
        entitlement_result,
        Err(
            FirstFinderStageCompositionRefusal::EntitlementFormConflict {
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            }
        )
    );
    assert_eq!(
        tier_result,
        Err(
            FirstFinderStageCompositionRefusal::SettlementTierBelowMinimum {
                plan_minimum_tier: SettlementTierIdentifier::Settled,
                slot_tier: SettlementTierIdentifier::Hard,
            }
        )
    );
} // admit_composition_refuses_signed_intent_entitlement_and_settlement_tier_mismatches
