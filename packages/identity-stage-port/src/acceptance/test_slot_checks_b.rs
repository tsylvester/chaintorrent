//! Unit tests covering envelope public-key, PoP, and compatibility-statement slot refusals in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};

use crate::declaration::{
    CoordinateQ17gPairingInputFormsOverrides, CoordinateQ17gPairingPlanParamsOverrides,
    IdentityCustodyCapability, IdentityStageInputFormBundle,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationPlanParams,
    IdentityStagePlanParametersConstructorParamsOverrides, RecoverIdentityInputFormsOverrides,
    RecoverIdentityPlanParamsOverrides, RegisterEnvelopeKeysInputFormsOverrides,
    RegisterEnvelopeKeysPlanParamsOverrides, UpgradeCustodyInPlacePlanParamsOverrides,
    build_coordinate_q17g_pairing_input_forms, build_coordinate_q17g_pairing_plan_params,
    build_identity_stage_member_declaration, build_identity_stage_plan_parameters,
    build_recover_identity_input_forms, build_recover_identity_plan_params,
    build_register_envelope_keys_input_forms, build_register_envelope_keys_plan_params,
    build_upgrade_custody_in_place_plan_params,
};

use super::admit_identity_stage_composition;
use super::interface::IdentityStageCompositionRefusal;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

/// Covers: IW-01, IW-03, IW-05, BRANCH-ACCEPTANCE-ENVELOPE-PUBLIC-KEY-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses EnvelopePublicKey slots disagreeing with the planned recipient or pairwise envelope algebra on RegisterEnvelopeKeys, CoordinateQ17gPairing, and RecoverIdentity.
/// Arrange: RegisterEnvelopeKeys, CoordinateQ17gPairing, and RecoverIdentity plans paired with mismatched EnvelopePublicKeyFormDescriptor values.
/// Act: invoke admit_identity_stage_composition on all three fixtures.
/// Assert: each returns Err(EnvelopePublicKeyFormMismatch { expected_form, actual_form }) with exact descriptors.
#[test]
fn refuses_envelope_public_key_form_mismatch_across_recipient_and_pairwise_ops() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let reg_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(
                    RegisterEnvelopeKeysPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let pair_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let recover_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides::default()),
            )),
            ..Default::default()
        },
    );

    // Act
    let reg_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &reg_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::RegisterEnvelopeKeys(
                build_register_envelope_keys_input_forms(RegisterEnvelopeKeysInputFormsOverrides {
                    envelope_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                    ),
                    ..Default::default()
                }),
            )),
        },
    ));
    let pair_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &pair_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        pairwise_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                        ),
                        ..Default::default()
                    },
                ),
            )),
        },
    ));
    let recover_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &recover_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::RecoverIdentity(
                build_recover_identity_input_forms(RecoverIdentityInputFormsOverrides {
                    recipient_envelope_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    ..Default::default()
                }),
            )),
        },
    ));

    // Assert
    assert_eq!(
        reg_actual,
        Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormMismatch {
                expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            }
        )
    );
    assert_eq!(
        pair_actual,
        Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormMismatch {
                expected_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            }
        )
    );
    assert_eq!(
        recover_actual,
        Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormMismatch {
                expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            }
        )
    );
} // refuses_envelope_public_key_form_mismatch_across_recipient_and_pairwise_ops

/// Covers: IC-05, IW-02, IW-03, IW-05, BRANCH-ACCEPTANCE-ENVELOPE-PUBLIC-KEY-FORM-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses envelope public-key forms absent from the declaration's recipient set (RegisterEnvelopeKeys, RecoverIdentity, UpgradeCustodyInPlace) or pairwise set (CoordinateQ17gPairing).
/// Arrange: declaration restricting recipient public keys to ElGamalBls12_381Recipient and pairwise public keys to MlKem1024P384PairwiseEphemeral.
/// Act: invoke admit_identity_stage_composition on RegisterEnvelopeKeys, RecoverIdentity, UpgradeCustodyInPlace, and CoordinateQ17gPairing.
/// Assert: recipient ops return Err(EnvelopePublicKeyFormNotAccepted { form: ModuleLweCat5Recipient }); pairing returns Err(EnvelopePublicKeyFormNotAccepted { form: MlKem1024PairwiseEphemeral }).
#[test]
fn refuses_envelope_public_key_forms_not_accepted_by_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_recipient_envelope_public_key_forms: Some(BTreeSet::from([
                EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            ])),
            accepted_pairwise_public_key_forms: Some(BTreeSet::from([
                EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            ])),
            ..Default::default()
        },
    );
    let recipient_cases = [
        (
            "BRANCH-ACCEPTANCE-ENVELOPE-PUBLIC-KEY-FORM-NOT-ACCEPTED: register_envelope_keys",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                        build_register_envelope_keys_plan_params(
                            RegisterEnvelopeKeysPlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-ENVELOPE-PUBLIC-KEY-FORM-NOT-ACCEPTED: recover_identity",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                        build_recover_identity_plan_params(
                            RecoverIdentityPlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-ENVELOPE-PUBLIC-KEY-FORM-NOT-ACCEPTED: upgrade_custody_in_place",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                            build_upgrade_custody_in_place_plan_params(
                                UpgradeCustodyInPlacePlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..Default::default()
                },
            ),
        ),
    ];
    let pair_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );

    // Act
    let recipient_actuals: Vec<_> = recipient_cases
        .iter()
        .map(|(case_name, plan)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                &decl,
                plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            ));
            (*case_name, actual)
        })
        .collect();
    let pair_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &pair_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));

    // Assert
    for (case_name, actual) in recipient_actuals {
        assert_eq!(
            actual,
            Err(
                IdentityStageCompositionRefusal::EnvelopePublicKeyFormNotAccepted {
                    form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                }
            ),
            "case failed: {case_name}"
        );
    }
    assert_eq!(
        pair_actual,
        Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormNotAccepted {
                form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            }
        )
    );
} // refuses_envelope_public_key_forms_not_accepted_by_declaration

/// Covers: IW-03, IW-05, BRANCH-ACCEPTANCE-POP-STATEMENT-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses PopStatement slots disagreeing with the planned algebra on RegisterEnvelopeKeys and CoordinateQ17gPairing.
/// Arrange: RegisterEnvelopeKeys and CoordinateQ17gPairing plans paired with wrong PopStatementFormDescriptor values.
/// Act: invoke admit_identity_stage_composition on both fixtures.
/// Assert: each returns Err(PopStatementFormMismatch { expected_form, actual_form }).
#[test]
fn refuses_pop_statement_form_mismatch_on_register_and_pairing() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let reg_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(
                    RegisterEnvelopeKeysPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let pair_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );

    // Act
    let reg_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &reg_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::RegisterEnvelopeKeys(
                build_register_envelope_keys_input_forms(RegisterEnvelopeKeysInputFormsOverrides {
                    pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
                    ..Default::default()
                }),
            )),
        },
    ));
    let pair_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &pair_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        pairwise_pop_form: Some(
                            PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
                        ),
                        ..Default::default()
                    },
                ),
            )),
        },
    ));

    // Assert
    assert_eq!(
        reg_actual,
        Err(IdentityStageCompositionRefusal::PopStatementFormMismatch {
            expected_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            actual_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
        })
    );
    assert_eq!(
        pair_actual,
        Err(IdentityStageCompositionRefusal::PopStatementFormMismatch {
            expected_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
            actual_form: PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
        })
    );
} // refuses_pop_statement_form_mismatch_on_register_and_pairing

/// Covers: IC-05, IW-03, IW-05, BRANCH-ACCEPTANCE-POP-STATEMENT-FORM-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses PoP statement forms absent from accepted_recipient_pop_forms() or accepted_pairwise_pop_forms().
/// Arrange: declaration restricting recipient PoP to SchnorrBls12_381Pop and pairwise PoP to MlKem1024P384PairwiseDeviceBinding.
/// Act: invoke admit_identity_stage_composition on RegisterEnvelopeKeys and CoordinateQ17gPairing.
/// Assert: returns Err(PopStatementFormNotAccepted) naming MlweCat5T1ShortKeyPop and MlKem1024PairwiseDeviceBinding.
#[test]
fn refuses_pop_statement_form_not_accepted_by_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_recipient_pop_forms: Some(BTreeSet::from([
                PopStatementFormDescriptor::SchnorrBls12_381Pop,
            ])),
            accepted_pairwise_pop_forms: Some(BTreeSet::from([
                PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            ])),
            ..Default::default()
        },
    );
    let reg_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(
                    RegisterEnvelopeKeysPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let pair_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );

    // Act
    let reg_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &reg_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let pair_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &pair_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(
        reg_actual,
        Err(
            IdentityStageCompositionRefusal::PopStatementFormNotAccepted {
                form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            }
        )
    );
    assert_eq!(
        pair_actual,
        Err(
            IdentityStageCompositionRefusal::PopStatementFormNotAccepted {
                form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
            }
        )
    );
} // refuses_pop_statement_form_not_accepted_by_declaration

/// Covers: IC-05, IW-01, IW-03, BRANCH-ACCEPTANCE-COMPATIBILITY-STATEMENT-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses a RegisterEnvelopeKeys CompatibilityStatement slot disagreeing with reg_params.credential_form.capability_choice().
/// Arrange: RegisterEnvelopeKeys plan with C12MpCat5Asset (PurePostQuantumLattice) paired with HybridDualCombiner input form.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(CompatibilityStatementFormMismatch { expected_form: PurePostQuantumLattice, actual_form: HybridDualCombiner }).
#[test]
fn refuses_compatibility_statement_form_mismatch_on_register_envelope_keys() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(
                    RegisterEnvelopeKeysPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::RegisterEnvelopeKeys(
                build_register_envelope_keys_input_forms(RegisterEnvelopeKeysInputFormsOverrides {
                    compatibility_statement_form: Some(
                        CompatibilityStatementFormDescriptor::HybridDualCombiner,
                    ),
                    ..Default::default()
                }),
            )),
        },
    );

    // Act
    let actual = admit_identity_stage_composition(params);

    // Assert
    assert_eq!(
        actual,
        Err(
            IdentityStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            }
        )
    );
} // refuses_compatibility_statement_form_mismatch_on_register_envelope_keys
