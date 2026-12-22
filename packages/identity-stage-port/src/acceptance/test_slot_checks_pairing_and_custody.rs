//! Unit tests covering Q17g pairing secret/coins/presence, revocation-tier, and custody-upgrade slot refusals in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::declaration::{
    CoordinateQ17gPairingInputFormsOverrides, CoordinateQ17gPairingPlanParamsOverrides,
    IdentityCustodyCapability, IdentityStageInputFormBundle,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationPlanParams,
    IdentityStagePlanParametersConstructorParamsOverrides, PurgeRevokedDeviceInputFormsOverrides,
    PurgeRevokedDevicePlanParamsOverrides, UpgradeCustodyInPlaceInputFormsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_coordinate_q17g_pairing_input_forms,
    build_coordinate_q17g_pairing_plan_params, build_identity_stage_member_declaration,
    build_identity_stage_plan_parameters, build_purge_revoked_device_input_forms,
    build_purge_revoked_device_plan_params, build_upgrade_custody_in_place_input_forms,
    build_upgrade_custody_in_place_plan_params,
};

use super::admit_identity_stage_composition;
use super::interface::IdentityStageCompositionRefusal;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

/// Covers: IW-04, IW-05, BRANCH-ACCEPTANCE-RECIPIENT-ENVELOPE-SECRET-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses a CoordinateQ17gPairing RecipientEnvelopeSecret slot disagreeing with pairing_params.recipient_envelope_algebra (including memory-only pairwise dk_pair ephemera).
/// Arrange: CoordinateQ17gPairing plan expecting ModuleLweCat5Recipient paired with MlKem1024PairwiseEphemeral secret form.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(RecipientEnvelopeSecretFormMismatch { expected_form: ModuleLweCat5Recipient, actual_form: MlKem1024PairwiseEphemeral }).
#[test]
fn refuses_recipient_envelope_secret_form_mismatch_on_pairing() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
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
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        recipient_envelope_secret_form: Some(
                            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                        ),
                        ..Default::default()
                    },
                ),
            )),
        },
    );

    // Act
    let actual = admit_identity_stage_composition(params);

    // Assert
    assert_eq!(
        actual,
        Err(
            IdentityStageCompositionRefusal::RecipientEnvelopeSecretFormMismatch {
                expected_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            }
        )
    );
} // refuses_recipient_envelope_secret_form_mismatch_on_pairing

/// Covers: IW-05, X33, BRANCH-ACCEPTANCE-PAIRWISE-WRAP-COINS-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses a CoordinateQ17gPairing PairwiseWrapCoins slot disagreeing with pairing_params.pairwise_algebra across both pure and hybrid pairwise algebras.
/// Arrange: MlKem1024Pairwise plan given MlKem1024P384PairwiseSecretSync coins, and MlKem1024P384Pairwise plan given MlKem1024PairwiseSecretSync coins.
/// Act: invoke admit_identity_stage_composition on both fixtures.
/// Assert: each returns Err(PairwiseWrapCoinsFormMismatch { expected_form, actual_form }).
#[test]
fn refuses_pairwise_wrap_coins_form_mismatch_for_both_q17g_algebras() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let pure_plan = build_identity_stage_plan_parameters(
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
    let hybrid_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides {
                        pairwise_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );

    // Act
    let pure_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &pure_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        pairwise_wrap_coins_form: Some(
                            WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
                        ),
                        ..Default::default()
                    },
                ),
            )),
        },
    ));
    let hybrid_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &hybrid_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_input_forms(
                    CoordinateQ17gPairingInputFormsOverrides {
                        pairwise_public_key_form: Some(
                            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        ),
                        pairwise_pop_form: Some(
                            PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
                        ),
                        pairwise_wrap_coins_form: Some(
                            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                        ),
                        ..Default::default()
                    },
                ),
            )),
        },
    ));

    // Assert
    assert_eq!(
        pure_actual,
        Err(
            IdentityStageCompositionRefusal::PairwiseWrapCoinsFormMismatch {
                expected_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
            }
        )
    );
    assert_eq!(
        hybrid_actual,
        Err(
            IdentityStageCompositionRefusal::PairwiseWrapCoinsFormMismatch {
                expected_form: WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
                actual_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            }
        )
    );
} // refuses_pairwise_wrap_coins_form_mismatch_for_both_q17g_algebras

/// Covers: IC-05, IW-05, X33, BRANCH-ACCEPTANCE-PAIRWISE-WRAP-COINS-FORM-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses an aligned PairwiseWrapCoins form absent from declaration.accepted_pairwise_wrap_coins_forms().
/// Arrange: declaration accepting only MlKem1024P384PairwiseSecretSync paired with an MlKem1024Pairwise CoordinateQ17gPairing plan.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(PairwiseWrapCoinsFormNotAccepted { form: MlKem1024PairwiseSecretSync }).
#[test]
fn refuses_pairwise_wrap_coins_form_not_accepted_by_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_pairwise_wrap_coins_forms: Some(BTreeSet::from([
                WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
            ])),
            ..Default::default()
        },
    );
    let plan = build_identity_stage_plan_parameters(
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
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    );

    // Act
    let actual = admit_identity_stage_composition(params);

    // Assert
    assert_eq!(
        actual,
        Err(
            IdentityStageCompositionRefusal::PairwiseWrapCoinsFormNotAccepted {
                form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            }
        )
    );
} // refuses_pairwise_wrap_coins_form_not_accepted_by_declaration

/// Covers: IW-05, BRANCH-ACCEPTANCE-PRESENCE-CONFIRMATION-FORM-INVALID
/// Contract: admit_identity_stage_composition refuses non-PresenceConfirmationNonce or out-of-range PresenceConfirmation single-use forms on CoordinateQ17gPairing.
/// Arrange: CoordinateQ17gPairing plan paired with SignedIntent material kind, secret Unscoped form, zero byte length, and MAX_SINGLE_USE_BYTE_LENGTH + 1 byte length.
/// Act: invoke admit_identity_stage_composition for each invalid form.
/// Assert: every call returns Err(PresenceConfirmationFormInvalid { actual_form }).
#[test]
fn refuses_invalid_presence_confirmation_single_use_forms() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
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
    let cases = [
        (
            "BRANCH-ACCEPTANCE-PRESENCE-CONFIRMATION-FORM-INVALID: wrong_public_kind",
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            },
        ),
        (
            "BRANCH-ACCEPTANCE-PRESENCE-CONFIRMATION-FORM-INVALID: secret_unscoped",
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                },
            },
        ),
        (
            "BRANCH-ACCEPTANCE-PRESENCE-CONFIRMATION-FORM-INVALID: zero_length",
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 0,
            },
        ),
        (
            "BRANCH-ACCEPTANCE-PRESENCE-CONFIRMATION-FORM-INVALID: exceeds_max_length",
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1),
            },
        ),
    ];

    // Act
    let actuals: Vec<_> = cases
        .iter()
        .map(|&(case_name, invalid_form)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                &decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides {
                    input_forms: Some(IdentityStageInputFormBundle::CoordinateQ17gPairing(
                        build_coordinate_q17g_pairing_input_forms(
                            CoordinateQ17gPairingInputFormsOverrides {
                                presence_confirmation_form: Some(invalid_form),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            ));
            (case_name, invalid_form, actual)
        })
        .collect();

    // Assert
    for (case_name, invalid_form, actual) in actuals {
        assert_eq!(
            actual,
            Err(
                IdentityStageCompositionRefusal::PresenceConfirmationFormInvalid {
                    actual_form: invalid_form,
                }
            ),
            "case failed: {case_name}"
        );
    }
} // refuses_invalid_presence_confirmation_single_use_forms

/// Covers: EC-04, BRANCH-ACCEPTANCE-REVOCATION-TIER-INSUFFICIENT
/// Contract: admit_identity_stage_composition refuses PurgeRevokedDeviceLocalState when revocation_tier does not satisfy minimum_revocation_tier.
/// Arrange: PurgeRevokedDeviceLocalState plan requiring Hard finality paired with Soft revocation_tier.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(RevocationStateViewTierInsufficient { minimum_tier: Hard, actual_tier: Soft }).
#[test]
fn refuses_insufficient_revocation_state_view_tier() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(
                        PurgeRevokedDevicePlanParamsOverrides::default(),
                    ),
                ),
            ),
            ..Default::default()
        },
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_input_forms(PurgeRevokedDeviceInputFormsOverrides {
                    revocation_tier: Some(SettlementTierIdentifier::Soft),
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
            IdentityStageCompositionRefusal::RevocationStateViewTierInsufficient {
                minimum_tier: SettlementTierIdentifier::Hard,
                actual_tier: SettlementTierIdentifier::Soft,
            }
        )
    );
} // refuses_insufficient_revocation_state_view_tier

/// Covers: IW-04, BRANCH-ACCEPTANCE-MEMORY-ONLY-CUSTODY-SECRET-FORBIDDEN
/// Contract: admit_identity_stage_composition refuses MemoryOnly secret forms on UpgradeCustodyInPlace.
/// Arrange: UpgradeCustodyInPlace plan paired with DecryptedCredential, PieceGroupKey, and EphemeralPairingSecret forms.
/// Act: invoke admit_identity_stage_composition on each memory-only form.
/// Assert: each returns Err(MemoryOnlySecretForbiddenInCustodyUpgrade { material_kind }).
#[test]
fn refuses_memory_only_secrets_in_custody_upgrade() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let cases = [
        (
            "BRANCH-ACCEPTANCE-MEMORY-ONLY-CUSTODY-SECRET-FORBIDDEN: decrypted_credential",
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
            SecretMaterialKind::DecryptedCredential,
        ),
        (
            "BRANCH-ACCEPTANCE-MEMORY-ONLY-CUSTODY-SECRET-FORBIDDEN: piece_group_key",
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            SecretMaterialKind::PieceGroupKey,
        ),
        (
            "BRANCH-ACCEPTANCE-MEMORY-ONLY-CUSTODY-SECRET-FORBIDDEN: ephemeral_pairing_secret",
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 32,
            },
            SecretMaterialKind::EphemeralPairingSecret,
        ),
    ];

    // Act
    let actuals: Vec<_> = cases
        .iter()
        .map(|&(case_name, secret_form, expected_kind)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                &decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides {
                    input_forms: Some(IdentityStageInputFormBundle::UpgradeCustodyInPlace(
                        build_upgrade_custody_in_place_input_forms(
                            UpgradeCustodyInPlaceInputFormsOverrides {
                                custody_secret_form: Some(secret_form),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            ));
            (case_name, expected_kind, actual)
        })
        .collect();

    // Assert
    for (case_name, expected_kind, actual) in actuals {
        assert_eq!(
            actual,
            Err(
                IdentityStageCompositionRefusal::MemoryOnlySecretForbiddenInCustodyUpgrade {
                    material_kind: expected_kind,
                }
            ),
            "case failed: {case_name}"
        );
    }
} // refuses_memory_only_secrets_in_custody_upgrade

/// Covers: IW-02, IW-04, BRANCH-ACCEPTANCE-CUSTODY-SECRET-KIND-NOT-DECLARED
/// Contract: admit_identity_stage_composition refuses a CustodyProtected secret kind omitted from upgrade_params.protected_secret_kinds.
/// Arrange: UpgradeCustodyInPlace plan declaring [IdentitySigningKey, RecipientEnvelopeSecret] paired with HolderSeed custody_secret_form.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(CustodySecretKindNotDeclaredForUpgrade { material_kind: HolderSeed }).
#[test]
fn refuses_undeclared_custody_protected_secret_kind_in_upgrade() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_input_forms(
                    UpgradeCustodyInPlaceInputFormsOverrides {
                        custody_secret_form: Some(SecretFormDescriptor::HolderSeed {
                            declared_byte_length: 64,
                        }),
                        ..Default::default()
                    },
                ),
            )),
        },
    );

    // Act
    let actual = admit_identity_stage_composition(params);

    // Assert
    assert_eq!(
        actual,
        Err(
            IdentityStageCompositionRefusal::CustodySecretKindNotDeclaredForUpgrade {
                material_kind: SecretMaterialKind::HolderSeed,
            }
        )
    );
} // refuses_undeclared_custody_protected_secret_kind_in_upgrade
