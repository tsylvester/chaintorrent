//! Unit tests for settings-bounded plan admission, test builders, and error `Display`/`Error` behavior in [`super`].

use std::error::Error;

use identity_stage_port::declaration::{
    AdmitDevicePlanParamsOverrides, CoordinateQ17gPairingPlanParamsOverrides,
    IdentityStageOperationKind, IdentityStageOperationPlanParams,
    IdentityStagePlanParametersConstructorParamsOverrides, PurgeRevokedDevicePlanParamsOverrides,
    RecoverIdentityPlanParamsOverrides, RegisterEnvelopeKeysPlanParamsOverrides,
    RescopeDevicePlanParamsOverrides, RevokeDevicePlanParamsOverrides,
    RotateAuthorityPlanParamsOverrides, RotatePqKeyCommitmentPlanParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_admit_device_plan_params,
    build_coordinate_q17g_pairing_plan_params, build_identity_stage_plan_parameters,
    build_purge_revoked_device_plan_params, build_recover_identity_plan_params,
    build_register_envelope_keys_plan_params, build_rescope_device_plan_params,
    build_revoke_device_plan_params, build_rotate_authority_plan_params,
    build_rotate_pq_key_commitment_plan_params, build_upgrade_custody_in_place_plan_params,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::settings::{
    IdentityStageSettingsConstructorParamsOverrides, IdentityStageSettingsOverrides,
    build_identity_stage_settings,
};

use super::{
    AccountLifecycleAdmittedPlanOverrides, AccountLifecycleDeclarationError,
    AccountLifecyclePlanAdmissionParamsOverrides, account_lifecycle_side_effect_for_operation,
    admit_plan_parameters_for_settings, build_account_lifecycle_admitted_plan,
    build_account_lifecycle_plan_admission_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: EC-04, BRANCH-ADMIT-PLAN-PURGE-VIEW-AGE-EXCEEDS-SETTINGS
/// Contract: admit_plan_parameters_for_settings refuses PurgeRevokedDeviceLocalState when max_view_age_seconds exceeds settings.max_revocation_view_age_seconds() ahead of tier evaluation.
/// Arrange: settings with max_revocation_view_age_seconds = 120 and minimum_revocation_tier = Hard, paired with a purge plan requesting max_view_age_seconds = 121 and tier = Soft.
/// Act: invoke admit_plan_parameters_for_settings via build_account_lifecycle_plan_admission_params.
/// Assert: returns Err(RevocationViewAgeExceedsSettingsCeiling { requested_seconds: 121, settings_max_seconds: 120 }).
#[test]
fn admit_plan_refuses_purge_when_view_age_exceeds_settings_ceiling() {
    // Arrange
    let settings = build_identity_stage_settings(IdentityStageSettingsOverrides {
        params: IdentityStageSettingsConstructorParamsOverrides {
            max_revocation_view_age_seconds: Some(120),
            minimum_revocation_tier: Some(SettlementTierIdentifier::Hard),
            ..Default::default()
        },
    });
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(PurgeRevokedDevicePlanParamsOverrides {
                        minimum_revocation_tier: Some(SettlementTierIdentifier::Soft),
                        max_view_age_seconds: Some(121),
                        ..Default::default()
                    }),
                ),
            ),
            ..Default::default()
        },
    );
    let admission_params = build_account_lifecycle_plan_admission_params(
        &settings,
        &plan,
        AccountLifecyclePlanAdmissionParamsOverrides,
    );

    // Act
    let result = admit_plan_parameters_for_settings(admission_params);

    // Assert
    assert_eq!(
        result,
        Err(
            AccountLifecycleDeclarationError::RevocationViewAgeExceedsSettingsCeiling {
                requested_seconds: 121,
                settings_max_seconds: 120,
            }
        )
    );
} // admit_plan_refuses_purge_when_view_age_exceeds_settings_ceiling

/// Covers: EC-04, BRANCH-ADMIT-PLAN-PURGE-TIER-BELOW-SETTINGS
/// Contract: admit_plan_parameters_for_settings refuses PurgeRevokedDeviceLocalState when max_view_age_seconds is within ceiling but minimum_revocation_tier falls below settings.minimum_revocation_tier().
/// Arrange: settings with max_revocation_view_age_seconds = 300 and minimum_revocation_tier = Hard, paired with a purge plan requesting max_view_age_seconds = 300 and tier = Soft.
/// Act: invoke admit_plan_parameters_for_settings.
/// Assert: returns Err(RevocationTierBelowSettingsMinimum { requested_tier: Soft, settings_minimum_tier: Hard }).
#[test]
fn admit_plan_refuses_purge_when_tier_below_settings_minimum() {
    // Arrange
    let settings = build_identity_stage_settings(IdentityStageSettingsOverrides {
        params: IdentityStageSettingsConstructorParamsOverrides {
            max_revocation_view_age_seconds: Some(300),
            minimum_revocation_tier: Some(SettlementTierIdentifier::Hard),
            ..Default::default()
        },
    });
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(PurgeRevokedDevicePlanParamsOverrides {
                        minimum_revocation_tier: Some(SettlementTierIdentifier::Soft),
                        max_view_age_seconds: Some(300),
                        ..Default::default()
                    }),
                ),
            ),
            ..Default::default()
        },
    );

    // Act
    let result = admit_plan_parameters_for_settings(build_account_lifecycle_plan_admission_params(
        &settings,
        &plan,
        AccountLifecyclePlanAdmissionParamsOverrides,
    ));

    // Assert
    assert_eq!(
        result,
        Err(
            AccountLifecycleDeclarationError::RevocationTierBelowSettingsMinimum {
                requested_tier: SettlementTierIdentifier::Soft,
                settings_minimum_tier: SettlementTierIdentifier::Hard,
            }
        )
    );
} // admit_plan_refuses_purge_when_tier_below_settings_minimum

/// Covers: IW-02, IW-04, BRANCH-ADMIT-PLAN-CUSTODY-UPGRADE-TARGET-OUT-OF-WINDOW
/// Contract: admit_plan_parameters_for_settings refuses UpgradeCustodyInPlace when target_adapter_version <= min_custody_adapter_version or > max_target_custody_adapter_version.
/// Arrange: settings with custody window (min = 2, max = 5), paired with upgrade plans targeting version 2 (equal to floor) and version 6 (above ceiling).
/// Act: invoke admit_plan_parameters_for_settings on both plans.
/// Assert: both return exact CustodyUpgradeTargetOutOfSettingsWindow errors carrying (2, 2, 5) and (6, 2, 5).
#[test]
fn admit_plan_refuses_custody_upgrade_outside_settings_version_window() {
    // Arrange
    let settings = build_identity_stage_settings(IdentityStageSettingsOverrides {
        params: IdentityStageSettingsConstructorParamsOverrides {
            min_custody_adapter_version: Some(2),
            max_target_custody_adapter_version: Some(5),
            ..Default::default()
        },
    });
    let at_floor_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides {
                        target_adapter_version: Some(2),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );
    let above_ceiling_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides {
                        target_adapter_version: Some(6),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );

    // Act
    let at_floor_result =
        admit_plan_parameters_for_settings(build_account_lifecycle_plan_admission_params(
            &settings,
            &at_floor_plan,
            AccountLifecyclePlanAdmissionParamsOverrides,
        ));
    let above_ceiling_result =
        admit_plan_parameters_for_settings(build_account_lifecycle_plan_admission_params(
            &settings,
            &above_ceiling_plan,
            AccountLifecyclePlanAdmissionParamsOverrides,
        ));

    // Assert
    assert_eq!(
        at_floor_result,
        Err(
            AccountLifecycleDeclarationError::CustodyUpgradeTargetOutOfSettingsWindow {
                target_version: 2,
                min_version: 2,
                max_target_version: 5,
            }
        )
    );
    assert_eq!(
        above_ceiling_result,
        Err(
            AccountLifecycleDeclarationError::CustodyUpgradeTargetOutOfSettingsWindow {
                target_version: 6,
                min_version: 2,
                max_target_version: 5,
            }
        )
    );
} // admit_plan_refuses_custody_upgrade_outside_settings_version_window

/// Covers: IC-05, IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, X33, BRANCH-ADMIT-PLAN-VALID
/// Contract: admit_plan_parameters_for_settings admits boundary-valid PurgeRevokedDeviceLocalState, boundary-valid UpgradeCustodyInPlace, and all 9 remaining operations, binding each to its static side-effect declaration.
/// Arrange: settings with max_revocation_view_age_seconds = 300, minimum_revocation_tier = Soft, custody window (2, 5), plus valid plans across all 11 operations (including lower and upper upgrade boundaries 3 and 5).
/// Act: invoke admit_plan_parameters_for_settings on every plan.
/// Assert: every call returns Ok matching build_account_lifecycle_admitted_plan for that operation_kind.
#[test]
fn admit_plan_accepts_valid_purge_upgrade_and_remaining_nine_operations() {
    // Arrange
    let settings = build_identity_stage_settings(IdentityStageSettingsOverrides {
        params: IdentityStageSettingsConstructorParamsOverrides {
            max_revocation_view_age_seconds: Some(300),
            minimum_revocation_tier: Some(SettlementTierIdentifier::Soft),
            min_custody_adapter_version: Some(2),
            max_target_custody_adapter_version: Some(5),
            ..Default::default()
        },
    });
    let plans = [
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides::default(),
        ),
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
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                    build_rotate_pq_key_commitment_plan_params(
                        RotatePqKeyCommitmentPlanParamsOverrides::default(),
                    ),
                )),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                    build_coordinate_q17g_pairing_plan_params(
                        CoordinateQ17gPairingPlanParamsOverrides::default(),
                    ),
                )),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                    build_admit_device_plan_params(AdmitDevicePlanParamsOverrides::default()),
                )),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::RescopeDevice(
                    build_rescope_device_plan_params(RescopeDevicePlanParamsOverrides::default()),
                )),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::RevokeDevice(
                    build_revoke_device_plan_params(RevokeDevicePlanParamsOverrides::default()),
                )),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(
                    IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                        build_purge_revoked_device_plan_params(
                            PurgeRevokedDevicePlanParamsOverrides {
                                minimum_revocation_tier: Some(SettlementTierIdentifier::Soft),
                                max_view_age_seconds: Some(300),
                                ..Default::default()
                            },
                        ),
                    ),
                ),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                    build_upgrade_custody_in_place_plan_params(
                        UpgradeCustodyInPlacePlanParamsOverrides {
                            target_adapter_version: Some(3),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                    build_upgrade_custody_in_place_plan_params(
                        UpgradeCustodyInPlacePlanParamsOverrides {
                            target_adapter_version: Some(5),
                            ..Default::default()
                        },
                    ),
                )),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                    build_recover_identity_plan_params(
                        RecoverIdentityPlanParamsOverrides::default(),
                    ),
                )),
                ..Default::default()
            },
        ),
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                    build_rotate_authority_plan_params(
                        RotateAuthorityPlanParamsOverrides::default(),
                    ),
                )),
                ..Default::default()
            },
        ),
    ];

    // Act
    let results: Vec<_> = plans
        .iter()
        .map(|plan| {
            let admitted =
                admit_plan_parameters_for_settings(build_account_lifecycle_plan_admission_params(
                    &settings,
                    plan,
                    AccountLifecyclePlanAdmissionParamsOverrides,
                ));
            (plan.operation_kind(), admitted)
        })
        .collect();

    // Assert
    for (op, admitted) in results {
        let expected =
            build_account_lifecycle_admitted_plan(AccountLifecycleAdmittedPlanOverrides {
                operation_kind: Some(op),
                side_effect_declaration: Some(account_lifecycle_side_effect_for_operation(op)),
            });
        assert_eq!(admitted, Ok(expected));
    }
    let default_admitted =
        build_account_lifecycle_admitted_plan(AccountLifecycleAdmittedPlanOverrides::default());
    assert_eq!(
        default_admitted.operation_kind,
        IdentityStageOperationKind::BindIdentity
    );
} // admit_plan_accepts_valid_purge_upgrade_and_remaining_nine_operations

/// Covers: EC-04, IW-02, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: every AccountLifecycleDeclarationError variant formats a secret-free Display message from numeric bounds or SettlementTierIdentifier::name(), returns None from Error::source, and satisfies Send + Sync + 'static.
/// Arrange: all three AccountLifecycleDeclarationError variants.
/// Act: format each variant via Display, query Error::source, and verify Send + Sync + 'static.
/// Assert: Display strings contain expected bounds/tier names and Error::source returns None for all three variants.
#[test]
fn declaration_error_display_is_secret_free_and_source_is_none_and_send_sync() {
    // Arrange
    let age_err = AccountLifecycleDeclarationError::RevocationViewAgeExceedsSettingsCeiling {
        requested_seconds: 600,
        settings_max_seconds: 300,
    };
    let tier_err = AccountLifecycleDeclarationError::RevocationTierBelowSettingsMinimum {
        requested_tier: SettlementTierIdentifier::Soft,
        settings_minimum_tier: SettlementTierIdentifier::Hard,
    };
    let window_err = AccountLifecycleDeclarationError::CustodyUpgradeTargetOutOfSettingsWindow {
        target_version: 20,
        min_version: 1,
        max_target_version: 16,
    };

    // Act
    assert_send_sync_static::<AccountLifecycleDeclarationError>();
    let age_msg = age_err.to_string();
    let tier_msg = tier_err.to_string();
    let window_msg = window_err.to_string();
    let age_src = age_err.source();
    let tier_src = tier_err.source();
    let window_src = window_err.source();

    // Assert
    assert!(age_msg.contains("600"));
    assert!(age_msg.contains("300"));
    assert!(tier_msg.contains(SettlementTierIdentifier::Soft.name()));
    assert!(tier_msg.contains(SettlementTierIdentifier::Hard.name()));
    assert!(window_msg.contains("20"));
    assert!(window_msg.contains('1'));
    assert!(window_msg.contains("16"));
    assert!(age_src.is_none());
    assert!(tier_src.is_none());
    assert!(window_src.is_none());
} // declaration_error_display_is_secret_free_and_source_is_none_and_send_sync
