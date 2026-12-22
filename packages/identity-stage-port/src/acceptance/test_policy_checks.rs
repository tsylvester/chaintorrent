//! Unit tests covering operation, member-declaration, device-role, and custody-capability refusal branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;

use crate::declaration::{
    AdmitDevicePlanParamsOverrides, CoordinateQ17gPairingPlanParamsOverrides,
    IdentityCustodyCapability, IdentityDeviceRole, IdentityRecoveryMode, IdentitySigningOrigin,
    IdentityStageInputFormBundle, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOperationKind, IdentityStageOperationPlanParams,
    IdentityStagePlanParametersConstructorParamsOverrides, PurgeRevokedDevicePlanParamsOverrides,
    RecoverIdentityPlanParamsOverrides, RegisterEnvelopeKeysInputFormsOverrides,
    RegisterEnvelopeKeysPlanParamsOverrides, RescopeDevicePlanParamsOverrides,
    RevokeDevicePlanParamsOverrides, RotatePqKeyCommitmentPlanParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_admit_device_plan_params,
    build_coordinate_q17g_pairing_plan_params, build_identity_stage_member_declaration,
    build_identity_stage_plan_parameters, build_purge_revoked_device_plan_params,
    build_recover_identity_plan_params, build_register_envelope_keys_input_forms,
    build_register_envelope_keys_plan_params, build_rescope_device_plan_params,
    build_revoke_device_plan_params, build_rotate_pq_key_commitment_plan_params,
    build_upgrade_custody_in_place_plan_params,
};

use super::admit_identity_stage_composition;
use super::interface::IdentityStageCompositionRefusal;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

/// Covers: IC-05, BRANCH-ACCEPTANCE-OPERATION-INPUT-MISMATCH
/// Contract: admit_identity_stage_composition refuses mismatched operation plan parameters and input form bundle ahead of member-table checks.
/// Arrange: BindIdentity plan parameters paired with RegisterEnvelopeKeys input forms against a declaration that omits BindIdentity.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(OperationInputFormMismatch { plan_operation: BindIdentity, input_operation: RegisterEnvelopeKeys }).
#[test]
fn refuses_operation_input_form_mismatch_before_declaration_checks() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([
                IdentityStageOperationKind::RegisterEnvelopeKeys,
            ])),
            ..Default::default()
        },
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::RegisterEnvelopeKeys(
                build_register_envelope_keys_input_forms(
                    RegisterEnvelopeKeysInputFormsOverrides::default(),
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
            IdentityStageCompositionRefusal::OperationInputFormMismatch {
                plan_operation: IdentityStageOperationKind::BindIdentity,
                input_operation: IdentityStageOperationKind::RegisterEnvelopeKeys,
            }
        )
    );
} // refuses_operation_input_form_mismatch_before_declaration_checks

/// Covers: IC-05, BRANCH-ACCEPTANCE-OPERATION-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses an operation absent from declaration.accepted_operations().
/// Arrange: member declaration admitting only RegisterEnvelopeKeys paired with a BindIdentity plan and matching input forms.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(OperationNotAccepted { operation: BindIdentity }).
#[test]
fn refuses_operation_not_accepted_by_member_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([
                IdentityStageOperationKind::RegisterEnvelopeKeys,
            ])),
            ..Default::default()
        },
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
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
        Err(IdentityStageCompositionRefusal::OperationNotAccepted {
            operation: IdentityStageOperationKind::BindIdentity,
        })
    );
} // refuses_operation_not_accepted_by_member_declaration

/// Covers: IC-05, LC-13, BRANCH-ACCEPTANCE-CHAIN-FORMS-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses a chain-forms profile absent from declaration.accepted_chain_forms().
/// Arrange: member declaration admitting only Evm paired with a ChainPq RotatePqKeyCommitment plan.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(ChainFormsNotAccepted { chain_forms: ChainPq }).
#[test]
fn refuses_chain_forms_not_accepted_by_member_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::Evm])),
            ..Default::default()
        },
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(
                    RotatePqKeyCommitmentPlanParamsOverrides::default(),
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
        Err(IdentityStageCompositionRefusal::ChainFormsNotAccepted {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
        })
    );
} // refuses_chain_forms_not_accepted_by_member_declaration

/// Covers: IC-05, IW-07, BRANCH-ACCEPTANCE-SIGNING-ORIGIN-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses a signing origin absent from declaration.accepted_signing_origins().
/// Arrange: member declaration admitting only LocalCustodyKey paired with an ExternalWalletWalletConnect BindIdentity plan.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(SigningOriginNotAccepted { signing_origin: ExternalWalletWalletConnect }).
#[test]
fn refuses_signing_origin_not_accepted_by_member_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_signing_origins: Some(BTreeSet::from([
                IdentitySigningOrigin::LocalCustodyKey,
            ])),
            ..Default::default()
        },
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            signing_origin: Some(IdentitySigningOrigin::ExternalWalletWalletConnect),
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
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
        Err(IdentityStageCompositionRefusal::SigningOriginNotAccepted {
            signing_origin: IdentitySigningOrigin::ExternalWalletWalletConnect,
        })
    );
} // refuses_signing_origin_not_accepted_by_member_declaration

/// Covers: IC-05, IW-05, LC-13, BRANCH-ACCEPTANCE-DEVICE-ROLE-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses an unadmitted acting device role and refuses an unadmitted target device role on pairing and device mutations.
/// Arrange: (1) declaration admitting only Reader paired with Root BindIdentity; (2) declaration admitting only Root paired with CoordinateQ17gPairing, AdmitDevice, RescopeDevice, and RevokeDevice targeting Reader.
/// Act: invoke admit_identity_stage_composition across all five fixtures.
/// Assert: acting-role case returns Err(DeviceRoleNotAccepted { role: Root }) and all four target-role cases return Err(DeviceRoleNotAccepted { role: Reader }).
#[test]
fn refuses_unadmitted_acting_and_target_device_roles() {
    // Arrange
    let reader_only_decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_device_roles: Some(BTreeSet::from([IdentityDeviceRole::Reader])),
            ..Default::default()
        },
    );
    let bind_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let root_only_decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_device_roles: Some(BTreeSet::from([IdentityDeviceRole::Root])),
            ..Default::default()
        },
    );
    let target_cases = [
        (
            "BRANCH-ACCEPTANCE-DEVICE-ROLE-NOT-ACCEPTED: coordinate_q17g_pairing_target",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                            build_coordinate_q17g_pairing_plan_params(
                                CoordinateQ17gPairingPlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-DEVICE-ROLE-NOT-ACCEPTED: admit_device_target",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                        build_admit_device_plan_params(AdmitDevicePlanParamsOverrides::default()),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-DEVICE-ROLE-NOT-ACCEPTED: rescope_device_target",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::RescopeDevice(
                        build_rescope_device_plan_params(
                            RescopeDevicePlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-DEVICE-ROLE-NOT-ACCEPTED: revoke_device_target",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::RevokeDevice(
                        build_revoke_device_plan_params(RevokeDevicePlanParamsOverrides::default()),
                    )),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let acting_result = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &reader_only_decl,
        &bind_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let target_results: Vec<_> = target_cases
        .iter()
        .map(|(case_name, plan)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                &root_only_decl,
                plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            ));
            (*case_name, actual)
        })
        .collect();

    // Assert
    assert_eq!(
        acting_result,
        Err(IdentityStageCompositionRefusal::DeviceRoleNotAccepted {
            role: IdentityDeviceRole::Root,
        })
    );
    for (case_name, result) in target_results {
        assert_eq!(
            result,
            Err(IdentityStageCompositionRefusal::DeviceRoleNotAccepted {
                role: IdentityDeviceRole::Reader,
            }),
            "case failed: {case_name}"
        );
    }
} // refuses_unadmitted_acting_and_target_device_roles

/// Covers: IW-01, IW-02, IW-04, IW-05, IW-07, BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED
/// Contract: admit_identity_stage_composition refuses under-declared stage custody requirements in canonical IdentityCustodyCapability::ALL ascending Ord order across operations, signing origins, and recovery modes, while admitting ChainHistoryEnvelopeRecovery without DeviceRole.
/// Arrange: fixtures omitting mandatory capabilities for BindIdentity (external wallet requiring Signing + ExternalKeyProtection), RegisterEnvelopeKeys (external wallet requiring ExternalKeyProtection + EnvelopeKey), CoordinateQ17gPairing, AdmitDevice, PurgeRevokedDeviceLocalState, UpgradeCustodyInPlace, and root-requiring RecoverIdentity, plus ChainHistoryEnvelopeRecovery with only EnvelopeKey and Recovery.
/// Act: invoke admit_identity_stage_composition on each under-declared plan and on the ChainHistoryEnvelopeRecovery plan.
/// Assert: each under-declared plan returns Err(RequiredCustodyCapabilityOmitted { operation, capability }) naming the earliest missing capability in canonical Ord order; ChainHistoryEnvelopeRecovery without DeviceRole returns Ok.
#[test]
fn refuses_omitted_mandatory_custody_capabilities_in_canonical_order() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let refusal_cases = [
        (
            "BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED: bind_external_missing_signing_and_ext",
            IdentityStageOperationKind::BindIdentity,
            IdentityCustodyCapability::Signing,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    signing_origin: Some(IdentitySigningOrigin::ExternalWalletEip1193),
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::PublisherSeed,
                    ])),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED: bind_external_missing_ext_protection",
            IdentityStageOperationKind::BindIdentity,
            IdentityCustodyCapability::ExternalKeyProtection,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    signing_origin: Some(IdentitySigningOrigin::ExternalWalletEip1193),
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::Signing,
                    ])),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED: register_external_missing_ext_protection",
            IdentityStageOperationKind::RegisterEnvelopeKeys,
            IdentityCustodyCapability::ExternalKeyProtection,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    signing_origin: Some(IdentitySigningOrigin::ExternalWalletEip1193),
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                    ])),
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
            "BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED: pairing_missing_user_presence",
            IdentityStageOperationKind::CoordinateQ17gPairing,
            IdentityCustodyCapability::UserPresence,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                        IdentityCustodyCapability::MultiDevice,
                        IdentityCustodyCapability::DeviceRole,
                    ])),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                            build_coordinate_q17g_pairing_plan_params(
                                CoordinateQ17gPairingPlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED: admit_device_missing_device_admission",
            IdentityStageOperationKind::AdmitDevice,
            IdentityCustodyCapability::DeviceAdmission,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::Signing,
                        IdentityCustodyCapability::MultiDevice,
                        IdentityCustodyCapability::DeviceRole,
                    ])),
                    operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                        build_admit_device_plan_params(AdmitDevicePlanParamsOverrides::default()),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED: purge_missing_device_role",
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            IdentityCustodyCapability::DeviceRole,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                    ])),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                            build_purge_revoked_device_plan_params(
                                PurgeRevokedDevicePlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED: upgrade_missing_in_place_upgrade",
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            IdentityCustodyCapability::InPlaceUpgrade,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                    ])),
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
        (
            "BRANCH-ACCEPTANCE-REQUIRED-CUSTODY-CAPABILITY-OMITTED: recover_root_missing_recovery",
            IdentityStageOperationKind::RecoverIdentity,
            IdentityCustodyCapability::Recovery,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                        IdentityCustodyCapability::DeviceRole,
                    ])),
                    operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                        build_recover_identity_plan_params(
                            RecoverIdentityPlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
    ];
    let chain_history_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            acting_device_role: Some(IdentityDeviceRole::Reader),
            required_custody_capabilities: Some(BTreeSet::from([
                IdentityCustodyCapability::EnvelopeKey,
                IdentityCustodyCapability::Recovery,
            ])),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides {
                    recovery_mode: Some(IdentityRecoveryMode::ChainHistoryEnvelopeRecovery),
                    recipient_envelope_algebra: None,
                }),
            )),
            ..Default::default()
        },
    );

    // Act
    let refusal_actuals: Vec<_> = refusal_cases
        .iter()
        .map(|(case_name, op, expected_missing, plan)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                &decl,
                plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            ));
            (*case_name, *op, *expected_missing, actual)
        })
        .collect();
    let chain_history_actual =
        admit_identity_stage_composition(build_identity_stage_acceptance_params(
            &decl,
            &chain_history_plan,
            IdentityStageAcceptanceParamsOverrides::default(),
        ));

    // Assert
    for (case_name, op, expected_missing, actual) in refusal_actuals {
        assert_eq!(
            actual,
            Err(
                IdentityStageCompositionRefusal::RequiredCustodyCapabilityOmitted {
                    operation: op,
                    capability: expected_missing,
                }
            ),
            "case failed: {case_name}"
        );
    }
    assert!(chain_history_actual.is_ok());
} // refuses_omitted_mandatory_custody_capabilities_in_canonical_order

/// Covers: IC-05, IW-02, BRANCH-ACCEPTANCE-CUSTODY-CAPABILITY-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition iterates required_custody_capabilities in canonical BTreeSet ascending Ord order and refuses the earliest capability absent from declaration.accepted_custody_capabilities().
/// Arrange: BindIdentity plan requiring Signing, EnvelopeKey, and Recovery against a declaration accepting only Signing.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(CustodyCapabilityNotAccepted { capability: EnvelopeKey }) (earliest in Ord order).
#[test]
fn refuses_unaccepted_custody_capability_in_canonical_order() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_custody_capabilities: Some(BTreeSet::from([
                IdentityCustodyCapability::Signing,
            ])),
            ..Default::default()
        },
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from([
                IdentityCustodyCapability::Signing,
                IdentityCustodyCapability::EnvelopeKey,
                IdentityCustodyCapability::Recovery,
            ])),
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
            IdentityStageCompositionRefusal::CustodyCapabilityNotAccepted {
                capability: IdentityCustodyCapability::EnvelopeKey,
            }
        )
    );
} // refuses_unaccepted_custody_capability_in_canonical_order
