//! Unit tests for deterministic output-form provenance bundles across all 11 operations in [`super`].

use std::collections::BTreeSet;

use identity_stage_port::acceptance::{
    IdentityStageAcceptanceParamsOverrides, admit_identity_stage_composition,
    build_identity_stage_acceptance_params,
};
use identity_stage_port::declaration::{
    AdmitDevicePlanParamsOverrides, CoordinateQ17gPairingPlanParamsOverrides,
    IdentityCustodyCapability, IdentityStageDeclarationError, IdentityStageFieldInheritance,
    IdentityStageInputSlot, IdentityStageOperationKind, IdentityStageOperationPlanParams,
    IdentityStageOutputField, IdentityStageOutputFormBundle,
    IdentityStageOutputFormBundleConstructorParams, IdentityStageOutputFormDescriptor,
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
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::{account_lifecycle_member_declaration, account_lifecycle_output_form_bundle};

fn expected_output_bundle(
    operation_kind: IdentityStageOperationKind,
    output_form: IdentityStageOutputFormDescriptor,
    principal_form: PrincipalIdFormDescriptor,
    links: &[(IdentityStageOutputField, IdentityStageInputSlot)],
) -> Result<IdentityStageOutputFormBundle, IdentityStageDeclarationError> {
    let inherited_fields: BTreeSet<IdentityStageFieldInheritance> = links
        .iter()
        .map(
            |&(output_field, inherited_from_slot)| IdentityStageFieldInheritance {
                output_field,
                inherited_from_slot,
            },
        )
        .collect();
    IdentityStageOutputFormBundle::try_new(IdentityStageOutputFormBundleConstructorParams {
        operation_kind,
        output_form,
        principal_form,
        inherited_fields,
    })
}

fn all_custody_capabilities() -> BTreeSet<IdentityCustodyCapability> {
    IdentityCustodyCapability::ALL.into_iter().collect()
}

/// Covers: IC-05, IW-01, IW-03, IW-04, IW-05, X33, BRANCH-OUTPUT-BUNDLE-BIND-IDENTITY, BRANCH-OUTPUT-BUNDLE-REGISTER-ENVELOPE-KEYS, BRANCH-OUTPUT-BUNDLE-RECOVER-IDENTITY, BRANCH-OUTPUT-BUNDLE-ROTATE-PQ-COMMITMENT
/// Contract: account_lifecycle_output_form_bundle emits exact provenance bundles for BindIdentity, RegisterEnvelopeKeys, RecoverIdentity, and RotatePqKeyCommitment matching identity_stage_port::acceptance.
/// Arrange: static member declaration plus validated plans for BindIdentity (Evm), RegisterEnvelopeKeys (Evm), RecoverIdentity (ChainPq), and RotatePqKeyCommitment (ChainPq).
/// Act: invoke account_lifecycle_output_form_bundle and admit_identity_stage_composition for each plan.
/// Assert: every bundle equals its expected provenance bundle and matches admit_identity_stage_composition identically.
#[test]
fn output_form_bundle_bind_register_recover_and_rotate_pq_match_acceptance()
-> Result<(), IdentityStageDeclarationError> {
    // Arrange
    let decl = account_lifecycle_member_declaration()?;
    let caps = all_custody_capabilities();
    let bind_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(caps.clone()),
            ..Default::default()
        },
    );
    let reg_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(caps.clone()),
            operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(
                    RegisterEnvelopeKeysPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let recover_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            required_custody_capabilities: Some(caps.clone()),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides::default()),
            )),
            ..Default::default()
        },
    );
    let rotate_pq_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            required_custody_capabilities: Some(caps),
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(
                    RotatePqKeyCommitmentPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );

    // Act
    let bind_bundle = account_lifecycle_output_form_bundle(&bind_plan)?;
    let reg_bundle = account_lifecycle_output_form_bundle(&reg_plan)?;
    let recover_bundle = account_lifecycle_output_form_bundle(&recover_plan)?;
    let rotate_pq_bundle = account_lifecycle_output_form_bundle(&rotate_pq_plan)?;
    let bind_acc = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &bind_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let reg_acc = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &reg_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let recover_acc = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &recover_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let rotate_pq_acc = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &rotate_pq_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));

    // Assert
    let expected_bind = expected_output_bundle(
        IdentityStageOperationKind::BindIdentity,
        IdentityStageOutputFormDescriptor::BoundIdentity,
        PrincipalIdFormDescriptor::EvmBytes20,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::HandshakeKeyCommitmentForm,
                IdentityStageInputSlot::HandshakeKeyCommitment,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
            (
                IdentityStageOutputField::DidDocumentAnchorForm,
                IdentityStageInputSlot::DidDocumentAnchor,
            ),
        ],
    )?;
    let expected_reg = expected_output_bundle(
        IdentityStageOperationKind::RegisterEnvelopeKeys,
        IdentityStageOutputFormDescriptor::RegisteredEnvelopeKeys,
        PrincipalIdFormDescriptor::EvmBytes20,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::EnvelopePublicKeyForm,
                IdentityStageInputSlot::EnvelopePublicKey,
            ),
        ],
    )?;
    let expected_recover = expected_output_bundle(
        IdentityStageOperationKind::RecoverIdentity,
        IdentityStageOutputFormDescriptor::RecoveredIdentity,
        PrincipalIdFormDescriptor::ProtocolBytes64,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
            (
                IdentityStageOutputField::EnvelopePublicKeyForm,
                IdentityStageInputSlot::EnvelopePublicKey,
            ),
        ],
    )?;
    let expected_rotate_pq = expected_output_bundle(
        IdentityStageOperationKind::RotatePqKeyCommitment,
        IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment,
        PrincipalIdFormDescriptor::ProtocolBytes64,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
        ],
    )?;
    assert_eq!(bind_bundle, expected_bind);
    assert_eq!(reg_bundle, expected_reg);
    assert_eq!(recover_bundle, expected_recover);
    assert_eq!(rotate_pq_bundle, expected_rotate_pq);
    assert_eq!(bind_acc, Ok(bind_bundle));
    assert_eq!(reg_acc, Ok(reg_bundle));
    assert_eq!(recover_acc, Ok(recover_bundle));
    assert_eq!(rotate_pq_acc, Ok(rotate_pq_bundle));
    Ok(())
} // output_form_bundle_bind_register_recover_and_rotate_pq_match_acceptance

/// Covers: IC-05, IW-02, IW-04, IW-05, IW-06, EC-04, LC-13, X33, BRANCH-OUTPUT-BUNDLE-COORDINATE-Q17G-PAIRING, BRANCH-OUTPUT-BUNDLE-DEVICE-MUTATIONS, BRANCH-OUTPUT-BUNDLE-PURGE-REVOKED-DEVICE, BRANCH-OUTPUT-BUNDLE-UPGRADE-CUSTODY, BRANCH-OUTPUT-BUNDLE-ROTATE-AUTHORITY
/// Contract: account_lifecycle_output_form_bundle emits exact provenance bundles for CoordinateQ17gPairing, AdmitDevice, RescopeDevice, RevokeDevice, PurgeRevokedDeviceLocalState, UpgradeCustodyInPlace, and RotateAuthority matching identity_stage_port::acceptance.
/// Arrange: static member declaration plus validated plans for CoordinateQ17gPairing, AdmitDevice, RescopeDevice, RevokeDevice, PurgeRevokedDeviceLocalState, UpgradeCustodyInPlace, and RotateAuthority.
/// Act: invoke account_lifecycle_output_form_bundle and admit_identity_stage_composition for each plan.
/// Assert: every bundle equals its expected provenance bundle and matches admit_identity_stage_composition identically.
#[test]
fn output_form_bundle_pairing_devices_purge_upgrade_and_rotate_authority_match_acceptance()
-> Result<(), IdentityStageDeclarationError> {
    // Arrange
    let decl = account_lifecycle_member_declaration()?;
    let caps = all_custody_capabilities();
    let cases = [
        (
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(caps.clone()),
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
            expected_output_bundle(
                IdentityStageOperationKind::CoordinateQ17gPairing,
                IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync,
                PrincipalIdFormDescriptor::EvmBytes20,
                &[
                    (
                        IdentityStageOutputField::PrincipalForm,
                        IdentityStageInputSlot::Principal,
                    ),
                    (
                        IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                        IdentityStageInputSlot::EnvelopePublicKey,
                    ),
                    (
                        IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                        IdentityStageInputSlot::RecipientEnvelopeSecret,
                    ),
                    (
                        IdentityStageOutputField::PairwiseSyncEnvelopeForm,
                        IdentityStageInputSlot::PairwiseWrapCoins,
                    ),
                ],
            )?,
        ),
        (
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(caps.clone()),
                    operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                        build_admit_device_plan_params(AdmitDevicePlanParamsOverrides::default()),
                    )),
                    ..Default::default()
                },
            ),
            expected_output_bundle(
                IdentityStageOperationKind::AdmitDevice,
                IdentityStageOutputFormDescriptor::AdmittedDevice,
                PrincipalIdFormDescriptor::EvmBytes20,
                &[
                    (
                        IdentityStageOutputField::PrincipalForm,
                        IdentityStageInputSlot::Principal,
                    ),
                    (
                        IdentityStageOutputField::DeviceKeyCommitmentForm,
                        IdentityStageInputSlot::DeviceKeyCommitment,
                    ),
                ],
            )?,
        ),
        (
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(caps.clone()),
                    operation_params: Some(IdentityStageOperationPlanParams::RescopeDevice(
                        build_rescope_device_plan_params(
                            RescopeDevicePlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
            expected_output_bundle(
                IdentityStageOperationKind::RescopeDevice,
                IdentityStageOutputFormDescriptor::RescopedDevice,
                PrincipalIdFormDescriptor::EvmBytes20,
                &[
                    (
                        IdentityStageOutputField::PrincipalForm,
                        IdentityStageInputSlot::Principal,
                    ),
                    (
                        IdentityStageOutputField::DeviceKeyCommitmentForm,
                        IdentityStageInputSlot::DeviceKeyCommitment,
                    ),
                ],
            )?,
        ),
        (
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(caps.clone()),
                    operation_params: Some(IdentityStageOperationPlanParams::RevokeDevice(
                        build_revoke_device_plan_params(RevokeDevicePlanParamsOverrides::default()),
                    )),
                    ..Default::default()
                },
            ),
            expected_output_bundle(
                IdentityStageOperationKind::RevokeDevice,
                IdentityStageOutputFormDescriptor::RevokedDevice,
                PrincipalIdFormDescriptor::EvmBytes20,
                &[
                    (
                        IdentityStageOutputField::PrincipalForm,
                        IdentityStageInputSlot::Principal,
                    ),
                    (
                        IdentityStageOutputField::DeviceKeyCommitmentForm,
                        IdentityStageInputSlot::DeviceKeyCommitment,
                    ),
                ],
            )?,
        ),
        (
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(caps.clone()),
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
            expected_output_bundle(
                IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
                IdentityStageOutputFormDescriptor::PurgedRevokedDevice,
                PrincipalIdFormDescriptor::EvmBytes20,
                &[
                    (
                        IdentityStageOutputField::PrincipalForm,
                        IdentityStageInputSlot::Principal,
                    ),
                    (
                        IdentityStageOutputField::DeviceKeyCommitmentForm,
                        IdentityStageInputSlot::DeviceKeyCommitment,
                    ),
                    (
                        IdentityStageOutputField::PurgedLocalStateForm,
                        IdentityStageInputSlot::RevocationStateView,
                    ),
                ],
            )?,
        ),
        (
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(caps.clone()),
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
            expected_output_bundle(
                IdentityStageOperationKind::UpgradeCustodyInPlace,
                IdentityStageOutputFormDescriptor::UpgradedCustody,
                PrincipalIdFormDescriptor::EvmBytes20,
                &[
                    (
                        IdentityStageOutputField::PrincipalForm,
                        IdentityStageInputSlot::Principal,
                    ),
                    (
                        IdentityStageOutputField::CustodyUpgradeReceiptForm,
                        IdentityStageInputSlot::CustodySecret,
                    ),
                ],
            )?,
        ),
        (
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    required_custody_capabilities: Some(caps),
                    operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                        build_rotate_authority_plan_params(
                            RotateAuthorityPlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
            expected_output_bundle(
                IdentityStageOperationKind::RotateAuthority,
                IdentityStageOutputFormDescriptor::RotatedAuthority,
                PrincipalIdFormDescriptor::ProtocolBytes64,
                &[
                    (
                        IdentityStageOutputField::PrincipalForm,
                        IdentityStageInputSlot::SuccessorPrincipal,
                    ),
                    (
                        IdentityStageOutputField::PqKeyCommitmentForm,
                        IdentityStageInputSlot::PqKeyCommitment,
                    ),
                    (
                        IdentityStageOutputField::PreservedParameterSetForm,
                        IdentityStageInputSlot::PreservedParameterSet,
                    ),
                    (
                        IdentityStageOutputField::PreservedSuiteForm,
                        IdentityStageInputSlot::PreservedSuite,
                    ),
                    (
                        IdentityStageOutputField::PreservedDeploymentForm,
                        IdentityStageInputSlot::PreservedDeployment,
                    ),
                ],
            )?,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(plan, expected)| {
            let bundle = account_lifecycle_output_form_bundle(plan);
            let accepted =
                admit_identity_stage_composition(build_identity_stage_acceptance_params(
                    &decl,
                    plan,
                    IdentityStageAcceptanceParamsOverrides::default(),
                ));
            (bundle, accepted, expected)
        })
        .collect();

    // Assert
    for (bundle, accepted, expected) in results {
        assert_eq!(bundle, Ok(expected.clone()));
        assert_eq!(accepted, Ok(expected.clone()));
    }
    Ok(())
} // output_form_bundle_pairing_devices_purge_upgrade_and_rotate_authority_match_acceptance
