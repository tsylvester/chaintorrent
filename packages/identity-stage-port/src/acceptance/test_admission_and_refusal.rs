//! Unit tests covering all nine valid admission output-bundle branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{
    AdmitDevicePlanParamsOverrides, CoordinateQ17gPairingPlanParamsOverrides,
    IdentityCustodyCapability, IdentityDeviceRole, IdentityRecoveryMode,
    IdentityStageDeclarationError, IdentityStageFieldInheritance, IdentityStageInputFormBundle,
    IdentityStageInputSlot, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, IdentityStageOutputField,
    IdentityStageOutputFormBundle, IdentityStageOutputFormBundleConstructorParams,
    IdentityStageOutputFormDescriptor, IdentityStagePlanParametersConstructorParamsOverrides,
    PurgeRevokedDevicePlanParamsOverrides, RecoverIdentityPlanParamsOverrides,
    RegisterEnvelopeKeysPlanParamsOverrides, RescopeDevicePlanParamsOverrides,
    RevokeDevicePlanParamsOverrides, RotateAuthorityPlanParamsOverrides,
    RotatePqKeyCommitmentInputFormsOverrides, RotatePqKeyCommitmentPlanParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_admit_device_plan_params,
    build_coordinate_q17g_pairing_plan_params, build_identity_stage_member_declaration,
    build_identity_stage_plan_parameters, build_purge_revoked_device_plan_params,
    build_recover_identity_plan_params, build_register_envelope_keys_plan_params,
    build_rescope_device_plan_params, build_revoke_device_plan_params,
    build_rotate_authority_plan_params, build_rotate_pq_key_commitment_input_forms,
    build_rotate_pq_key_commitment_plan_params, build_upgrade_custody_in_place_plan_params,
};

use super::admit_identity_stage_composition;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

fn expected_bundle(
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

/// Covers: IC-05, IW-01, IW-03, IW-07, LC-13, X33, BRANCH-ACCEPTANCE-ADMIT-BIND-IDENTITY, BRANCH-ACCEPTANCE-ADMIT-REGISTER-ENVELOPE-KEYS, BRANCH-ACCEPTANCE-ADMIT-ROTATE-PQ-COMMITMENT
/// Contract: admit_identity_stage_composition emits exact output form descriptors, principal forms, and provenance links for BindIdentity, RegisterEnvelopeKeys, and RotatePqKeyCommitment (accepting both Initial and RotationGuarded current anchors).
/// Arrange: aligned plans and input bundles for BindIdentity (Evm), RegisterEnvelopeKeys (Evm), and RotatePqKeyCommitment (ChainPq, with both InitialMlDsa87Anchor and RotationGuardedMlDsa87 current anchors).
/// Act: invoke admit_identity_stage_composition on each fixture.
/// Assert: every call returns Ok matching the exact expected IdentityStageOutputFormBundle.
#[test]
fn admits_bind_register_and_rotate_pq_commitment_with_exact_provenance()
-> Result<(), IdentityStageDeclarationError> {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let bind_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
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
    let rotate_plan = build_identity_stage_plan_parameters(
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

    // Act
    let bind_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &bind_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let reg_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &reg_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let rotate_initial_actual =
        admit_identity_stage_composition(build_identity_stage_acceptance_params(
            &decl,
            &rotate_plan,
            IdentityStageAcceptanceParamsOverrides::default(),
        ));
    let rotate_chained_actual =
        admit_identity_stage_composition(build_identity_stage_acceptance_params(
            &decl,
            &rotate_plan,
            IdentityStageAcceptanceParamsOverrides {
                input_forms: Some(IdentityStageInputFormBundle::RotatePqKeyCommitment(
                    build_rotate_pq_key_commitment_input_forms(
                        RotatePqKeyCommitmentInputFormsOverrides {
                            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                            current_pq_key_commitment_form: Some(
                                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                            ),
                            next_pq_key_commitment_form: Some(
                                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                            ),
                        },
                    ),
                )),
            },
        ));

    // Assert
    assert_eq!(
        bind_actual,
        Ok(expected_bundle(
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
        )?)
    );
    assert_eq!(
        reg_actual,
        Ok(expected_bundle(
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
        )?)
    );
    let expected_rotate = expected_bundle(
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
    assert_eq!(rotate_initial_actual, Ok(expected_rotate.clone()));
    assert_eq!(rotate_chained_actual, Ok(expected_rotate));
    Ok(())
} // admits_bind_register_and_rotate_pq_commitment_with_exact_provenance

/// Covers: IC-05, IW-04, IW-05, LC-13, X33, BRANCH-ACCEPTANCE-ADMIT-COORDINATE-Q17G-PAIRING, BRANCH-ACCEPTANCE-ADMIT-DEVICE-MUTATION
/// Contract: admit_identity_stage_composition emits exact output bundles and provenance links for CoordinateQ17gPairing (pure and hybrid) and AdmitDevice, RescopeDevice, and RevokeDevice.
/// Arrange: aligned plans for CoordinateQ17gPairing (MlKem1024Pairwise and MlKem1024P384Pairwise) and all three device-mutation operations on ChainPq.
/// Act: invoke admit_identity_stage_composition on each fixture.
/// Assert: every call returns Ok matching the exact expected IdentityStageOutputFormBundle.
#[test]
fn admits_q17g_pairing_and_device_mutations_with_exact_provenance()
-> Result<(), IdentityStageDeclarationError> {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let pure_pairing_plan = build_identity_stage_plan_parameters(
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
    let hybrid_pairing_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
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
    let device_cases = [
        (
            "BRANCH-ACCEPTANCE-ADMIT-DEVICE-MUTATION: admit_device",
            IdentityStageOperationKind::AdmitDevice,
            IdentityStageOutputFormDescriptor::AdmittedDevice,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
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
            "BRANCH-ACCEPTANCE-ADMIT-DEVICE-MUTATION: rescope_device",
            IdentityStageOperationKind::RescopeDevice,
            IdentityStageOutputFormDescriptor::RescopedDevice,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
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
            "BRANCH-ACCEPTANCE-ADMIT-DEVICE-MUTATION: revoke_device",
            IdentityStageOperationKind::RevokeDevice,
            IdentityStageOutputFormDescriptor::RevokedDevice,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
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
    let pure_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &pure_pairing_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let hybrid_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &hybrid_pairing_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let device_actuals: Vec<_> = device_cases
        .iter()
        .map(|(case_name, op, expected_form, plan)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                &decl,
                plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            ));
            (*case_name, *op, *expected_form, actual)
        })
        .collect();

    // Assert
    let pairing_links = [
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
    ];
    assert_eq!(
        pure_actual,
        Ok(expected_bundle(
            IdentityStageOperationKind::CoordinateQ17gPairing,
            IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync,
            PrincipalIdFormDescriptor::EvmBytes20,
            &pairing_links,
        )?)
    );
    assert_eq!(
        hybrid_actual,
        Ok(expected_bundle(
            IdentityStageOperationKind::CoordinateQ17gPairing,
            IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            &pairing_links,
        )?)
    );

    for (case_name, op, expected_form, actual) in device_actuals {
        assert_eq!(
            actual,
            Ok(expected_bundle(
                op,
                expected_form,
                PrincipalIdFormDescriptor::ProtocolBytes64,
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
            )?),
            "case failed: {case_name}"
        );
    }
    Ok(())
} // admits_q17g_pairing_and_device_mutations_with_exact_provenance

/// Covers: IC-05, IW-02, IW-04, IW-05, IW-06, EC-04, LC-13, X33, BRANCH-ACCEPTANCE-ADMIT-PURGE-REVOKED-DEVICE, BRANCH-ACCEPTANCE-ADMIT-UPGRADE-CUSTODY, BRANCH-ACCEPTANCE-ADMIT-RECOVER-IDENTITY, BRANCH-ACCEPTANCE-ADMIT-ROTATE-AUTHORITY
/// Contract: admit_identity_stage_composition emits exact output bundles and provenance links for PurgeRevokedDeviceLocalState, UpgradeCustodyInPlace, RecoverIdentity (Root and Reader), and RotateAuthority.
/// Arrange: aligned plans for PurgeRevokedDeviceLocalState, UpgradeCustodyInPlace, RecoverIdentity (root-seed and reader chain-history), and RotateAuthority.
/// Act: invoke admit_identity_stage_composition on each fixture.
/// Assert: every call returns Ok matching the exact expected IdentityStageOutputFormBundle.
#[test]
fn admits_purge_upgrade_recover_and_rotate_authority_with_exact_provenance()
-> Result<(), IdentityStageDeclarationError> {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let purge_plan = build_identity_stage_plan_parameters(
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
    let upgrade_plan = build_identity_stage_plan_parameters(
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
    let recover_root_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides::default()),
            )),
            ..Default::default()
        },
    );
    let recover_reader_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            acting_device_role: Some(IdentityDeviceRole::Reader),
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides {
                    recovery_mode: Some(IdentityRecoveryMode::ChainHistoryEnvelopeRecovery),
                    recipient_envelope_algebra: None,
                }),
            )),
            ..Default::default()
        },
    );
    let rotate_auth_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                build_rotate_authority_plan_params(RotateAuthorityPlanParamsOverrides::default()),
            )),
            ..Default::default()
        },
    );

    // Act
    let purge_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &purge_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let upgrade_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &upgrade_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let recover_root_actual =
        admit_identity_stage_composition(build_identity_stage_acceptance_params(
            &decl,
            &recover_root_plan,
            IdentityStageAcceptanceParamsOverrides::default(),
        ));
    let recover_reader_actual =
        admit_identity_stage_composition(build_identity_stage_acceptance_params(
            &decl,
            &recover_reader_plan,
            IdentityStageAcceptanceParamsOverrides::default(),
        ));
    let rotate_auth_actual =
        admit_identity_stage_composition(build_identity_stage_acceptance_params(
            &decl,
            &rotate_auth_plan,
            IdentityStageAcceptanceParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        purge_actual,
        Ok(expected_bundle(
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
        )?)
    );
    assert_eq!(
        upgrade_actual,
        Ok(expected_bundle(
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
        )?)
    );
    let recover_links = [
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
    ];
    assert_eq!(
        recover_root_actual,
        Ok(expected_bundle(
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageOutputFormDescriptor::RecoveredIdentity,
            PrincipalIdFormDescriptor::EvmBytes20,
            &recover_links,
        )?)
    );
    assert_eq!(
        recover_reader_actual,
        Ok(expected_bundle(
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageOutputFormDescriptor::RecoveredIdentity,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            &recover_links,
        )?)
    );
    assert_eq!(
        rotate_auth_actual,
        Ok(expected_bundle(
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
        )?)
    );
    Ok(())
} // admits_purge_upgrade_recover_and_rotate_authority_with_exact_provenance
