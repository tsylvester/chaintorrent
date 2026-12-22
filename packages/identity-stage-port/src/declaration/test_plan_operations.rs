//! Unit tests for operation-specific [`IdentityStagePlanParameters`] refusal branches (`Q17g` pairing, device mutations, purge, custody upgrade, recovery, and authority rotation) in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    IdentityDevicePermission, IdentityDeviceRole, IdentityLocalPurgeTarget,
    IdentityStageDeclarationError, IdentityStageOperationPlanParams, IdentityStagePlanParameters,
    IdentitySubmissionMode, MAX_REVOCATION_VIEW_AGE_SECONDS,
};
use super::mock::{
    AdmitDevicePlanParamsOverrides, BindIdentityPlanParamsOverrides,
    CoordinateQ17gPairingPlanParamsOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, PurgeRevokedDevicePlanParamsOverrides,
    RecoverIdentityPlanParamsOverrides, RegisterEnvelopeKeysPlanParamsOverrides,
    RescopeDevicePlanParamsOverrides, RevokeDevicePlanParamsOverrides,
    RotateAuthorityPlanParamsOverrides, RotatePqKeyCommitmentPlanParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_admit_device_plan_params,
    build_bind_identity_plan_params, build_coordinate_q17g_pairing_plan_params,
    build_identity_stage_plan_parameters_constructor_params,
    build_purge_revoked_device_plan_params, build_recover_identity_plan_params,
    build_register_envelope_keys_plan_params, build_rescope_device_plan_params,
    build_revoke_device_plan_params, build_rotate_authority_plan_params,
    build_rotate_pq_key_commitment_plan_params, build_upgrade_custody_in_place_plan_params,
};

/// Covers: IW-02, IW-04, IW-05, IW-06, EC-04, LC-13, X33, BRANCH-PLAN-PARAMS-Q17G-PAIRING-INVALID, BRANCH-PLAN-PARAMS-DEVICE-MUTATION-INVALID, BRANCH-PLAN-PARAMS-PURGE-INVALID, BRANCH-PLAN-PARAMS-CUSTODY-UPGRADE-INVALID, BRANCH-PLAN-PARAMS-RECOVERY-AND-AUTHORITY-INVALID
/// Contract: IdentityStagePlanParameters::try_new refuses invalid Q17g pairing, device mutation, revoked-device purge, custody upgrade, recovery, and authority rotation parameters.
/// Arrange: invalid plan-parameter fixtures for each operation-specific refusal branch.
/// Act: invoke IdentityStagePlanParameters::try_new on every invalid fixture.
/// Assert: each returns the exact expected IdentityStageDeclarationError variant.
#[test]
fn plan_parameters_refuse_pairing_device_purge_custody_recovery_and_authority_violations() {
    // Arrange
    let pq_chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let q17g_non_pairwise = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides {
                        pairwise_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat5),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );
    let q17g_non_recipient = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides {
                        recipient_envelope_algebra: Some(
                            EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
                        ),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );
    let q17g_target_root = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides {
                        target_device_role: Some(IdentityDeviceRole::Root),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );
    let device_evm_p256 = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                build_admit_device_plan_params(AdmitDevicePlanParamsOverrides {
                    target_device_scheme: Some(SignatureSchemeId::EcdsaP256),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let device_pq_secp = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            caip2_chain_id: Some(pq_chain_id),
            operation_params: Some(IdentityStageOperationPlanParams::RevokeDevice(
                build_revoke_device_plan_params(RevokeDevicePlanParamsOverrides {
                    target_device_scheme: Some(SignatureSchemeId::Secp256k1),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let device_empty_perms = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RescopeDevice(
                build_rescope_device_plan_params(RescopeDevicePlanParamsOverrides {
                    updated_permissions: Some(BTreeSet::new()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let device_reader_control = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                build_admit_device_plan_params(AdmitDevicePlanParamsOverrides {
                    target_device_role: Some(IdentityDeviceRole::Reader),
                    granted_permissions: Some(BTreeSet::from([
                        IdentityDevicePermission::ControlBranch,
                    ])),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let purge_zero_age = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(PurgeRevokedDevicePlanParamsOverrides {
                        max_view_age_seconds: Some(0),
                        ..Default::default()
                    }),
                ),
            ),
            ..Default::default()
        },
    );
    let purge_excess_age = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(PurgeRevokedDevicePlanParamsOverrides {
                        max_view_age_seconds: Some(MAX_REVOCATION_VIEW_AGE_SECONDS + 1),
                        ..Default::default()
                    }),
                ),
            ),
            ..Default::default()
        },
    );
    let purge_incomplete = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(PurgeRevokedDevicePlanParamsOverrides {
                        purge_targets: Some(BTreeSet::from([
                            IdentityLocalPurgeTarget::PersistedEnvelopes,
                        ])),
                        ..Default::default()
                    }),
                ),
            ),
            ..Default::default()
        },
    );
    let upgrade_zero_version = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides {
                        target_adapter_version: Some(0),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );
    let upgrade_non_recipient = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides {
                        recipient_envelope_algebra: Some(
                            EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
                        ),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );
    let upgrade_empty_kinds = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides {
                        protected_secret_kinds: Some(BTreeSet::new()),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );
    let upgrade_memory_only = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides {
                        protected_secret_kinds: Some(BTreeSet::from([
                            SecretMaterialKind::PieceGroupKey,
                        ])),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    );
    let recover_non_recipient = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides {
                    recipient_envelope_algebra: Some(
                        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let authority_escrow = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                build_rotate_authority_plan_params(RotateAuthorityPlanParamsOverrides {
                    authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );

    // Act
    let res_q17g_non_pairwise = IdentityStagePlanParameters::try_new(q17g_non_pairwise);
    let res_q17g_non_recipient = IdentityStagePlanParameters::try_new(q17g_non_recipient);
    let res_q17g_target_root = IdentityStagePlanParameters::try_new(q17g_target_root);
    let res_device_evm_p256 = IdentityStagePlanParameters::try_new(device_evm_p256);
    let res_device_pq_secp = IdentityStagePlanParameters::try_new(device_pq_secp);
    let res_device_empty_perms = IdentityStagePlanParameters::try_new(device_empty_perms);
    let res_device_reader_control = IdentityStagePlanParameters::try_new(device_reader_control);
    let res_purge_zero_age = IdentityStagePlanParameters::try_new(purge_zero_age);
    let res_purge_excess_age = IdentityStagePlanParameters::try_new(purge_excess_age);
    let res_purge_incomplete = IdentityStagePlanParameters::try_new(purge_incomplete);
    let res_upgrade_zero_version = IdentityStagePlanParameters::try_new(upgrade_zero_version);
    let res_upgrade_non_recipient = IdentityStagePlanParameters::try_new(upgrade_non_recipient);
    let res_upgrade_empty_kinds = IdentityStagePlanParameters::try_new(upgrade_empty_kinds);
    let res_upgrade_memory_only = IdentityStagePlanParameters::try_new(upgrade_memory_only);
    let res_recover_non_recipient = IdentityStagePlanParameters::try_new(recover_non_recipient);
    let res_authority_escrow = IdentityStagePlanParameters::try_new(authority_escrow);

    // Assert
    assert_eq!(
        res_q17g_non_pairwise,
        Err(IdentityStageDeclarationError::NonPairwisePairingAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        })
    );
    assert_eq!(
        res_q17g_non_recipient,
        Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        })
    );
    assert_eq!(
        res_q17g_target_root,
        Err(IdentityStageDeclarationError::PairingTargetMustBeReader {
            target_device_role: IdentityDeviceRole::Root,
        })
    );
    assert_eq!(
        res_device_evm_p256,
        Err(IdentityStageDeclarationError::DeviceSchemeDisallowed {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            scheme_id: SignatureSchemeId::EcdsaP256,
        })
    );
    assert_eq!(
        res_device_pq_secp,
        Err(IdentityStageDeclarationError::DeviceSchemeDisallowed {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            scheme_id: SignatureSchemeId::Secp256k1,
        })
    );
    assert_eq!(
        res_device_empty_perms,
        Err(IdentityStageDeclarationError::EmptyDevicePermissionSet)
    );
    assert_eq!(
        res_device_reader_control,
        Err(
            IdentityStageDeclarationError::PermissionDisallowedForDeviceRole {
                role: IdentityDeviceRole::Reader,
                permission: IdentityDevicePermission::ControlBranch,
            }
        )
    );
    assert_eq!(
        res_purge_zero_age,
        Err(
            IdentityStageDeclarationError::InvalidRevocationViewAgeBound {
                actual_seconds: 0,
                max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS,
            }
        )
    );
    assert_eq!(
        res_purge_excess_age,
        Err(
            IdentityStageDeclarationError::InvalidRevocationViewAgeBound {
                actual_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS + 1,
                max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS,
            }
        )
    );
    assert_eq!(
        res_purge_incomplete,
        Err(IdentityStageDeclarationError::IncompleteRevokedDevicePurgeTargets)
    );
    assert_eq!(
        res_upgrade_zero_version,
        Err(IdentityStageDeclarationError::ZeroCustodyAdapterVersion)
    );
    assert_eq!(
        res_upgrade_non_recipient,
        Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        })
    );
    assert_eq!(
        res_upgrade_empty_kinds,
        Err(IdentityStageDeclarationError::EmptyProtectedSecretKinds)
    );
    assert_eq!(
        res_upgrade_memory_only,
        Err(
            IdentityStageDeclarationError::MemoryOnlySecretKindForbiddenInCustody {
                material_kind: SecretMaterialKind::PieceGroupKey,
            }
        )
    );
    assert_eq!(
        res_recover_non_recipient,
        Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
        })
    );
    assert_eq!(
        res_authority_escrow,
        Err(
            IdentityStageDeclarationError::AuthorityRotationRequiresExplicitPublisher {
                actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            }
        )
    );
} // plan_parameters_refuse_pairing_device_purge_custody_recovery_and_authority_violations

/// Covers: IW-01, IW-02, IW-03, IW-05, IW-06, EC-04, LC-13, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: Derived Ord on IdentityStageOperationPlanParams ranks all 11 variants in declared order and orders two values of one variant differing in a single field by that field.
/// Arrange: one value for each of the 11 IdentityStageOperationPlanParams variants in declared order plus two BindIdentity variants differing only in submission_mode.
/// Act: evaluate adjacent variant comparisons and the single-field comparison under Ord.
/// Assert: all 11 variants are strictly ascending and PaymasterSponsored precedes SelfFunded on BindIdentity.
#[test]
fn operation_plan_params_order_follows_declared_variants_and_fields() {
    // Arrange
    let variants = [
        IdentityStageOperationPlanParams::BindIdentity(build_bind_identity_plan_params(
            BindIdentityPlanParamsOverrides::default(),
        )),
        IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
            build_register_envelope_keys_plan_params(
                RegisterEnvelopeKeysPlanParamsOverrides::default(),
            ),
        ),
        IdentityStageOperationPlanParams::RotatePqKeyCommitment(
            build_rotate_pq_key_commitment_plan_params(
                RotatePqKeyCommitmentPlanParamsOverrides::default(),
            ),
        ),
        IdentityStageOperationPlanParams::CoordinateQ17gPairing(
            build_coordinate_q17g_pairing_plan_params(
                CoordinateQ17gPairingPlanParamsOverrides::default(),
            ),
        ),
        IdentityStageOperationPlanParams::AdmitDevice(build_admit_device_plan_params(
            AdmitDevicePlanParamsOverrides::default(),
        )),
        IdentityStageOperationPlanParams::RescopeDevice(build_rescope_device_plan_params(
            RescopeDevicePlanParamsOverrides::default(),
        )),
        IdentityStageOperationPlanParams::RevokeDevice(build_revoke_device_plan_params(
            RevokeDevicePlanParamsOverrides::default(),
        )),
        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
            build_purge_revoked_device_plan_params(PurgeRevokedDevicePlanParamsOverrides::default()),
        ),
        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
            build_upgrade_custody_in_place_plan_params(
                UpgradeCustodyInPlacePlanParamsOverrides::default(),
            ),
        ),
        IdentityStageOperationPlanParams::RecoverIdentity(build_recover_identity_plan_params(
            RecoverIdentityPlanParamsOverrides::default(),
        )),
        IdentityStageOperationPlanParams::RotateAuthority(build_rotate_authority_plan_params(
            RotateAuthorityPlanParamsOverrides::default(),
        )),
    ];
    let bind_paymaster = IdentityStageOperationPlanParams::BindIdentity(
        build_bind_identity_plan_params(BindIdentityPlanParamsOverrides {
            submission_mode: Some(IdentitySubmissionMode::PaymasterSponsored),
            ..Default::default()
        }),
    );
    let bind_self_funded = IdentityStageOperationPlanParams::BindIdentity(
        build_bind_identity_plan_params(BindIdentityPlanParamsOverrides {
            submission_mode: Some(IdentitySubmissionMode::SelfFunded),
            ..Default::default()
        }),
    );

    // Act
    let variants_strictly_ascending = variants.windows(2).all(|pair| pair[0] < pair[1]);
    let single_field_ordered = bind_paymaster < bind_self_funded;

    // Assert
    assert!(variants_strictly_ascending);
    assert!(single_field_ordered);
} // operation_plan_params_order_follows_declared_variants_and_fields
