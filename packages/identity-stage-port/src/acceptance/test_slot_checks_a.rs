//! Unit tests covering submission-mode, principal, signed-intent, handshake, and device-key slot refusals in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    AdmitDevicePlanParamsOverrides, BindIdentityInputFormsOverrides,
    DeviceMutationInputFormsOverrides, IdentityCustodyCapability, IdentityStageInputFormBundle,
    IdentityStageInputSlot, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOperationPlanParams, IdentityStagePlanParametersConstructorParamsOverrides,
    IdentitySubmissionMode, PurgeRevokedDeviceInputFormsOverrides,
    PurgeRevokedDevicePlanParamsOverrides, RotateAuthorityInputFormsOverrides,
    RotateAuthorityPlanParamsOverrides, build_admit_device_plan_params,
    build_bind_identity_input_forms, build_device_mutation_input_forms,
    build_identity_stage_member_declaration, build_identity_stage_plan_parameters,
    build_purge_revoked_device_input_forms, build_purge_revoked_device_plan_params,
    build_rotate_authority_input_forms, build_rotate_authority_plan_params,
};

use super::admit_identity_stage_composition;
use super::interface::IdentityStageCompositionRefusal;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

/// Covers: IC-05, LC-13, BRANCH-ACCEPTANCE-SUBMISSION-MODE-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses an intent-bearing operation whose submission_mode is absent from declaration.accepted_submission_modes().
/// Arrange: declaration accepting only SelfFunded paired with a BindIdentity plan requesting PaymasterSponsored.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(SubmissionModeNotAccepted { submission_mode: PaymasterSponsored }).
#[test]
fn refuses_submission_mode_not_accepted_by_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_submission_modes: Some(BTreeSet::from([IdentitySubmissionMode::SelfFunded])),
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
        Err(IdentityStageCompositionRefusal::SubmissionModeNotAccepted {
            submission_mode: IdentitySubmissionMode::PaymasterSponsored,
        })
    );
} // refuses_submission_mode_not_accepted_by_declaration

/// Covers: IC-05, IW-05, IW-06, LC-13, BRANCH-ACCEPTANCE-PRINCIPAL-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses Principal and SuccessorPrincipal slot descriptors disagreeing with expected_principal_form().
/// Arrange: Evm BindIdentity with ProtocolBytes64 Principal, and ChainPq RotateAuthority with EvmBytes20 SuccessorPrincipal.
/// Act: invoke admit_identity_stage_composition on both fixtures.
/// Assert: returns Err(PrincipalFormMismatch) naming Principal and SuccessorPrincipal with exact expected and actual forms.
#[test]
fn refuses_principal_and_successor_principal_form_mismatch() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let bind_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let bind_params = build_identity_stage_acceptance_params(
        &decl,
        &bind_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            )),
        },
    );
    let rotate_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                build_rotate_authority_plan_params(RotateAuthorityPlanParamsOverrides::default()),
            )),
            ..Default::default()
        },
    );
    let rotate_params = build_identity_stage_acceptance_params(
        &decl,
        &rotate_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::RotateAuthority(
                build_rotate_authority_input_forms(RotateAuthorityInputFormsOverrides {
                    current_authority_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    successor_authority_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..Default::default()
                }),
            )),
        },
    );

    // Act
    let bind_actual = admit_identity_stage_composition(bind_params);
    let rotate_actual = admit_identity_stage_composition(rotate_params);

    // Assert
    assert_eq!(
        bind_actual,
        Err(IdentityStageCompositionRefusal::PrincipalFormMismatch {
            slot: IdentityStageInputSlot::Principal,
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        rotate_actual,
        Err(IdentityStageCompositionRefusal::PrincipalFormMismatch {
            slot: IdentityStageInputSlot::SuccessorPrincipal,
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
} // refuses_principal_and_successor_principal_form_mismatch

/// Covers: IC-05, IW-07, LC-13, BRANCH-ACCEPTANCE-SIGNED-INTENT-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses a SignedIntent slot disagreeing with plan_params.expected_signed_intent_form().
/// Arrange: Evm BindIdentity plan paired with PqNativeMlDsa87 signed_intent_form.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(SignedIntentFormMismatch { expected_form: EvmEip712, actual_form: PqNativeMlDsa87 }).
#[test]
fn refuses_signed_intent_form_mismatch() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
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
        Err(IdentityStageCompositionRefusal::SignedIntentFormMismatch {
            expected_form: SignedIntentFormDescriptor::EvmEip712,
            actual_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })
    );
} // refuses_signed_intent_form_mismatch

/// Covers: IC-05, LC-13, BRANCH-ACCEPTANCE-SIGNED-INTENT-FORM-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses an aligned SignedIntent slot absent from declaration.accepted_intent_forms().
/// Arrange: declaration accepting only PqNativeMlDsa87 paired with an Evm BindIdentity plan and EvmEip712 signed_intent_form.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(SignedIntentFormNotAccepted { form: EvmEip712 }).
#[test]
fn refuses_signed_intent_form_not_accepted_by_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::PqNativeMlDsa87,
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
        Err(
            IdentityStageCompositionRefusal::SignedIntentFormNotAccepted {
                form: SignedIntentFormDescriptor::EvmEip712,
            }
        )
    );
} // refuses_signed_intent_form_not_accepted_by_declaration

/// Covers: IC-05, IW-03, BRANCH-ACCEPTANCE-HANDSHAKE-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses a BindIdentity HandshakeKeyCommitment slot disagreeing with bind_params.handshake_form.
/// Arrange: BindIdentity plan expecting PostQuantumOrHybridHandshake paired with LaunchStageHandshake input form.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(HandshakeFormMismatch { slot: HandshakeKeyCommitment, expected_form: PostQuantumOrHybridHandshake, actual_form: LaunchStageHandshake }).
#[test]
fn refuses_bind_identity_handshake_form_mismatch() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    handshake_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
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
        Err(IdentityStageCompositionRefusal::HandshakeFormMismatch {
            slot: IdentityStageInputSlot::HandshakeKeyCommitment,
            expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        })
    );
} // refuses_bind_identity_handshake_form_mismatch

/// Covers: IW-05, EC-04, LC-13, X33, BRANCH-ACCEPTANCE-HANDSHAKE-FORM-DISALLOWED-FOR-CHAIN
/// Contract: admit_identity_stage_composition refuses non-PostQuantumOrHybridHandshake DeviceKeyCommitment forms on ChainPq for AdmitDevice, RescopeDevice, RevokeDevice, and PurgeRevokedDeviceLocalState.
/// Arrange: ChainPq plans for AdmitDevice and PurgeRevokedDeviceLocalState paired with LaunchStageHandshake on DeviceKeyCommitment.
/// Act: invoke admit_identity_stage_composition on both fixtures.
/// Assert: both return Err(HandshakeFormDisallowedForChainForms { slot: DeviceKeyCommitment, chain_forms: ChainPq, form: LaunchStageHandshake }).
#[test]
fn refuses_non_pq_device_key_commitment_form_on_chain_pq() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let admit_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                build_admit_device_plan_params(AdmitDevicePlanParamsOverrides::default()),
            )),
            ..Default::default()
        },
    );
    let admit_params = build_identity_stage_acceptance_params(
        &decl,
        &admit_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::AdmitDevice(
                build_device_mutation_input_forms(DeviceMutationInputFormsOverrides {
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    device_key_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                }),
            )),
        },
    );
    let purge_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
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
    let purge_params = build_identity_stage_acceptance_params(
        &decl,
        &purge_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_input_forms(PurgeRevokedDeviceInputFormsOverrides {
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    device_key_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    revocation_tier: None,
                }),
            )),
        },
    );

    // Act
    let admit_actual = admit_identity_stage_composition(admit_params);
    let purge_actual = admit_identity_stage_composition(purge_params);

    // Assert
    let expected = Err(
        IdentityStageCompositionRefusal::HandshakeFormDisallowedForChainForms {
            slot: IdentityStageInputSlot::DeviceKeyCommitment,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        },
    );
    assert_eq!(admit_actual, expected);
    assert_eq!(purge_actual, expected);
} // refuses_non_pq_device_key_commitment_form_on_chain_pq

/// Covers: LC-13, X33, BRANCH-ACCEPTANCE-DEVICE-KEY-FORM-DISALLOWS-SCHEME
/// Contract: admit_identity_stage_composition refuses a DeviceKeyCommitment slot form that does not admit the planned target_device_scheme.
/// Arrange: Evm AdmitDevice plan targeting Secp256k1 paired with PostQuantumOrHybridHandshake on DeviceKeyCommitment.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(DeviceKeyFormDisallowsTargetScheme { form: PostQuantumOrHybridHandshake, target_scheme: Secp256k1 }).
#[test]
fn refuses_device_key_form_disallowing_target_scheme() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                build_admit_device_plan_params(AdmitDevicePlanParamsOverrides {
                    target_device_scheme: Some(SignatureSchemeId::Secp256k1),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::AdmitDevice(
                build_device_mutation_input_forms(DeviceMutationInputFormsOverrides {
                    device_key_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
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
            IdentityStageCompositionRefusal::DeviceKeyFormDisallowsTargetScheme {
                form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                target_scheme: SignatureSchemeId::Secp256k1,
            }
        )
    );
} // refuses_device_key_form_disallowing_target_scheme

/// Covers: IC-05, IW-03, EC-04, LC-13, BRANCH-ACCEPTANCE-HANDSHAKE-FORM-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses HandshakeKeyCommitment and DeviceKeyCommitment forms absent from declaration.accepted_handshake_forms().
/// Arrange: declaration accepting only LaunchStageHandshake paired with PostQuantumOrHybridHandshake on BindIdentity and PurgeRevokedDeviceLocalState.
/// Act: invoke admit_identity_stage_composition on both fixtures.
/// Assert: returns Err(HandshakeFormNotAccepted) naming HandshakeKeyCommitment and DeviceKeyCommitment respectively.
#[test]
fn refuses_handshake_and_device_key_forms_not_accepted_by_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_handshake_forms: Some(BTreeSet::from([
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ])),
            ..Default::default()
        },
    );
    let bind_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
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

    // Act
    let bind_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &bind_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let purge_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &purge_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(
        bind_actual,
        Err(IdentityStageCompositionRefusal::HandshakeFormNotAccepted {
            slot: IdentityStageInputSlot::HandshakeKeyCommitment,
            form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        })
    );
    assert_eq!(
        purge_actual,
        Err(IdentityStageCompositionRefusal::HandshakeFormNotAccepted {
            slot: IdentityStageInputSlot::DeviceKeyCommitment,
            form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        })
    );
} // refuses_handshake_and_device_key_forms_not_accepted_by_declaration
