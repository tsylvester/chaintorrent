//! Unit tests covering declaration-vs-plan operation, role, wrapping-protection, KDF, and user-presence refusals for [`super::accept_custody`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyInputFormDescriptor, CustodyKdfProfile,
    CustodyMemberDeclarationOverrides, CustodyOperationKind, CustodyRecordKind,
    CustodyStagePlanParamsOverrides, CustodyUserPresenceMode, DeviceAdmissionCapability,
    DeviceRole, MultiDeviceCustodyMode, RecipientEnvelopeAlgebra, WrappingKeyProtectionKind,
    build_custody_member_declaration, build_custody_stage_plan_params,
};

use super::{
    CustodyAcceptanceDepsOverrides, CustodyAcceptanceParamsOverrides,
    CustodyAcceptancePayloadOverrides, CustodyCompositionRefusal, accept_custody,
    build_custody_acceptance_deps, build_custody_acceptance_params,
    build_custody_acceptance_payload,
};

/// Covers: IC-05, IW-02, BRANCH-REFUSE-UNSUPPORTED-OPERATION
/// Contract: accept_custody returns UnsupportedOperation when plan_params's CustodyOperationKind is absent from declaration's supported_operations.
/// Arrange: declaration supporting only ReadCustodiedMaterial paired with a ProvisionRootAuthority plan and payload.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedOperation { identifier: Keyring, operation: ProvisionRootAuthority }).
#[test]
fn refuses_unsupported_operation() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_operations: Some(BTreeSet::from([
            CustodyOperationKind::ReadCustodiedMaterial,
        ])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides::default());

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnsupportedOperation {
            identifier: CustodyIdentifier::Keyring,
            operation: CustodyOperationKind::ProvisionRootAuthority,
        })
    );
} // refuses_unsupported_operation

/// Covers: IC-05, BRANCH-REFUSE-OPERATION-KIND-MISMATCH
/// Contract: accept_custody returns OperationKindMismatch when payload.input_form.operation_kind() disagrees with plan_params.operation_kind().
/// Arrange: ProvisionRootAuthority plan paired with a ReadCustodiedMaterial input form.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::OperationKindMismatch { planned_operation: ProvisionRootAuthority, input_operation: ReadCustodiedMaterial }).
#[test]
fn refuses_operation_kind_mismatch() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides::default());
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(CustodyInputFormDescriptor::ReadCustodiedMaterial {
            device_role: DeviceRole::Root,
            blob_version: CustodyBlobVersion::V1,
            record_kind: CustodyRecordKind::HolderSeed,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::OperationKindMismatch {
            planned_operation: CustodyOperationKind::ProvisionRootAuthority,
            input_operation: CustodyOperationKind::ReadCustodiedMaterial,
        })
    );
} // refuses_operation_kind_mismatch

/// Covers: IC-05, IW-02, IW-05, BRANCH-REFUSE-UNSUPPORTED-DEVICE-ROLE
/// Contract: accept_custody returns UnsupportedDeviceRole when plan_params's DeviceRole is absent from declaration's supported_device_roles.
/// Arrange: SingleRootOnly declaration supporting only DeviceRole::Root paired with a DeviceRole::Reader ProvisionDeviceAndEnvelopeSecrets plan and payload.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedDeviceRole { identifier: Keyring, device_role: Reader }).
#[test]
fn refuses_unsupported_device_role() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_device_roles: Some(BTreeSet::from([DeviceRole::Root])),
        multi_device_mode: Some(MultiDeviceCustodyMode::SingleRootOnly),
        device_admission: Some(DeviceAdmissionCapability::Disabled),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Reader),
                operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
                ..Default::default()
            },
        )),
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(
            CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
            },
        ),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnsupportedDeviceRole {
            identifier: CustodyIdentifier::Keyring,
            device_role: DeviceRole::Reader,
        })
    );
} // refuses_unsupported_device_role

/// Covers: IC-05, IW-05, BRANCH-REFUSE-DEVICE-ROLE-MISMATCH
/// Contract: accept_custody returns DeviceRoleMismatch when payload.input_form.required_device_role() disagrees with plan_params.device_role().
/// Arrange: Root ProvisionDeviceAndEnvelopeSecrets plan paired with a Reader ProvisionDeviceAndEnvelopeSecrets input form.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::DeviceRoleMismatch { planned_role: Root, input_role: Reader }).
#[test]
fn refuses_device_role_mismatch() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides {
        input_form: Some(
            CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                device_role: DeviceRole::Reader,
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
            },
        ),
        ..Default::default()
    });

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::DeviceRoleMismatch {
            planned_role: DeviceRole::Root,
            input_role: DeviceRole::Reader,
        })
    );
} // refuses_device_role_mismatch

/// Covers: IC-05, IW-02, BRANCH-REFUSE-UNSUPPORTED-WRAPPING-PROTECTION
/// Contract: accept_custody returns UnsupportedWrappingProtection when plan_params's WrappingKeyProtectionKind is absent from supported_wrapping_protections.
/// Arrange: declaration supporting only OsNativeKeystore paired with a HardwareSecurityModule plan.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedWrappingProtection { identifier: Keyring, wrapping_key_protection: HardwareSecurityModule }).
#[test]
fn refuses_unsupported_wrapping_protection() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_wrapping_protections: Some(BTreeSet::from([
            WrappingKeyProtectionKind::OsNativeKeystore,
        ])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                wrapping_key_protection: Some(WrappingKeyProtectionKind::HardwareSecurityModule),
                ..Default::default()
            },
        )),
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides::default());

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnsupportedWrappingProtection {
            identifier: CustodyIdentifier::Keyring,
            wrapping_key_protection: WrappingKeyProtectionKind::HardwareSecurityModule,
        })
    );
} // refuses_unsupported_wrapping_protection

/// Covers: IC-05, IW-02, BRANCH-REFUSE-UNSUPPORTED-KDF-PROFILE
/// Contract: accept_custody returns UnsupportedKdfProfile when plan_params's CustodyKdfProfile is absent from supported_kdf_profiles.
/// Arrange: declaration supporting only Kmac256Sp800_185 paired with a Blake3Keyed plan.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedKdfProfile { identifier: Keyring, kdf_profile: Blake3Keyed }).
#[test]
fn refuses_unsupported_kdf_profile() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_kdf_profiles: Some(BTreeSet::from([CustodyKdfProfile::Kmac256Sp800_185])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                kdf_profile: Some(CustodyKdfProfile::Blake3Keyed),
                ..Default::default()
            },
        )),
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides::default());

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnsupportedKdfProfile {
            identifier: CustodyIdentifier::Keyring,
            kdf_profile: CustodyKdfProfile::Blake3Keyed,
        })
    );
} // refuses_unsupported_kdf_profile

/// Covers: IC-05, IW-02, BRANCH-REFUSE-UNSUPPORTED-USER-PRESENCE-MODE
/// Contract: accept_custody returns UnsupportedUserPresenceMode when plan_params's CustodyUserPresenceMode is absent from supported_user_presence_modes.
/// Arrange: declaration supporting only InteractiveDaemonConfirmation paired with a KeystoreAndDaemonPrompt plan.
/// Act: call accept_custody.
/// Assert: returns Err(CustodyCompositionRefusal::UnsupportedUserPresenceMode { identifier: Keyring, user_presence_mode: KeystoreAndDaemonPrompt }).
#[test]
fn refuses_unsupported_user_presence_mode() {
    // Arrange
    let deps = build_custody_acceptance_deps(CustodyAcceptanceDepsOverrides);
    let declaration = build_custody_member_declaration(CustodyMemberDeclarationOverrides {
        supported_user_presence_modes: Some(BTreeSet::from([
            CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        ])),
        ..Default::default()
    });
    let params = build_custody_acceptance_params(CustodyAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                user_presence_mode: Some(CustodyUserPresenceMode::KeystoreAndDaemonPrompt),
                ..Default::default()
            },
        )),
    });
    let payload = build_custody_acceptance_payload(CustodyAcceptancePayloadOverrides::default());

    // Act
    let result = accept_custody(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(CustodyCompositionRefusal::UnsupportedUserPresenceMode {
            identifier: CustodyIdentifier::Keyring,
            user_presence_mode: CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
        })
    );
} // refuses_unsupported_user_presence_mode
