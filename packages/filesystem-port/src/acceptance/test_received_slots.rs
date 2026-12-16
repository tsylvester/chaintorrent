//! Unit tests for [`super::accept_filesystem_stage`] received-descriptor validation, identity-partition cross-slot agreement, memory-only secret exclusion, and atomic-write/secret/single-use slot mismatches.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleObjectRole};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, ContentShardingLayout, FilesystemDeclarationError,
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemInputSlot,
    FilesystemInputSlotFormsOverrides, FilesystemPathFormDescriptor,
    FilesystemStagePlanParamsOverrides, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};

use super::{
    AcceptFilesystemStageParamsOverrides, AcceptFilesystemStagePayloadOverrides,
    FilesystemCompositionRefusal, accept_filesystem_stage, build_accept_filesystem_stage_deps,
    build_accept_filesystem_stage_params, build_accept_filesystem_stage_payload,
};

/// Covers: SI-05, PR-04, BRANCH-ACCEPT-RECEIVED-PATH-FORM-INVALID
/// Contract: when payload.target_path_form.validate() fails, accept_filesystem_stage returns Err(FilesystemCompositionRefusal::Declaration(declaration_error)) before slot comparison.
/// Arrange: valid default ConfigurationStore declaration and stage plan, paired with three invalid incoming FilesystemPathFormDescriptor variants (zero depth, non-CtMerkle512 PlaintextCasStore, and SagaRun staging temp).
/// Act: evaluate accept_filesystem_stage for each invalid payload.target_path_form.
/// Assert: each case returns Err(Declaration(expected_declaration_error)) preserving the underlying FilesystemDeclarationError unchanged.
#[test]
fn accept_filesystem_stage_refuses_invalid_received_target_path_form() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let params = build_accept_filesystem_stage_params(&declaration, Default::default());
    let cases = [
        (
            "BRANCH-ACCEPT-RECEIVED-PATH-FORM-INVALID: zero depth NamedRelativeEntry",
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 0,
            },
            FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 },
        ),
        (
            "BRANCH-ACCEPT-RECEIVED-PATH-FORM-INVALID: non-CtMerkle512 PlaintextCasStore",
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
            FilesystemDeclarationError::PlaintextCasRequiresCtMerkle512TwoLevel {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
        ),
        (
            "BRANCH-ACCEPT-RECEIVED-PATH-FORM-INVALID: SagaRun SameVolumeStagingTemp",
            FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp,
        ),
    ];

    // Act & Assert
    for (label, invalid_path, expected_error) in cases {
        let payload =
            build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
                target_path_form: Some(invalid_path),
                ..Default::default()
            });
        // Act
        let result = accept_filesystem_stage(&deps, params, payload);
        // Assert
        assert_eq!(
            result,
            Err(FilesystemCompositionRefusal::Declaration(expected_error)),
            "{label}"
        );
    }
} // accept_filesystem_stage_refuses_invalid_received_target_path_form

/// Covers: SI-05, BRANCH-ACCEPT-TARGET-PATH-FORM-MISMATCH
/// Contract: when payload.target_path_form validates cleanly and differs from plan_params.expected_input_forms().target_path_form(), accept_filesystem_stage returns Err(TargetPathFormMismatch).
/// Arrange: default ConfigurationStore stage plan expecting NamedRelativeEntry(depth 4) and payload carrying valid NamedRelativeEntry(depth 2).
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(TargetPathFormMismatch { expected, received }).
#[test]
fn accept_filesystem_stage_refuses_target_path_form_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let params = build_accept_filesystem_stage_params(&declaration, Default::default());
    let expected_path = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 4,
    };
    let received_path = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 2,
    };
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        target_path_form: Some(received_path),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::TargetPathFormMismatch {
            expected: expected_path,
            received: received_path,
        })
    );
} // accept_filesystem_stage_refuses_target_path_form_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-PRINCIPAL-ID-FORM-MISMATCH
/// Contract: when payload.principal_id_form disagrees with the Option<PrincipalIdFormDescriptor> projected from target_path_form, accept_filesystem_stage returns Err(PrincipalIdFormMismatch).
/// Arrange: one IdentityPartitioned ConfigurationStore stage expecting Some(ProtocolBytes64) receiving Some(EvmBytes20), and one NamedRelativeEntry stage expecting None receiving Some(EvmBytes20).
/// Act: evaluate accept_filesystem_stage on both payloads.
/// Assert: both return Err(PrincipalIdFormMismatch { expected, received }).
#[test]
fn accept_filesystem_stage_refuses_principal_id_form_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let identity_path = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        optional_deployment_form: None,
        max_relative_depth: 3,
    };
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_path_forms: Some(BTreeSet::from([
            identity_path,
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 4,
            },
        ])),
        ..Default::default()
    });
    let identity_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(identity_path),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let identity_params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(identity_plan),
        },
    );
    let mismatched_identity_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            target_path_form: Some(identity_path),
            principal_id_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
            ..Default::default()
        });
    let default_params = build_accept_filesystem_stage_params(&declaration, Default::default());
    let unanchored_principal_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            principal_id_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
            ..Default::default()
        });

    // Act
    let identity_result =
        accept_filesystem_stage(&deps, identity_params, mismatched_identity_payload);
    let unanchored_result =
        accept_filesystem_stage(&deps, default_params, unanchored_principal_payload);

    // Assert
    assert_eq!(
        identity_result,
        Err(FilesystemCompositionRefusal::PrincipalIdFormMismatch {
            expected: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            received: Some(PrincipalIdFormDescriptor::EvmBytes20),
        })
    );
    assert_eq!(
        unanchored_result,
        Err(FilesystemCompositionRefusal::PrincipalIdFormMismatch {
            expected: None,
            received: Some(PrincipalIdFormDescriptor::EvmBytes20),
        })
    );
} // accept_filesystem_stage_refuses_principal_id_form_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-DEPLOYMENT-ID-FORM-MISMATCH
/// Contract: when payload.deployment_id_form disagrees with the Option<DeploymentIdFormDescriptor> projected from target_path_form, accept_filesystem_stage returns Err(DeploymentIdFormMismatch).
/// Arrange: IdentityPartitioned stage expecting Some(CanonicalBytes64) receiving None, and default NamedRelativeEntry stage expecting None receiving Some(CanonicalBytes64).
/// Act: evaluate accept_filesystem_stage on both payloads.
/// Assert: first returns Err(DeploymentIdFormMismatch { expected: Some(CanonicalBytes64), received: None }) and second returns Err(DeploymentIdFormMismatch { expected: None, received: Some(CanonicalBytes64) }).
#[test]
fn accept_filesystem_stage_refuses_deployment_id_form_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let partitioned_path = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        optional_deployment_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        max_relative_depth: 3,
    };
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_path_forms: Some(BTreeSet::from([
            partitioned_path,
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 4,
            },
        ])),
        ..Default::default()
    });
    let partitioned_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(partitioned_path),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let partitioned_params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(partitioned_plan),
        },
    );
    let missing_deployment_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            target_path_form: Some(partitioned_path),
            deployment_id_form: Some(None),
            ..Default::default()
        });
    let default_params = build_accept_filesystem_stage_params(&declaration, Default::default());
    let unexpected_deployment_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            deployment_id_form: Some(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
            ..Default::default()
        });

    // Act
    let missing_result =
        accept_filesystem_stage(&deps, partitioned_params, missing_deployment_payload);
    let unexpected_result =
        accept_filesystem_stage(&deps, default_params, unexpected_deployment_payload);

    // Assert
    assert_eq!(
        missing_result,
        Err(FilesystemCompositionRefusal::DeploymentIdFormMismatch {
            expected: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            received: None,
        })
    );
    assert_eq!(
        unexpected_result,
        Err(FilesystemCompositionRefusal::DeploymentIdFormMismatch {
            expected: None,
            received: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        })
    );
} // accept_filesystem_stage_refuses_deployment_id_form_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-PRINCIPAL-PERMISSION-FORM-MISMATCH
/// Contract: when payload.principal_permission_form differs from expected_input_forms().principal_permission_form(), accept_filesystem_stage returns Err(PrincipalPermissionFormMismatch).
/// Arrange: default ConfigurationStore stage plan expecting FileReadWrite and payload carrying ImmutableReadOnlyFile.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(PrincipalPermissionFormMismatch { expected: FileReadWrite, received: ImmutableReadOnlyFile }).
#[test]
fn accept_filesystem_stage_refuses_principal_permission_form_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let params = build_accept_filesystem_stage_params(&declaration, Default::default());
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        principal_permission_form: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            FilesystemCompositionRefusal::PrincipalPermissionFormMismatch {
                expected: PrincipalPermissionFormDescriptor::FileReadWrite,
                received: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            }
        )
    );
} // accept_filesystem_stage_refuses_principal_permission_form_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-MEMORY-ONLY-SECRET-REFUSED
/// Contract: MemoryOnly secret descriptors on secret_payload_form or single_use_input_form return Err(MemoryOnlySecretPersistence), attributing AtomicWritePayload ahead of SingleUseToken when both are present.
/// Arrange: default ConfigurationStore stage plan and three payloads carrying MemoryOnly PieceGroupKey on secret_payload_form, MemoryOnly DecryptedCredential on single_use_input_form, and both simultaneously.
/// Act: evaluate accept_filesystem_stage on all three payloads.
/// Assert: payload-only attributes AtomicWritePayload/PieceGroupKey, single-use-only attributes SingleUseToken/DecryptedCredential, and combined attributes AtomicWritePayload/PieceGroupKey first.
#[test]
fn accept_filesystem_stage_refuses_memory_only_secret_persistence() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let params = build_accept_filesystem_stage_params(&declaration, Default::default());
    let memory_payload_secret = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let memory_single_use = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    let payload_secret_only =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            secret_payload_form: Some(Some(memory_payload_secret)),
            ..Default::default()
        });
    let single_use_only =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            single_use_input_form: Some(Some(memory_single_use)),
            ..Default::default()
        });
    let both_present =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            secret_payload_form: Some(Some(memory_payload_secret)),
            single_use_input_form: Some(Some(memory_single_use)),
            ..Default::default()
        });

    // Act
    let payload_result = accept_filesystem_stage(&deps, params, payload_secret_only);
    let single_use_result = accept_filesystem_stage(&deps, params, single_use_only);
    let combined_result = accept_filesystem_stage(&deps, params, both_present);

    // Assert
    assert_eq!(
        payload_result,
        Err(FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
            slot: FilesystemInputSlot::AtomicWritePayload,
            material_kind: SecretMaterialKind::PieceGroupKey,
        })
    );
    assert_eq!(
        single_use_result,
        Err(FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
            slot: FilesystemInputSlot::SingleUseToken,
            material_kind: SecretMaterialKind::DecryptedCredential,
        })
    );
    assert_eq!(
        combined_result,
        Err(FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
            slot: FilesystemInputSlot::AtomicWritePayload,
            material_kind: SecretMaterialKind::PieceGroupKey,
        })
    );
} // accept_filesystem_stage_refuses_memory_only_secret_persistence

/// Covers: PR-04, BRANCH-ACCEPT-ATOMIC-WRITE-FORM-MISMATCH
/// Contract: when zero memory-only secrets appear and payload.atomic_write_form differs from expected_input_forms().atomic_write_form(), accept_filesystem_stage returns Err(AtomicWriteFormMismatch).
/// Arrange: default AtomicTempThenRenameWrite stage plan expecting Some(default_write) and payload carrying None on atomic_write_form.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(AtomicWriteFormMismatch { expected: Some(default_write), received: None }).
#[test]
fn accept_filesystem_stage_refuses_atomic_write_form_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let params = build_accept_filesystem_stage_params(&declaration, Default::default());
    let expected_write = build_atomic_write_form_descriptor(Default::default());
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        atomic_write_form: Some(None),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::AtomicWriteFormMismatch {
            expected: Some(expected_write),
            received: None,
        })
    );
} // accept_filesystem_stage_refuses_atomic_write_form_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-SECRET-PAYLOAD-FORM-MISMATCH
/// Contract: when payload.atomic_write_form matches and payload.secret_payload_form differs from the CustodyProtectedSecret projection, accept_filesystem_stage returns Err(SecretPayloadFormMismatch).
/// Arrange: CustodyKeyringStore stage expecting CustodyProtectedSecret(IdentitySigningKey, 32) receiving None, and default PublicOrAtRestCiphertext stage receiving Some(CustodyProtectedSecret(WrappingKey, 32)).
/// Act: evaluate accept_filesystem_stage on both payloads.
/// Assert: first returns Err(SecretPayloadFormMismatch { expected: Some(IdentitySigningKey), received: None }) and second returns Err(SecretPayloadFormMismatch { expected: None, received: Some(WrappingKey) }).
#[test]
fn accept_filesystem_stage_refuses_secret_payload_form_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let expected_secret = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let unexpected_secret = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let custody_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret {
            secret_form: expected_secret,
        }),
        ..Default::default()
    });
    let custody_declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        admitted_atomic_write_forms: Some(BTreeSet::from([custody_write])),
        ..Default::default()
    });
    let custody_path = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        max_relative_depth: 4,
    };
    let custody_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(custody_path),
                atomic_write_form: Some(Some(custody_write)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let custody_params = build_accept_filesystem_stage_params(
        &custody_declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(custody_plan),
        },
    );
    let missing_secret_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            target_path_form: Some(custody_path),
            atomic_write_form: Some(Some(custody_write)),
            secret_payload_form: Some(None),
            ..Default::default()
        });

    let public_declaration = build_filesystem_declaration(Default::default());
    let public_params =
        build_accept_filesystem_stage_params(&public_declaration, Default::default());
    let unexpected_secret_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            secret_payload_form: Some(Some(unexpected_secret)),
            ..Default::default()
        });

    // Act
    let missing_result = accept_filesystem_stage(&deps, custody_params, missing_secret_payload);
    let unexpected_result =
        accept_filesystem_stage(&deps, public_params, unexpected_secret_payload);

    // Assert
    assert_eq!(
        missing_result,
        Err(FilesystemCompositionRefusal::SecretPayloadFormMismatch {
            expected: Some(expected_secret),
            received: None,
        })
    );
    assert_eq!(
        unexpected_result,
        Err(FilesystemCompositionRefusal::SecretPayloadFormMismatch {
            expected: None,
            received: Some(unexpected_secret),
        })
    );
} // accept_filesystem_stage_refuses_secret_payload_form_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-SINGLE-USE-FORM-MISMATCH
/// Contract: when AtomicWritePayload descriptors match and payload.single_use_input_form differs from expected_input_forms().single_use_input_form(), accept_filesystem_stage returns Err(SingleUseFormMismatch).
/// Arrange: default ConfigurationStore stage plan expecting single_use_input_form == None and payload carrying a non-MemoryOnly PublicUnscoped SignedIntent token descriptor.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(SingleUseFormMismatch { expected: None, received: Some(unexpected_single_use) }).
#[test]
fn accept_filesystem_stage_refuses_single_use_form_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let params = build_accept_filesystem_stage_params(&declaration, Default::default());
    let unexpected_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        single_use_input_form: Some(Some(unexpected_single_use)),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::SingleUseFormMismatch {
            expected: None,
            received: Some(unexpected_single_use),
        })
    );
} // accept_filesystem_stage_refuses_single_use_form_mismatch
