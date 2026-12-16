//! Unit tests for [`super::FilesystemCompositionRefusal`] secret-free `Display` rendering and `std::error::Error::source` cause recovery.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use crate::declaration::{
    ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemDeclarationError,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlot, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemPathFormKind, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_finality_declaration,
};

use super::FilesystemCompositionRefusal;

/// Covers: SI-05, PR-04, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: Display on every FilesystemCompositionRefusal variant formats canonical identifier spellings, closed form-descriptor summaries, numeric bounds, or carried FilesystemDeclarationError text without reading or emitting raw secret bytes.
/// Arrange: build a SecretWrapper holding ASCII sentinel "RAW_SECRET_PAYLOAD_NEVER_LEAK!!", inspect its form_descriptor(), and construct all twenty-six FilesystemCompositionRefusal variants.
/// Act: render each variant via std::fmt::Display.
/// Assert: every rendered diagnostic contains its expected canonical identifier or bound text and omits "RAW_SECRET_PAYLOAD_NEVER_LEAK".
#[test]
fn filesystem_composition_refusal_display_renders_canonical_secret_free_diagnostics() {
    // Arrange
    let secret_sentinel = b"RAW_SECRET_PAYLOAD_NEVER_LEAK!!!";
    let secret_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: secret_sentinel.len(),
        }),
        secret_bytes: Some(secret_sentinel.to_vec()),
    });
    let inspected_secret_form = secret_wrapper.form_descriptor();
    let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let identity_path = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        optional_deployment_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        max_relative_depth: 3,
    };
    let write_form = build_atomic_write_form_descriptor(Default::default());
    let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 32,
    };
    let finality = build_filesystem_finality_declaration(Default::default());
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cases = [
        (
            FilesystemCompositionRefusal::HolderScopeMismatch {
                declared_scope: FilesystemHolderScope::CustodyKeyringStore,
                requested_scope: FilesystemHolderScope::ConfigurationStore,
            },
            "custody_keyring_store",
        ),
        (
            FilesystemCompositionRefusal::OperationNotAdmitted {
                member: FilesystemIdentifier::Os,
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                requested_operation: FilesystemOperationKind::RemoveScopedEntry,
            },
            "remove_scoped_entry",
        ),
        (
            FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
                requested_max_io_bytes: 65_536,
                member_max_supported_io_bytes: 4_096,
            },
            "65536",
        ),
        (
            FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
                requested_deadline_millis: 5_000,
                member_max_supported_deadline_millis: 1_000,
            },
            "5000",
        ),
        (
            FilesystemCompositionRefusal::IncompatiblePathFormForOperation {
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
                path_form_kind: FilesystemPathFormKind::SameVolumeStagingTemp,
            },
            "same_volume_staging_temp",
        ),
        (
            FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission {
                actual_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
            "file_read_write",
        ),
        (
            FilesystemCompositionRefusal::PathFormNotAdmitted {
                target_path_form: path_form,
            },
            "plaintext_cas_store",
        ),
        (
            FilesystemCompositionRefusal::PermissionFormNotAdmitted {
                permission_form: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
            },
            "project_config_read_write",
        ),
        (
            FilesystemCompositionRefusal::AtomicWriteFormNotAdmitted {
                atomic_write_form: write_form,
            },
            "provisional_backup_swap",
        ),
        (
            FilesystemCompositionRefusal::SingleUseFormNotAdmitted { single_use_form },
            "deployment_id",
        ),
        (
            FilesystemCompositionRefusal::FinalityNotAdmitted { finality },
            "compensable",
        ),
        (
            FilesystemCompositionRefusal::NestedCompensableFinalityOnSagaLeg {
                operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
            },
            "finalize_provisional_write",
        ),
        (
            FilesystemCompositionRefusal::CrashRepetitionNotAdmitted {
                operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
                policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            },
            "idempotent_target_convergence",
        ),
        (
            FilesystemCompositionRefusal::Declaration(
                FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp,
            ),
            "saga_run",
        ),
        (
            FilesystemCompositionRefusal::TargetPathFormMismatch {
                expected: path_form,
                received: identity_path,
            },
            "identity_partitioned",
        ),
        (
            FilesystemCompositionRefusal::PrincipalIdFormMismatch {
                expected: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                received: Some(PrincipalIdFormDescriptor::EvmBytes20),
            },
            "principal_id_evm_bytes20",
        ),
        (
            FilesystemCompositionRefusal::DeploymentIdFormMismatch {
                expected: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                received: None,
            },
            "deployment_id_bytes64",
        ),
        (
            FilesystemCompositionRefusal::PrincipalPermissionFormMismatch {
                expected: PrincipalPermissionFormDescriptor::FileReadWrite,
                received: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            },
            "immutable_read_only_file",
        ),
        (
            FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
                slot: FilesystemInputSlot::AtomicWritePayload,
                material_kind: inspected_secret_form.material_kind(),
            },
            "piece_group_key",
        ),
        (
            FilesystemCompositionRefusal::AtomicWriteFormMismatch {
                expected: Some(write_form),
                received: None,
            },
            "configuration_store",
        ),
        (
            FilesystemCompositionRefusal::SecretPayloadFormMismatch {
                expected: None,
                received: Some(inspected_secret_form),
            },
            "piece_group_key:memory_only:32B",
        ),
        (
            FilesystemCompositionRefusal::SingleUseFormMismatch {
                expected: None,
                received: Some(single_use_form),
            },
            "unscoped:public:deployment_id:32B",
        ),
        (
            FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement {
                deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                single_use_form,
            },
            "deployment_id_bytes64",
        ),
        (
            FilesystemCompositionRefusal::MerkleRootFormMismatch {
                expected: Some(merkle_form),
                received: None,
            },
            "ct_merkle_512_4k_v1",
        ),
        (
            FilesystemCompositionRefusal::InvalidExecutionScopeForOperation {
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                execution_scope: IdempotencyScopeKind::SagaRun,
            },
            "saga_run",
        ),
        (
            FilesystemCompositionRefusal::StagingTempScopeMismatch {
                path_scope: IdempotencyScopeKind::StageExecution,
                execution_scope: IdempotencyScopeKind::InnerFamilyCall,
            },
            "inner_family_call",
        ),
    ];

    // Act & Assert
    for (refusal, expected_fragment) in cases {
        // Act
        let rendered = refusal.to_string();
        // Assert
        assert!(
            rendered.contains(expected_fragment),
            "expected '{expected_fragment}' in '{rendered}'"
        );
        assert!(
            !rendered.contains("RAW_SECRET_PAYLOAD_NEVER_LEAK"),
            "Display leaked raw secret sentinel in '{rendered}'"
        );
    }
} // filesystem_composition_refusal_display_renders_canonical_secret_free_diagnostics

/// Covers: PR-04, BRANCH-REFUSAL-SOURCE-DECLARATION
/// Contract: std::error::Error::source on FilesystemCompositionRefusal::Declaration(inner) exposes Some(&inner) unchanged and satisfies Send + Sync + 'static.
/// Arrange: wrap FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 } inside FilesystemCompositionRefusal::Declaration and box as Box<dyn Error + Send + Sync + 'static>.
/// Act: query Error::source and downcast_ref::<FilesystemDeclarationError>().
/// Assert: downcast recovers Some(&FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 }).
#[test]
fn filesystem_composition_refusal_source_exposes_declaration_error() {
    // Arrange
    let inner = FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 };
    let boxed: Box<dyn Error + Send + Sync + 'static> =
        Box::new(FilesystemCompositionRefusal::Declaration(inner.clone()));

    // Act
    let recovered = boxed
        .source()
        .and_then(|cause| cause.downcast_ref::<FilesystemDeclarationError>());

    // Assert
    assert_eq!(recovered, Some(&inner));
} // filesystem_composition_refusal_source_exposes_declaration_error

/// Covers: SI-05, BRANCH-REFUSAL-SOURCE-NONE
/// Contract: std::error::Error::source returns None across all twenty-five local FilesystemCompositionRefusal variants.
/// Arrange: construct all twenty-five non-Declaration FilesystemCompositionRefusal variants.
/// Act: query Error::source on each variant.
/// Assert: every local variant returns None.
#[test]
fn filesystem_composition_refusal_source_returns_none_for_local_variants() {
    // Arrange
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 4,
    };
    let write_form = build_atomic_write_form_descriptor(Default::default());
    let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 32,
    };
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let finality = build_filesystem_finality_declaration(Default::default());
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let local_variants = [
        FilesystemCompositionRefusal::HolderScopeMismatch {
            declared_scope: FilesystemHolderScope::CustodyKeyringStore,
            requested_scope: FilesystemHolderScope::ConfigurationStore,
        },
        FilesystemCompositionRefusal::OperationNotAdmitted {
            member: FilesystemIdentifier::Os,
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            requested_operation: FilesystemOperationKind::RemoveScopedEntry,
        },
        FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
            requested_max_io_bytes: 65_536,
            member_max_supported_io_bytes: 4_096,
        },
        FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
            requested_deadline_millis: 5_000,
            member_max_supported_deadline_millis: 1_000,
        },
        FilesystemCompositionRefusal::IncompatiblePathFormForOperation {
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            path_form_kind: FilesystemPathFormKind::SameVolumeStagingTemp,
        },
        FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission {
            actual_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        },
        FilesystemCompositionRefusal::PathFormNotAdmitted {
            target_path_form: path_form,
        },
        FilesystemCompositionRefusal::PermissionFormNotAdmitted {
            permission_form: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
        },
        FilesystemCompositionRefusal::AtomicWriteFormNotAdmitted {
            atomic_write_form: write_form,
        },
        FilesystemCompositionRefusal::SingleUseFormNotAdmitted { single_use_form },
        FilesystemCompositionRefusal::FinalityNotAdmitted { finality },
        FilesystemCompositionRefusal::NestedCompensableFinalityOnSagaLeg {
            operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
        },
        FilesystemCompositionRefusal::CrashRepetitionNotAdmitted {
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        },
        FilesystemCompositionRefusal::TargetPathFormMismatch {
            expected: path_form,
            received: path_form,
        },
        FilesystemCompositionRefusal::PrincipalIdFormMismatch {
            expected: None,
            received: Some(PrincipalIdFormDescriptor::EvmBytes20),
        },
        FilesystemCompositionRefusal::DeploymentIdFormMismatch {
            expected: None,
            received: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        },
        FilesystemCompositionRefusal::PrincipalPermissionFormMismatch {
            expected: PrincipalPermissionFormDescriptor::FileReadWrite,
            received: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        },
        FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
            slot: FilesystemInputSlot::AtomicWritePayload,
            material_kind: SecretMaterialKind::PieceGroupKey,
        },
        FilesystemCompositionRefusal::AtomicWriteFormMismatch {
            expected: Some(write_form),
            received: None,
        },
        FilesystemCompositionRefusal::SecretPayloadFormMismatch {
            expected: Some(secret_form),
            received: None,
        },
        FilesystemCompositionRefusal::SingleUseFormMismatch {
            expected: None,
            received: Some(single_use_form),
        },
        FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement {
            deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            single_use_form,
        },
        FilesystemCompositionRefusal::MerkleRootFormMismatch {
            expected: Some(merkle_form),
            received: None,
        },
        FilesystemCompositionRefusal::InvalidExecutionScopeForOperation {
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            execution_scope: IdempotencyScopeKind::SagaRun,
        },
        FilesystemCompositionRefusal::StagingTempScopeMismatch {
            path_scope: IdempotencyScopeKind::StageExecution,
            execution_scope: IdempotencyScopeKind::InnerFamilyCall,
        },
    ];

    // Act & Assert
    for refusal in &local_variants {
        // Act
        let cause = refusal.source();
        // Assert
        assert!(cause.is_none());
    }
} // filesystem_composition_refusal_source_returns_none_for_local_variants
