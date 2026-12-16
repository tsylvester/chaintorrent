//! Unit tests for [`super::FilesystemCompositionRefusal::offending_slot`] attribution and `test-support` builders and [`super::mock_accept_filesystem_stage`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, ContentShardingLayout,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationError, FilesystemDeclarationOverrides,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlot, FilesystemOperationKind,
    FilesystemOutputFormDescriptorOverrides, FilesystemPathFormDescriptor, FilesystemPathFormKind,
    FilesystemStagePlanParamsOverrides, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_finality_declaration, build_filesystem_output_form_descriptor,
    build_filesystem_stage_plan_params,
};

use super::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageDepsOverrides, AcceptFilesystemStageFn,
    AcceptFilesystemStageParamsOverrides, AcceptFilesystemStagePayloadOverrides,
    FilesystemCompositionRefusal, accept_filesystem_stage, build_accept_filesystem_stage_deps,
    build_accept_filesystem_stage_params, build_accept_filesystem_stage_payload,
    mock_accept_filesystem_stage,
};

/// Covers: SI-05, PR-04, BRANCH-REFUSAL-OFFENDING-SLOT-ATTRIBUTED
/// Contract: offending_slot() returns Some(FilesystemInputSlot) matching the owning slot on every slot-attributable variant of FilesystemCompositionRefusal.
/// Arrange: construct all eighteen slot-attributable FilesystemCompositionRefusal variants (plus SingleUseToken attribution on MemoryOnlySecretPersistence).
/// Act: evaluate offending_slot() on each variant.
/// Assert: every variant returns Some(expected_slot) matching TargetPath, PrincipalPermission, AtomicWritePayload, SingleUseToken, or MerkleCommitmentRoot.
#[test]
fn filesystem_composition_refusal_projects_offending_slot_for_slot_attributable_variants() {
    // Arrange
    let path_a = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 2,
    };
    let path_b = FilesystemPathFormDescriptor::NamedRelativeEntry {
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
    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cases = [
        (
            "Declaration -> TargetPath",
            FilesystemCompositionRefusal::Declaration(
                FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 },
            ),
            FilesystemInputSlot::TargetPath,
        ),
        (
            "IncompatiblePathFormForOperation -> TargetPath",
            FilesystemCompositionRefusal::IncompatiblePathFormForOperation {
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
                path_form_kind: FilesystemPathFormKind::SameVolumeStagingTemp,
            },
            FilesystemInputSlot::TargetPath,
        ),
        (
            "PathFormNotAdmitted -> TargetPath",
            FilesystemCompositionRefusal::PathFormNotAdmitted {
                target_path_form: path_a,
            },
            FilesystemInputSlot::TargetPath,
        ),
        (
            "TargetPathFormMismatch -> TargetPath",
            FilesystemCompositionRefusal::TargetPathFormMismatch {
                expected: path_a,
                received: path_b,
            },
            FilesystemInputSlot::TargetPath,
        ),
        (
            "PrincipalIdFormMismatch -> TargetPath",
            FilesystemCompositionRefusal::PrincipalIdFormMismatch {
                expected: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                received: Some(PrincipalIdFormDescriptor::EvmBytes20),
            },
            FilesystemInputSlot::TargetPath,
        ),
        (
            "DeploymentIdFormMismatch -> TargetPath",
            FilesystemCompositionRefusal::DeploymentIdFormMismatch {
                expected: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                received: None,
            },
            FilesystemInputSlot::TargetPath,
        ),
        (
            "StagingTempScopeMismatch -> TargetPath",
            FilesystemCompositionRefusal::StagingTempScopeMismatch {
                path_scope: IdempotencyScopeKind::StageExecution,
                execution_scope: IdempotencyScopeKind::InnerFamilyCall,
            },
            FilesystemInputSlot::TargetPath,
        ),
        (
            "DirectoryOperationRequiresDirectoryPermission -> PrincipalPermission",
            FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission {
                actual_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
            FilesystemInputSlot::PrincipalPermission,
        ),
        (
            "PermissionFormNotAdmitted -> PrincipalPermission",
            FilesystemCompositionRefusal::PermissionFormNotAdmitted {
                permission_form: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
            },
            FilesystemInputSlot::PrincipalPermission,
        ),
        (
            "PrincipalPermissionFormMismatch -> PrincipalPermission",
            FilesystemCompositionRefusal::PrincipalPermissionFormMismatch {
                expected: PrincipalPermissionFormDescriptor::FileReadWrite,
                received: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            },
            FilesystemInputSlot::PrincipalPermission,
        ),
        (
            "AtomicWriteFormNotAdmitted -> AtomicWritePayload",
            FilesystemCompositionRefusal::AtomicWriteFormNotAdmitted {
                atomic_write_form: write_form,
            },
            FilesystemInputSlot::AtomicWritePayload,
        ),
        (
            "AtomicWriteFormMismatch -> AtomicWritePayload",
            FilesystemCompositionRefusal::AtomicWriteFormMismatch {
                expected: Some(write_form),
                received: None,
            },
            FilesystemInputSlot::AtomicWritePayload,
        ),
        (
            "SecretPayloadFormMismatch -> AtomicWritePayload",
            FilesystemCompositionRefusal::SecretPayloadFormMismatch {
                expected: Some(secret_form),
                received: None,
            },
            FilesystemInputSlot::AtomicWritePayload,
        ),
        (
            "MemoryOnlySecretPersistence(AtomicWritePayload) -> AtomicWritePayload",
            FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
                slot: FilesystemInputSlot::AtomicWritePayload,
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
            FilesystemInputSlot::AtomicWritePayload,
        ),
        (
            "SingleUseFormNotAdmitted -> SingleUseToken",
            FilesystemCompositionRefusal::SingleUseFormNotAdmitted { single_use_form },
            FilesystemInputSlot::SingleUseToken,
        ),
        (
            "SingleUseFormMismatch -> SingleUseToken",
            FilesystemCompositionRefusal::SingleUseFormMismatch {
                expected: None,
                received: Some(single_use_form),
            },
            FilesystemInputSlot::SingleUseToken,
        ),
        (
            "SingleUseDeploymentFormDisagreement -> SingleUseToken",
            FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement {
                deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                single_use_form,
            },
            FilesystemInputSlot::SingleUseToken,
        ),
        (
            "MemoryOnlySecretPersistence(SingleUseToken) -> SingleUseToken",
            FilesystemCompositionRefusal::MemoryOnlySecretPersistence {
                slot: FilesystemInputSlot::SingleUseToken,
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
            FilesystemInputSlot::SingleUseToken,
        ),
        (
            "MerkleRootFormMismatch -> MerkleCommitmentRoot",
            FilesystemCompositionRefusal::MerkleRootFormMismatch {
                expected: Some(merkle_form),
                received: None,
            },
            FilesystemInputSlot::MerkleCommitmentRoot,
        ),
    ];

    // Act & Assert
    for (label, refusal, expected_slot) in cases {
        // Act
        let slot = refusal.offending_slot();
        // Assert
        assert_eq!(slot, Some(expected_slot), "{label}");
    }
} // filesystem_composition_refusal_projects_offending_slot_for_slot_attributable_variants

/// Covers: SI-05, BRANCH-REFUSAL-OFFENDING-SLOT-NONE
/// Contract: offending_slot() returns None on every member-wide or stage-wide variant of FilesystemCompositionRefusal.
/// Arrange: construct all eight member-wide and stage-wide FilesystemCompositionRefusal variants.
/// Act: evaluate offending_slot() on each variant.
/// Assert: every variant returns None.
#[test]
fn filesystem_composition_refusal_returns_none_for_stage_wide_variants() {
    // Arrange
    let finality = build_filesystem_finality_declaration(Default::default());
    let cases = [
        (
            "HolderScopeMismatch",
            FilesystemCompositionRefusal::HolderScopeMismatch {
                declared_scope: FilesystemHolderScope::CustodyKeyringStore,
                requested_scope: FilesystemHolderScope::ConfigurationStore,
            },
        ),
        (
            "OperationNotAdmitted",
            FilesystemCompositionRefusal::OperationNotAdmitted {
                member: FilesystemIdentifier::Os,
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                requested_operation: FilesystemOperationKind::RemoveScopedEntry,
            },
        ),
        (
            "IoBytesExceedMemberCeiling",
            FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
                requested_max_io_bytes: 65_536,
                member_max_supported_io_bytes: 4_096,
            },
        ),
        (
            "DeadlineExceedsMemberCeiling",
            FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
                requested_deadline_millis: 5_000,
                member_max_supported_deadline_millis: 1_000,
            },
        ),
        (
            "FinalityNotAdmitted",
            FilesystemCompositionRefusal::FinalityNotAdmitted { finality },
        ),
        (
            "NestedCompensableFinalityOnSagaLeg",
            FilesystemCompositionRefusal::NestedCompensableFinalityOnSagaLeg {
                operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
            },
        ),
        (
            "CrashRepetitionNotAdmitted",
            FilesystemCompositionRefusal::CrashRepetitionNotAdmitted {
                operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
                policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            },
        ),
        (
            "InvalidExecutionScopeForOperation",
            FilesystemCompositionRefusal::InvalidExecutionScopeForOperation {
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                execution_scope: IdempotencyScopeKind::SagaRun,
            },
        ),
    ];

    // Act & Assert
    for (label, refusal) in cases {
        // Act
        let slot = refusal.offending_slot();
        // Assert
        assert_eq!(slot, None, "{label}");
    }
} // filesystem_composition_refusal_returns_none_for_stage_wide_variants

/// Covers: SI-05, PR-04, BRANCH-TEST-SUPPORT-BUILDERS-AND-FUNCTION-MOCK
/// Contract: test-support builders construct aligned default and override-customized AcceptFilesystemStageDeps, AcceptFilesystemStageParams, and AcceptFilesystemStagePayload instances, and mock_accept_filesystem_stage implements AcceptFilesystemStageFn returning Ok(FilesystemOutputFormDescriptor).
/// Arrange: build default deps/declaration/params/payload, a custom Resumable-only PlaintextCasStore declaration, an override-customized stage plan and payload, and bind mock_accept_filesystem_stage to AcceptFilesystemStageFn.
/// Act: evaluate accept_filesystem_stage over both built arrangements and invoke mock_accept_filesystem_stage through the AcceptFilesystemStageFn function pointer.
/// Assert: built deps equals AcceptFilesystemStageDeps, default and custom-aligned arrangements succeed via accept_filesystem_stage, override fields take effect, and mock_accept_filesystem_stage returns Ok(build_filesystem_output_form_descriptor(Default::default())).
#[test]
fn test_support_builders_and_mock_accept_filesystem_stage_align_with_declarations() {
    // Arrange
    let default_deps_overrides: AcceptFilesystemStageDepsOverrides = Default::default();
    let deps = build_accept_filesystem_stage_deps(default_deps_overrides);
    let default_declaration = build_filesystem_declaration(Default::default());
    let default_params =
        build_accept_filesystem_stage_params(&default_declaration, Default::default());
    let default_payload = build_accept_filesystem_stage_payload(Default::default());

    let cas_path = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let cas_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        max_payload_bytes: Some(8_192),
        ..Default::default()
    });
    let cas_resumable =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            ),
            ..Default::default()
        });
    let custom_cas_declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ])),
        admitted_path_forms: Some(BTreeSet::from([cas_path])),
        admitted_permission_forms: Some(BTreeSet::from([
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        ])),
        admitted_atomic_write_forms: Some(BTreeSet::from([cas_write])),
        admitted_finality_declarations: Some(BTreeSet::from([cas_resumable])),
        max_supported_io_bytes: Some(8_192),
        max_supported_deadline_millis: Some(2_000),
        ..Default::default()
    });
    let aligned_cas_params =
        build_accept_filesystem_stage_params(&custom_cas_declaration, Default::default());
    let aligned_cas_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            target_path_form: Some(cas_path),
            atomic_write_form: Some(Some(cas_write)),
            execution_scope_kind: Some(Some(IdempotencyScopeKind::InnerFamilyCall)),
            ..Default::default()
        });

    let read_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        ..Default::default()
    });
    let overridden_params = build_accept_filesystem_stage_params(
        &default_declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(read_plan),
        },
    );
    let accept_fn: AcceptFilesystemStageFn = mock_accept_filesystem_stage;

    // Act
    let default_admitted = accept_filesystem_stage(&deps, default_params, default_payload);
    let custom_cas_admitted =
        accept_filesystem_stage(&deps, aligned_cas_params, aligned_cas_payload);
    let mock_result = accept_fn(&deps, overridden_params, default_payload);

    // Assert
    assert_eq!(deps, AcceptFilesystemStageDeps);
    assert_eq!(
        default_admitted,
        Ok(build_filesystem_output_form_descriptor(Default::default()))
    );
    assert_eq!(
        custom_cas_admitted,
        Ok(build_filesystem_output_form_descriptor(
            FilesystemOutputFormDescriptorOverrides {
                plan_params: Some(aligned_cas_params.plan_params),
            }
        ))
    );
    assert_eq!(
        overridden_params.plan_params.operation_kind(),
        FilesystemOperationKind::ReadCommittedEntry
    );
    assert_eq!(
        mock_result,
        Ok(build_filesystem_output_form_descriptor(Default::default()))
    );
} // test_support_builders_and_mock_accept_filesystem_stage_align_with_declarations
