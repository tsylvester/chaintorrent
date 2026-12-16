//! Unit tests for [`super::accept_filesystem_stage`] member-declaration, ceiling, posture, and slot-form admission branches.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclarationOverrides, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemPathFormKind, FilesystemStagePlanParamsOverrides,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_input_slot_forms,
    build_filesystem_stage_plan_params,
};

use super::{
    AcceptFilesystemStageParamsOverrides, AcceptFilesystemStagePayloadOverrides,
    FilesystemCompositionRefusal, accept_filesystem_stage, build_accept_filesystem_stage_deps,
    build_accept_filesystem_stage_params, build_accept_filesystem_stage_payload,
};

/// Covers: SI-05, BRANCH-ACCEPT-HOLDER-SCOPE-MISMATCH
/// Contract: when plan_params.holder_scope() differs from declaration.holder_scope(), accept_filesystem_stage returns Err(FilesystemCompositionRefusal::HolderScopeMismatch).
/// Arrange: member declaration confined to CustodyKeyringStore and stage plan requesting ConfigurationStore.
/// Act: evaluate accept_filesystem_stage over the mismatched scope parameters.
/// Assert: returns Err(HolderScopeMismatch { declared_scope: CustodyKeyringStore, requested_scope: ConfigurationStore }).
#[test]
fn accept_filesystem_stage_refuses_holder_scope_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(Default::default());

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::HolderScopeMismatch {
            declared_scope: FilesystemHolderScope::CustodyKeyringStore,
            requested_scope: FilesystemHolderScope::ConfigurationStore,
        })
    );
} // accept_filesystem_stage_refuses_holder_scope_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-OPERATION-NOT-ADMITTED
/// Contract: when holder scope matches and plan_params.operation_kind() is absent from declaration.admitted_operations(), accept_filesystem_stage returns Err(OperationNotAdmitted).
/// Arrange: read-only ConfigurationStore declaration admitting only ReadCommittedEntry, paired with an AtomicTempThenRenameWrite stage plan.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(OperationNotAdmitted { member: Os, holder_scope: ConfigurationStore, requested_operation: AtomicTempThenRenameWrite }).
#[test]
fn accept_filesystem_stage_refuses_operation_not_admitted() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
        ])),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(Default::default());
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(Default::default());

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::OperationNotAdmitted {
            member: FilesystemIdentifier::Os,
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            requested_operation: FilesystemOperationKind::AtomicTempThenRenameWrite,
        })
    );
} // accept_filesystem_stage_refuses_operation_not_admitted

/// Covers: PR-04, BRANCH-ACCEPT-IO-BYTES-EXCEED-MEMBER-CEILING
/// Contract: when holder scope and operation are admitted and plan_params.max_io_bytes() exceeds declaration.max_supported_io_bytes(), accept_filesystem_stage returns Err(IoBytesExceedMemberCeiling).
/// Arrange: ConfigurationStore declaration capped at 4_096 max_supported_io_bytes and stage plan requesting 65_536 max_io_bytes.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(IoBytesExceedMemberCeiling { requested_max_io_bytes: 65_536, member_max_supported_io_bytes: 4_096 }).
#[test]
fn accept_filesystem_stage_refuses_io_bytes_exceeding_member_ceiling() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        max_supported_io_bytes: Some(4_096),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(Default::default());
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(Default::default());

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
            requested_max_io_bytes: 65_536,
            member_max_supported_io_bytes: 4_096,
        })
    );
} // accept_filesystem_stage_refuses_io_bytes_exceeding_member_ceiling

/// Covers: SI-05, BRANCH-ACCEPT-DEADLINE-EXCEEDS-MEMBER-CEILING
/// Contract: when holder scope, operation, and I/O byte ceiling hold and plan_params.call_deadline_millis() exceeds declaration.max_supported_deadline_millis(), accept_filesystem_stage returns Err(DeadlineExceedsMemberCeiling).
/// Arrange: ConfigurationStore declaration capped at 1_000ms max_supported_deadline_millis and stage plan requesting 5_000ms call_deadline_millis.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(DeadlineExceedsMemberCeiling { requested_deadline_millis: 5_000, member_max_supported_deadline_millis: 1_000 }).
#[test]
fn accept_filesystem_stage_refuses_deadline_exceeding_member_ceiling() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        max_supported_deadline_millis: Some(1_000),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(Default::default());
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(Default::default());

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
            requested_deadline_millis: 5_000,
            member_max_supported_deadline_millis: 1_000,
        })
    );
} // accept_filesystem_stage_refuses_deadline_exceeding_member_ceiling

/// Covers: SI-05, PR-04, BRANCH-ACCEPT-INCOMPATIBLE-PATH-FORM-FOR-OPERATION
/// Contract: SameVolumeStagingTemp is refused on EnsureScopedDirectory, ReadCommittedEntry, and AtomicTempThenRenameWrite, and RootDirectory is refused on FinalizeProvisionalWrite, CompensateProvisionalWrite, and RemoveScopedEntry.
/// Arrange: default ConfigurationStore declaration and a six-case table covering every disallowed (FilesystemOperationKind, FilesystemPathFormKind) pair.
/// Act: evaluate accept_filesystem_stage for each disallowed stage plan.
/// Assert: each case returns Err(IncompatiblePathFormForOperation { operation_kind, path_form_kind }).
#[test]
fn accept_filesystem_stage_refuses_incompatible_path_forms_for_operations() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let staging_path = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let root_path = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        includes_same_volume_staging_dir: true,
    };
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_path_forms: Some(BTreeSet::from([staging_path, root_path])),
        ..Default::default()
    });
    let default_write = build_atomic_write_form_descriptor(Default::default());
    let cases = [
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-PATH-FORM-FOR-OPERATION: ensure_scoped_directory + same_volume_staging_temp",
            build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
                expected_input_forms: Some(build_filesystem_input_slot_forms(
                    FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(staging_path),
                        principal_permission_form: Some(
                            PrincipalPermissionFormDescriptor::DirectoryExclusive,
                        ),
                        atomic_write_form: Some(None),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemPathFormKind::SameVolumeStagingTemp,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-PATH-FORM-FOR-OPERATION: read_committed_entry + same_volume_staging_temp",
            build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                expected_input_forms: Some(build_filesystem_input_slot_forms(
                    FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(staging_path),
                        principal_permission_form: Some(
                            PrincipalPermissionFormDescriptor::FileReadWrite,
                        ),
                        atomic_write_form: Some(None),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemPathFormKind::SameVolumeStagingTemp,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-PATH-FORM-FOR-OPERATION: atomic_temp_then_rename_write + same_volume_staging_temp",
            build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                expected_input_forms: Some(build_filesystem_input_slot_forms(
                    FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(staging_path),
                        principal_permission_form: Some(
                            PrincipalPermissionFormDescriptor::FileReadWrite,
                        ),
                        atomic_write_form: Some(Some(default_write)),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemPathFormKind::SameVolumeStagingTemp,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-PATH-FORM-FOR-OPERATION: finalize_provisional_write + root_directory",
            build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::FinalizeProvisionalWrite),
                expected_input_forms: Some(build_filesystem_input_slot_forms(
                    FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(root_path),
                        principal_permission_form: Some(
                            PrincipalPermissionFormDescriptor::DirectoryExclusive,
                        ),
                        atomic_write_form: Some(None),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FilesystemOperationKind::FinalizeProvisionalWrite,
            FilesystemPathFormKind::RootDirectory,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-PATH-FORM-FOR-OPERATION: compensate_provisional_write + root_directory",
            build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::CompensateProvisionalWrite),
                expected_input_forms: Some(build_filesystem_input_slot_forms(
                    FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(root_path),
                        principal_permission_form: Some(
                            PrincipalPermissionFormDescriptor::DirectoryExclusive,
                        ),
                        atomic_write_form: Some(None),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FilesystemOperationKind::CompensateProvisionalWrite,
            FilesystemPathFormKind::RootDirectory,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-PATH-FORM-FOR-OPERATION: remove_scoped_entry + root_directory",
            build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
                expected_input_forms: Some(build_filesystem_input_slot_forms(
                    FilesystemInputSlotFormsOverrides {
                        target_path_form: Some(root_path),
                        principal_permission_form: Some(
                            PrincipalPermissionFormDescriptor::DirectoryExclusive,
                        ),
                        atomic_write_form: Some(None),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FilesystemOperationKind::RemoveScopedEntry,
            FilesystemPathFormKind::RootDirectory,
        ),
    ];

    // Act & Assert
    for (label, stage_plan, expected_op, expected_kind) in cases {
        let params = build_accept_filesystem_stage_params(
            &declaration,
            AcceptFilesystemStageParamsOverrides {
                plan_params: Some(stage_plan),
            },
        );
        let payload = build_accept_filesystem_stage_payload(Default::default());
        // Act
        let result = accept_filesystem_stage(&deps, params, payload);
        // Assert
        assert_eq!(
            result,
            Err(
                FilesystemCompositionRefusal::IncompatiblePathFormForOperation {
                    operation_kind: expected_op,
                    path_form_kind: expected_kind,
                }
            ),
            "{label}"
        );
    }
} // accept_filesystem_stage_refuses_incompatible_path_forms_for_operations

/// Covers: SI-05, BRANCH-ACCEPT-DIRECTORY-OPERATION-REQUIRES-DIRECTORY-PERMISSION
/// Contract: EnsureScopedDirectory paired with a non-DirectoryExclusive permission posture returns Err(DirectoryOperationRequiresDirectoryPermission).
/// Arrange: ConfigurationStore declaration and EnsureScopedDirectory stage plan over NamedRelativeEntry with FileReadWrite permission.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(DirectoryOperationRequiresDirectoryPermission { actual_permission: FileReadWrite }).
#[test]
fn accept_filesystem_stage_refuses_non_directory_permission_on_ensure_scoped_directory() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    max_relative_depth: 4,
                }),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(None),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(Default::default());

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission {
                actual_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            }
        )
    );
} // accept_filesystem_stage_refuses_non_directory_permission_on_ensure_scoped_directory

/// Covers: SI-05, BRANCH-ACCEPT-PATH-FORM-NOT-ADMITTED
/// Contract: when expected_input_forms().target_path_form() is absent from declaration.admitted_path_forms(), accept_filesystem_stage returns Err(PathFormNotAdmitted).
/// Arrange: ConfigurationStore declaration admitting max_relative_depth 4 and stage plan requesting max_relative_depth 8.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(PathFormNotAdmitted { target_path_form }) carrying the depth-8 path form.
#[test]
fn accept_filesystem_stage_refuses_path_form_not_admitted() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let unadmitted_path = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 8,
    };
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(unadmitted_path),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        target_path_form: Some(unadmitted_path),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::PathFormNotAdmitted {
            target_path_form: unadmitted_path,
        })
    );
} // accept_filesystem_stage_refuses_path_form_not_admitted

/// Covers: SI-05, BRANCH-ACCEPT-PERMISSION-FORM-NOT-ADMITTED
/// Contract: when expected_input_forms().principal_permission_form() is absent from declaration.admitted_permission_forms(), accept_filesystem_stage returns Err(PermissionFormNotAdmitted).
/// Arrange: ConfigurationStore declaration admitting only ImmutableReadOnlyFile and default AtomicTempThenRenameWrite stage plan requesting FileReadWrite.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(PermissionFormNotAdmitted { permission_form: FileReadWrite }).
#[test]
fn accept_filesystem_stage_refuses_permission_form_not_admitted() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_permission_forms: Some(BTreeSet::from([
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        ])),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(Default::default());
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(Default::default());

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::PermissionFormNotAdmitted {
            permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        })
    );
} // accept_filesystem_stage_refuses_permission_form_not_admitted

/// Covers: PR-04, BRANCH-ACCEPT-ATOMIC-WRITE-FORM-NOT-ADMITTED
/// Contract: when expected_input_forms().atomic_write_form() is Some(write_form) absent from declaration.admitted_atomic_write_forms(), accept_filesystem_stage returns Err(AtomicWriteFormNotAdmitted).
/// Arrange: default ConfigurationStore declaration (admitting 65_536-byte write forms) and stage plan carrying a 32_768-byte AtomicWriteFormDescriptor.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(AtomicWriteFormNotAdmitted { atomic_write_form }) carrying the 32_768-byte descriptor.
#[test]
fn accept_filesystem_stage_refuses_atomic_write_form_not_admitted() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let unadmitted_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        max_payload_bytes: Some(32_768),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(unadmitted_write)),
                ..Default::default()
            },
        )),
        max_io_bytes: Some(32_768),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        atomic_write_form: Some(Some(unadmitted_write)),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::AtomicWriteFormNotAdmitted {
            atomic_write_form: unadmitted_write,
        })
    );
} // accept_filesystem_stage_refuses_atomic_write_form_not_admitted

/// Covers: SI-05, BRANCH-ACCEPT-SINGLE-USE-FORM-NOT-ADMITTED
/// Contract: when expected_input_forms().single_use_input_form() is Some(single_use_form) absent from declaration.admitted_single_use_forms(), accept_filesystem_stage returns Err(SingleUseFormNotAdmitted).
/// Arrange: ConfigurationStore declaration admitting a single-use write form in admitted_atomic_write_forms while leaving admitted_single_use_forms empty.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(SingleUseFormNotAdmitted { single_use_form }).
#[test]
fn accept_filesystem_stage_refuses_single_use_form_not_admitted() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let write_with_single_use =
        build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
            optional_single_use_input: Some(Some(single_use_form)),
            ..Default::default()
        });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([write_with_single_use])),
        admitted_single_use_forms: Some(BTreeSet::new()),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_with_single_use)),
                single_use_input_form: Some(Some(single_use_form)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        atomic_write_form: Some(Some(write_with_single_use)),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::SingleUseFormNotAdmitted { single_use_form })
    );
} // accept_filesystem_stage_refuses_single_use_form_not_admitted
