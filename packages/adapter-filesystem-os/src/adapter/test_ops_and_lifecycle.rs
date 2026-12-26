//! Unit tests covering `EnsureScopedDirectory` and absent/directory `ReadCommittedEntry` operations for [`super`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use filesystem_port::declaration::{
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemPathFormKind, FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port::{
    FilesystemEntryKind, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemPortCallParams, FilesystemPortCallPayload,
    FilesystemReadContent, FilesystemReadOutcome, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, IFilesystemPort,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::OsFilesystemFailureDetail;

use super::test::{
    ExpectedOsErrorParams, TempTestDir, assert_whole_os_pre_custody_error, make_adapter_in,
    make_named_path, make_resumable_finality, make_stage_key, run_current_thread,
};

fn make_cfg_read_plan(
    path_form: FilesystemPathFormDescriptor,
    perm: PrincipalPermissionFormDescriptor,
    max_io_bytes: u64,
) -> FilesystemStagePlanParams {
    FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: path_form.holder_scope(),
        operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        expected_input_forms: FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: path_form,
            principal_permission_form: perm,
            atomic_write_form: None,
            single_use_input_form: None,
            merkle_root_form: None,
        })
        .expect("read slots valid"),
        effect_declaration: FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        },
        admits_crash_repetition: false,
        max_io_bytes,
        call_deadline_millis: 3_000,
    })
    .expect("read plan valid")
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-ENSURE-SCOPED-DIRECTORY@v2, BRANCH-INVOKE-READ-COMMITTED-ENTRY-ABSENT-OR-DIRECTORY@v2
/// Contract: EnsureScopedDirectory creates root + staging directories idempotently; ReadCommittedEntry reports Absent, refuses missing targets under RefuseWhenMissing, and returns DirectoryMetadataOnly for directories.
/// Arrange: ConfigurationStore OsFilesystemAdapter, RootDirectory(includes_same_volume_staging_dir=true) and NamedRelativeEntry paths.
/// Act: ensure root+staging twice, probe absent file with ReportAbsent and RefuseWhenMissing, ensure nested directory, read nested directory metadata, and capture telemetry via telemetry_capture::capture::arm.
/// Assert: first ensure sets created_directory=true/staging_directory_ensured=true, second sets created_directory=false, absent probe returns Absent, RefuseWhenMissing returns MissingTargetEntry, directory read returns DirectoryMetadataOnly, and os_filesystem_invoke span + ok outcome events are captured.
#[test]
fn ensure_scoped_directory_and_absent_or_directory_reads() {
    // Arrange
    let temp = TempTestDir::new("dir-read");
    let adapter = make_adapter_in(
        temp.child("cfg"),
        FilesystemHolderScope::ConfigurationStore,
        4_096,
        5_000,
    );
    let root_form = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        includes_same_volume_staging_dir: true,
    };
    let rel_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 16,
    };
    let make_dir_plan = |pf: FilesystemPathFormDescriptor| {
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: pf,
                    principal_permission_form:
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("dir slots valid"),
            effect_declaration: FilesystemEffectDeclaration::Irreversible(
                make_resumable_finality(),
            ),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: 3_000,
        })
        .expect("dir plan valid")
    };
    let root_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: true,
        },
    })
    .expect("root target valid");
    let subdir_target = make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "sub/dir");
    let absent_target = make_named_path(
        FilesystemHolderScope::ConfigurationStore,
        16,
        "absent/f.bin",
    );

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![String::from("adapter_filesystem_os")],
        max_records: 128,
    });
    let (first_root, second_root, absent_ok, absent_err, dir_read) = run_current_thread(async {
        let r1 = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_dir_plan(root_form),
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 1),
                    optional_fencing_token: Some(FencingToken::initial()),
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::EnsureDirectory,
                            target_path: root_target.clone(),
                            principal_permission:
                                PrincipalPermissionFormDescriptor::DirectoryExclusive,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("fresh valid"),
                    ),
                },
            )
            .await
            .expect("first root ensure succeeds");
        let r2 = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_dir_plan(root_form),
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 2),
                    optional_fencing_token: Some(FencingToken::initial()),
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::EnsureDirectory,
                            target_path: root_target,
                            principal_permission:
                                PrincipalPermissionFormDescriptor::DirectoryExclusive,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("fresh valid"),
                    ),
                },
            )
            .await
            .expect("second root ensure succeeds");
        let a_ok = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_cfg_read_plan(
                        rel_form,
                        PrincipalPermissionFormDescriptor::FileReadWrite,
                        1_024,
                    ),
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 3),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                                optional_expected_secret_form: None,
                            },
                            target_path: absent_target.clone(),
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("fresh valid"),
                    ),
                },
            )
            .await
            .expect("ReportAbsent succeeds");
        let a_err = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_cfg_read_plan(
                        rel_form,
                        PrincipalPermissionFormDescriptor::FileReadWrite,
                        1_024,
                    ),
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 4),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy:
                                    FilesystemMissingEntryPolicy::RefuseWhenMissing,
                                optional_expected_secret_form: None,
                            },
                            target_path: absent_target.clone(),
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("fresh valid"),
                    ),
                },
            )
            .await
            .expect_err("RefuseWhenMissing must fail");
        let _ = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_dir_plan(rel_form),
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 5),
                    optional_fencing_token: Some(FencingToken::initial()),
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::EnsureDirectory,
                            target_path: subdir_target.clone(),
                            principal_permission:
                                PrincipalPermissionFormDescriptor::DirectoryExclusive,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("fresh valid"),
                    ),
                },
            )
            .await
            .expect("nested dir ensure succeeds");
        let d_read = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_cfg_read_plan(
                        rel_form,
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                        1_024,
                    ),
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 6),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy:
                                    FilesystemMissingEntryPolicy::RefuseWhenMissing,
                                optional_expected_secret_form: None,
                            },
                            target_path: subdir_target,
                            principal_permission:
                                PrincipalPermissionFormDescriptor::DirectoryExclusive,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("fresh valid"),
                    ),
                },
            )
            .await
            .expect("directory read succeeds");
        (r1, r2, a_ok, a_err, d_read)
    });
    let captured = guard.finish();

    // Assert
    assert!(matches!(
        first_root.detail(),
        FilesystemOperationOutput::DirectoryEnsured {
            created_directory: true,
            staging_directory_ensured: true,
        }
    ));
    assert!(matches!(
        second_root.detail(),
        FilesystemOperationOutput::DirectoryEnsured {
            created_directory: false,
            staging_directory_ensured: true,
        }
    ));
    assert!(matches!(
        absent_ok.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
    ));
    assert_whole_os_pre_custody_error(
        &absent_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::MissingTargetEntry {
                path_form_kind: FilesystemPathFormKind::NamedRelativeEntry,
            },
            optional_target_path: Some(&absent_target),
            optional_idempotency_key: Some(make_stage_key(IdempotencyScopeKind::StageExecution, 4)),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert!(matches!(
        dir_read.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(e))
            if e.entry_kind() == FilesystemEntryKind::Directory
                && matches!(e.content(), FilesystemReadContent::DirectoryMetadataOnly)
                && e.byte_length() == 0
    ));
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == "os_filesystem_invoke"
                && s.enter_count >= 1
                && s.enter_count == s.exit_count)
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("outcome") == Some("ok") && e.field("duration_micros").is_none())
    );
    assert!(
        captured
            .events
            .iter()
            .all(|e| e.field("duration_micros").is_none())
    );
} // ensure_scoped_directory_and_absent_or_directory_reads
