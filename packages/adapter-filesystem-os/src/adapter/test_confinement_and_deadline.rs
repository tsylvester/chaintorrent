//! Unit tests covering widened-permission refusal, immutable write-seal enforcement, and pre-mutation call-deadline cancellation recovery for [`super`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemPortCallParams,
    FilesystemPortCallPayload, FilesystemSingleUseToken, FilesystemWriteContent,
    FilesystemWritePayload, FilesystemWritePayloadParams, IFilesystemPort,
};
use filesystem_port::port_substitute::{
    CorruptContractTargetParams, CorruptContractTargetPayload, FilesystemContractCorruptionKind,
    IFilesystemPortContractFixtureController,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase, OsPermissionViolationKind};

use super::telemetry_and_errors::package_stage_recovered_inputs;
use super::test::{
    ExpectedOsErrorParams, TempTestDir, assert_whole_os_pre_custody_error, make_adapter_in,
    make_named_path, make_resumable_finality, make_stage_key, run_current_thread,
};
use super::{OsFilesystemContractFixtureController, OsFilesystemContractFixtureControllerParams};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-SYMLINK-ESCAPE-OR-PERMISSION-POSTURE-REFUSED@v2
/// Contract: invoke refuses widened principal permissions on targets and ancestor directories plus missing immutable write seals with ValueRefusal PermissionPosture before reading or mutating target entries.
/// Arrange: ConfigurationStore adapter with a committed file whose permissions are widened via OsFilesystemContractFixtureController, an ImmutableReadOnlyFile target whose readonly write seal is cleared on disk, and a widened ancestor directory beneath which a child entry is read.
/// Act: invoke ReadCommittedEntry against the widened file, the unsealed immutable file, and a child beneath the widened ancestor directory.
/// Assert: widened file and widened ancestor directory both match whole expected outer and member PermissionPosture(OverPermissiveAccessMode) errors, and unsealed immutable file matches whole expected PermissionPosture(ImmutableWriteSealMissing).
#[test]
fn invoke_refuses_widened_permissions_and_missing_immutable_write_seal() {
    // Arrange
    let temp = TempTestDir::new("confinement-perms");
    let adapter = make_adapter_in(
        temp.child("cfg"),
        FilesystemHolderScope::ConfigurationStore,
        4_096,
        5_000,
    );
    let controller = OsFilesystemContractFixtureController::from_adapter(
        OsFilesystemContractFixtureControllerParams {
            adapter: adapter.clone(),
        },
    );
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 16,
    };
    let make_write_plan = |perm: PrincipalPermissionFormDescriptor| {
        let wf = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            target_permission: perm,
            replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
            payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
            optional_single_use_input: None,
            required_merkle_root_form: None,
            settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
            max_payload_bytes: 4_096,
        })
        .expect("write form valid");
        (
            wf,
            FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                expected_input_forms: FilesystemInputSlotForms::try_new(
                    FilesystemInputSlotFormsParams {
                        target_path_form: path_form,
                        principal_permission_form: perm,
                        atomic_write_form: Some(wf),
                        single_use_input_form: None,
                        merkle_root_form: None,
                    },
                )
                .expect("write slots valid"),
                effect_declaration: FilesystemEffectDeclaration::Irreversible(
                    make_resumable_finality(),
                ),
                admits_crash_repetition: true,
                max_io_bytes: 4_096,
                call_deadline_millis: 2_000,
            })
            .expect("write plan valid"),
        )
    };
    let make_read_plan = |perm: PrincipalPermissionFormDescriptor| {
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form: perm,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("read slots valid"),
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 4_096,
            call_deadline_millis: 2_000,
        })
        .expect("read plan valid")
    };
    let (rw_form, rw_write_plan) =
        make_write_plan(PrincipalPermissionFormDescriptor::FileReadWrite);
    let (ro_form, ro_write_plan) =
        make_write_plan(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile);
    let rw_target = make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "acl/rw.toml");
    let ro_target = make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "acl/ro.toml");
    let wide_dir = make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "wide-parent");
    let wide_child = make_named_path(
        FilesystemHolderScope::ConfigurationStore,
        16,
        "wide-parent/child.toml",
    );
    let dir_plan = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        expected_input_forms: FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: path_form,
            principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
            atomic_write_form: None,
            single_use_input_form: None,
            merkle_root_form: None,
        })
        .expect("dir slots valid"),
        effect_declaration: FilesystemEffectDeclaration::Irreversible(make_resumable_finality()),
        admits_crash_repetition: true,
        max_io_bytes: 0,
        call_deadline_millis: 2_000,
    })
    .expect("dir plan valid");

    // Act
    let (widened_err, unsealed_err, ancestor_err) = run_current_thread(async {
        adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: rw_write_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 30),
                    optional_fencing_token: Some(FencingToken::initial()),
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::AtomicWrite,
                            target_path: rw_target.clone(),
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: Some(
                                FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                                    write_form: rw_form,
                                    content: FilesystemWriteContent::PublicOrAtRestCiphertext(
                                        b"strict-rw".to_vec(),
                                    ),
                                })
                                .expect("rw payload valid"),
                            ),
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("rw fresh valid"),
                    ),
                },
            )
            .await
            .expect("rw write succeeds");
        adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: ro_write_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 31),
                    optional_fencing_token: Some(FencingToken::initial()),
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::AtomicWrite,
                            target_path: ro_target.clone(),
                            principal_permission:
                                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                            optional_write_payload: Some(
                                FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                                    write_form: ro_form,
                                    content: FilesystemWriteContent::PublicOrAtRestCiphertext(
                                        b"sealed-ro".to_vec(),
                                    ),
                                })
                                .expect("ro payload valid"),
                            ),
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("ro fresh valid"),
                    ),
                },
            )
            .await
            .expect("ro write succeeds");

        controller
            .corrupt_target_or_permission(
                CorruptContractTargetParams {
                    corruption_kind:
                        FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal,
                    target_byte_length: 0,
                },
                CorruptContractTargetPayload {
                    target_path: rw_target.clone(),
                },
            )
            .await
            .expect("widening succeeds");

        let ro_disk = adapter
            .settings()
            .root_directory()
            .join("entries")
            .join("acl")
            .join("ro.toml");
        let meta = std::fs::metadata(&ro_disk).expect("ro file exists");
        let mut perms = meta.permissions();
        #[cfg(not(unix))]
        super::fs_perms::set_non_unix_readonly_flag(&mut perms, false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms = std::fs::Permissions::from_mode(0o600);
        }
        std::fs::set_permissions(&ro_disk, perms).expect("strip write seal succeeds");

        let make_read_payload =
            |tag: u8,
             policy: FilesystemMissingEntryPolicy,
             target_path: filesystem_port::port::FilesystemTargetPath,
             principal_permission: PrincipalPermissionFormDescriptor| {
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, tag),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy: policy,
                                optional_expected_secret_form: None,
                            },
                            target_path,
                            principal_permission,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("read payload valid"),
                    ),
                }
            };

        let e_widened = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_read_plan(PrincipalPermissionFormDescriptor::FileReadWrite),
                },
                make_read_payload(
                    32,
                    FilesystemMissingEntryPolicy::RefuseWhenMissing,
                    rw_target.clone(),
                    PrincipalPermissionFormDescriptor::FileReadWrite,
                ),
            )
            .await
            .expect_err("widened file read must fail");
        let e_unsealed = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_read_plan(
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                    ),
                },
                make_read_payload(
                    33,
                    FilesystemMissingEntryPolicy::RefuseWhenMissing,
                    ro_target.clone(),
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
            )
            .await
            .expect_err("unsealed immutable file read must fail");
        adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: dir_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 34),
                    optional_fencing_token: Some(FencingToken::initial()),
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::EnsureDirectory,
                            target_path: wide_dir.clone(),
                            principal_permission:
                                PrincipalPermissionFormDescriptor::DirectoryExclusive,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("dir fresh valid"),
                    ),
                },
            )
            .await
            .expect("ancestor dir ensure succeeds");
        controller
            .corrupt_target_or_permission(
                CorruptContractTargetParams {
                    corruption_kind:
                        FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal,
                    target_byte_length: 0,
                },
                CorruptContractTargetPayload {
                    target_path: wide_dir,
                },
            )
            .await
            .expect("ancestor dir widening succeeds");
        let e_ancestor = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: make_read_plan(PrincipalPermissionFormDescriptor::FileReadWrite),
                },
                make_read_payload(
                    35,
                    FilesystemMissingEntryPolicy::ReportAbsent,
                    wide_child.clone(),
                    PrincipalPermissionFormDescriptor::FileReadWrite,
                ),
            )
            .await
            .expect_err("read beneath widened ancestor directory must fail");
        (e_widened, e_unsealed, e_ancestor)
    });

    // Assert
    assert_whole_os_pre_custody_error(
        &widened_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::PermissionPosture {
                permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                violation: OsPermissionViolationKind::OverPermissiveAccessMode,
            },
            optional_target_path: Some(&rw_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                32,
            )),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &unsealed_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::PermissionPosture {
                permission_form: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                violation: OsPermissionViolationKind::ImmutableWriteSealMissing,
            },
            optional_target_path: Some(&ro_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                33,
            )),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    assert_whole_os_pre_custody_error(
        &ancestor_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::PermissionPosture {
                permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
                violation: OsPermissionViolationKind::OverPermissiveAccessMode,
            },
            optional_target_path: Some(&wide_child),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                35,
            )),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
} // invoke_refuses_widened_permissions_and_missing_immutable_write_seal

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-DEADLINE-OR-BLOCKING-TASK-FAILURE@v2
/// Contract: when tokio::time::timeout elapses ahead of entering disk mutation, invoke emits "plan_params.call_deadline_millis", transitions the atomic gate Pending->Cancelled so spawn_blocking aborts with zero disk mutation, and returns PreEffectFailure recovering all unconsumed wrappers.
/// Arrange: CustodyKeyringStore OsFilesystemAdapter with call_deadline_millis == 10, holding adapter.coordination_lock on the test thread while invoking a Fresh AtomicTempThenRenameWrite carrying a CustodyProtectedSecret and SingleUseWrapper.
/// Act: drive invoke under armed telemetry_capture::capture::arm on a current-thread Tokio runtime, then drop the held coordination lock.
/// Assert: invoke fails with PreEffectFailure CallDeadlineExceeded, recovers both the SingleUseWrapper and custody SecretWrapper intact, emits "plan_params.call_deadline_millis", and creates zero files on disk.
#[test]
fn invoke_pre_mutation_deadline_recovers_wrappers_and_aborts_disk_mutation() {
    // Arrange
    let temp = TempTestDir::new("deadline-cancel");
    let root = temp.child("custody");
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let adapter = make_adapter_in(
        root.clone(),
        FilesystemHolderScope::CustodyKeyringStore,
        4_096,
        10,
    );
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        max_relative_depth: 16,
    };
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::CustodyProtectedSecret { secret_form },
        optional_single_use_input: Some(su_form),
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        max_payload_bytes: 4_096,
    })
    .expect("custody write form valid");
    let plan = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        expected_input_forms: FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: path_form,
            principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
            atomic_write_form: Some(write_form),
            single_use_input_form: Some(su_form),
            merkle_root_form: None,
        })
        .expect("custody slots valid"),
        effect_declaration: FilesystemEffectDeclaration::Irreversible(make_resumable_finality()),
        admits_crash_repetition: true,
        max_io_bytes: 4_096,
        call_deadline_millis: 10,
    })
    .expect("custody plan valid");

    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: vec![0x7E_u8; 32],
    })
    .expect("secret valid");
    let expected_secret = secret.clone();
    let su_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Secret(secret.clone()),
    })
    .expect("su wrapper valid");
    let expected_su = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Secret(expected_secret.clone()),
    })
    .expect("expected su valid");
    let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::CustodyProtectedSecret(secret),
    })
    .expect("wp valid");
    let target = make_named_path(
        FilesystemHolderScope::CustodyKeyringStore,
        16,
        "keys/never.key",
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("paused current-thread tokio runtime builds cleanly");
    let lock_clone = Arc::clone(&adapter.coordination_lock);
    let held_lock = lock_clone.lock().expect("lock acquired");

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![String::from("adapter_filesystem_os")],
        max_records: 128,
    });
    let err = rt.block_on(async {
        let mut fut = adapter.invoke(
            FilesystemPortCallParams { plan_params: plan },
            FilesystemPortCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 40),
                optional_fencing_token: Some(FencingToken::initial()),
                optional_input_fingerprint: None,
                envelope: FilesystemInvocationEnvelope::Fresh(
                    FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                        directive: FilesystemFreshOperationDirective::AtomicWrite,
                        target_path: target.clone(),
                        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                        optional_write_payload: Some(wp),
                        optional_single_use_token: Some(FilesystemSingleUseToken::Wrapper(
                            su_wrapper,
                        )),
                        optional_merkle_root: None,
                    })
                    .expect("fresh custody input valid"),
                ),
            },
        );
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            fut.as_mut().poll(&mut cx),
            std::task::Poll::Pending
        ));
        tokio::time::advance(std::time::Duration::from_millis(10)).await;
        fut.await
            .expect_err("held coordination lock must trigger call deadline timeout")
    });
    drop(held_lock);
    drop(rt);
    let captured = guard.finish();

    // Assert
    let expected_su_for_outer = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Secret(expected_secret.clone()),
    })
    .expect("expected su for outer valid");
    assert_whole_os_pre_custody_error(
        &err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
            detail: OsFilesystemFailureDetail::CallDeadlineExceeded {
                deadline_millis: 10,
                phase: OsFilesystemPhase::DeadlineEnforcement,
            },
            optional_target_path: Some(&target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                40,
            )),
            optional_fencing_token: Some(FencingToken::initial()),
            optional_recovered_inputs: package_stage_recovered_inputs(
                Some(FilesystemSingleUseToken::Wrapper(expected_su_for_outer)),
                Some(expected_secret.clone()),
            ),
        },
    );
    let recovered = err
        .into_recovered_inputs()
        .expect("pre-mutation timeout must recover wrappers")
        .into_parts();
    assert_eq!(recovered.single_use_wrappers, vec![expected_su]);
    assert_eq!(
        recovered.optional_custody_secret_payload,
        Some(expected_secret)
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some("plan_params.call_deadline_millis"))
    );
    assert!(!root.exists());
} // invoke_pre_mutation_deadline_recovers_wrappers_and_aborts_disk_mutation
