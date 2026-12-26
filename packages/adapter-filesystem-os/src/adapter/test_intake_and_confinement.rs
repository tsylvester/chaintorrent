//! Unit tests covering `IFilesystemPort::invoke` read-only resume, execution context, slot/stage acceptance, declaration/settings ceilings, and `telemetry_capture::capture::arm` instrumentation for [`super`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use filesystem_port::acceptance::FilesystemCompositionRefusal;
use filesystem_port::call::FilesystemCallValidationError;
use filesystem_port::declaration::{
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemInputSlot,
    FilesystemInputSlotForms, FilesystemInputSlotFormsParams, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemPortCallParams,
    FilesystemPortCallPayload, FilesystemPortError, FilesystemResumeInput,
    FilesystemResumeInputParams, FilesystemResumeOperationDirective, FilesystemSingleUseToken,
    IFilesystemPort,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::OsFilesystemFailureDetail;

use super::OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER;
use super::telemetry_and_errors::{
    StageContextBuildParams, build_stage_error_context, make_member_value_refusal,
    make_slot_refusal, package_stage_recovered_inputs,
};
use super::test::{
    ExpectedOsErrorParams, TempTestDir, assert_plan_max_io, assert_whole_os_pre_custody_error,
    make_adapter_in, make_named_path, make_resumable_finality, make_stage_key, run_current_thread,
};

fn arm_adapter_telemetry() -> telemetry_capture::capture::CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec![String::from("adapter_filesystem_os")],
        max_records: 128,
    })
}

fn make_single_use_wrapper(fill: u8) -> SingleUseWrapper {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 8,
        },
        material: SingleUseMaterial::Public(vec![fill; 8]),
    })
    .expect("8-byte public single-use wrapper is valid")
}

/// Covers: SI-05@v2, BRANCH-INVOKE-READ-ONLY-RESUME-OR-EXECUTION-CONTEXT-REFUSED@v2
/// Contract: invoke synchronously refuses ResumeByKey on ReadOnly stages with FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume and refuses execution-context violations with OsFilesystemError(Port), preserving unconsumed wrappers and emitting os_filesystem_invoke telemetry.
/// Arrange: a ConfigurationStore OsFilesystemAdapter, a ReadCommittedEntry ReadOnly plan with ResumeByKey, and a mutating EnsureScopedDirectory Fresh payload missing its fencing token while carrying a SingleUseWrapper.
/// Act: invoke both under armed telemetry_capture::capture::arm on a current-thread Tokio runtime.
/// Assert: both fail with ValueRefusal, downcast to ReadOnlyStageDisallowsKeyResume and OsFilesystemError(Port(MissingFencingToken)), recover the SingleUseWrapper intact, and emit the os_filesystem_invoke span and err outcome events.
#[test]
fn invoke_refuses_read_only_resume_and_execution_context_with_telemetry() {
    // Arrange
    let temp = TempTestDir::new("intake-ctx");
    let adapter = make_adapter_in(
        temp.child("cfg"),
        FilesystemHolderScope::ConfigurationStore,
        4_096,
        5_000,
    );
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 16,
    };
    let read_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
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
            max_io_bytes: 1_024,
            call_deadline_millis: 2_000,
        })
        .expect("read plan valid");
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
    let target = make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "a/b.toml");
    let resume_input = FilesystemResumeInput::try_new(FilesystemResumeInputParams {
        directive: FilesystemResumeOperationDirective::EnsureDirectory,
        target_path: target.clone(),
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_merkle_root: None,
    })
    .expect("resume input valid");
    let token = make_single_use_wrapper(0x42);
    let expected_token = make_single_use_wrapper(0x42);
    let missing_fence_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::EnsureDirectory,
        target_path: target.clone(),
        principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        optional_write_payload: None,
        optional_single_use_token: Some(FilesystemSingleUseToken::Wrapper(token)),
        optional_merkle_root: None,
    })
    .expect("fresh dir input valid");

    // Act
    let guard = arm_adapter_telemetry();
    let (ro_err, ctx_err) = run_current_thread(async {
        let e1 = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: read_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 1),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::ResumeByKey(resume_input),
                },
            )
            .await
            .expect_err("read-only ResumeByKey must fail");
        let e2 = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: dir_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 2),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(missing_fence_fresh),
                },
            )
            .await
            .expect_err("mutating call without fencing token must fail");
        (e1, e2)
    });
    let captured = guard.finish();

    // Assert
    let expected_ro_outer = *make_member_value_refusal(
        build_stage_error_context(StageContextBuildParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            optional_member_identifier: Some(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER),
            optional_target_path: Some(&target),
            optional_idempotency_key: Some(make_stage_key(IdempotencyScopeKind::StageExecution, 1)),
            optional_fencing_token: None,
        }),
        Box::new(
            FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume {
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
        ),
        None,
    );
    assert_eq!(ro_err, expected_ro_outer);
    assert_eq!(
        ro_err.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(
            &FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume {
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            }
        )
    );
    assert_whole_os_pre_custody_error(
        &ctx_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::Port(
                FilesystemPortError::MutatingOperationRequiresFencingToken {
                    operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
                },
            ),
            optional_target_path: Some(&target),
            optional_idempotency_key: Some(make_stage_key(IdempotencyScopeKind::StageExecution, 2)),
            optional_fencing_token: None,
            optional_recovered_inputs: package_stage_recovered_inputs(
                Some(FilesystemSingleUseToken::Wrapper(make_single_use_wrapper(
                    0x42,
                ))),
                None,
            ),
        },
    );
    let recovered = ctx_err
        .into_recovered_inputs()
        .expect("unconsumed SingleUseWrapper must be recovered");
    assert_eq!(recovered.single_use_wrappers(), &[expected_token]);
    assert!(
        captured
            .spans
            .iter()
            .filter(|s| s.name == "os_filesystem_invoke")
            .count()
            >= 2
    );
    assert!(captured.events.iter().any(|e| {
        e.field("outcome") == Some("err")
            && e.field("disposition") == Some(ro_err.disposition().name())
            && e.field("cause_kind") == Some(ro_err.cause_kind().name())
            && e.field("refusal_kind") == Some(ro_err.refusal_kind().map_or("none", |k| k.name()))
            && e.field("duration_micros").is_none()
    }));
    assert!(
        captured
            .events
            .iter()
            .all(|e| e.field("duration_micros").is_none())
    );
} // invoke_refuses_read_only_resume_and_execution_context_with_telemetry

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-SLOT-OR-STAGE-ACCEPTANCE-REFUSED@v2
/// Contract: invoke maps slot refusals onto ReceiptFormRefusal, maps HolderScopeMismatch onto OsFilesystemError, preserves stage-wide FilesystemCompositionRefusal, and enforces declaration/settings byte and deadline ceilings with setting-named telemetry.
/// Arrange: an adapter with tight settings/declaration ceilings (max_io = 1024, deadline = 2000), a mismatched permission slot, a foreign-scope plan, and an over-ceiling plan.
/// Act: invoke all three under armed telemetry_capture::capture::arm.
/// Assert: slot mismatch yields ReceiptFormRefusal(PrincipalPermission), foreign scope yields OsFilesystemError(HolderScopeMismatch), over-ceiling plan preserves IoBytesExceedMemberCeiling and emits "declaration.max_supported_io_bytes".
#[test]
fn invoke_maps_slot_acceptance_scope_and_ceiling_refusals() {
    // Arrange
    let temp = TempTestDir::new("intake-accept");
    let adapter = make_adapter_in(
        temp.child("cfg"),
        FilesystemHolderScope::ConfigurationStore,
        1_024,
        2_000,
    );
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 16,
    };
    let read_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("slots valid"),
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 512,
            call_deadline_millis: 1_000,
        })
        .expect("read plan valid");
    let over_io_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: read_plan.expected_input_forms(),
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 4_096,
            call_deadline_millis: 1_000,
        })
        .expect("over-io plan valid");
    assert_plan_max_io(&over_io_plan, 4_096);
    let foreign_path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        max_relative_depth: 16,
    };
    let foreign_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: foreign_path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("foreign slots valid"),
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 512,
            call_deadline_millis: 1_000,
        })
        .expect("foreign plan valid");
    let cfg_target = make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "a.toml");
    let foreign_target = make_named_path(FilesystemHolderScope::PlaintextCasStore, 16, "a.toml");

    // Act
    let guard = arm_adapter_telemetry();
    let (slot_err, scope_err, over_err) = run_current_thread(async {
        let e1 = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: read_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 10),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                                optional_expected_secret_form: None,
                            },
                            target_path: cfg_target.clone(),
                            principal_permission:
                                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("slot-mismatch fresh valid"),
                    ),
                },
            )
            .await
            .expect_err("slot mismatch must fail");
        let e2 = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: foreign_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 11),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                                optional_expected_secret_form: None,
                            },
                            target_path: foreign_target.clone(),
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("foreign fresh valid"),
                    ),
                },
            )
            .await
            .expect_err("holder scope mismatch must fail");
        let e3 = adapter
            .invoke(
                FilesystemPortCallParams {
                    plan_params: over_io_plan,
                },
                FilesystemPortCallPayload {
                    idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 12),
                    optional_fencing_token: None,
                    optional_input_fingerprint: None,
                    envelope: FilesystemInvocationEnvelope::Fresh(
                        FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                            directive: FilesystemFreshOperationDirective::ReadEntry {
                                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                                optional_expected_secret_form: None,
                            },
                            target_path: cfg_target.clone(),
                            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                            optional_write_payload: None,
                            optional_single_use_token: None,
                            optional_merkle_root: None,
                        })
                        .expect("over-io fresh valid"),
                    ),
                },
            )
            .await
            .expect_err("over-ceiling plan must fail");
        (e1, e2, e3)
    });
    let captured = guard.finish();

    // Assert
    let expected_slot_outer = *make_slot_refusal(
        build_stage_error_context(StageContextBuildParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            optional_member_identifier: Some(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER),
            optional_target_path: Some(&cfg_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                10,
            )),
            optional_fencing_token: None,
        }),
        FilesystemInputSlot::PrincipalPermission,
        None,
    );
    assert_eq!(slot_err, expected_slot_outer);
    assert_whole_os_pre_custody_error(
        &scope_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::HolderScopeMismatch {
                adapter_scope: FilesystemHolderScope::ConfigurationStore,
                requested_scope: FilesystemHolderScope::PlaintextCasStore,
            },
            optional_target_path: Some(&foreign_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                11,
            )),
            optional_fencing_token: None,
            optional_recovered_inputs: None,
        },
    );
    let expected_over_refusal = FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
        requested_max_io_bytes: 4_096,
        member_max_supported_io_bytes: 1_024,
    };
    let expected_over_outer = *make_member_value_refusal(
        build_stage_error_context(StageContextBuildParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            optional_member_identifier: Some(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER),
            optional_target_path: Some(&cfg_target),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                12,
            )),
            optional_fencing_token: None,
        }),
        Box::new(expected_over_refusal.clone()),
        None,
    );
    assert_eq!(over_err, expected_over_outer);
    assert_eq!(
        over_err.downcast_member_source_ref::<FilesystemCompositionRefusal>(),
        Some(&expected_over_refusal)
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some("declaration.max_supported_io_bytes"))
    );
} // invoke_maps_slot_acceptance_scope_and_ceiling_refusals
