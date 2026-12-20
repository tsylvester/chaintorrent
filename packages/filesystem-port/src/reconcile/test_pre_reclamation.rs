//! Unit tests for pre-reclamation validation, primary acceptance, directive/custody/outcome-form checks, and companion-plan validation in [`super::reconcile_filesystem_stage`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParamsOverrides, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::acceptance::FilesystemCompositionRefusal;
use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemDeclarationOverrides, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptorOverrides,
    build_filesystem_declaration, build_filesystem_input_slot_forms,
    build_filesystem_stage_plan_params, build_staging_temp_key_descriptor,
};
use crate::port::{
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, build_filesystem_target_path,
};

use super::test::{ScriptedFilesystemPort, poll_ready};
use super::test_harness::{build_deps_with_port, capture_telemetry};
use super::{
    FilesystemNoEffectSettlementPolicy, FilesystemReconcileContextError,
    FilesystemReconcileDirective, FilesystemReconcileError, ReconcileFilesystemStageDepsOverrides,
    ReconcileFilesystemStageParamsOverrides, ReconcileFilesystemStagePayloadOverrides,
    build_reconcile_filesystem_stage_deps, build_reconcile_filesystem_stage_params,
    build_reconcile_filesystem_stage_payload, reconcile_filesystem_stage,
};

/// Covers: XA-03, BRANCH-RECONCILE-UNSELECTED-FILESYSTEM-MEMBER
/// Contract: reconcile_filesystem_stage refuses unregistered filesystem identifiers before touching the idempotency store or filesystem port and emits an error outcome tracing event with duration_millis = 0.
/// Arrange: empty ReconcileFilesystemStageDeps plus default params and payload.
/// Act: invoke reconcile_filesystem_stage inside capture_telemetry.
/// Assert: returns Err(UnselectedFilesystemIdentifier { identifier: Os }) and records the filesystem_stage_reconcile span and outcome=err event with duration_millis=0.
#[test]
fn unselected_filesystem_member_refuses_before_store_or_port_io() {
    // Arrange
    let deps =
        build_reconcile_filesystem_stage_deps(ReconcileFilesystemStageDepsOverrides::default());
    let params =
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides::default());
    let payload = build_reconcile_filesystem_stage_payload(
        ReconcileFilesystemStagePayloadOverrides::default(),
    );

    // Act
    let (result, telemetry) =
        capture_telemetry(|| poll_ready(reconcile_filesystem_stage(&deps, params, payload)));

    // Assert
    assert_eq!(
        result,
        Err(FilesystemReconcileError::UnselectedFilesystemIdentifier {
            identifier: FilesystemIdentifier::Os,
        })
    );
    let reconcile_span = telemetry
        .spans
        .iter()
        .find(|s| s.name == "filesystem_stage_reconcile")
        .expect("filesystem_stage_reconcile span recorded");
    assert_eq!(
        reconcile_span
            .fields
            .get("run_key_scope")
            .map(String::as_str),
        Some("stage_execution")
    );
    assert_eq!(
        reconcile_span
            .fields
            .get("holder_scope")
            .map(String::as_str),
        Some("configuration_store")
    );
    assert_eq!(
        reconcile_span
            .fields
            .get("operation_kind")
            .map(String::as_str),
        Some("atomic_temp_then_rename_write")
    );
    assert_eq!(
        reconcile_span
            .fields
            .get("filesystem_member")
            .map(String::as_str),
        Some("os")
    );
    assert_eq!(
        reconcile_span
            .fields
            .get("store_member")
            .map(String::as_str),
        Some("redb")
    );
    assert!(
        reconcile_span
            .fields
            .contains_key("run_key_issued_at_unix_millis")
    );
    assert!(reconcile_span.fields.contains_key("stage_namespace"));
    assert!(telemetry.events.iter().any(|e| {
        e.get("outcome").map(String::as_str) == Some("err")
            && e.get("duration_millis").map(String::as_str) == Some("0")
            && e.get("reconcile_disposition").map(String::as_str) == Some("pre_reclamation_refusal")
    }));
} // unselected_filesystem_member_refuses_before_store_or_port_io

/// Covers: XA-03, BRANCH-RECONCILE-READ-ONLY-OR-EXECUTION-CONTEXT-INVALID
/// Contract: reconcile_filesystem_stage rejects read-only stages, zero start timestamps, SagaRun keys, mismatched directive operations, mismatched target holder scopes, and no-effect settlement policies on saga finalizer/compensation legs ahead of port calls.
/// Arrange: registered filesystem member paired with invalid execution-context parameter/payload cases.
/// Act: invoke reconcile_filesystem_stage across all seven invalid execution-context cases.
/// Assert: each case returns its exact expected ExecutionContext error and performs zero filesystem port invocations.
#[test]
fn read_only_and_invalid_execution_contexts_are_rejected_pre_reclamation() {
    // Arrange
    let fs_port = ScriptedFilesystemPort::new(Vec::new());
    let deps = build_deps_with_port(
        build_filesystem_declaration(Default::default()),
        fs_port.clone(),
        idempotency_store_port::call::build_idempotency_store_call_deps(Default::default()),
    );
    let read_only_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        ..Default::default()
    });
    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let finalizer_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        });
    let compensation_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
            ..Default::default()
        });
    let wrong_scope_target = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::LogsAndMetricsStore,
            includes_same_volume_staging_dir: false,
        }),
    });

    let cases = vec![
        (
            build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
                stage_plan_params: Some(read_only_plan),
                ..Default::default()
            }),
            build_reconcile_filesystem_stage_payload(Default::default()),
            FilesystemReconcileContextError::ReadOnlyStageNotReconcilable {
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
        ),
        (
            build_reconcile_filesystem_stage_params(Default::default()),
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                reconcile_started_at_unix_millis: Some(0),
                ..Default::default()
            }),
            FilesystemReconcileContextError::ZeroReconcileStartTimestamp,
        ),
        (
            build_reconcile_filesystem_stage_params(Default::default()),
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                stage_key: Some(saga_run_key),
                ..Default::default()
            }),
            FilesystemReconcileContextError::SagaRunKeyDisallowed,
        ),
        (
            build_reconcile_filesystem_stage_params(Default::default()),
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                directive: Some(FilesystemReconcileDirective::RemoveEntry),
                ..Default::default()
            }),
            FilesystemReconcileContextError::DirectiveOperationMismatch {
                plan_operation: FilesystemOperationKind::AtomicTempThenRenameWrite,
                directive_operation: FilesystemOperationKind::RemoveScopedEntry,
            },
        ),
        (
            build_reconcile_filesystem_stage_params(Default::default()),
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                target_path: Some(wrong_scope_target),
                ..Default::default()
            }),
            FilesystemReconcileContextError::TargetHolderScopeMismatch {
                plan_scope: FilesystemHolderScope::ConfigurationStore,
                target_scope: FilesystemHolderScope::LogsAndMetricsStore,
            },
        ),
        (
            build_reconcile_filesystem_stage_params(Default::default()),
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                stage_key: Some(finalizer_key),
                no_effect_settlement_policy: Some(
                    FilesystemNoEffectSettlementPolicy::SettleObservedNoEffectOnValueRefusal,
                ),
                ..Default::default()
            }),
            FilesystemReconcileContextError::NoEffectSettlementForbiddenOnSagaLeg {
                execution_scope: IdempotencyScopeKind::SagaFinalizer,
            },
        ),
        (
            build_reconcile_filesystem_stage_params(Default::default()),
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                stage_key: Some(compensation_key),
                no_effect_settlement_policy: Some(
                    FilesystemNoEffectSettlementPolicy::SettleObservedNoEffectOnValueRefusal,
                ),
                ..Default::default()
            }),
            FilesystemReconcileContextError::NoEffectSettlementForbiddenOnSagaLeg {
                execution_scope: IdempotencyScopeKind::SagaCompensation,
            },
        ),
    ];

    // Act & Assert
    for (params, payload, expected_ctx_err) in cases {
        let res = poll_ready(reconcile_filesystem_stage(&deps, params, payload));
        assert_eq!(
            res,
            Err(FilesystemReconcileError::ExecutionContext(expected_ctx_err))
        );
    }
    assert!(fs_port.recorded_calls().is_empty());
} // read_only_and_invalid_execution_contexts_are_rejected_pre_reclamation

/// Covers: XA-03, BRANCH-RECONCILE-PRIMARY-ACCEPTANCE-OR-RECEIPT-REFUSAL
/// Contract: reconcile_filesystem_stage enforces primary stage acceptance (emitting ceiling setting events), AtomicWrite directive-to-plan alignment, filesystem-only custody slot forms, single-use count alignment, and single-slot OutputProducts outcome-form alignment before calling the store.
/// Arrange: member declaration with tight ceilings plus payload/plan mutations testing ceiling refusals, directive mismatch, unsupported custody slot forms, slot-count mismatch, and invalid outcome forms.
/// Act: invoke reconcile_filesystem_stage across each pre-reclamation acceptance and form-validation failure.
/// Assert: each case returns its exact StageAcceptance or ExecutionContext error, ceiling refusals emit their governed_setting tracing event, and zero filesystem I/O occurs.
#[test]
fn primary_acceptance_directive_custody_and_outcome_form_refusals_block_reclamation() {
    // Arrange
    let fs_port = ScriptedFilesystemPort::new(Vec::new());
    let empty_store =
        idempotency_store_port::call::build_idempotency_store_call_deps(Default::default());
    let default_params = build_reconcile_filesystem_stage_params(Default::default());
    let default_write_form = default_params
        .stage_plan_params
        .expected_input_forms()
        .atomic_write_form()
        .expect("default plan carries atomic_write_form");
    let deps_tight = build_deps_with_port(
        build_filesystem_declaration(FilesystemDeclarationOverrides {
            max_supported_io_bytes: Some(512),
            max_supported_deadline_millis: Some(500),
            ..Default::default()
        }),
        fs_port.clone(),
        empty_store.clone(),
    );
    let deps_deadline = build_deps_with_port(
        build_filesystem_declaration(FilesystemDeclarationOverrides {
            max_supported_deadline_millis: Some(500),
            ..Default::default()
        }),
        fs_port.clone(),
        empty_store.clone(),
    );
    let deps = build_deps_with_port(
        build_filesystem_declaration(Default::default()),
        fs_port.clone(),
        empty_store,
    );

    let wrong_scope_staging =
        build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
            idempotency_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let raw_su = SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 8,
    });
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let wrong_index_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![build_outcome_output_slot_declaration(
                    OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(1),
                        ..Default::default()
                    },
                )],
            }),
            ..Default::default()
        },
    );

    // Act & Assert: member IO and deadline ceilings plus stage max_io_bytes event
    let ceiling_cases = [
        (
            &deps_tight,
            build_reconcile_filesystem_stage_payload(Default::default()),
            FilesystemReconcileError::StageAcceptance(Box::new(
                FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
                    requested_max_io_bytes: default_params.stage_plan_params.max_io_bytes(),
                    member_max_supported_io_bytes: 512,
                },
            )),
            "declaration.max_supported_io_bytes",
        ),
        (
            &deps_deadline,
            build_reconcile_filesystem_stage_payload(Default::default()),
            FilesystemReconcileError::StageAcceptance(Box::new(
                FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
                    requested_deadline_millis: default_params
                        .stage_plan_params
                        .call_deadline_millis(),
                    member_max_supported_deadline_millis: 500,
                },
            )),
            "declaration.max_supported_deadline_millis",
        ),
        (
            &deps,
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                directive: Some(FilesystemReconcileDirective::AtomicWrite {
                    replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                    settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                    optional_expected_byte_length: Some(default_write_form.max_payload_bytes() + 1),
                    optional_override_staging_key: None,
                }),
                ..Default::default()
            }),
            FilesystemReconcileError::ExecutionContext(
                FilesystemReconcileContextError::AtomicWriteDirectivePlanMismatch {
                    plan_write_form: default_write_form,
                },
            ),
            "stage_plan_params.max_io_bytes",
        ),
    ];
    for (case_deps, payload, expected_err, expected_setting) in ceiling_cases {
        let (res, tel) = capture_telemetry(|| {
            poll_ready(reconcile_filesystem_stage(
                case_deps,
                default_params.clone(),
                payload,
            ))
        });
        assert_eq!(res, Err(expected_err));
        assert!(
            tel.events.iter().any(|e| {
                e.get("governed_setting").map(String::as_str) == Some(expected_setting)
            })
        );
    }

    // Act & Assert: override staging scope, non-filesystem custody forms, slot count, and outcome forms
    let mut ctx_cases = vec![
        (
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                directive: Some(FilesystemReconcileDirective::AtomicWrite {
                    replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                    settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                    optional_expected_byte_length: None,
                    optional_override_staging_key: Some(wrong_scope_staging),
                }),
                ..Default::default()
            }),
            FilesystemReconcileContextError::AtomicWriteDirectivePlanMismatch {
                plan_write_form: default_write_form,
            },
        ),
        (
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                custodied_input_slots: Some(vec![raw_su]),
                ..Default::default()
            }),
            FilesystemReconcileContextError::SingleUseCustodySlotMismatch {
                expected_single_use_slots: 0,
                actual_custody_slots: 1,
            },
        ),
    ];
    for bad_slot_form in [
        SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
    ] {
        ctx_cases.push((
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                custodied_input_slots: Some(vec![bad_slot_form]),
                ..Default::default()
            }),
            FilesystemReconcileContextError::UnsupportedFilesystemCustodySlotForm {
                slot_index: 0,
                slot_form: bad_slot_form,
            },
        ));
    }
    for bad_outcome_form in [observed_form, wrong_index_form] {
        ctx_cases.push((
            build_reconcile_filesystem_stage_payload(ReconcileFilesystemStagePayloadOverrides {
                expected_outcome_form: Some(bad_outcome_form),
                ..Default::default()
            }),
            FilesystemReconcileContextError::OutcomeFormVersionOrArmInvalid {
                expected_version: SettlementOutcomeRecordVersion::V1,
                actual_version: SettlementOutcomeRecordVersion::V1,
            },
        ));
    }
    for (payload, expected_ctx) in ctx_cases {
        let res = poll_ready(reconcile_filesystem_stage(
            &deps,
            default_params.clone(),
            payload,
        ));
        assert_eq!(
            res,
            Err(FilesystemReconcileError::ExecutionContext(expected_ctx))
        );
    }

    assert!(fs_port.recorded_calls().is_empty());
} // primary_acceptance_directive_custody_and_outcome_form_refusals_block_reclamation

/// Covers: XA-03, BRANCH-RECONCILE-COMPANION-PLAN-REFUSAL
/// Contract: reconcile_filesystem_stage validates optional target-probe and staging-cleanup plans against operation kind, holder scope, target path form, and member declaration admission before reclaiming the store lease.
/// Arrange: valid primary plan paired with invalid probe operation/scope, unadmitted probe operation, invalid cleanup operation/path form, and unadmitted cleanup operation.
/// Act: invoke reconcile_filesystem_stage for each invalid companion plan configuration.
/// Assert: each case returns its exact ExecutionContext (InvalidTargetProbePlan/InvalidStagingCleanupPlan), TargetProbeAcceptance, or StagingCleanupAcceptance refusal with zero port calls.
#[test]
fn companion_probe_and_staging_cleanup_plan_refusals_block_reclamation() {
    // Arrange
    let fs_port = ScriptedFilesystemPort::new(Vec::new());
    let full_decl = build_filesystem_declaration(Default::default());
    let deps_full = build_deps_with_port(
        full_decl,
        fs_port.clone(),
        idempotency_store_port::call::build_idempotency_store_call_deps(Default::default()),
    );
    let write_only_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ])),
        ..Default::default()
    });
    let deps_write_only = build_deps_with_port(
        write_only_decl,
        fs_port.clone(),
        idempotency_store_port::call::build_idempotency_store_call_deps(Default::default()),
    );
    let valid_probe_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        ..Default::default()
    });
    let wrong_op_probe_plan =
        build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
            ..Default::default()
        });
    let valid_cleanup_plan =
        build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
            expected_input_forms: Some(build_filesystem_input_slot_forms(
                FilesystemInputSlotFormsOverrides {
                    target_path_form: Some(FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                        holder_scope: FilesystemHolderScope::ConfigurationStore,
                        scope_kind: IdempotencyScopeKind::StageExecution,
                    }),
                    principal_permission_form: Some(
                        PrincipalPermissionFormDescriptor::FileReadWrite,
                    ),
                    atomic_write_form: Some(None),
                    single_use_input_form: Some(None),
                    merkle_root_form: Some(None),
                },
            )),
            ..Default::default()
        });
    let wrong_path_cleanup_plan =
        build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
            ..Default::default()
        });

    // Act
    let bad_probe_op = poll_ready(reconcile_filesystem_stage(
        &deps_full,
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            optional_target_probe_plan_params: Some(Some(wrong_op_probe_plan)),
            ..Default::default()
        }),
        build_reconcile_filesystem_stage_payload(Default::default()),
    ));
    let unadmitted_probe = poll_ready(reconcile_filesystem_stage(
        &deps_write_only,
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            optional_target_probe_plan_params: Some(Some(valid_probe_plan)),
            ..Default::default()
        }),
        build_reconcile_filesystem_stage_payload(Default::default()),
    ));
    let bad_cleanup_path = poll_ready(reconcile_filesystem_stage(
        &deps_full,
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            optional_staging_cleanup_plan_params: Some(Some(wrong_path_cleanup_plan)),
            ..Default::default()
        }),
        build_reconcile_filesystem_stage_payload(Default::default()),
    ));
    let unadmitted_cleanup = poll_ready(reconcile_filesystem_stage(
        &deps_write_only,
        build_reconcile_filesystem_stage_params(ReconcileFilesystemStageParamsOverrides {
            optional_staging_cleanup_plan_params: Some(Some(valid_cleanup_plan)),
            ..Default::default()
        }),
        build_reconcile_filesystem_stage_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        bad_probe_op,
        Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::InvalidTargetProbePlan {
                actual_operation: FilesystemOperationKind::RemoveScopedEntry,
                actual_scope: FilesystemHolderScope::ConfigurationStore,
            }
        ))
    );
    assert_eq!(
        unadmitted_probe,
        Err(FilesystemReconcileError::TargetProbeAcceptance(Box::new(
            FilesystemCompositionRefusal::OperationNotAdmitted {
                member: FilesystemIdentifier::Os,
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                requested_operation: FilesystemOperationKind::ReadCommittedEntry,
            }
        )))
    );
    assert_eq!(
        bad_cleanup_path,
        Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::InvalidStagingCleanupPlan {
                actual_operation: FilesystemOperationKind::RemoveScopedEntry,
                actual_scope: FilesystemHolderScope::ConfigurationStore,
            }
        ))
    );
    assert_eq!(
        unadmitted_cleanup,
        Err(FilesystemReconcileError::StagingCleanupAcceptance(
            Box::new(FilesystemCompositionRefusal::OperationNotAdmitted {
                member: FilesystemIdentifier::Os,
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                requested_operation: FilesystemOperationKind::RemoveScopedEntry,
            })
        ))
    );
    assert!(fs_port.recorded_calls().is_empty());
} // companion_probe_and_staging_cleanup_plan_refusals_block_reclamation
