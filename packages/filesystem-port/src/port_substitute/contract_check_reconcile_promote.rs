//! Shared reconciliation plan builder and port-contract check 8 (`CrashStagedTempPromotionViaReconcile`) for [`super::run_filesystem_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, IdempotencyStoreIdentifier,
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
    SingleUseCustodySlotForm,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemEffectDeclaration,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor, StagingTempKeyParams,
};
use crate::port::{
    FilesystemAtomicWriteSettlement, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemPortCallPayload, FilesystemReadContent,
    FilesystemReadOutcome, FilesystemWriteContent, StagingArtifactRole,
};
use crate::reconcile::{
    FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX, FilesystemNoEffectSettlementPolicy,
    FilesystemReconcileDirective, FilesystemReconcileRegisteredMember,
    ReconcileFilesystemStageDeps, ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload,
    ReconcileFilesystemStageSuccessReturn, reconcile_filesystem_stage,
};

use super::contract_helpers::{
    call_subject_ok, contract_named_path, contract_resumable_finality, contract_stage_key,
    prepare_checked_subject, setup_lapsed_idempotency_store,
};
use super::interface::{
    ContractStagingArtifactObservation, FilesystemPortContractCheck,
    FilesystemPortContractRunnerDeps, FilesystemPortContractRunnerParams,
    FilesystemPortContractViolation, InspectContractStagingArtifactParams,
    InspectContractStagingArtifactPayload, SeedContractStagingArtifactParams,
    SeedContractStagingArtifactPayload,
};
use super::interface_contract::{InternalContractCheckReturn, InternalContractSetupReturn};

pub(super) struct ReconcilePlanBundle {
    pub(super) decl: FilesystemDeclaration,
    pub(super) write_form: AtomicWriteFormDescriptor,
    pub(super) write_plan: FilesystemStagePlanParams,
    pub(super) read_plan: FilesystemStagePlanParams,
    pub(super) cleanup_plan: FilesystemStagePlanParams,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) fn build_reconcile_plan_bundle(
    identifier: FilesystemIdentifier,
    check: FilesystemPortContractCheck,
    optional_single_use_form: Option<SingleUseFormDescriptor>,
) -> InternalContractSetupReturn<ReconcilePlanBundle> {
    let resumable = contract_resumable_finality()?;
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 2,
    };
    let staging_path_form = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let custody_mode = if optional_single_use_form.is_some() {
        OutputSlotCustodyMode::PublicSingleUseClaimOnce
    } else {
        OutputSlotCustodyMode::PublicMultiUse
    };
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: optional_single_use_form,
        required_merkle_root_form: None,
        settled_output_custody: custody_mode,
        max_payload_bytes: 1_024,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let mut single_use_forms = BTreeSet::new();
    if let Some(su) = optional_single_use_form {
        single_use_forms.insert(su);
    }
    let decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ]),
        admitted_path_forms: BTreeSet::from([path_form, staging_path_form]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
        admitted_single_use_forms: single_use_forms,
        admitted_finality_declarations: BTreeSet::from([resumable]),
        max_supported_io_bytes: 2_048,
        max_supported_deadline_millis: 10_000,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let write_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: Some(write_form),
                    single_use_input_form: optional_single_use_form,
                    merkle_root_form: None,
                },
            )
            .map_err(|_| {
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                }
            })?,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 1_024,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            }
        })?;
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
            .map_err(|_| {
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::ReadCommittedEntry,
                }
            })?,
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 1_024,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            }
        })?;
    let cleanup_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: staging_path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: None,
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .map_err(|_| {
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::RemoveScopedEntry,
                }
            })?,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            }
        })?;
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX,
            custody_mode,
            single_use_custody_form: optional_single_use_form
                .map(SingleUseCustodySlotForm::RawWrapper),
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            }
        })?;
    let outcome_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            },
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            }
        })?;

    Ok(ReconcilePlanBundle {
        decl,
        write_form,
        write_plan,
        read_plan,
        cleanup_plan,
        outcome_form,
    })
}

pub(super) async fn check_crash_staged_temp_promotion_via_reconcile(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check = FilesystemPortContractCheck::CrashStagedTempPromotionViaReconcile;
    let bundle = build_reconcile_plan_bundle(params.identifier, check, None)?;
    let subject = prepare_checked_subject(deps, params, check, bundle.decl.clone(), 8_001).await?;
    let stage_key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::StageExecution,
        81,
        params.initial_unix_millis,
    )?;
    let target = contract_named_path(
        FilesystemHolderScope::ConfigurationStore,
        2,
        "reconcile/promoted.toml",
        check,
        FilesystemOperationKind::AtomicTempThenRenameWrite,
    )?;
    let store = setup_lapsed_idempotency_store(
        check,
        stage_key,
        bundle.outcome_form.clone(),
        Vec::new(),
        params.initial_unix_millis,
    )
    .await?;
    let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
        idempotency_key: &stage_key,
        fencing_token: store.lapsed_token,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;

    let staged_bytes: &[u8; 27] = b"crash-staged-complete-bytes";
    let expected_len = 27_u64;
    let _ = subject
        .fixture_controller
        .seed_staging_artifact(
            SeedContractStagingArtifactParams {
                staging_key: staging_key.clone(),
                artifact_role: StagingArtifactRole::StagingTemp,
                applied_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
            SeedContractStagingArtifactPayload {
                content: FilesystemWriteContent::PublicOrAtRestCiphertext(staged_bytes.to_vec()),
                optional_merkle_root: None,
            },
        )
        .await
        .map_err(|source| FilesystemPortContractViolation::FixtureControl {
            check,
            source: Box::new(source),
        })?;

    let reconcile_deps = ReconcileFilesystemStageDeps {
        filesystem_members: BTreeMap::from([(
            params.identifier,
            FilesystemReconcileRegisteredMember {
                declaration: subject.declaration.clone(),
                port: Arc::clone(&subject.port),
            },
        )]),
        idempotency_store: store.store_deps,
    };
    let outcome = reconcile_filesystem_stage(
        &reconcile_deps,
        ReconcileFilesystemStageParams {
            filesystem_identifier: params.identifier,
            stage_plan_params: bundle.write_plan,
            optional_target_probe_plan_params: Some(bundle.read_plan),
            optional_staging_cleanup_plan_params: Some(bundle.cleanup_plan),
            store_identifier: IdempotencyStoreIdentifier::Redb,
            store_plan_params: store.store_plan_params,
        },
        ReconcileFilesystemStagePayload {
            stage_key,
            reconcile_started_at_unix_millis: store.current_unix_millis,
            directive: FilesystemReconcileDirective::AtomicWrite {
                replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: Some(expected_len),
                optional_override_staging_key: None,
            },
            target_path: target.clone(),
            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            optional_merkle_root: None,
            optional_expected_lapsed_token: Some(store.lapsed_token),
            optional_expected_fingerprint: Some(store.input_fingerprint),
            custodied_input_slots: Vec::new(),
            expected_outcome_form: bundle.outcome_form,
            no_effect_settlement_policy:
                FilesystemNoEffectSettlementPolicy::RetainInFlightForRetryOrEscalation,
        },
    )
    .await
    .map_err(|source| FilesystemPortContractViolation::ReconcileCall {
        check,
        source: Box::new(source),
    })?;

    let promoted_ok = match outcome {
        ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(commit) => matches!(
            commit.filesystem_output.detail(),
            FilesystemOperationOutput::AtomicWriteCommitted(w)
                if w.settlement_kind() == FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume
                    && w.committed_byte_length() == expected_len
        ),
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(_)
        | ReconcileFilesystemStageSuccessReturn::SettledNoEffect(_) => false,
    };
    if !promoted_ok {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            },
        );
    }

    let tmp_obs = subject
        .fixture_controller
        .inspect_staging_artifact(
            InspectContractStagingArtifactParams {
                staging_key,
                artifact_role: StagingArtifactRole::StagingTemp,
            },
            InspectContractStagingArtifactPayload,
        )
        .await
        .map_err(|source| FilesystemPortContractViolation::FixtureControl {
            check,
            source: Box::new(source),
        })?;
    if tmp_obs != ContractStagingArtifactObservation::Absent {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            },
        );
    }

    let read_out = call_subject_ok(
        &subject,
        params.identifier,
        check,
        bundle.read_plan,
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    },
                    target_path: target,
                    principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                    optional_write_payload: None,
                    optional_single_use_token: None,
                    optional_merkle_root: None,
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::ReadCommittedEntry,
                    }
                })?,
            ),
        },
    )
    .await?;
    if !matches!(
        read_out.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(e))
            if e.content() == &FilesystemReadContent::PublicOrAtRestCiphertext(staged_bytes.to_vec())
    ) {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
        );
    }

    Ok(3_u32)
}
