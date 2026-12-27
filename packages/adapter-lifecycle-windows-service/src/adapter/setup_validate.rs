//! Private pre-run filesystem and idempotency-store capability validation helpers for [`super::setup`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use filesystem_port::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, AcceptFilesystemStagePayload,
    accept_filesystem_stage,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemEffectDeclaration,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, ServiceDeduplicationForm,
    SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use lifecycle_port::declaration::MAX_LIFECYCLE_COMMAND_ENCODED_BYTES;

use super::interface::{
    AdmittedFilesystemPlanBundle, WindowsServiceLifecycleAdapterDeps,
    WindowsServiceLifecycleAdapterSetupError,
};

const MIN_LOCK_PATH_RELATIVE_DEPTH: u8 = 2;
const DEFAULT_PROBE_IO_BYTES: u64 = 4_096;

fn select_root_path_form(decl: &FilesystemDeclaration) -> FilesystemPathFormDescriptor {
    decl.admitted_path_forms()
        .iter()
        .copied()
        .find(|form| {
            matches!(
                form,
                FilesystemPathFormDescriptor::RootDirectory {
                    holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                    ..
                }
            )
        })
        .unwrap_or(FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            includes_same_volume_staging_dir: true,
        })
}

fn select_lock_entry_path_form(decl: &FilesystemDeclaration) -> (FilesystemPathFormDescriptor, u8) {
    decl.admitted_path_forms()
        .iter()
        .copied()
        .find_map(|form| match form {
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                max_relative_depth,
            } if max_relative_depth >= MIN_LOCK_PATH_RELATIVE_DEPTH => {
                Some((form, max_relative_depth))
            }
            FilesystemPathFormDescriptor::RootDirectory { .. }
            | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
            | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
            | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
            | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => None,
        })
        .unwrap_or((
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                max_relative_depth: MIN_LOCK_PATH_RELATIVE_DEPTH,
            },
            MIN_LOCK_PATH_RELATIVE_DEPTH,
        ))
}

fn select_lock_write_form(decl: &FilesystemDeclaration) -> AtomicWriteFormDescriptor {
    if let Some(found) = decl
        .admitted_atomic_write_forms()
        .iter()
        .copied()
        .find(|w| {
            w.holder_scope() == FilesystemHolderScope::ServiceLifecycleStore
                && w.target_permission() == PrincipalPermissionFormDescriptor::FileReadWrite
                && w.payload_persistence() == PayloadPersistenceClass::PublicOrAtRestCiphertext
                && w.optional_single_use_input().is_none()
                && w.required_merkle_root_form().is_none()
        })
    {
        return found;
    }
    AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: decl
            .max_supported_io_bytes()
            .clamp(1, DEFAULT_PROBE_IO_BYTES),
    })
    .unwrap_or_else(|_| unreachable!("ServiceLifecycleStore fallback write form is valid"))
}

fn select_resumable_finality(decl: &FilesystemDeclaration) -> FilesystemFinalityDeclaration {
    if let Some(found) = decl
        .admitted_finality_declarations()
        .iter()
        .copied()
        .find(|f| f.finality_mode() == FilesystemFinalityMode::Resumable)
    {
        return found;
    }
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .unwrap_or_else(|_| unreachable!("Resumable finality fallback is valid"))
}

pub(super) fn validate_filesystem_requirements(
    decl: &FilesystemDeclaration,
    expected_identifier: FilesystemIdentifier,
    supervisor_deadline_millis: u64,
) -> Result<AdmittedFilesystemPlanBundle, WindowsServiceLifecycleAdapterSetupError> {
    if decl.holder_scope() != FilesystemHolderScope::ServiceLifecycleStore {
        return Err(
            WindowsServiceLifecycleAdapterSetupError::FilesystemScopeMismatch {
                actual_scope: decl.holder_scope(),
            },
        );
    }
    if decl.identifier() != expected_identifier {
        return Err(
            WindowsServiceLifecycleAdapterSetupError::FilesystemIdentifierMismatch {
                expected: expected_identifier,
                actual: decl.identifier(),
            },
        );
    }

    let root_path_form = select_root_path_form(decl);
    let (lock_entry_path_form, lock_max_relative_depth) = select_lock_entry_path_form(decl);
    let lock_write_form = select_lock_write_form(decl);
    let resumable_finality = select_resumable_finality(decl);
    let max_deadline_millis = decl
        .max_supported_deadline_millis()
        .min(supervisor_deadline_millis);
    let max_io_bytes = decl
        .max_supported_io_bytes()
        .min(lock_write_form.max_payload_bytes());

    let check_stage = |operation_kind: FilesystemOperationKind,
                       path_form: FilesystemPathFormDescriptor,
                       perm: PrincipalPermissionFormDescriptor,
                       write_form: Option<AtomicWriteFormDescriptor>,
                       effect: FilesystemEffectDeclaration,
                       io_bytes: u64|
     -> Result<(), WindowsServiceLifecycleAdapterSetupError> {
        let Ok(slots) = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: path_form,
            principal_permission_form: perm,
            atomic_write_form: write_form,
            single_use_input_form: None,
            merkle_root_form: None,
        }) else {
            return Err(
                WindowsServiceLifecycleAdapterSetupError::FilesystemAcceptance(Box::new(
                    filesystem_port::acceptance::FilesystemCompositionRefusal::OperationNotAdmitted {
                        member: decl.identifier(),
                        holder_scope: decl.holder_scope(),
                        requested_operation: operation_kind,
                    },
                )),
            );
        };
        let Ok(plan_params) =
            FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
                holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                operation_kind,
                expected_input_forms: slots,
                effect_declaration: effect,
                admits_crash_repetition: true,
                max_io_bytes: io_bytes,
                call_deadline_millis: max_deadline_millis,
            })
        else {
            return Err(
                WindowsServiceLifecycleAdapterSetupError::FilesystemAcceptance(Box::new(
                    filesystem_port::acceptance::FilesystemCompositionRefusal::OperationNotAdmitted {
                        member: decl.identifier(),
                        holder_scope: decl.holder_scope(),
                        requested_operation: operation_kind,
                    },
                )),
            );
        };
        accept_filesystem_stage(
            &AcceptFilesystemStageDeps,
            AcceptFilesystemStageParams {
                declaration: decl,
                plan_params,
            },
            AcceptFilesystemStagePayload {
                target_path_form: path_form,
                principal_permission_form: perm,
                atomic_write_form: write_form,
                secret_payload_form: None,
                single_use_input_form: None,
                merkle_root_form: None,
                principal_id_form: None,
                deployment_id_form: None,
                execution_scope_kind: Some(IdempotencyScopeKind::StageExecution),
            },
        )
        .map(|_| ())
        .map_err(|refusal| {
            WindowsServiceLifecycleAdapterSetupError::FilesystemAcceptance(Box::new(refusal))
        })
    };

    check_stage(
        FilesystemOperationKind::EnsureScopedDirectory,
        root_path_form,
        PrincipalPermissionFormDescriptor::DirectoryExclusive,
        None,
        FilesystemEffectDeclaration::Irreversible(resumable_finality),
        0,
    )?;
    check_stage(
        FilesystemOperationKind::ReadCommittedEntry,
        lock_entry_path_form,
        PrincipalPermissionFormDescriptor::FileReadWrite,
        None,
        FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        },
        max_io_bytes,
    )?;
    check_stage(
        FilesystemOperationKind::AtomicTempThenRenameWrite,
        lock_entry_path_form,
        PrincipalPermissionFormDescriptor::FileReadWrite,
        Some(lock_write_form),
        FilesystemEffectDeclaration::Irreversible(resumable_finality),
        max_io_bytes,
    )?;
    check_stage(
        FilesystemOperationKind::RemoveScopedEntry,
        lock_entry_path_form,
        PrincipalPermissionFormDescriptor::FileReadWrite,
        None,
        FilesystemEffectDeclaration::Irreversible(resumable_finality),
        0,
    )?;

    Ok(AdmittedFilesystemPlanBundle {
        root_path_form,
        lock_entry_path_form,
        lock_max_relative_depth,
        lock_write_form,
        resumable_finality,
        max_io_bytes,
        max_deadline_millis,
    })
}

pub(super) fn validate_idempotency_store_requirements(
    deps: &WindowsServiceLifecycleAdapterDeps,
    store_call_params: &IdempotencyStoreCallParams,
) -> Result<(), WindowsServiceLifecycleAdapterSetupError> {
    let Some(member) = deps
        .idempotency_store
        .members
        .get(&store_call_params.identifier)
    else {
        return Err(
            WindowsServiceLifecycleAdapterSetupError::UnregisteredIdempotencyStoreMember {
                identifier: store_call_params.identifier,
            },
        );
    };
    if member.declaration.identifier() != store_call_params.identifier {
        return Err(
            WindowsServiceLifecycleAdapterSetupError::UnregisteredIdempotencyStoreMember {
                identifier: store_call_params.identifier,
            },
        );
    }

    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0_u16,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_declaration,
        });
    let required_ops = [
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
            }],
            custody_slots: Vec::new(),
            deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: Vec::new(),
            expected_outcome_form: outcome_form.clone(),
        },
        IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form,
            observed_fact_kind: None,
        },
        IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            max_records: 1_u16,
        },
    ];
    for operation_slots in required_ops {
        let input_form = operation_slots.to_input_form();
        accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            IdempotencyStoreAcceptanceParams {
                declaration: member.declaration.clone(),
                plan_params: store_call_params.plan_params.clone(),
            },
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            },
        )
        .map_err(|refusal| {
            WindowsServiceLifecycleAdapterSetupError::IdempotencyStoreAcceptance(Box::new(refusal))
        })?;
    }
    Ok(())
}
