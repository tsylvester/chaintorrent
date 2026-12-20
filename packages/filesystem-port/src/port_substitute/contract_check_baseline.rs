//! Port-contract check 1 (`ProducerAndConsumerBaselineConformance`) delegating to [`crate::call::run_filesystem_producer_contract`] and [`crate::call::run_filesystem_consumer_contract`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};

use crate::call::{
    CallFilesystemDeps, FilesystemConsumerContractParams, FilesystemConsumerContractPayload,
    FilesystemMemberBinding, FilesystemProducerContractParams, FilesystemProducerContractPayload,
    run_filesystem_consumer_contract, run_filesystem_producer_contract,
};
use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemEffectDeclaration,
    FilesystemHolderScope, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};

use super::contract_helpers::{
    all_operations_set, contract_compensable_finality, contract_resumable_finality,
    prepare_checked_subject,
};
use super::interface::{
    FilesystemPortContractCheck, FilesystemPortContractRunnerDeps,
    FilesystemPortContractRunnerParams, FilesystemPortContractViolation,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_producer_and_consumer_baseline(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check = FilesystemPortContractCheck::ProducerAndConsumerBaselineConformance;
    let resumable = contract_resumable_finality()?;
    let compensable = contract_compensable_finality()?;

    let root_form = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        includes_same_volume_staging_dir: true,
    };
    let dir_rel_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 2,
    };
    let write_rel_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 1,
    };
    let staging_form = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 1_024,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;

    let decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: params.identifier,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: all_operations_set(),
        admitted_path_forms: BTreeSet::from([
            root_form,
            dir_rel_form,
            write_rel_form,
            staging_form,
        ]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([resumable, compensable]),
        max_supported_io_bytes: 2_048,
        max_supported_deadline_millis: 10_000,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        },
    )?;

    let dir_plan = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        expected_input_forms: FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: root_form,
            principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
            atomic_write_form: None,
            single_use_input_form: None,
            merkle_root_form: None,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            }
        })?,
        effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
        admits_crash_repetition: true,
        max_io_bytes: 0,
        call_deadline_millis: 5_000,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        },
    )?;

    let write_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: write_rel_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: Some(write_form),
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .map_err(|_| {
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                }
            })?,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(compensable),
            admits_crash_repetition: false,
            max_io_bytes: 1_024,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            }
        })?;

    let remove_staging_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: staging_form,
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

    let prod_subject = prepare_checked_subject(deps, params, check, decl.clone(), 1_001).await?;
    let prod_deps = CallFilesystemDeps {
        members: BTreeMap::from([(
            params.identifier,
            FilesystemMemberBinding {
                declaration: &prod_subject.declaration,
                port: prod_subject.port.as_ref(),
            },
        )]),
    };
    let prod_summary = run_filesystem_producer_contract(
        &prod_deps,
        FilesystemProducerContractParams {
            identifier: params.identifier,
            sample_case_count: params.sample_case_count,
            deterministic_seed: params.deterministic_seed,
        },
        FilesystemProducerContractPayload {
            admitted_stage_plans: vec![dir_plan, write_plan, remove_staging_plan],
        },
    )
    .await
    .map_err(|err| FilesystemPortContractViolation::ProducerBaselineContract(Box::new(err)))?;

    let cons_subject = prepare_checked_subject(deps, params, check, decl, 1_002).await?;
    let cons_deps = CallFilesystemDeps {
        members: BTreeMap::from([(
            params.identifier,
            FilesystemMemberBinding {
                declaration: &cons_subject.declaration,
                port: cons_subject.port.as_ref(),
            },
        )]),
    };
    let cons_summary = run_filesystem_consumer_contract(
        &cons_deps,
        FilesystemConsumerContractParams {
            identifier: params.identifier,
            sample_case_count: params.sample_case_count,
            deterministic_seed: params.deterministic_seed,
        },
        FilesystemConsumerContractPayload {
            admitted_stage_plans: vec![dir_plan, write_plan, remove_staging_plan],
        },
    )
    .await
    .map_err(|err| FilesystemPortContractViolation::ConsumerBaselineContract(Box::new(err)))?;

    Ok(prod_summary
        .verified_fresh_cases
        .saturating_add(prod_summary.verified_resume_cases)
        .saturating_add(cons_summary.verified_accepted_cases)
        .saturating_add(cons_summary.verified_unaccepted_descriptor_refusals)
        .saturating_add(cons_summary.verified_boundary_cases)
        .saturating_add(cons_summary.verified_malformed_value_refusals))
}
