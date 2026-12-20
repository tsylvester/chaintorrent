//! Port-contract checks 9–10 (`CrashAfterRenameConvergenceAndOrphanedTempCleanup` and `PartialCorruptedStagingRejectionAndNoEffectCustodyRelease`) exercising [`crate::reconcile::reconcile_filesystem_stage`] and [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`] without wall-clock sleeps.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemHolderScope, FilesystemOperationKind,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor, StagingTempKeyParams,
};
use crate::port::{
    FilesystemAtomicWriteSettlement, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemPortCallPayload, FilesystemReadOutcome,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams,
    StagingArtifactRole,
};
use crate::reconcile::{
    FilesystemNoEffectSettlementPolicy, FilesystemReconcileDirective,
    FilesystemReconcileRegisteredMember, ReconcileFilesystemStageDeps,
    ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload,
    ReconcileFilesystemStageSuccessReturn, reconcile_filesystem_stage,
};

use super::contract_check_reconcile_promote::build_reconcile_plan_bundle;
use super::contract_helpers::{
    call_subject_ok, contract_fencing_token, contract_named_path, contract_stage_key,
    prepare_checked_subject, setup_lapsed_idempotency_store,
};
use super::interface::{
    ContractStagingArtifactObservation, FilesystemPortContractCheck,
    FilesystemPortContractRunnerDeps, FilesystemPortContractRunnerParams,
    FilesystemPortContractViolation, InspectContractStagingArtifactParams,
    InspectContractStagingArtifactPayload, SeedContractStagingArtifactParams,
    SeedContractStagingArtifactPayload,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_crash_after_rename_convergence_and_orphaned_temp_cleanup(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check = FilesystemPortContractCheck::CrashAfterRenameConvergenceAndOrphanedTempCleanup;
    let bundle = build_reconcile_plan_bundle(params.identifier, check, None)?;
    let subject = prepare_checked_subject(deps, params, check, bundle.decl.clone(), 9_001).await?;
    let stage_key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::StageExecution,
        91,
        params.initial_unix_millis,
    )?;
    let target = contract_named_path(
        FilesystemHolderScope::ConfigurationStore,
        2,
        "reconcile/converged.toml",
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

    // Commit target file first, then seed an orphaned .tmp artifact simulating a superseded crash artifact.
    let committed_bytes: &[u8; 25] = b"already-renamed-committed";
    let expected_len = 25_u64;
    let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form: bundle.write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(committed_bytes.to_vec()),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let _ = call_subject_ok(
        &subject,
        params.identifier,
        check,
        bundle.write_plan,
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: Some(contract_fencing_token(1)?),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::AtomicWrite,
                    target_path: target.clone(),
                    principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                    optional_write_payload: Some(wp),
                    optional_single_use_token: None,
                    optional_merkle_root: None,
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                    }
                })?,
            ),
        },
    )
    .await?;
    let _ = subject
        .fixture_controller
        .seed_staging_artifact(
            SeedContractStagingArtifactParams {
                staging_key: staging_key.clone(),
                artifact_role: StagingArtifactRole::StagingTemp,
                applied_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
            SeedContractStagingArtifactPayload {
                content: FilesystemWriteContent::PublicOrAtRestCiphertext(
                    b"orphaned-superseded-tmp".to_vec(),
                ),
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
            target_path: target,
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

    let converged_and_cleaned = match outcome {
        ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(commit) => {
            commit.superseded_staging_temp_removed
                && matches!(
                    commit.filesystem_output.detail(),
                    FilesystemOperationOutput::AtomicWriteCommitted(w)
                        if w.settlement_kind() == FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched
                )
        }
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(_)
        | ReconcileFilesystemStageSuccessReturn::SettledNoEffect(_) => false,
    };
    if !converged_and_cleaned {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::RemoveScopedEntry,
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
                operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            },
        );
    }

    Ok(3_u32)
}

pub(super) async fn check_partial_corrupted_staging_rejection_and_no_effect_custody_release(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check =
        FilesystemPortContractCheck::PartialCorruptedStagingRejectionAndNoEffectCustodyRelease;
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 8,
    };
    let su_slot_form = SingleUseCustodySlotForm::RawWrapper(su_form);
    let bundle = build_reconcile_plan_bundle(params.identifier, check, Some(su_form))?;
    let subject = prepare_checked_subject(deps, params, check, bundle.decl.clone(), 10_001).await?;
    let stage_key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::StageExecution,
        101,
        params.initial_unix_millis,
    )?;
    let target = contract_named_path(
        FilesystemHolderScope::ConfigurationStore,
        2,
        "reconcile/never_committed.toml",
        check,
        FilesystemOperationKind::AtomicTempThenRenameWrite,
    )?;
    let expected_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(vec![0xD4_u8; 8]),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let custodied_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(vec![0xD4_u8; 8]),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 0,
        slot_form: su_slot_form,
        value: SingleUseCustodyValue::RawWrapper(custodied_wrapper),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;

    let store = setup_lapsed_idempotency_store(
        check,
        stage_key,
        bundle.outcome_form.clone(),
        vec![custody_slot],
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

    // Seed truncated 1-byte partial .tmp disagreeing with optional_expected_byte_length (64).
    let _ = subject
        .fixture_controller
        .seed_staging_artifact(
            SeedContractStagingArtifactParams {
                staging_key: staging_key.clone(),
                artifact_role: StagingArtifactRole::StagingTemp,
                applied_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
            SeedContractStagingArtifactPayload {
                content: FilesystemWriteContent::PublicOrAtRestCiphertext(vec![0xEE_u8; 1]),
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
                settled_output_custody: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
                optional_expected_byte_length: Some(64),
                optional_override_staging_key: None,
            },
            target_path: target.clone(),
            principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            optional_merkle_root: None,
            optional_expected_lapsed_token: Some(store.lapsed_token),
            optional_expected_fingerprint: Some(store.input_fingerprint),
            custodied_input_slots: vec![su_slot_form],
            expected_outcome_form: bundle.outcome_form,
            no_effect_settlement_policy:
                FilesystemNoEffectSettlementPolicy::SettleObservedNoEffectOnValueRefusal,
        },
    )
    .await
    .map_err(|source| FilesystemPortContractViolation::ReconcileCall {
        check,
        source: Box::new(source),
    })?;

    match outcome {
        ReconcileFilesystemStageSuccessReturn::SettledNoEffect(no_effect) => {
            if !no_effect.superseded_staging_temp_removed {
                return Err(
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::RemoveScopedEntry,
                    },
                );
            }
            let released = no_effect.released_unconsumed_inputs.raw_wrappers;
            let recovered_matches = released.len() == 1
                && released
                    .into_iter()
                    .next()
                    .is_some_and(|slot| slot.wrapper == expected_wrapper);
            if !recovered_matches {
                return Err(
                    FilesystemPortContractViolation::SingleUseRecoveryViolation {
                        check,
                        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                    },
                );
            }
        }
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(_)
        | ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(_) => {
            return Err(
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                },
            );
        }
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
                operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            },
        );
    }

    // Committed target must remain Absent.
    let probe_after = call_subject_ok(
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
                        missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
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
        probe_after.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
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
