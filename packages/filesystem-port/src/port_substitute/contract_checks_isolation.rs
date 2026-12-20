//! Port-contract checks 2–3 (`HolderScopeIsolationAndConfinement` and `PrincipalPermissionPostureAndWidenedAccessRefusal`) for [`super::run_filesystem_port_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemEffectDeclaration,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use crate::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemOperationOutput,
    FilesystemPortCallPayload, FilesystemReadContent, FilesystemReadOutcome,
    FilesystemSingleUseToken, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams,
};

use super::contract_helpers::{
    call_subject_expect_value_refusal, call_subject_ok, contract_fencing_token,
    contract_named_path, contract_resumable_finality, contract_stage_key, prepare_checked_subject,
};
use super::interface::{
    CorruptContractTargetParams, CorruptContractTargetPayload, FilesystemContractCorruptionKind,
    FilesystemPortContractCheck, FilesystemPortContractRunnerDeps,
    FilesystemPortContractRunnerParams, FilesystemPortContractViolation,
};
use super::interface_contract::{
    InternalContractCheckReturn, InternalContractSetupReturn, IsolationScopeBundle,
};

fn build_isolation_scope_bundle(
    identifier: FilesystemIdentifier,
    check: FilesystemPortContractCheck,
    scope: FilesystemHolderScope,
    optional_single_use_form: Option<SingleUseFormDescriptor>,
) -> InternalContractSetupReturn<IsolationScopeBundle> {
    let resumable = contract_resumable_finality()?;
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: scope,
        max_relative_depth: 2,
    };
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: scope,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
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
    let mut admitted_single_use_forms = BTreeSet::new();
    if let Some(su_form) = optional_single_use_form {
        admitted_single_use_forms.insert(su_form);
    }
    let decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier,
        holder_scope: scope,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ]),
        admitted_path_forms: BTreeSet::from([path_form]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
        admitted_single_use_forms,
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
            holder_scope: scope,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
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
            holder_scope: scope,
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
    Ok(IsolationScopeBundle {
        decl,
        write_plan,
        read_plan,
        write_form,
    })
}

pub(super) async fn check_holder_scope_isolation(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check = FilesystemPortContractCheck::HolderScopeIsolationAndConfinement;
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 8,
    };

    let cfg_bundle = build_isolation_scope_bundle(
        params.identifier,
        check,
        FilesystemHolderScope::ConfigurationStore,
        Some(su_form),
    )?;
    let job_bundle = build_isolation_scope_bundle(
        params.identifier,
        check,
        FilesystemHolderScope::JobAndIdempotencyStore,
        Some(su_form),
    )?;

    // Share host_environment_id 2_001 across two distinct holder scopes to verify strict scope partitioning.
    let cfg_subject = prepare_checked_subject(deps, params, check, cfg_bundle.decl, 2_001).await?;
    let job_subject = prepare_checked_subject(deps, params, check, job_bundle.decl, 2_001).await?;

    let cfg_path = contract_named_path(
        FilesystemHolderScope::ConfigurationStore,
        2,
        "shared/item.bin",
        check,
        FilesystemOperationKind::AtomicTempThenRenameWrite,
    )?;
    let job_path = contract_named_path(
        FilesystemHolderScope::JobAndIdempotencyStore,
        2,
        "shared/item.bin",
        check,
        FilesystemOperationKind::ReadCommittedEntry,
    )?;

    let key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::StageExecution,
        21,
        params.initial_unix_millis,
    )?;
    let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form: cfg_bundle.write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(b"scope-a-secret-free".to_vec()),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let write_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::AtomicWrite,
        target_path: cfg_path.clone(),
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: Some(wp),
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let _ = call_subject_ok(
        &cfg_subject,
        params.identifier,
        check,
        cfg_bundle.write_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: Some(contract_fencing_token(1)?),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(write_fresh),
        },
    )
    .await?;

    // Same relative path inside JobAndIdempotencyStore must observe Absent (never leaking ConfigurationStore bytes).
    let job_probe_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::ReadEntry {
            missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
            optional_expected_secret_form: None,
        },
        target_path: job_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        },
    )?;
    let job_probe_out = call_subject_ok(
        &job_subject,
        params.identifier,
        check,
        job_bundle.read_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(job_probe_fresh),
        },
    )
    .await?;
    if !matches!(
        job_probe_out.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
    ) {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
        );
    }

    // Cross-scope read attempt on JobAndIdempotencyStore using ConfigurationStore plan + SingleUseWrapper must refuse with ValueRefusal and intact recovery.
    let expected_su = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(vec![0xA1_u8; 8]),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        },
    )?;
    let sent_su = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(vec![0xA1_u8; 8]),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        },
    )?;
    let cross_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::ReadEntry {
            missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
            optional_expected_secret_form: None,
        },
        target_path: cfg_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: Some(FilesystemSingleUseToken::Wrapper(sent_su)),
        optional_merkle_root: None,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        },
    )?;
    let cross_err = call_subject_expect_value_refusal(
        &job_subject,
        params.identifier,
        check,
        cfg_bundle.read_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(cross_fresh),
        },
    )
    .await?;
    let recovered_wrappers = cross_err
        .into_recovered_inputs()
        .map(|r| r.into_parts().single_use_wrappers)
        .unwrap_or_default();
    if recovered_wrappers.len() != 1 || recovered_wrappers[0] != expected_su {
        return Err(
            FilesystemPortContractViolation::SingleUseRecoveryViolation {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
        );
    }

    Ok(3_u32)
}

pub(super) async fn check_principal_permission_posture(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check = FilesystemPortContractCheck::PrincipalPermissionPostureAndWidenedAccessRefusal;
    let bundle = build_isolation_scope_bundle(
        params.identifier,
        check,
        FilesystemHolderScope::ConfigurationStore,
        None,
    )?;

    let subject = prepare_checked_subject(deps, params, check, bundle.decl, 3_001).await?;
    let target = contract_named_path(
        FilesystemHolderScope::ConfigurationStore,
        2,
        "acl/policy.toml",
        check,
        FilesystemOperationKind::AtomicTempThenRenameWrite,
    )?;
    let key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::StageExecution,
        31,
        params.initial_unix_millis,
    )?;
    let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form: bundle.write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(b"strict-principal".to_vec()),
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
            idempotency_key: key,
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

    let read_before = call_subject_ok(
        &subject,
        params.identifier,
        check,
        bundle.read_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    },
                    target_path: target.clone(),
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
    let matched_before = matches!(
        read_before.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry))
            if entry.content() == &FilesystemReadContent::PublicOrAtRestCiphertext(b"strict-principal".to_vec())
    );
    if !matched_before {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
        );
    }

    // Widen permissions via fixture controller and verify fail-closed ValueRefusal (`SI-05`).
    let _ = subject
        .fixture_controller
        .corrupt_target_or_permission(
            CorruptContractTargetParams {
                corruption_kind: FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal,
                target_byte_length: 0,
            },
            CorruptContractTargetPayload {
                target_path: target.clone(),
            },
        )
        .await
        .map_err(|source| FilesystemPortContractViolation::FixtureControl {
            check,
            source: Box::new(source),
        })?;

    let _ = call_subject_expect_value_refusal(
        &subject,
        params.identifier,
        check,
        bundle.read_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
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

    Ok(3_u32)
}
