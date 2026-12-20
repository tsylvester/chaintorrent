//! Port-contract check 6 (`CustodyProtectedSecretPersistenceAndMemoryOnlyExclusion`) for [`super::run_filesystem_port_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemEffectDeclaration,
    FilesystemHolderScope, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor, StagingTempKeyParams,
};
use crate::error::FilesystemDisposition;
use crate::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemOperationOutput,
    FilesystemPortCallPayload, FilesystemReadContent, FilesystemReadOutcome,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams,
    StagingArtifactRole,
};

use super::contract_helpers::{
    call_subject_expect_value_refusal, call_subject_ok, contract_fencing_token,
    contract_named_path, contract_resumable_finality, contract_stage_key, prepare_checked_subject,
};
use super::interface::{
    FilesystemPortContractCheck, FilesystemPortContractRunnerDeps,
    FilesystemPortContractRunnerParams, FilesystemPortContractViolation,
    SeedContractStagingArtifactParams, SeedContractStagingArtifactPayload,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_custody_secret_persistence_and_memory_only_exclusion(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check =
        FilesystemPortContractCheck::CustodyProtectedSecretPersistenceAndMemoryOnlyExclusion;
    let resumable = contract_resumable_finality()?;
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 16,
    };
    let wrong_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        max_relative_depth: 2,
    };
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::CustodyProtectedSecret { secret_form },
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::EncryptedMultiUse,
        max_payload_bytes: 256,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: params.identifier,
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ]),
        admitted_path_forms: BTreeSet::from([path_form]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([resumable]),
        max_supported_io_bytes: 1_024,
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
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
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
            max_io_bytes: 256,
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
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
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
            max_io_bytes: 256,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            }
        })?;

    let subject = prepare_checked_subject(deps, params, check, decl, 6_001).await?;
    let target = contract_named_path(
        FilesystemHolderScope::CustodyKeyringStore,
        2,
        "keyring/holder.seed",
        check,
        FilesystemOperationKind::AtomicTempThenRenameWrite,
    )?;
    let key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::StageExecution,
        61,
        params.initial_unix_millis,
    )?;
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: vec![0x9A_u8; 16],
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::CustodyProtectedSecret(secret.clone()),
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
        write_plan,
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

    let read_ok = call_subject_ok(
        &subject,
        params.identifier,
        check,
        read_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: Some(secret_form),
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
    let secret_matches = matches!(
        read_ok.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(e))
            if e.content() == &FilesystemReadContent::CustodyProtectedSecret(secret)
    );
    if !secret_matches {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            },
        );
    }

    let _ = call_subject_expect_value_refusal(
        &subject,
        params.identifier,
        check,
        read_plan,
        FilesystemPortCallPayload {
            idempotency_key: key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: Some(wrong_secret_form),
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

    let mem_only_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 16,
        },
        secret_bytes: vec![0x7B_u8; 16],
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
        idempotency_key: &key,
        fencing_token: contract_fencing_token(2)?,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let mem_err = match subject
        .fixture_controller
        .seed_staging_artifact(
            SeedContractStagingArtifactParams {
                staging_key,
                artifact_role: StagingArtifactRole::StagingTemp,
                applied_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
            SeedContractStagingArtifactPayload {
                content: FilesystemWriteContent::CustodyProtectedSecret(mem_only_secret.clone()),
                optional_merkle_root: None,
            },
        )
        .await
    {
        Ok(_) => {
            return Err(FilesystemPortContractViolation::ExpectedRefusalMissing {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            });
        }
        Err(err) => err,
    };
    if mem_err.disposition() != FilesystemDisposition::ValueRefusal {
        return Err(
            FilesystemPortContractViolation::FailureDispositionMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                expected: FilesystemDisposition::ValueRefusal,
                actual: mem_err.disposition(),
            },
        );
    }
    let recovered_secret = mem_err
        .into_recovered_inputs()
        .and_then(|r| r.into_parts().optional_custody_secret_payload);
    if recovered_secret != Some(mem_only_secret) {
        return Err(
            FilesystemPortContractViolation::SingleUseRecoveryViolation {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            },
        );
    }

    Ok(4_u32)
}
