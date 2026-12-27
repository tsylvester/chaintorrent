//! `filesystem-port` family-call helpers strictly confined to `PlaintextCasStore` for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::CasOperationKind;
use cas_port::error::{CasError, CasPreEffectDisposition, CasTicketEligibleRefusalDetail};
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};
use filesystem_port::error::{FilesystemDisposition, FilesystemError};
use filesystem_port::port::{
    CompensableRollbackMode, ContentAddressedArtifactKind, FilesystemFreshInput,
    FilesystemFreshInputParams, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemMissingEntryPolicy, FilesystemOperationOutput, FilesystemOutput,
    FilesystemPortCallPayload, FilesystemReadContent, FilesystemReadOutcome, FilesystemTargetPath,
    FilesystemTargetPathParams, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayload, FilesystemWritePayloadParams,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::error::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasPreEffectErrorParams,
};

use super::inner_calls::{await_inner_call_with_deadline, lift_filesystem_error};
use super::interface::FilesystemCasAdapter;
use super::validation::emit_pre_effect_refusal;

/// Returns `true` when `err` represents a zero-symlink refusal surfaced by `filesystem-port`.
pub(super) fn is_symlink_filesystem_error(err: &FilesystemError) -> bool {
    if err.disposition() != FilesystemDisposition::ValueRefusal {
        return false;
    }
    let rendered = err.to_string().to_ascii_lowercase();
    rendered.contains("symlink")
        || rendered.contains("symbolic_link")
        || rendered.contains("reparse")
}

fn cas_content_path_form() -> FilesystemPathFormDescriptor {
    FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    }
}

fn cas_target_path(
    verified_root: CtMerkle512Root,
    artifact_kind: ContentAddressedArtifactKind,
) -> Result<FilesystemTargetPath, Box<CasError>> {
    FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            artifact_kind,
            merkle_root: verified_root.into_merkle_root(),
        },
    })
    .map_err(|_| {
        Box::new(
            FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                disposition: CasPreEffectDisposition::PreEffectFailure,
                operation: CasOperationKind::CommitArtifact,
                cause: FilesystemCasErrorCause::BoundaryFailure {
                    kind: FilesystemCasBoundaryFailureKind::IncompleteStagedStream,
                },
                unconsumed_single_use_ticket: None,
            })
            .into_cas_error(),
        )
    })
}

fn clamped_fs_io_limit(adapter: &FilesystemCasAdapter) -> u64 {
    adapter
        .deps
        .filesystem_declaration
        .max_supported_io_bytes()
        .clamp(1, MAX_ATOMIC_WRITE_PAYLOAD_BYTES)
}

fn clamped_fs_deadline_millis(adapter: &FilesystemCasAdapter) -> u64 {
    adapter
        .settings
        .call_deadline()
        .as_millis()
        .min(
            adapter
                .deps
                .filesystem_declaration
                .max_supported_deadline_millis(),
        )
        .max(MIN_FILESYSTEM_CALL_DEADLINE_MILLIS)
}

fn make_fs_finality(compensable: bool) -> FilesystemFinalityDeclaration {
    if compensable {
        let wiring = CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
            finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
            finalizer_action: CompensableActionKind::RetireProvisionalBackup,
            compensation_scope: IdempotencyScopeKind::SagaCompensation,
            compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
        })
        .unwrap_or_else(|_| unreachable!());
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Compensable,
            compensable_wiring: Some(wiring),
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
        .unwrap_or_else(|_| unreachable!())
    } else {
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Resumable,
            compensable_wiring: None,
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
        .unwrap_or_else(|_| unreachable!())
    }
}

fn make_root_product(verified_root: CtMerkle512Root) -> MerkleRootProduct {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::PlaintextPublic {
            root: verified_root.into_merkle_root(),
        },
    })
    .unwrap_or_else(|_| unreachable!())
}

fn bind_fs_deps(adapter: &FilesystemCasAdapter) -> CallFilesystemDeps<'_> {
    CallFilesystemDeps {
        members: BTreeMap::from([(
            adapter.deps.filesystem_identifier,
            FilesystemMemberBinding {
                declaration: &adapter.deps.filesystem_declaration,
                port: &*adapter.deps.filesystem_port,
            },
        )]),
    }
}

struct FsSimpleOpParams {
    cas_op: CasOperationKind,
    fs_op: FilesystemOperationKind,
    inner_op_name: &'static str,
    stage_key: StageIdempotencyKey,
    fencing_token: Option<FencingToken>,
    verified_root: CtMerkle512Root,
    artifact_kind: ContentAddressedArtifactKind,
    directive: FilesystemFreshOperationDirective,
    read_only: bool,
}

async fn invoke_fs_simple_op(
    adapter: &FilesystemCasAdapter,
    params: FsSimpleOpParams,
) -> Result<FilesystemOutput, Box<CasError>> {
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: cas_content_path_form(),
        principal_permission_form: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .unwrap_or_else(|_| unreachable!());
    let effect_declaration = if params.read_only {
        FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        }
    } else {
        FilesystemEffectDeclaration::Irreversible(make_fs_finality(false))
    };
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            operation_kind: params.fs_op,
            expected_input_forms: slots,
            effect_declaration,
            admits_crash_repetition: !params.read_only,
            max_io_bytes: clamped_fs_io_limit(adapter),
            call_deadline_millis: clamped_fs_deadline_millis(adapter),
        })
        .unwrap_or_else(|_| unreachable!());
    let target_path = cas_target_path(params.verified_root, params.artifact_kind)?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: params.directive,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .unwrap_or_else(|_| unreachable!());
    let fs_deps = bind_fs_deps(adapter);
    let call_fut = call_filesystem(
        &fs_deps,
        FilesystemCallParams {
            identifier: adapter.deps.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: params.stage_key,
            optional_fencing_token: params.fencing_token,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    );
    let (fs_res, _) = await_inner_call_with_deadline(
        adapter.settings.call_deadline().as_duration(),
        params.cas_op,
        "filesystem",
        params.inner_op_name,
        !params.read_only,
        None,
        call_fut,
    )
    .await?;
    fs_res.map_err(|err| lift_filesystem_error(params.cas_op, err, !params.read_only, None))
}

/// Bundled parameters for [`invoke_fs_atomic_write`].
pub(super) struct FsAtomicWriteParams {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) verified_root: CtMerkle512Root,
    pub(super) artifact_kind: ContentAddressedArtifactKind,
    pub(super) bytes: Vec<u8>,
    pub(super) compensable: bool,
    pub(super) ticket: Option<SingleUseWrapper>,
}

/// Executes an atomic temp-then-rename write via `call_filesystem` under `PlaintextCasStore` (`PR-04`).
pub(super) async fn invoke_fs_atomic_write(
    adapter: &FilesystemCasAdapter,
    params: FsAtomicWriteParams,
) -> Result<(Option<StagingTempKeyDescriptor>, Option<SingleUseWrapper>), Box<CasError>> {
    let FsAtomicWriteParams {
        stage_key,
        fencing_token,
        verified_root,
        artifact_kind,
        bytes,
        compensable,
        ticket,
    } = params;
    let max_io = clamped_fs_io_limit(adapter);
    let replacement_policy = if compensable {
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap
    } else {
        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch
    };
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let write_form = adapter
        .deps
        .filesystem_declaration
        .admitted_atomic_write_forms()
        .iter()
        .copied()
        .find(|form| {
            form.holder_scope() == FilesystemHolderScope::PlaintextCasStore
                && form.target_permission()
                    == PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
                && form.replacement_policy() == replacement_policy
                && form.payload_persistence() == PayloadPersistenceClass::PublicOrAtRestCiphertext
                && form.optional_single_use_input().is_none()
                && form.required_merkle_root_form() == Some(root_form)
                && form.settled_output_custody() == OutputSlotCustodyMode::PublicMultiUse
        })
        .unwrap_or_else(|| {
            AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                replacement_policy,
                payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
                optional_single_use_input: None,
                required_merkle_root_form: Some(root_form),
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                max_payload_bytes: max_io,
            })
            .unwrap_or_else(|_| unreachable!())
        });
    let effective_max_io = write_form.max_payload_bytes().min(max_io);
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: cas_content_path_form(),
        principal_permission_form: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        atomic_write_form: Some(write_form),
        single_use_input_form: None,
        merkle_root_form: Some(root_form),
    })
    .unwrap_or_else(|_| unreachable!());
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(make_fs_finality(
                compensable,
            )),
            admits_crash_repetition: true,
            max_io_bytes: effective_max_io,
            call_deadline_millis: clamped_fs_deadline_millis(adapter),
        })
        .unwrap_or_else(|_| unreachable!());
    let target_path = cas_target_path(verified_root, artifact_kind)?;
    let write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(bytes),
    })
    .map_err(|_| {
        emit_pre_effect_refusal(
            CasOperationKind::CommitArtifact,
            CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                declared_total_bytes: 0,
                received_bytes: 0,
            },
            None,
        )
    })?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::AtomicWrite,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        optional_write_payload: Some(write_payload),
        optional_single_use_token: None,
        optional_merkle_root: Some(make_root_product(verified_root)),
    })
    .unwrap_or_else(|_| unreachable!());
    let fs_deps = bind_fs_deps(adapter);
    let call_fut = call_filesystem(
        &fs_deps,
        FilesystemCallParams {
            identifier: adapter.deps.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    );
    let (fs_res, ticket) = await_inner_call_with_deadline(
        adapter.settings.call_deadline().as_duration(),
        CasOperationKind::CommitArtifact,
        "filesystem",
        "atomic_temp_then_rename_write",
        false,
        ticket,
        call_fut,
    )
    .await?;
    match fs_res {
        Ok(output) => {
            let staging_key = match output.detail() {
                FilesystemOperationOutput::AtomicWriteCommitted(outcome) => {
                    Some(outcome.staging_key().clone())
                }
                FilesystemOperationOutput::DirectoryEnsured { .. }
                | FilesystemOperationOutput::ReadEntry(_)
                | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
                | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
                | FilesystemOperationOutput::ScopedEntryRemoved { .. } => None,
            };
            Ok((staging_key, ticket))
        }
        Err(fs_err) => {
            if is_symlink_filesystem_error(&fs_err) {
                Err(emit_pre_effect_refusal(
                    CasOperationKind::CommitArtifact,
                    CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
                    ticket,
                ))
            } else {
                Err(lift_filesystem_error(
                    CasOperationKind::CommitArtifact,
                    fs_err,
                    false,
                    ticket,
                ))
            }
        }
    }
}

/// Reads a committed tarball or outboard file via `call_filesystem(ReadCommittedEntry, ReportAbsent)` (`PR-06`).
pub(super) async fn invoke_fs_read_artifact(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    verified_root: CtMerkle512Root,
    artifact_kind: ContentAddressedArtifactKind,
) -> Result<Option<Vec<u8>>, Box<CasError>> {
    let output = invoke_fs_simple_op(
        adapter,
        FsSimpleOpParams {
            cas_op: CasOperationKind::ServeHit,
            fs_op: FilesystemOperationKind::ReadCommittedEntry,
            inner_op_name: "read_committed_entry",
            stage_key,
            fencing_token: None,
            verified_root,
            artifact_kind,
            directive: FilesystemFreshOperationDirective::ReadEntry {
                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                optional_expected_secret_form: None,
            },
            read_only: true,
        },
    )
    .await?;
    Ok(match output.detail() {
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) => {
            match entry.content() {
                FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => Some(bytes.clone()),
                FilesystemReadContent::DirectoryMetadataOnly
                | FilesystemReadContent::CustodyProtectedSecret(_) => None,
            }
        }
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
        | FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => None,
    })
}

/// Calls `call_filesystem(FinalizeProvisionalWrite)` to promote a provisional CAS commit (`PR-04`).
pub(super) async fn invoke_fs_finalize_provisional(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    verified_root: CtMerkle512Root,
    artifact_kind: ContentAddressedArtifactKind,
    provisional_staging_key: StagingTempKeyDescriptor,
) -> Result<(), Box<CasError>> {
    let _ = invoke_fs_simple_op(
        adapter,
        FsSimpleOpParams {
            cas_op: CasOperationKind::FinalizeCommit,
            fs_op: FilesystemOperationKind::FinalizeProvisionalWrite,
            inner_op_name: "finalize_provisional_write",
            stage_key,
            fencing_token: Some(fencing_token),
            verified_root,
            artifact_kind,
            directive: FilesystemFreshOperationDirective::FinalizeProvisional {
                provisional_staging_key,
            },
            read_only: false,
        },
    )
    .await?;
    Ok(())
}

/// Calls `call_filesystem(CompensateProvisionalWrite)` to roll back a provisional CAS commit (`PR-04`).
pub(super) async fn invoke_fs_compensate_provisional(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    verified_root: CtMerkle512Root,
    artifact_kind: ContentAddressedArtifactKind,
    provisional_staging_key: StagingTempKeyDescriptor,
) -> Result<(), Box<CasError>> {
    let _ = invoke_fs_simple_op(
        adapter,
        FsSimpleOpParams {
            cas_op: CasOperationKind::CompensateCommit,
            fs_op: FilesystemOperationKind::CompensateProvisionalWrite,
            inner_op_name: "compensate_provisional_write",
            stage_key,
            fencing_token: Some(fencing_token),
            verified_root,
            artifact_kind,
            directive: FilesystemFreshOperationDirective::CompensateProvisional {
                provisional_staging_key,
                rollback_mode: CompensableRollbackMode::RemoveNewlyCreatedTarget,
            },
            read_only: false,
        },
    )
    .await?;
    Ok(())
}

/// Calls `call_filesystem(RemoveScopedEntry)` to evict an unpinned finalized CAS artifact (`PR-05`).
pub(super) async fn invoke_fs_remove_artifact(
    adapter: &FilesystemCasAdapter,
    operation: CasOperationKind,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    verified_root: CtMerkle512Root,
    artifact_kind: ContentAddressedArtifactKind,
) -> Result<(), Box<CasError>> {
    let _ = invoke_fs_simple_op(
        adapter,
        FsSimpleOpParams {
            cas_op: operation,
            fs_op: FilesystemOperationKind::RemoveScopedEntry,
            inner_op_name: "remove_scoped_entry",
            stage_key,
            fencing_token: Some(fencing_token),
            verified_root,
            artifact_kind,
            directive: FilesystemFreshOperationDirective::RemoveEntry,
            read_only: false,
        },
    )
    .await?;
    Ok(())
}
