//! Durable backing-image snapshot persistence through injected [`filesystem_port::call::call_filesystem`]
//! inside child span `"redb_storage_filesystem_call"` with zero `MutexGuard` held across `.await`
//! and zero measured durations (`ST-02`, `XA-03@v2`, `XA-04@v4`, `RO-04`, `RO-05@v2`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, FilesystemDeclaration,
    FilesystemEffectDeclaration, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemInputSlotForms, FilesystemInputSlotFormsParams, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
};
use filesystem_port::port::{
    ContentAddressedArtifactKind, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemPortCallPayload,
    FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams,
    ScopedRelativePath, ScopedRelativePathParams,
};
use protocol_products::merkle_commitment::{
    MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams, MerkleRootForm,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};
use storage_port::declaration::{
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, StorageIdentifier, StorageRootIdentifier,
};
use tracing::Instrument;

use crate::error::RedbStorageError;
use crate::settings::RedbStorageSettingKey;

use super::interface::{REDB_STORAGE_TRACING_TARGET, RedbFilesystemBackingBinding};

pub(super) struct DurableSnapshotTicket {
    pub(super) store_root: StorageRootIdentifier,
    pub(super) sequence: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) committed_at_unix_millis: u64,
    pub(super) image_len: u64,
    pub(super) state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    pub(super) call_deadline_millis: u64,
}

fn build_inner_idempotency_key(
    ticket: &DurableSnapshotTicket,
) -> Result<StageIdempotencyKey, RedbStorageError> {
    let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    correlation_id[0] = ticket.store_root.wire_code();
    correlation_id[1..9].copy_from_slice(&ticket.sequence.to_be_bytes());
    correlation_id[9..17].copy_from_slice(&ticket.image_len.to_be_bytes());
    correlation_id[17..32].copy_from_slice(&ticket.state_digest_bytes64[0..15]);

    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest
        .copy_from_slice(&ticket.state_digest_bytes64[0..STAGE_IDENTITY_DIGEST_BYTE_LENGTH]);
    if stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
        stage_identity_digest[0] = ticket.store_root.wire_code().max(1_u8);
    }

    let issued_at = ticket.committed_at_unix_millis.max(MIN_STORAGE_UNIX_MILLIS);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::InnerFamilyCall,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: issued_at,
    })
    .map_err(|_| RedbStorageError::StoreRootOutOfScope {
        store_root: ticket.store_root,
    })
}

fn build_snapshot_bytes(ticket: &DurableSnapshotTicket, max_bytes: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(88);
    buf.extend_from_slice(b"REDBSNAP");
    buf.push(ticket.store_root.wire_code());
    buf.extend_from_slice(&ticket.sequence.to_be_bytes());
    buf.extend_from_slice(&ticket.image_len.to_be_bytes());
    buf.extend_from_slice(&ticket.state_digest_bytes64);
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    if buf.len() > cap {
        buf.truncate(cap);
    }
    buf
}

fn build_merkle_root_product(
    form: MerkleRootForm,
    digest: [u8; MERKLE_ROOT_BYTE_LENGTH],
    sequence: u64,
    store_root: StorageRootIdentifier,
) -> Result<(MerkleRoot, MerkleRootProduct), RedbStorageError> {
    let mut root_bytes = digest;
    let seq_bytes = sequence.to_be_bytes();
    for (idx, b) in seq_bytes.into_iter().enumerate() {
        root_bytes[idx] ^= b;
    }
    if root_bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
        root_bytes[0] = store_root.wire_code().max(1_u8);
    }
    let (scheme_id, view) = match form {
        MerkleRootForm::PlaintextPublic { .. } => {
            let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id:
                    protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
                bytes: root_bytes,
            })
            .map_err(|_| RedbStorageError::StoreRootOutOfScope { store_root })?;
            (root.scheme_id(), MerkleRootView::PlaintextPublic { root })
        }
        MerkleRootForm::PlaintextKeyed { scheme_id, .. } => {
            let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .map_err(|_| RedbStorageError::StoreRootOutOfScope { store_root })?;
            (
                scheme_id,
                MerkleRootView::PlaintextKeyed { scheme_id, root },
            )
        }
        MerkleRootForm::Ciphertext { scheme_id, .. } => {
            let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .map_err(|_| RedbStorageError::StoreRootOutOfScope { store_root })?;
            (scheme_id, MerkleRootView::Ciphertext { scheme_id, root })
        }
        MerkleRootForm::Sidecar { scheme_id, .. } => {
            let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .map_err(|_| RedbStorageError::StoreRootOutOfScope { store_root })?;
            (scheme_id, MerkleRootView::Sidecar { scheme_id, root })
        }
        MerkleRootForm::ClaimSet { .. } => {
            let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id:
                    protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
                bytes: root_bytes,
            })
            .map_err(|_| RedbStorageError::StoreRootOutOfScope { store_root })?;
            (root.scheme_id(), MerkleRootView::ClaimSet { root })
        }
        MerkleRootForm::PlaintextAbsent { .. } => {
            return Err(RedbStorageError::StoreRootOutOfScope { store_root });
        }
    };
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id,
        bytes: root_bytes,
    })
    .map_err(|_| RedbStorageError::StoreRootOutOfScope { store_root })?;
    let product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams { form, view })
        .map_err(|_| RedbStorageError::StoreRootOutOfScope { store_root })?;
    Ok((root, product))
}

fn select_atomic_write_plan(
    decl: &FilesystemDeclaration,
    ticket: &DurableSnapshotTicket,
) -> Option<(FilesystemStagePlanParams, FilesystemFreshInput)> {
    if !decl
        .admitted_operations()
        .contains(&FilesystemOperationKind::AtomicTempThenRenameWrite)
    {
        return None;
    }

    let write_form: AtomicWriteFormDescriptor = decl
        .admitted_atomic_write_forms()
        .iter()
        .copied()
        .find(|wf| {
            wf.payload_persistence() == PayloadPersistenceClass::PublicOrAtRestCiphertext
                && wf.optional_single_use_input().is_none()
        })?;

    let finality =
        decl.admitted_finality_declarations()
            .iter()
            .copied()
            .find(|f| match write_form.replacement_policy() {
                AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
                    f.finality_mode() == FilesystemFinalityMode::Compensable
                }
                AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
                    f.finality_mode() == FilesystemFinalityMode::Resumable
                }
            })?;

    let (path_form, target_path, optional_merkle_root) =
        match write_form.required_merkle_root_form() {
            None => {
                let pf = decl.admitted_path_forms().iter().copied().find(|p| {
                    matches!(p, FilesystemPathFormDescriptor::NamedRelativeEntry { .. })
                })?;
                let FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope,
                    max_relative_depth,
                } = pf
                else {
                    return None;
                };
                let raw_name = match write_form.replacement_policy() {
                    AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
                        "redb_snapshot.bin".to_owned()
                    }
                    AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
                        format!("redb_snap_{}.bin", ticket.sequence)
                    }
                };
                let relative_path = ScopedRelativePath::try_new(ScopedRelativePathParams {
                    raw_relative_path: raw_name,
                })
                .ok()?;
                let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                    spec: FilesystemTargetPathSpec::NamedRelativeEntry {
                        holder_scope,
                        max_relative_depth,
                        relative_path,
                    },
                })
                .ok()?;
                (pf, target_path, None)
            }
            Some(merkle_form) => {
                let pf = decl.admitted_path_forms().iter().copied().find(|p| {
                    matches!(
                        p,
                        FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
                    )
                })?;
                let FilesystemPathFormDescriptor::ContentAddressedMerkle {
                    holder_scope,
                    object_role,
                    sharding_layout,
                    ..
                } = pf
                else {
                    return None;
                };
                let (root, product) = build_merkle_root_product(
                    merkle_form,
                    ticket.state_digest_bytes64,
                    ticket.sequence,
                    ticket.store_root,
                )
                .ok()?;
                let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                    spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
                        holder_scope,
                        object_role,
                        sharding_layout,
                        artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
                        merkle_root: root,
                    },
                })
                .ok()?;
                (pf, target_path, Some(product))
            }
        };

    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: write_form.target_permission(),
        atomic_write_form: Some(write_form),
        single_use_input_form: None,
        merkle_root_form: write_form.required_merkle_root_form(),
    })
    .ok()?;
    let max_io_bytes = write_form
        .max_payload_bytes()
        .min(decl.max_supported_io_bytes());
    let deadline_millis = ticket.call_deadline_millis.clamp(
        MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
        decl.max_supported_deadline_millis(),
    );
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: decl.holder_scope(),
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
            admits_crash_repetition: true,
            max_io_bytes,
            call_deadline_millis: deadline_millis,
        })
        .ok()?;

    let payload_bytes = build_snapshot_bytes(ticket, max_io_bytes);
    let write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(payload_bytes),
    })
    .ok()?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::AtomicWrite,
        target_path,
        principal_permission: write_form.target_permission(),
        optional_write_payload: Some(write_payload),
        optional_single_use_token: None,
        optional_merkle_root,
    })
    .ok()?;
    Some((plan_params, fresh))
}

fn select_ensure_dir_plan(
    decl: &FilesystemDeclaration,
    ticket: &DurableSnapshotTicket,
) -> Option<(FilesystemStagePlanParams, FilesystemFreshInput)> {
    let pf = decl
        .admitted_path_forms()
        .iter()
        .copied()
        .find(|p| matches!(p, FilesystemPathFormDescriptor::RootDirectory { .. }))?;
    let FilesystemPathFormDescriptor::RootDirectory {
        holder_scope,
        includes_same_volume_staging_dir,
    } = pf
    else {
        return None;
    };
    let finality = decl
        .admitted_finality_declarations()
        .iter()
        .copied()
        .find(|f| f.finality_mode() == FilesystemFinalityMode::Resumable)?;
    let expected_input_forms = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: pf,
        principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .ok()?;
    let deadline_millis = ticket.call_deadline_millis.clamp(
        MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
        decl.max_supported_deadline_millis(),
    );
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            expected_input_forms,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
            admits_crash_repetition: true,
            max_io_bytes: decl.max_supported_io_bytes().min(65_536),
            call_deadline_millis: deadline_millis,
        })
        .ok()?;
    let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir,
        },
    })
    .ok()?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::EnsureDirectory,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .ok()?;
    Some((plan_params, fresh))
}

pub(super) async fn persist_durable_snapshot_via_filesystem(
    binding: &RedbFilesystemBackingBinding,
    ticket: DurableSnapshotTicket,
) -> Result<(), RedbStorageError> {
    let holder_scope: FilesystemHolderScope = binding.declaration.holder_scope();
    let Some((plan_params, fresh_input)) = select_atomic_write_plan(&binding.declaration, &ticket)
        .or_else(|| select_ensure_dir_plan(&binding.declaration, &ticket))
    else {
        return Err(RedbStorageError::StoreRootOutOfScope {
            store_root: ticket.store_root,
        });
    };
    let fs_op = plan_params.operation_kind();
    let idempotency_key = build_inner_idempotency_key(&ticket)?;
    let deps = CallFilesystemDeps {
        members: BTreeMap::from([(
            binding.filesystem_identifier,
            FilesystemMemberBinding {
                declaration: &binding.declaration,
                port: binding.port.as_ref(),
            },
        )]),
    };
    let call_params = FilesystemCallParams {
        identifier: binding.filesystem_identifier,
        plan_params,
    };
    let call_payload = FilesystemPortCallPayload {
        idempotency_key,
        optional_fencing_token: Some(ticket.fencing_token),
        optional_input_fingerprint: None,
        envelope: FilesystemInvocationEnvelope::Fresh(fresh_input),
    };

    let fs_span = tracing::info_span!(
        target: REDB_STORAGE_TRACING_TARGET,
        "redb_storage_filesystem_call",
        member_id = StorageIdentifier::Redb.name(),
        filesystem_identifier = binding.filesystem_identifier.name(),
        holder_scope = holder_scope.name(),
        filesystem_operation = fs_op.name(),
    );

    async move {
        match call_filesystem(&deps, call_params, call_payload).await {
            Ok(_) => {
                tracing::info!(
                    target: REDB_STORAGE_TRACING_TARGET,
                    outcome = "ok",
                    filesystem_operation = fs_op.name(),
                    "redb_storage_filesystem_call_completed"
                );
                Ok(())
            }
            Err(fs_error) => {
                let fs_disposition = fs_error.disposition();
                let rendered = fs_error.to_string();
                if rendered.contains("deadline") || rendered.contains("Deadline") {
                    tracing::warn!(
                        target: REDB_STORAGE_TRACING_TARGET,
                        setting_key = RedbStorageSettingKey::CallDeadlineMillis.name(),
                        call_deadline_millis = ticket.call_deadline_millis,
                        disposition = fs_disposition.name(),
                        "redb_storage_call_deadline_bound_reached"
                    );
                }
                tracing::warn!(
                    target: REDB_STORAGE_TRACING_TARGET,
                    outcome = "err",
                    disposition = fs_disposition.name(),
                    filesystem_operation = fs_op.name(),
                    "redb_storage_filesystem_call_failed"
                );
                Err(RedbStorageError::Filesystem(Box::new(fs_error)))
            }
        }
    }
    .instrument(fs_span)
    .await
}
