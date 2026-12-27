//! Holder-scoped `ServiceLifecycleStore` lock-file framing and `call_filesystem` dispatch helpers for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, StageIdempotencyKey,
};
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
};
use filesystem_port::declaration::{
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::FilesystemError;
use filesystem_port::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemOperationOutput,
    FilesystemPortCallPayload, FilesystemReadContent, FilesystemReadOutcome, FilesystemTargetPath,
    FilesystemTargetPathParams, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayload, FilesystemWritePayloadParams, ScopedRelativePath,
    ScopedRelativePathParams,
};
use lifecycle_port::declaration::LifecycleUnitName;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use subtle::ConstantTimeEq;
use tracing::Instrument;
use zeroize::Zeroize;

use super::interface::{SCHEDULED_TASK_LOCK_FILE_SUFFIX, ScheduledTaskLifecycleAdapter};
use super::setup::{
    select_lock_atomic_write_form, select_named_relative_path_form, select_resumable_finality,
};
use super::telemetry::open_filesystem_child_span;

const LOCK_RECORD_VERSION: u8 = 1_u8;
const LOCK_RECORD_HEADER_BYTES: usize = 1 + 8 + 8 + 8 + 8 + 1 + 1 + 1;

/// Decoded single-instance lock record persisted in `<unit_name>.lock` under `ServiceLifecycleStore`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PersistedLockRecord {
    pub(super) holder_instance_id: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) acquired_at_unix_millis: u64,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) provisional: bool,
    pub(super) owner_principal: PrincipalId,
}

fn principal_raw_bytes(principal: &PrincipalId) -> Option<(u8, Vec<u8>)> {
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal.form_descriptor(),
        })
        .ok()?;
    match view {
        PrincipalIdView::EvmBytes20(evm) => Some((1_u8, evm.bytes.to_vec())),
        PrincipalIdView::ProtocolBytes64(proto) => Some((2_u8, proto.bytes.to_vec())),
    }
}

impl PersistedLockRecord {
    pub(super) fn encode(&self) -> Vec<u8> {
        let (form_code, principal_bytes) =
            principal_raw_bytes(&self.owner_principal).unwrap_or((0_u8, Vec::new()));
        let mut out =
            Vec::with_capacity(LOCK_RECORD_HEADER_BYTES.saturating_add(principal_bytes.len()));
        out.push(LOCK_RECORD_VERSION);
        out.extend_from_slice(&self.holder_instance_id.to_be_bytes());
        out.extend_from_slice(&self.fencing_token.sequence().to_be_bytes());
        out.extend_from_slice(&self.acquired_at_unix_millis.to_be_bytes());
        out.extend_from_slice(&self.lease_expires_at_unix_millis.to_be_bytes());
        out.push(u8::from(self.provisional));
        out.push(form_code);
        out.push(u8::try_from(principal_bytes.len()).unwrap_or(0_u8));
        out.extend_from_slice(&principal_bytes);
        out
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < LOCK_RECORD_HEADER_BYTES || bytes[0] != LOCK_RECORD_VERSION {
            return None;
        }
        let holder_instance_id = u64::from_be_bytes(bytes[1..9].try_into().ok()?);
        let fence_seq = u64::from_be_bytes(bytes[9..17].try_into().ok()?);
        let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
            sequence: fence_seq,
        })
        .ok()?;
        let acquired_at_unix_millis = u64::from_be_bytes(bytes[17..25].try_into().ok()?);
        let lease_expires_at_unix_millis = u64::from_be_bytes(bytes[25..33].try_into().ok()?);
        let provisional = match bytes[33] {
            0_u8 => false,
            1_u8 => true,
            _ => return None,
        };
        let form_code = bytes[34];
        let principal_len = usize::from(bytes[35]);
        let payload = bytes.get(LOCK_RECORD_HEADER_BYTES..)?;
        if payload.len() != principal_len {
            return None;
        }
        let owner_principal = match (form_code, principal_len) {
            (1_u8, EVM_PRINCIPAL_ID_BYTES) => {
                let mut arr = [0_u8; EVM_PRINCIPAL_ID_BYTES];
                arr.copy_from_slice(payload);
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: arr }),
                })
                .ok()?
            }
            (2_u8, BYTES64_IDENTIFIER_BYTES) => {
                let mut arr = [0_u8; BYTES64_IDENTIFIER_BYTES];
                arr.copy_from_slice(payload);
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: arr,
                    }),
                })
                .ok()?
            }
            _ => return None,
        };
        Some(Self {
            holder_instance_id,
            fencing_token,
            acquired_at_unix_millis,
            lease_expires_at_unix_millis,
            provisional,
            owner_principal,
        })
    }

    pub(super) fn owner_matches(&self, candidate: &PrincipalId) -> bool {
        let Some((lhs_code, lhs_bytes)) = principal_raw_bytes(&self.owner_principal) else {
            return false;
        };
        let Some((rhs_code, rhs_bytes)) = principal_raw_bytes(candidate) else {
            return false;
        };
        lhs_code == rhs_code && bool::from(lhs_bytes.as_slice().ct_eq(rhs_bytes.as_slice()))
    }
}

/// Errors from building or executing a holder-scoped lock-file filesystem call.
pub(super) enum LockFilesystemCallError {
    Filesystem(Box<FilesystemError>),
    ProtocolFault,
}

fn lock_target_path(
    adapter: &ScheduledTaskLifecycleAdapter,
    unit_name: &LifecycleUnitName,
) -> Result<(FilesystemPathFormDescriptor, FilesystemTargetPath), LockFilesystemCallError> {
    let path_form = select_named_relative_path_form(&adapter.filesystem_declaration);
    let max_relative_depth = match path_form {
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            max_relative_depth, ..
        } => max_relative_depth,
        FilesystemPathFormDescriptor::RootDirectory { .. }
        | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
        | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => 1,
    };
    let raw_relative_path = format!("{}{SCHEDULED_TASK_LOCK_FILE_SUFFIX}", unit_name.as_str());
    let relative_path = ScopedRelativePath::try_new(ScopedRelativePathParams { raw_relative_path })
        .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            max_relative_depth,
            relative_path,
        },
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    Ok((path_form, target_path))
}

fn build_fs_deps(adapter: &ScheduledTaskLifecycleAdapter) -> CallFilesystemDeps<'_> {
    CallFilesystemDeps {
        members: BTreeMap::from([(
            adapter.filesystem_declaration.identifier(),
            FilesystemMemberBinding {
                declaration: &adapter.filesystem_declaration,
                port: adapter.filesystem_port.as_ref(),
            },
        )]),
    }
}

fn clamp_fs_deadline(adapter: &ScheduledTaskLifecycleAdapter, deadline_millis: u64) -> u64 {
    deadline_millis
        .min(
            adapter
                .filesystem_declaration
                .max_supported_deadline_millis(),
        )
        .max(1)
}

pub(super) async fn ensure_lock_directory(
    adapter: &ScheduledTaskLifecycleAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    deadline_millis: u64,
) -> Result<(), LockFilesystemCallError> {
    let root_form = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        includes_same_volume_staging_dir: true,
    };
    let resumable = select_resumable_finality(&adapter.filesystem_declaration)
        .ok_or(LockFilesystemCallError::ProtocolFault)?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: root_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: clamp_fs_deadline(adapter, deadline_millis),
        })
        .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            includes_same_volume_staging_dir: true,
        },
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::EnsureDirectory,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let deps = build_fs_deps(adapter);
    let span = open_filesystem_child_span(
        adapter.filesystem_declaration.identifier(),
        FilesystemOperationKind::EnsureScopedDirectory,
    );
    call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_declaration.identifier(),
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map(|_| ())
    .map_err(|err| LockFilesystemCallError::Filesystem(Box::new(err)))
}

pub(super) async fn read_lock_file(
    adapter: &ScheduledTaskLifecycleAdapter,
    unit_name: &LifecycleUnitName,
    stage_key: StageIdempotencyKey,
    deadline_millis: u64,
) -> Result<Option<PersistedLockRecord>, LockFilesystemCallError> {
    let (path_form, target_path) = lock_target_path(adapter, unit_name)?;
    let write_form = select_lock_atomic_write_form(&adapter.filesystem_declaration)
        .ok_or(LockFilesystemCallError::ProtocolFault)?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: true,
            max_io_bytes: write_form.max_payload_bytes(),
            call_deadline_millis: clamp_fs_deadline(adapter, deadline_millis),
        })
        .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::ReadEntry {
            missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
            optional_expected_secret_form: None,
        },
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let deps = build_fs_deps(adapter);
    let span = open_filesystem_child_span(
        adapter.filesystem_declaration.identifier(),
        FilesystemOperationKind::ReadCommittedEntry,
    );
    let output = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_declaration.identifier(),
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map_err(|err| LockFilesystemCallError::Filesystem(Box::new(err)))?;

    match output.detail() {
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent) => Ok(None),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) => {
            match entry.content() {
                FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => {
                    let mut scratch = bytes.clone();
                    let decoded = PersistedLockRecord::decode(&scratch);
                    scratch.zeroize();
                    decoded
                        .map(Some)
                        .ok_or(LockFilesystemCallError::ProtocolFault)
                }
                FilesystemReadContent::DirectoryMetadataOnly
                | FilesystemReadContent::CustodyProtectedSecret(_) => {
                    Err(LockFilesystemCallError::ProtocolFault)
                }
            }
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
            Err(LockFilesystemCallError::ProtocolFault)
        }
    }
}

pub(super) async fn write_lock_file(
    adapter: &ScheduledTaskLifecycleAdapter,
    unit_name: &LifecycleUnitName,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    deadline_millis: u64,
    record: &PersistedLockRecord,
) -> Result<(), LockFilesystemCallError> {
    ensure_lock_directory(adapter, stage_key, fencing_token, deadline_millis).await?;
    let (path_form, target_path) = lock_target_path(adapter, unit_name)?;
    let write_form = select_lock_atomic_write_form(&adapter.filesystem_declaration)
        .ok_or(LockFilesystemCallError::ProtocolFault)?;
    let resumable = select_resumable_finality(&adapter.filesystem_declaration)
        .ok_or(LockFilesystemCallError::ProtocolFault)?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: Some(write_form),
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: write_form.max_payload_bytes(),
            call_deadline_millis: clamp_fs_deadline(adapter, deadline_millis),
        })
        .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(record.encode()),
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::AtomicWrite,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: Some(write_payload),
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let deps = build_fs_deps(adapter);
    let span = open_filesystem_child_span(
        adapter.filesystem_declaration.identifier(),
        FilesystemOperationKind::AtomicTempThenRenameWrite,
    );
    call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_declaration.identifier(),
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map(|_| ())
    .map_err(|err| LockFilesystemCallError::Filesystem(Box::new(err)))
}

pub(super) async fn remove_lock_file(
    adapter: &ScheduledTaskLifecycleAdapter,
    unit_name: &LifecycleUnitName,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    deadline_millis: u64,
) -> Result<(), LockFilesystemCallError> {
    let (path_form, target_path) = lock_target_path(adapter, unit_name)?;
    let resumable = select_resumable_finality(&adapter.filesystem_declaration)
        .ok_or(LockFilesystemCallError::ProtocolFault)?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: clamp_fs_deadline(adapter, deadline_millis),
        })
        .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::RemoveEntry,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| LockFilesystemCallError::ProtocolFault)?;
    let deps = build_fs_deps(adapter);
    let span = open_filesystem_child_span(
        adapter.filesystem_declaration.identifier(),
        FilesystemOperationKind::RemoveScopedEntry,
    );
    call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_declaration.identifier(),
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .instrument(span)
    .await
    .map(|_| ())
    .map_err(|err| LockFilesystemCallError::Filesystem(Box::new(err)))
}
