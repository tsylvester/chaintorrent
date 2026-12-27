//! Lease-fenced single-instance lock marker encoding and `filesystem-port/call` persistence helpers under `FilesystemHolderScope::ServiceLifecycleStore` (`IC-03@v2`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, StageIdempotencyKey,
};
use filesystem_port::call::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
};
use filesystem_port::declaration::{
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PrincipalPermissionFormDescriptor,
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
use lifecycle_port::declaration::{
    LifecycleLockCommandView, LifecycleLockScope, LifecycleLockStatus,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use subtle::ConstantTimeEq;

use super::interface::{WINDOWS_SERVICE_LOCK_FILESYSTEM_SUBDIR, WindowsServiceLifecycleAdapter};

const LOCK_MARKER_VERSION_V1: u8 = 1_u8;
const LOCK_MARKER_HEADER_BYTES: usize = 36;

/// Decoded single-instance lock marker stored beneath [`WINDOWS_SERVICE_LOCK_FILESYSTEM_SUBDIR`].
#[derive(Clone, Debug)]
pub(super) struct LockMarkerRecord {
    pub(super) holder_instance_id: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) acquired_at_unix_millis: u64,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) lock_scope: LifecycleLockScope,
    pub(super) owner_principal: PrincipalId,
}

fn principal_raw_bytes(principal: &PrincipalId) -> Option<(u8, Vec<u8>)> {
    let form = principal.form_descriptor();
    let decoded = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: form,
        })
        .ok()?;
    match decoded {
        PrincipalIdView::EvmBytes20(view) => Some((1_u8, view.bytes.to_vec())),
        PrincipalIdView::ProtocolBytes64(view) => Some((2_u8, view.bytes.to_vec())),
    }
}

fn principal_from_raw_bytes(form_tag: u8, bytes: &[u8]) -> Option<PrincipalId> {
    match form_tag {
        1_u8 => {
            let fixed: [u8; EVM_PRINCIPAL_ID_BYTES] = bytes.try_into().ok()?;
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: fixed }),
            })
            .ok()
        }
        2_u8 => {
            let fixed: [u8; BYTES64_IDENTIFIER_BYTES] = bytes.try_into().ok()?;
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: fixed,
                }),
            })
            .ok()
        }
        _ => None,
    }
}

pub(super) fn principals_ct_eq(lhs: &PrincipalId, rhs: &PrincipalId) -> bool {
    if lhs.form_descriptor() != rhs.form_descriptor() {
        return false;
    }
    match (principal_raw_bytes(lhs), principal_raw_bytes(rhs)) {
        (Some((l_tag, l_bytes)), Some((r_tag, r_bytes))) => {
            l_tag == r_tag && bool::from(l_bytes.as_slice().ct_eq(r_bytes.as_slice()))
        }
        _ => false,
    }
}

pub(super) fn encode_lock_marker(record: &LockMarkerRecord) -> Option<Vec<u8>> {
    let (form_tag, principal_bytes) = principal_raw_bytes(&record.owner_principal)?;
    let principal_len = u8::try_from(principal_bytes.len()).ok()?;
    let mut out =
        Vec::with_capacity(LOCK_MARKER_HEADER_BYTES.saturating_add(principal_bytes.len()));
    out.push(LOCK_MARKER_VERSION_V1);
    out.extend_from_slice(&record.holder_instance_id.to_be_bytes());
    out.extend_from_slice(&record.fencing_token.sequence().to_be_bytes());
    out.extend_from_slice(&record.acquired_at_unix_millis.to_be_bytes());
    out.extend_from_slice(&record.lease_expires_at_unix_millis.to_be_bytes());
    out.push(record.lock_scope.wire_code());
    out.push(form_tag);
    out.push(principal_len);
    out.extend_from_slice(&principal_bytes);
    Some(out)
}

pub(super) fn decode_lock_marker(bytes: &[u8]) -> Option<LockMarkerRecord> {
    if bytes.len() < LOCK_MARKER_HEADER_BYTES || bytes[0] != LOCK_MARKER_VERSION_V1 {
        return None;
    }
    let holder_instance_id = u64::from_be_bytes(bytes[1..9].try_into().ok()?);
    let fencing_seq = u64::from_be_bytes(bytes[9..17].try_into().ok()?);
    let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: fencing_seq,
    })
    .ok()?;
    let acquired_at_unix_millis = u64::from_be_bytes(bytes[17..25].try_into().ok()?);
    let lease_expires_at_unix_millis = u64::from_be_bytes(bytes[25..33].try_into().ok()?);
    let lock_scope = LifecycleLockScope::try_from_wire_code(bytes[33]).ok()?;
    let form_tag = bytes[34];
    let principal_len = usize::from(bytes[35]);
    let expected_total = LOCK_MARKER_HEADER_BYTES.checked_add(principal_len)?;
    if bytes.len() != expected_total {
        return None;
    }
    let owner_principal = principal_from_raw_bytes(form_tag, &bytes[LOCK_MARKER_HEADER_BYTES..])?;
    Some(LockMarkerRecord {
        holder_instance_id,
        fencing_token,
        acquired_at_unix_millis,
        lease_expires_at_unix_millis,
        lock_scope,
        owner_principal,
    })
}

pub(super) fn classify_lock_marker(
    marker: Option<&LockMarkerRecord>,
    caller_instance_id: u64,
    cmd: &LifecycleLockCommandView,
    now_unix_millis: u64,
) -> (LifecycleLockStatus, PrincipalId, FencingToken, u64) {
    if let Some(entry) = marker
        && entry.lease_expires_at_unix_millis > now_unix_millis
    {
        let applies = match cmd.lock_scope {
            LifecycleLockScope::MachineSingleInstance => true,
            LifecycleLockScope::UserPrincipalSingleInstance => {
                principals_ct_eq(&entry.owner_principal, &cmd.owner_principal)
            }
        };
        if applies {
            let status = if entry.holder_instance_id == caller_instance_id {
                LifecycleLockStatus::HeldByCaller
            } else {
                LifecycleLockStatus::HeldByOtherInstance
            };
            return (
                status,
                entry.owner_principal.clone(),
                entry.fencing_token,
                now_unix_millis.max(entry.acquired_at_unix_millis),
            );
        }
    }
    (
        LifecycleLockStatus::Unlocked,
        cmd.owner_principal.clone(),
        cmd.fencing_token,
        now_unix_millis,
    )
}

fn build_lock_target_path(
    adapter: &WindowsServiceLifecycleAdapter,
    cmd: &LifecycleLockCommandView,
) -> Option<FilesystemTargetPath> {
    let scope_tag = match cmd.lock_scope {
        LifecycleLockScope::MachineSingleInstance => "m",
        LifecycleLockScope::UserPrincipalSingleInstance => "u",
    };
    let form_tag = match cmd.owner_principal.form_descriptor() {
        PrincipalIdFormDescriptor::EvmBytes20 => "e20",
        PrincipalIdFormDescriptor::ProtocolBytes64 => "p64",
    };
    let file_name = format!(
        "{}.{}.{}.{}.lock",
        adapter.settings.service_name_prefix().as_str(),
        scope_tag,
        form_tag,
        cmd.service_unit_id.as_str()
    );
    let relative_path = ScopedRelativePath::try_new(ScopedRelativePathParams {
        raw_relative_path: format!("{WINDOWS_SERVICE_LOCK_FILESYSTEM_SUBDIR}/{file_name}"),
    })
    .ok()?;
    FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            max_relative_depth: adapter.filesystem_plan_bundle.lock_max_relative_depth,
            relative_path,
        },
    })
    .ok()
}

fn build_fs_deps(adapter: &WindowsServiceLifecycleAdapter) -> CallFilesystemDeps<'_> {
    CallFilesystemDeps {
        members: BTreeMap::from([(
            adapter.filesystem_identifier,
            FilesystemMemberBinding {
                declaration: &adapter.filesystem_declaration,
                port: adapter.filesystem_port.as_ref(),
            },
        )]),
    }
}

pub(super) async fn read_lock_marker(
    adapter: &WindowsServiceLifecycleAdapter,
    stage_key: StageIdempotencyKey,
    cmd: &LifecycleLockCommandView,
    effective_deadline_millis: u64,
) -> Result<Option<LockMarkerRecord>, Option<Box<FilesystemError>>> {
    let bundle = adapter.filesystem_plan_bundle;
    let target_path = build_lock_target_path(adapter, cmd).ok_or(None)?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: bundle.lock_entry_path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| None)?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: true,
            max_io_bytes: bundle.max_io_bytes,
            call_deadline_millis: effective_deadline_millis.min(bundle.max_deadline_millis),
        })
        .map_err(|_| None)?;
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
    .map_err(|_| None)?;
    let deps = build_fs_deps(adapter);
    let output = call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map_err(|err| Some(Box::new(err)))?;
    match output.detail() {
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent) => Ok(None),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) => {
            match entry.content() {
                FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => {
                    Ok(decode_lock_marker(bytes))
                }
                FilesystemReadContent::DirectoryMetadataOnly
                | FilesystemReadContent::CustodyProtectedSecret(_) => Ok(None),
            }
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => Ok(None),
    }
}

pub(super) async fn ensure_lock_root_directory(
    adapter: &WindowsServiceLifecycleAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    effective_deadline_millis: u64,
) -> Result<(), Option<Box<FilesystemError>>> {
    let bundle = adapter.filesystem_plan_bundle;
    let includes_staging = matches!(
        bundle.root_path_form,
        filesystem_port::declaration::FilesystemPathFormDescriptor::RootDirectory {
            includes_same_volume_staging_dir: true,
            ..
        }
    );
    let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            includes_same_volume_staging_dir: includes_staging,
        },
    })
    .map_err(|_| None)?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: bundle.root_path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| None)?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(
                bundle.resumable_finality,
            ),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: effective_deadline_millis.min(bundle.max_deadline_millis),
        })
        .map_err(|_| None)?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::EnsureDirectory,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| None)?;
    let deps = build_fs_deps(adapter);
    call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map(|_| ())
    .map_err(|err| Some(Box::new(err)))
}

pub(super) async fn write_lock_marker(
    adapter: &WindowsServiceLifecycleAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    cmd: &LifecycleLockCommandView,
    record: &LockMarkerRecord,
    effective_deadline_millis: u64,
) -> Result<(), Option<Box<FilesystemError>>> {
    ensure_lock_root_directory(adapter, stage_key, fencing_token, effective_deadline_millis)
        .await?;
    remove_lock_marker(
        adapter,
        stage_key,
        fencing_token,
        cmd,
        effective_deadline_millis,
    )
    .await?;
    let bundle = adapter.filesystem_plan_bundle;
    let target_path = build_lock_target_path(adapter, cmd).ok_or(None)?;
    let encoded = encode_lock_marker(record).ok_or(None)?;
    let write_payload = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
        write_form: bundle.lock_write_form,
        content: FilesystemWriteContent::PublicOrAtRestCiphertext(encoded),
    })
    .map_err(|_| None)?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: bundle.lock_entry_path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: Some(bundle.lock_write_form),
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| None)?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(
                bundle.resumable_finality,
            ),
            admits_crash_repetition: true,
            max_io_bytes: bundle.max_io_bytes,
            call_deadline_millis: effective_deadline_millis.min(bundle.max_deadline_millis),
        })
        .map_err(|_| None)?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::AtomicWrite,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: Some(write_payload),
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| None)?;
    let deps = build_fs_deps(adapter);
    call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map(|_| ())
    .map_err(|err| Some(Box::new(err)))
}

pub(super) async fn remove_lock_marker(
    adapter: &WindowsServiceLifecycleAdapter,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    cmd: &LifecycleLockCommandView,
    effective_deadline_millis: u64,
) -> Result<(), Option<Box<FilesystemError>>> {
    let bundle = adapter.filesystem_plan_bundle;
    let target_path = build_lock_target_path(adapter, cmd).ok_or(None)?;
    let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: bundle.lock_entry_path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(|_| None)?;
    let plan_params =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(
                bundle.resumable_finality,
            ),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: effective_deadline_millis.min(bundle.max_deadline_millis),
        })
        .map_err(|_| None)?;
    let fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::RemoveEntry,
        target_path,
        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|_| None)?;
    let deps = build_fs_deps(adapter);
    call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier: adapter.filesystem_identifier,
            plan_params,
        },
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: Some(fencing_token),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(fresh),
        },
    )
    .await
    .map(|_| ())
    .map_err(|err| Some(Box::new(err)))
}
