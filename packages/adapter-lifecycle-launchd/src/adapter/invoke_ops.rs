//! Error/context builders, single-instance lock inspection/mutation, and observed-conflict fact encoding for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use filesystem_port::error::{FilesystemDisposition, FilesystemError};
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleCommandView, LifecycleLockCommandView, LifecycleLockOutcomeView, LifecycleLockStatus,
    LifecycleOperationKind, LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams,
    LifecycleOutcomeView, LifecycleUnitName, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use crate::error::{
    FromFilesystemErrorParams, LaunchdErrorContext, LaunchdErrorContextParams,
    LaunchdLifecycleError, LaunchdLifecycleErrorCause, LaunchdLifecycleErrorSpec,
    LaunchdLifecycleErrorVerifiedParams, LaunchdLocalFailureDetail, LaunchdLocalFailureKind,
    LaunchdLocalFailureNewParams, LaunchdSupervisorPhase,
};
use crate::settings::LaunchdSettingField;

use super::fs_ops::{
    FsAtomicWriteParams, fs_atomic_write_bytes, fs_read_optional_bytes, fs_remove_entry,
};
use super::instrumentation::emit_setting_warn;
use super::interface::LaunchdLifecycleAdapter;
use super::plist_and_lock::{LaunchdLockRecord, lock_relative_path};

pub(super) fn make_context(
    operation: LifecycleOperationKind,
    accepted: &LifecycleAcceptedForms,
    unit_name: Option<LifecycleUnitName>,
    fencing_token: Option<FencingToken>,
) -> LaunchdErrorContext {
    LaunchdErrorContext::new(LaunchdErrorContextParams {
        operation,
        privilege_scope: accepted.privilege_scope,
        lock_scope: accepted.lock_scope,
        unit_name,
        fencing_token,
    })
}

pub(super) fn lift_fs_error(
    error: Box<FilesystemError>,
    context: LaunchdErrorContext,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    force_post_custody: bool,
) -> Box<LifecycleError> {
    if force_post_custody {
        return Box::new(
            LaunchdLifecycleError::new(LaunchdLifecycleErrorVerifiedParams {
                spec: LaunchdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context,
                    cause: LaunchdLifecycleErrorCause::Filesystem(error),
                },
            })
            .into_lifecycle_error(),
        );
    }
    let auth = if matches!(
        error.disposition(),
        FilesystemDisposition::ValueRefusal | FilesystemDisposition::PreEffectFailure
    ) {
        unconsumed_authorization
    } else {
        None
    };
    match LaunchdLifecycleError::try_from_filesystem_error(FromFilesystemErrorParams {
        context: context.clone(),
        error: *error,
        unconsumed_authorization: auth,
    }) {
        Ok(err) => Box::new(err.into_lifecycle_error()),
        Err(_) => local_post_custody_error(
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            context,
            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                kind: LaunchdLocalFailureKind::SupervisorInvocation,
                phase: LaunchdSupervisorPhase::PlistStaging,
                exit_code: None,
            }),
        ),
    }
}

pub(super) fn local_pre_custody_error(
    disposition: LifecyclePreCustodyDisposition,
    context: LaunchdErrorContext,
    detail: LaunchdLocalFailureDetail,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Box<LifecycleError> {
    Box::new(
        LaunchdLifecycleError::new(LaunchdLifecycleErrorVerifiedParams {
            spec: LaunchdLifecycleErrorSpec::PreCustody {
                disposition,
                context,
                cause: LaunchdLifecycleErrorCause::Local(detail),
                unconsumed_authorization,
            },
        })
        .into_lifecycle_error(),
    )
}

pub(super) fn local_post_custody_error(
    disposition: LifecyclePostCustodyDisposition,
    context: LaunchdErrorContext,
    detail: LaunchdLocalFailureDetail,
) -> Box<LifecycleError> {
    Box::new(
        LaunchdLifecycleError::new(LaunchdLifecycleErrorVerifiedParams {
            spec: LaunchdLifecycleErrorSpec::PostCustody {
                disposition,
                context,
                cause: LaunchdLifecycleErrorCause::Local(detail),
            },
        })
        .into_lifecycle_error(),
    )
}

pub(super) async fn execute_inspect_lock(
    adapter: &LaunchdLifecycleAdapter,
    accepted: &LifecycleAcceptedForms,
    stage_key: StageIdempotencyKey,
    cmd: &LifecycleLockCommandView,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    let context = make_context(
        LifecycleOperationKind::InspectLock,
        accepted,
        Some(cmd.service_unit_id.clone()),
        Some(cmd.fencing_token),
    );
    let rel_path =
        lock_relative_path(&adapter.settings, &cmd.service_unit_id).map_err(|detail| {
            local_pre_custody_error(
                LifecyclePreCustodyDisposition::ValueRefusal,
                context.clone(),
                detail,
                None,
            )
        })?;
    let existing = fs_read_optional_bytes(
        adapter,
        LifecycleOperationKind::InspectLock,
        LaunchdSupervisorPhase::CustodyLease,
        rel_path,
        stage_key,
    )
    .await
    .map_err(|err| lift_fs_error(err, context.clone(), None, false))?;

    let now = adapter.clock.now_unix_millis();
    let (lock_status, owner_principal, fencing_token) = match existing {
        None => (
            LifecycleLockStatus::Unlocked,
            cmd.owner_principal.clone(),
            cmd.fencing_token,
        ),
        Some(bytes) => {
            let record = LaunchdLockRecord::from_bytes(&bytes).map_err(|detail| {
                local_pre_custody_error(
                    LifecyclePreCustodyDisposition::PreEffectFailure,
                    context.clone(),
                    detail,
                    None,
                )
            })?;
            if record.lease_expires_at_unix_millis <= now {
                (
                    LifecycleLockStatus::Unlocked,
                    cmd.owner_principal.clone(),
                    record.fencing_token,
                )
            } else if record.holder_instance_id == adapter.holder_instance_id {
                (
                    LifecycleLockStatus::HeldByCaller,
                    record.owner_principal,
                    record.fencing_token,
                )
            } else {
                (
                    LifecycleLockStatus::HeldByOtherInstance,
                    record.owner_principal,
                    record.fencing_token,
                )
            }
        }
    };

    let view = LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
        host_platform: cmd.host_platform,
        privilege_scope: cmd.privilege_scope,
        lock_scope: cmd.lock_scope,
        provisional: false,
        owner_principal,
        service_unit_id: cmd.service_unit_id.clone(),
        lock_status,
        fencing_token,
        observed_at_unix_millis: now,
    });
    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: accepted.computed_outcome_form,
        view,
    })
    .map_err(|_| {
        local_pre_custody_error(
            LifecyclePreCustodyDisposition::PreEffectFailure,
            context,
            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                kind: LaunchdLocalFailureKind::PlistSerialization,
                phase: LaunchdSupervisorPhase::CustodyLease,
                exit_code: None,
            }),
            None,
        )
    })
}

pub(super) struct LockMutationContext {
    pub(super) operation: LifecycleOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
}

pub(super) async fn check_lock_contention(
    adapter: &LaunchdLifecycleAdapter,
    accepted: &LifecycleAcceptedForms,
    stage_key: StageIdempotencyKey,
    cmd: &LifecycleLockCommandView,
) -> Result<Option<LaunchdLocalFailureDetail>, Box<LifecycleError>> {
    let context = make_context(
        LifecycleOperationKind::AcquireLock,
        accepted,
        Some(cmd.service_unit_id.clone()),
        Some(cmd.fencing_token),
    );
    let rel_path =
        lock_relative_path(&adapter.settings, &cmd.service_unit_id).map_err(|detail| {
            local_post_custody_error(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                context.clone(),
                detail,
            )
        })?;
    let existing = fs_read_optional_bytes(
        adapter,
        LifecycleOperationKind::AcquireLock,
        LaunchdSupervisorPhase::CustodyLease,
        rel_path,
        stage_key,
    )
    .await
    .map_err(|err| lift_fs_error(err, context, None, true))?;

    let now = adapter.clock.now_unix_millis();
    if let Some(bytes) = existing
        && let Ok(record) = LaunchdLockRecord::from_bytes(&bytes)
    {
        if record.lease_expires_at_unix_millis > now
            && record.holder_instance_id != adapter.holder_instance_id
        {
            return Ok(Some(LaunchdLocalFailureDetail::new(
                LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::LockContention,
                    phase: LaunchdSupervisorPhase::CustodyLease,
                    exit_code: None,
                },
            )));
        }
        if record.lease_expires_at_unix_millis <= now {
            emit_setting_warn(
                LaunchdSettingField::LockLeaseTtlMillis,
                LifecycleOperationKind::AcquireLock,
                LaunchdSupervisorPhase::CustodyLease,
                "reclaiming_lapsed_lock",
            );
        }
    }
    Ok(None)
}

pub(super) async fn execute_lock_mutation(
    adapter: &LaunchdLifecycleAdapter,
    accepted: &LifecycleAcceptedForms,
    ctx: LockMutationContext,
    cmd: &LifecycleLockCommandView,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    let context = make_context(
        ctx.operation,
        accepted,
        Some(cmd.service_unit_id.clone()),
        Some(ctx.active_fencing_token),
    );
    let rel_path =
        lock_relative_path(&adapter.settings, &cmd.service_unit_id).map_err(|detail| {
            local_post_custody_error(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                context.clone(),
                detail,
            )
        })?;
    let now = adapter.clock.now_unix_millis();
    let provisional = accepted.computed_outcome_form.is_provisional();

    let lock_status = match ctx.operation {
        LifecycleOperationKind::AcquireLock => {
            let effective_ttl = cmd
                .lease_ttl_millis
                .min(adapter.settings.lock_lease_ttl_millis());
            let lease_expires_at = now.checked_add(effective_ttl).ok_or_else(|| {
                local_post_custody_error(
                    LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context.clone(),
                    LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                        kind: LaunchdLocalFailureKind::SupervisorInvocation,
                        phase: LaunchdSupervisorPhase::CustodyLease,
                        exit_code: None,
                    }),
                )
            })?;
            fs_remove_entry(
                adapter,
                ctx.operation,
                LaunchdSupervisorPhase::CustodyLease,
                rel_path.clone(),
                ctx.stage_key,
                ctx.active_fencing_token,
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            let record = LaunchdLockRecord {
                holder_instance_id: adapter.holder_instance_id,
                owner_principal: cmd.owner_principal.clone(),
                fencing_token: ctx.active_fencing_token,
                acquired_at_unix_millis: now,
                lease_expires_at_unix_millis: lease_expires_at,
                provisional,
            };
            let bytes = record.to_bytes().map_err(|detail| {
                local_post_custody_error(
                    LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context.clone(),
                    detail,
                )
            })?;
            let _ = fs_atomic_write_bytes(
                adapter,
                FsAtomicWriteParams {
                    lifecycle_op: ctx.operation,
                    phase: LaunchdSupervisorPhase::CustodyLease,
                    relative_path: rel_path,
                    bytes,
                    stage_key: ctx.stage_key,
                    fencing_token: ctx.active_fencing_token,
                    compensable: false,
                },
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            LifecycleLockStatus::HeldByCaller
        }
        LifecycleOperationKind::ReleaseLock => {
            fs_remove_entry(
                adapter,
                ctx.operation,
                LaunchdSupervisorPhase::CustodyLease,
                rel_path,
                ctx.stage_key,
                ctx.active_fencing_token,
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            LifecycleLockStatus::Unlocked
        }
        LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InstallService
        | LifecycleOperationKind::StartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::EnableService
        | LifecycleOperationKind::InspectService
        | LifecycleOperationKind::RemoveService
        | LifecycleOperationKind::FinalizeService
        | LifecycleOperationKind::CompensateService => {
            return Err(local_post_custody_error(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                context,
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorInvocation,
                    phase: LaunchdSupervisorPhase::CustodyLease,
                    exit_code: None,
                }),
            ));
        }
    };

    let view = LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
        host_platform: cmd.host_platform,
        privilege_scope: cmd.privilege_scope,
        lock_scope: cmd.lock_scope,
        provisional,
        owner_principal: cmd.owner_principal.clone(),
        service_unit_id: cmd.service_unit_id.clone(),
        lock_status,
        fencing_token: ctx.active_fencing_token,
        observed_at_unix_millis: now,
    });
    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: accepted.computed_outcome_form,
        view,
    })
    .map_err(|_| {
        local_post_custody_error(
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            context,
            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                kind: LaunchdLocalFailureKind::PlistSerialization,
                phase: LaunchdSupervisorPhase::CustodyLease,
                exit_code: None,
            }),
        )
    })
}

pub(super) fn observed_conflict_fact_bytes(
    cmd_view: &LifecycleCommandView,
    failure_kind: LaunchdLocalFailureKind,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(13);
    bytes.push(1_u8);
    bytes.push(cmd_view.operation().wire_code());
    bytes.push(match failure_kind {
        LaunchdLocalFailureKind::LockContention => 1_u8,
        LaunchdLocalFailureKind::UnitNotFound => 2_u8,
        LaunchdLocalFailureKind::PermissionDenied => 3_u8,
        LaunchdLocalFailureKind::PlistSerialization => 4_u8,
        LaunchdLocalFailureKind::SupervisorInvocation => 5_u8,
        LaunchdLocalFailureKind::SupervisorTimeout => 6_u8,
    });
    bytes.extend_from_slice(&cmd_view.fencing_token().sequence().to_be_bytes());
    bytes.push(0_u8);
    bytes.push(0_u8);
    bytes
}
