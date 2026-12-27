//! Daemon service install, finalize, compensate, and service-control mutation helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use filesystem_port::declaration::{StagingTempKeyDescriptor, StagingTempKeyParams};
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleFinalityMode, LifecycleOperationKind, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView, LifecycleServiceCommandView,
    LifecycleServiceOutcomeView, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
};
use lifecycle_port::error::{LifecycleError, LifecyclePostCustodyDisposition};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::error::{
    LaunchdLocalFailureDetail, LaunchdLocalFailureKind, LaunchdLocalFailureNewParams,
    LaunchdSupervisorPhase,
};

use super::fs_ops::{
    FsAtomicWriteParams, fs_atomic_write_bytes, fs_compensate_provisional, fs_finalize_provisional,
    fs_remove_entry,
};
use super::interface::LaunchdLifecycleAdapter;
use super::invoke_ops::{lift_fs_error, local_post_custody_error, make_context};
use super::invoke_service_inspect::{decode_service_binary_root, make_launchctl_request};
use super::plist_and_lock::{LaunchdPlistRecord, compose_launchd_label, plist_relative_path};
use super::supervisor::LaunchctlAction;

pub(super) struct ServiceMutationContext {
    pub(super) operation: LifecycleOperationKind,
    pub(super) finality_mode: Option<LifecycleFinalityMode>,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
}

pub(super) async fn execute_service_mutation(
    adapter: &LaunchdLifecycleAdapter,
    accepted: &LifecycleAcceptedForms,
    ctx: ServiceMutationContext,
    cmd: &LifecycleServiceCommandView,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    let context = make_context(
        ctx.operation,
        accepted,
        Some(cmd.service_unit_id.clone()),
        Some(ctx.active_fencing_token),
    );
    let rel_path =
        plist_relative_path(&adapter.settings, &cmd.service_unit_id).map_err(|detail| {
            local_post_custody_error(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                context.clone(),
                detail,
            )
        })?;
    let label = compose_launchd_label(&adapter.settings, &cmd.service_unit_id);
    let plist_path = format!("{}/{label}.plist", adapter.settings.plist_root());
    let now = adapter.clock.now_unix_millis();
    let codec = accepted
        .binary_root_codec
        .unwrap_or(MerkleCodecKind::FieldFrame);
    let provisional = accepted.computed_outcome_form.is_provisional();
    let decoded_root = decode_service_binary_root(cmd, codec).map_err(|detail| {
        local_post_custody_error(
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            context.clone(),
            detail,
        )
    })?;

    let build_plist =
        |reg_state: LifecycleServiceRegistrationState, enable_on_boot: bool| LaunchdPlistRecord {
            label: label.clone(),
            privilege_scope: cmd.privilege_scope,
            lock_scope: cmd.lock_scope,
            owner_principal: cmd.owner_principal.clone(),
            compatibility_suite_id: cmd.compatibility_suite_id.clone(),
            binary_root: decoded_root,
            restart_policy: cmd.restart_policy,
            enable_on_boot,
            registration_state: reg_state,
            fencing_token: ctx.active_fencing_token,
            updated_at_unix_millis: now,
        };

    let (registration_state, runtime_state, active_binary_commitment) = match ctx.operation {
        LifecycleOperationKind::InstallService => {
            let is_compensable = ctx.finality_mode == Some(LifecycleFinalityMode::Compensable);
            let reg_state = if is_compensable {
                LifecycleServiceRegistrationState::ProvisionalPendingFinalize
            } else if cmd.enable_on_boot {
                LifecycleServiceRegistrationState::InstalledEnabled
            } else {
                LifecycleServiceRegistrationState::InstalledDisabled
            };
            if !is_compensable {
                fs_remove_entry(
                    adapter,
                    ctx.operation,
                    LaunchdSupervisorPhase::PlistStaging,
                    rel_path.clone(),
                    ctx.stage_key,
                    ctx.active_fencing_token,
                )
                .await
                .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            }
            let _ = fs_atomic_write_bytes(
                adapter,
                FsAtomicWriteParams {
                    lifecycle_op: ctx.operation,
                    phase: LaunchdSupervisorPhase::PlistStaging,
                    relative_path: rel_path,
                    bytes: build_plist(reg_state, cmd.enable_on_boot).to_xml_bytes(),
                    stage_key: ctx.stage_key,
                    fencing_token: ctx.active_fencing_token,
                    compensable: is_compensable,
                },
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            if !is_compensable {
                let _ = adapter
                    .supervisor
                    .execute(make_launchctl_request(
                        adapter,
                        LaunchctlAction::Bootstrap,
                        ctx.operation,
                        cmd,
                        label,
                        plist_path,
                    ))
                    .await
                    .map_err(|d| {
                        local_post_custody_error(
                            LifecyclePostCustodyDisposition::AmbiguousInFlight,
                            context.clone(),
                            d,
                        )
                    })?;
            }
            (
                reg_state,
                LifecycleServiceRuntimeState::Stopped,
                Some(cmd.binary_commitment.clone()),
            )
        }
        LifecycleOperationKind::FinalizeService => {
            let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
                idempotency_key: &ctx.stage_key,
                fencing_token: ctx.active_fencing_token,
            })
            .map_err(|_| {
                local_post_custody_error(
                    LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context.clone(),
                    LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                        kind: LaunchdLocalFailureKind::PlistSerialization,
                        phase: LaunchdSupervisorPhase::PlistStaging,
                        exit_code: None,
                    }),
                )
            })?;
            fs_finalize_provisional(
                adapter,
                ctx.operation,
                LaunchdSupervisorPhase::PlistStaging,
                rel_path.clone(),
                staging_key,
                ctx.stage_key,
                ctx.active_fencing_token,
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            let finalized_reg = if cmd.enable_on_boot {
                LifecycleServiceRegistrationState::InstalledEnabled
            } else {
                LifecycleServiceRegistrationState::InstalledDisabled
            };
            fs_remove_entry(
                adapter,
                ctx.operation,
                LaunchdSupervisorPhase::PlistStaging,
                rel_path.clone(),
                ctx.stage_key,
                ctx.active_fencing_token,
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            let _ = fs_atomic_write_bytes(
                adapter,
                FsAtomicWriteParams {
                    lifecycle_op: ctx.operation,
                    phase: LaunchdSupervisorPhase::PlistStaging,
                    relative_path: rel_path,
                    bytes: build_plist(finalized_reg, cmd.enable_on_boot).to_xml_bytes(),
                    stage_key: ctx.stage_key,
                    fencing_token: ctx.active_fencing_token,
                    compensable: false,
                },
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            let sup = adapter
                .supervisor
                .execute(make_launchctl_request(
                    adapter,
                    LaunchctlAction::Bootstrap,
                    ctx.operation,
                    cmd,
                    label,
                    plist_path,
                ))
                .await
                .map_err(|d| {
                    local_post_custody_error(
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        context.clone(),
                        d,
                    )
                })?;
            (
                finalized_reg,
                sup.runtime_state,
                Some(cmd.binary_commitment.clone()),
            )
        }
        LifecycleOperationKind::CompensateService => {
            let _ = adapter
                .supervisor
                .execute(make_launchctl_request(
                    adapter,
                    LaunchctlAction::Bootout,
                    ctx.operation,
                    cmd,
                    label,
                    plist_path,
                ))
                .await;
            let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
                idempotency_key: &ctx.stage_key,
                fencing_token: ctx.active_fencing_token,
            })
            .map_err(|_| {
                local_post_custody_error(
                    LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context.clone(),
                    LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                        kind: LaunchdLocalFailureKind::PlistSerialization,
                        phase: LaunchdSupervisorPhase::PlistStaging,
                        exit_code: None,
                    }),
                )
            })?;
            fs_compensate_provisional(
                adapter,
                ctx.operation,
                LaunchdSupervisorPhase::PlistStaging,
                rel_path.clone(),
                staging_key,
                ctx.stage_key,
                ctx.active_fencing_token,
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            fs_remove_entry(
                adapter,
                ctx.operation,
                LaunchdSupervisorPhase::PlistStaging,
                rel_path,
                ctx.stage_key,
                ctx.active_fencing_token,
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            (
                LifecycleServiceRegistrationState::NotInstalled,
                LifecycleServiceRuntimeState::Stopped,
                None,
            )
        }
        LifecycleOperationKind::StartService | LifecycleOperationKind::RestartService => {
            let kill_existing = ctx.operation == LifecycleOperationKind::RestartService;
            let sup = adapter
                .supervisor
                .execute(make_launchctl_request(
                    adapter,
                    LaunchctlAction::Kickstart { kill_existing },
                    ctx.operation,
                    cmd,
                    label,
                    plist_path,
                ))
                .await
                .map_err(|d| {
                    local_post_custody_error(
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        context.clone(),
                        d,
                    )
                })?;
            (
                sup.registration_state,
                LifecycleServiceRuntimeState::Running,
                Some(cmd.binary_commitment.clone()),
            )
        }
        LifecycleOperationKind::StopService => {
            let sup = adapter
                .supervisor
                .execute(make_launchctl_request(
                    adapter,
                    LaunchctlAction::Kill,
                    ctx.operation,
                    cmd,
                    label,
                    plist_path,
                ))
                .await
                .map_err(|d| {
                    local_post_custody_error(
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        context.clone(),
                        d,
                    )
                })?;
            (
                sup.registration_state,
                LifecycleServiceRuntimeState::Stopped,
                Some(cmd.binary_commitment.clone()),
            )
        }
        LifecycleOperationKind::EnableService => {
            fs_remove_entry(
                adapter,
                ctx.operation,
                LaunchdSupervisorPhase::PlistStaging,
                rel_path.clone(),
                ctx.stage_key,
                ctx.active_fencing_token,
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            let _ = fs_atomic_write_bytes(
                adapter,
                FsAtomicWriteParams {
                    lifecycle_op: ctx.operation,
                    phase: LaunchdSupervisorPhase::PlistStaging,
                    relative_path: rel_path,
                    bytes: build_plist(LifecycleServiceRegistrationState::InstalledEnabled, true)
                        .to_xml_bytes(),
                    stage_key: ctx.stage_key,
                    fencing_token: ctx.active_fencing_token,
                    compensable: false,
                },
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            let sup = adapter
                .supervisor
                .execute(make_launchctl_request(
                    adapter,
                    LaunchctlAction::Enable,
                    ctx.operation,
                    cmd,
                    label,
                    plist_path,
                ))
                .await
                .map_err(|d| {
                    local_post_custody_error(
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        context.clone(),
                        d,
                    )
                })?;
            (
                LifecycleServiceRegistrationState::InstalledEnabled,
                sup.runtime_state,
                Some(cmd.binary_commitment.clone()),
            )
        }
        LifecycleOperationKind::RemoveService => {
            let _ = adapter
                .supervisor
                .execute(make_launchctl_request(
                    adapter,
                    LaunchctlAction::Bootout,
                    ctx.operation,
                    cmd,
                    label,
                    plist_path,
                ))
                .await
                .map_err(|d| {
                    local_post_custody_error(
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        context.clone(),
                        d,
                    )
                })?;
            fs_remove_entry(
                adapter,
                ctx.operation,
                LaunchdSupervisorPhase::PlistStaging,
                rel_path,
                ctx.stage_key,
                ctx.active_fencing_token,
            )
            .await
            .map_err(|err| lift_fs_error(err, context.clone(), None, true))?;
            (
                LifecycleServiceRegistrationState::NotInstalled,
                LifecycleServiceRuntimeState::Stopped,
                None,
            )
        }
        LifecycleOperationKind::AcquireLock
        | LifecycleOperationKind::ReleaseLock
        | LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InspectService => {
            return Err(local_post_custody_error(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                context,
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorInvocation,
                    phase: LaunchdSupervisorPhase::DomainControl,
                    exit_code: None,
                }),
            ));
        }
    };

    let view = LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
        host_platform: cmd.host_platform,
        privilege_scope: cmd.privilege_scope,
        lock_scope: cmd.lock_scope,
        provisional,
        owner_principal: cmd.owner_principal.clone(),
        service_unit_id: cmd.service_unit_id.clone(),
        compatibility_suite_id: cmd.compatibility_suite_id.clone(),
        binary_root_codec: codec,
        registration_state,
        runtime_state,
        restart_policy: cmd.restart_policy,
        active_binary_commitment,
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
                phase: LaunchdSupervisorPhase::PlistStaging,
                exit_code: None,
            }),
        )
    })
}
