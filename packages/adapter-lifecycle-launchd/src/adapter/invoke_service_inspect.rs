//! Daemon service inspection, prerequisite conflict checks, binary-root decoding, and `launchctl` request builders for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleOperationKind, LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams,
    LifecycleOutcomeView, LifecycleServiceCommandView, LifecycleServiceOutcomeView,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
};
use lifecycle_port::error::{
    LifecycleError, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleRootParams, MerkleCodecKind, MerkleRootForm, MerkleRootNarrowing,
    MerkleRootView,
};

use crate::error::{
    LaunchdLocalFailureDetail, LaunchdLocalFailureKind, LaunchdLocalFailureNewParams,
    LaunchdSupervisorPhase,
};

use super::fs_ops::fs_read_optional_bytes;
use super::interface::LaunchdLifecycleAdapter;
use super::invoke_ops::{
    lift_fs_error, local_post_custody_error, local_pre_custody_error, make_context,
};
use super::plist_and_lock::{LaunchdPlistRecord, compose_launchd_label, plist_relative_path};
use super::supervisor::{LaunchctlAction, LaunchctlRequest};

pub(super) fn make_launchctl_request(
    adapter: &LaunchdLifecycleAdapter,
    action: LaunchctlAction,
    operation: LifecycleOperationKind,
    cmd: &LifecycleServiceCommandView,
    label: String,
    plist_path: String,
) -> LaunchctlRequest {
    let effective_deadline = adapter
        .settings
        .supervisor_deadline_millis()
        .min(cmd.operation_deadline_millis);
    LaunchctlRequest {
        action,
        operation,
        privilege_scope: cmd.privilege_scope,
        label,
        plist_path,
        enable_on_boot: cmd.enable_on_boot,
        effective_deadline_millis: effective_deadline,
        retry_backoff_mode: adapter.settings.retry_backoff_mode(),
        retry_max_attempts: adapter.settings.retry_max_attempts(),
        retry_initial_backoff_millis: adapter.settings.retry_initial_backoff_millis(),
        retry_max_backoff_millis: adapter.settings.retry_max_backoff_millis(),
    }
}

pub(super) fn decode_service_binary_root(
    cmd: &LifecycleServiceCommandView,
    codec: MerkleCodecKind,
) -> Result<CtMerkle512Root, LaunchdLocalFailureDetail> {
    let err = || {
        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
            kind: LaunchdLocalFailureKind::PlistSerialization,
            phase: LaunchdSupervisorPhase::PlistStaging,
            exit_code: None,
        })
    };
    let decoded = cmd
        .binary_commitment
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: MerkleRootForm::PlaintextPublic { codec_kind: codec },
        })
        .map_err(|_| err())?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => match root.into_narrowing() {
            MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Ok(ct_root),
            MerkleRootNarrowing::Blake3Bao1k(_) => Err(err()),
        },
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => Err(err()),
    }
}

pub(super) async fn execute_inspect_service(
    adapter: &LaunchdLifecycleAdapter,
    accepted: &LifecycleAcceptedForms,
    stage_key: StageIdempotencyKey,
    cmd: &LifecycleServiceCommandView,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    let context = make_context(
        LifecycleOperationKind::InspectService,
        accepted,
        Some(cmd.service_unit_id.clone()),
        Some(cmd.fencing_token),
    );
    let rel_path =
        plist_relative_path(&adapter.settings, &cmd.service_unit_id).map_err(|detail| {
            local_pre_custody_error(
                LifecyclePreCustodyDisposition::ValueRefusal,
                context.clone(),
                detail,
                None,
            )
        })?;
    let existing = fs_read_optional_bytes(
        adapter,
        LifecycleOperationKind::InspectService,
        LaunchdSupervisorPhase::PlistStaging,
        rel_path,
        stage_key,
    )
    .await
    .map_err(|err| lift_fs_error(err, context.clone(), None, false))?;

    let now = adapter.clock.now_unix_millis();
    let label = compose_launchd_label(&adapter.settings, &cmd.service_unit_id);
    let plist_path = format!("{}/{label}.plist", adapter.settings.plist_root());
    let sup_outcome = adapter
        .supervisor
        .execute(make_launchctl_request(
            adapter,
            LaunchctlAction::Print,
            LifecycleOperationKind::InspectService,
            cmd,
            label,
            plist_path,
        ))
        .await;

    let codec = accepted
        .binary_root_codec
        .unwrap_or(MerkleCodecKind::FieldFrame);
    let view = match (existing, sup_outcome) {
        (Some(bytes), Ok(sup)) => {
            let plist = LaunchdPlistRecord::from_xml_bytes(&bytes).map_err(|d| {
                local_pre_custody_error(
                    LifecyclePreCustodyDisposition::PreEffectFailure,
                    context.clone(),
                    d,
                    None,
                )
            })?;
            let bin = plist.binary_commitment_product(codec).map_err(|d| {
                local_pre_custody_error(
                    LifecyclePreCustodyDisposition::PreEffectFailure,
                    context.clone(),
                    d,
                    None,
                )
            })?;
            LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
                host_platform: cmd.host_platform,
                privilege_scope: cmd.privilege_scope,
                lock_scope: cmd.lock_scope,
                provisional: false,
                owner_principal: plist.owner_principal,
                service_unit_id: cmd.service_unit_id.clone(),
                compatibility_suite_id: plist.compatibility_suite_id,
                binary_root_codec: codec,
                registration_state: plist.registration_state,
                runtime_state: sup.runtime_state,
                restart_policy: plist.restart_policy,
                active_binary_commitment: Some(bin),
                fencing_token: plist.fencing_token,
                observed_at_unix_millis: now,
            })
        }
        (Some(bytes), Err(detail)) if detail.kind() == LaunchdLocalFailureKind::UnitNotFound => {
            let plist = LaunchdPlistRecord::from_xml_bytes(&bytes).map_err(|d| {
                local_pre_custody_error(
                    LifecyclePreCustodyDisposition::PreEffectFailure,
                    context.clone(),
                    d,
                    None,
                )
            })?;
            let bin = plist.binary_commitment_product(codec).map_err(|d| {
                local_pre_custody_error(
                    LifecyclePreCustodyDisposition::PreEffectFailure,
                    context.clone(),
                    d,
                    None,
                )
            })?;
            LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
                host_platform: cmd.host_platform,
                privilege_scope: cmd.privilege_scope,
                lock_scope: cmd.lock_scope,
                provisional: false,
                owner_principal: plist.owner_principal,
                service_unit_id: cmd.service_unit_id.clone(),
                compatibility_suite_id: plist.compatibility_suite_id,
                binary_root_codec: codec,
                registration_state: plist.registration_state,
                runtime_state: LifecycleServiceRuntimeState::Stopped,
                restart_policy: plist.restart_policy,
                active_binary_commitment: Some(bin),
                fencing_token: plist.fencing_token,
                observed_at_unix_millis: now,
            })
        }
        (None, Ok(sup)) if sup.runtime_state == LifecycleServiceRuntimeState::Failed => {
            LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
                host_platform: cmd.host_platform,
                privilege_scope: cmd.privilege_scope,
                lock_scope: cmd.lock_scope,
                provisional: false,
                owner_principal: cmd.owner_principal.clone(),
                service_unit_id: cmd.service_unit_id.clone(),
                compatibility_suite_id: cmd.compatibility_suite_id.clone(),
                binary_root_codec: codec,
                registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
                runtime_state: LifecycleServiceRuntimeState::Failed,
                restart_policy: cmd.restart_policy,
                active_binary_commitment: Some(cmd.binary_commitment.clone()),
                fencing_token: cmd.fencing_token,
                observed_at_unix_millis: now,
            })
        }
        (None, Ok(_)) => LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
            host_platform: cmd.host_platform,
            privilege_scope: cmd.privilege_scope,
            lock_scope: cmd.lock_scope,
            provisional: false,
            owner_principal: cmd.owner_principal.clone(),
            service_unit_id: cmd.service_unit_id.clone(),
            compatibility_suite_id: cmd.compatibility_suite_id.clone(),
            binary_root_codec: codec,
            registration_state: LifecycleServiceRegistrationState::NotInstalled,
            runtime_state: LifecycleServiceRuntimeState::Stopped,
            restart_policy: cmd.restart_policy,
            active_binary_commitment: None,
            fencing_token: cmd.fencing_token,
            observed_at_unix_millis: now,
        }),
        (None, Err(detail)) if detail.kind() == LaunchdLocalFailureKind::UnitNotFound => {
            LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
                host_platform: cmd.host_platform,
                privilege_scope: cmd.privilege_scope,
                lock_scope: cmd.lock_scope,
                provisional: false,
                owner_principal: cmd.owner_principal.clone(),
                service_unit_id: cmd.service_unit_id.clone(),
                compatibility_suite_id: cmd.compatibility_suite_id.clone(),
                binary_root_codec: codec,
                registration_state: LifecycleServiceRegistrationState::NotInstalled,
                runtime_state: LifecycleServiceRuntimeState::Stopped,
                restart_policy: cmd.restart_policy,
                active_binary_commitment: None,
                fencing_token: cmd.fencing_token,
                observed_at_unix_millis: now,
            })
        }
        (_, Err(detail)) => {
            return Err(local_pre_custody_error(
                LifecyclePreCustodyDisposition::PreEffectFailure,
                context,
                detail,
                None,
            ));
        }
    };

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
                phase: LaunchdSupervisorPhase::PlistStaging,
                exit_code: None,
            }),
            None,
        )
    })
}

pub(super) async fn check_service_prerequisite_conflict(
    adapter: &LaunchdLifecycleAdapter,
    accepted: &LifecycleAcceptedForms,
    operation: LifecycleOperationKind,
    stage_key: StageIdempotencyKey,
    cmd: &LifecycleServiceCommandView,
) -> Result<Option<LaunchdLocalFailureDetail>, Box<LifecycleError>> {
    if !adapter.supervisor.is_strict_prerequisite_mode() {
        return Ok(None);
    }
    let requires_installed = matches!(
        operation,
        LifecycleOperationKind::StartService
            | LifecycleOperationKind::StopService
            | LifecycleOperationKind::RestartService
            | LifecycleOperationKind::EnableService
    );
    if !requires_installed {
        return Ok(None);
    }
    let context = make_context(
        operation,
        accepted,
        Some(cmd.service_unit_id.clone()),
        Some(cmd.fencing_token),
    );
    let rel_path =
        plist_relative_path(&adapter.settings, &cmd.service_unit_id).map_err(|detail| {
            local_post_custody_error(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                context.clone(),
                detail,
            )
        })?;
    let existing = fs_read_optional_bytes(
        adapter,
        operation,
        LaunchdSupervisorPhase::PlistStaging,
        rel_path,
        stage_key,
    )
    .await
    .map_err(|err| lift_fs_error(err, context, None, true))?;
    if existing.is_none() {
        return Ok(Some(LaunchdLocalFailureDetail::new(
            LaunchdLocalFailureNewParams {
                kind: LaunchdLocalFailureKind::UnitNotFound,
                phase: LaunchdSupervisorPhase::DomainControl,
                exit_code: Some(113),
            },
        )));
    }
    Ok(None)
}
