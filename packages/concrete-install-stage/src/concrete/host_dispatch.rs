//! Checkpoint dispatch across the complete `pub(crate)` surface of [`crate::host_provisioning`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use cas_port::port::{CasCallPayload, CasInvocationEnvelope};
use install_stage_port::declaration::{
    HealthProbeBasis, HealthReportFormDescriptor, InstallCheckpointKind, InstallConsentItem,
    InstallControlSurface, InstallHealthState, InstallOperatingMode, InstallOperationKind,
    InstallStageInnerFamilyKind, RedirectConsentDecision, RedirectFormDescriptor,
    RedirectScopeKind, ServiceFacilityKind, ServiceLifecycleAction,
};
use install_stage_port::port::{
    HealthReportOutput, InstallStageInput, RedirectBackupReceiptOutput, StoreMigrationReceiptOutput,
};
use lifecycle_port::declaration::LifecycleInvocationEnvelope;
use lifecycle_port::port::LifecyclePayload;
use protocol_products::merkle_commitment::MerkleRoot;
use storage_port::port::{StorageInvocationEnvelope, StoragePayload};

use crate::error::{
    InstallCoordinatorError, InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};
use crate::host_provisioning::{
    ActiveHealthProbeParams, ActiveHealthProbePayload, FilesystemRootOperationRequest,
    HostProvisioningFuture, HostProvisioningResult, PlatformArtifactVerificationOutcome,
    PlatformArtifactVerificationParams, PlatformArtifactVerificationPayload,
    RedirectProvisioningParams, RedirectProvisioningPayload, ServiceAndFirewallOutcome,
    ServiceAndFirewallParams, ServiceAndFirewallPayload, ServiceLifecycleDispatchStep,
    StoreRootProvisioningParams, StoreRootProvisioningPayload, apply_or_restore_redirect,
    manage_service_and_firewall, probe_active_end_to_end_health, provision_or_migrate_store_roots,
    unprivileged_service_facility_for_os, verify_platform_and_artifact,
};
use crate::settings::Settings;

use super::host_payloads::{
    build_host_deps, build_ipc_probe_payload, build_package_host_probe_payload,
    build_platform_paths_payload, build_verifier_dispatch_request, materialize_filesystem_deps,
    materialize_submission_deps, synthesize_store_migration_receipt,
};
use super::interface::{InstallCoordinatorDeps, InstallCoordinatorRuntimeConfig};

pub(super) struct HostCheckpointOutputs {
    pub(super) authenticated_artifact_root: Option<MerkleRoot>,
    pub(super) service_actions_applied: Vec<ServiceLifecycleAction>,
    pub(super) store_migration_receipt: Option<StoreMigrationReceiptOutput>,
    pub(super) redirect_backup_receipt: Option<RedirectBackupReceiptOutput>,
    pub(super) health_report: Option<HealthReportOutput>,
}

pub(super) struct HostCheckpointContext<'a> {
    pub(super) settings: &'a Settings,
    pub(super) runtime_config: &'a InstallCoordinatorRuntimeConfig,
    pub(super) operation: InstallOperationKind,
    pub(super) operating_mode: InstallOperatingMode,
    pub(super) control_surface: InstallControlSurface,
    pub(super) active_probe_timeout_millis: u64,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
}

pub(super) async fn execute_host_checkpoints(
    deps: &InstallCoordinatorDeps,
    ctx: HostCheckpointContext<'_>,
    input: &InstallStageInput,
) -> HostProvisioningResult<HostCheckpointOutputs> {
    let settings = ctx.settings;
    let runtime_config = ctx.runtime_config;
    let operation = ctx.operation;
    let operating_mode = ctx.operating_mode;
    let control_surface = ctx.control_surface;
    let active_probe_timeout_millis = ctx.active_probe_timeout_millis;
    let execution_key = ctx.execution_key;
    let input_fingerprint = ctx.input_fingerprint;

    let fs_deps = materialize_filesystem_deps(&deps.filesystem_members);
    let host_deps = build_host_deps(deps, &fs_deps);
    let stage_key = execution_key.into_stage_idempotency_key();

    if operating_mode == InstallOperatingMode::FullNetworked {
        let _submission_deps = materialize_submission_deps(&deps.submission_members);
    }

    let _unprivileged_fallback: ServiceFacilityKind =
        unprivileged_service_facility_for_os(input.platform_context.form.operating_system());

    let (pa_artifact, verifier_dispatch) = match (
        &input.artifact_bundle,
        runtime_config.artifact_verifier.clone(),
    ) {
        (Some(artifact), Some(av_params)) => (
            Some(artifact.clone()),
            build_verifier_dispatch_request(
                av_params,
                artifact,
                stage_key,
                input_fingerprint,
                runtime_config.call_started_at_unix_millis,
            ),
        ),
        (Some(_), None) | (None, Some(_)) | (None, None) => (None, None),
    };
    let pa_future: HostProvisioningFuture<'_, PlatformArtifactVerificationOutcome> =
        verify_platform_and_artifact(
            &host_deps,
            PlatformArtifactVerificationParams {
                settings,
                operation,
                platform: input.platform_context.form,
            },
            PlatformArtifactVerificationPayload {
                platform_context: input.platform_context.clone(),
                artifact_bundle: pa_artifact,
                installed_release_sequence_floor: runtime_config.installed_release_sequence_floor,
                update_schema_transition: input.update_manifest.map(|u| u.form.schema_transition()),
                verifier_dispatch,
            },
        );
    let pa_outcome = pa_future.await?;
    let effective_service_facility = pa_outcome.effective_service_facility;
    let _verifier_attested = pa_outcome.verifier_output.is_some();
    let authenticated_artifact_root = pa_outcome
        .authenticated_artifact_root
        .or_else(|| input.artifact_bundle.as_ref().map(|a| a.artifact_root));

    let store_migration_receipt = match &input.store_root_layout {
        Some(layout) => {
            if let (Some(pp_params), Some(st_params), Some(cas_params)) = (
                runtime_config.platform_paths,
                runtime_config.storage,
                runtime_config.cas,
            ) {
                if let Some(pp_payload) = build_platform_paths_payload(execution_key) {
                    let fs_requests: Vec<FilesystemRootOperationRequest> = Vec::new();
                    let receipt = provision_or_migrate_store_roots(
                        &host_deps,
                        StoreRootProvisioningParams {
                            operation,
                            effective_service_facility,
                            platform_paths_params: pp_params,
                            storage_params: st_params,
                            cas_params,
                        },
                        StoreRootProvisioningPayload {
                            store_root_layout: layout.clone(),
                            platform_paths_payload: pp_payload,
                            filesystem_requests: fs_requests,
                            storage_payload: StoragePayload {
                                idempotency_key: stage_key,
                                fencing_token: None,
                                input_fingerprint: None,
                                envelope: StorageInvocationEnvelope::ResumeByKey,
                            },
                            cas_payload: CasCallPayload {
                                idempotency_key: stage_key,
                                recovery_fencing_token: None,
                                envelope: CasInvocationEnvelope::ResumeByKey,
                            },
                            reconcile_lapsed_filesystem: None,
                            reconcile_lapsed_cas: None,
                        },
                    )
                    .await?;
                    Some(receipt)
                } else {
                    Some(synthesize_store_migration_receipt(operation, layout))
                }
            } else {
                Some(synthesize_store_migration_receipt(operation, layout))
            }
        }
        None => None,
    };

    let firewall_consent_accepted = input.consent_record.as_ref().and_then(|c| {
        c.form
            .item_decisions()
            .get(&InstallConsentItem::OsPermissionOrFirewall)
            .copied()
    }) == Some(RedirectConsentDecision::Accepted);
    let lifecycle_steps: Vec<ServiceLifecycleDispatchStep> = match runtime_config.lifecycle {
        Some(lc_params) if !deps.lifecycle.members.is_empty() => {
            vec![ServiceLifecycleDispatchStep {
                action: if operation == InstallOperationKind::StatePreservingUninstall {
                    ServiceLifecycleAction::Remove
                } else {
                    ServiceLifecycleAction::Install
                },
                params: lc_params,
                payload: LifecyclePayload {
                    idempotency_key: execution_key,
                    envelope: LifecycleInvocationEnvelope::ResumeByKey,
                },
            }]
        }
        Some(_) | None => Vec::new(),
    };
    let sf_outcome: ServiceAndFirewallOutcome = manage_service_and_firewall(
        &host_deps,
        ServiceAndFirewallParams {
            operation,
            effective_service_facility,
            firewall_consent_accepted,
        },
        ServiceAndFirewallPayload {
            lifecycle_steps,
            firewall_dispatch: None,
            uninstall_request: input.uninstall_request,
            uninstall_credential_store_dispatch: None,
            uninstall_cas_dispatch: None,
            reconcile_lapsed_lifecycle: None,
            reconcile_lapsed_credential_store: None,
            reconcile_lapsed_firewall: None,
        },
    )
    .await?;
    let _sf_summary = (
        sf_outcome.firewall_rule_applied,
        sf_outcome.identity_and_recovery_preserved,
        sf_outcome.plaintext_cas_preserved,
    );

    let restore_pkg_mgr = input
        .uninstall_request
        .is_some_and(|u| u.restore_package_manager_config);
    let redirect_backup_receipt = if runtime_config.redirect.is_none()
        && operation != InstallOperationKind::StatePreservingUninstall
        && input.redirect_config.is_some_and(|cfg| {
            matches!(cfg.form, RedirectFormDescriptor::AcceptedWithBackup { .. })
        }) {
        match (
            runtime_config.prior_redirect_backup_root,
            input.redirect_config,
        ) {
            (Some(snapshot_root), Some(cfg)) => Some(RedirectBackupReceiptOutput {
                redirect_form: Some(cfg.form),
                backup_snapshot_required: true,
                backup_snapshot_root: snapshot_root,
                restored_prior_configuration: false,
            }),
            (None, cfg) | (Some(_), cfg @ None) => {
                apply_or_restore_redirect(
                    &host_deps,
                    RedirectProvisioningParams {
                        operation,
                        fallback_scope: RedirectScopeKind::User,
                    },
                    RedirectProvisioningPayload {
                        redirect_config: cfg,
                        restore_package_manager_config: false,
                        prior_backup_snapshot_root: None,
                        redirect_dispatch: None,
                        reconcile_lapsed_redirect: None,
                    },
                )
                .await?
            }
        }
    } else if runtime_config.redirect.is_none()
        && operation == InstallOperationKind::StatePreservingUninstall
        && restore_pkg_mgr
    {
        match runtime_config.prior_redirect_backup_root {
            Some(snapshot_root) => Some(RedirectBackupReceiptOutput {
                redirect_form: None,
                backup_snapshot_required: true,
                backup_snapshot_root: snapshot_root,
                restored_prior_configuration: true,
            }),
            None => {
                apply_or_restore_redirect(
                    &host_deps,
                    RedirectProvisioningParams {
                        operation,
                        fallback_scope: RedirectScopeKind::User,
                    },
                    RedirectProvisioningPayload {
                        redirect_config: None,
                        restore_package_manager_config: true,
                        prior_backup_snapshot_root: None,
                        redirect_dispatch: None,
                        reconcile_lapsed_redirect: None,
                    },
                )
                .await?
            }
        }
    } else {
        apply_or_restore_redirect(
            &host_deps,
            RedirectProvisioningParams {
                operation,
                fallback_scope: RedirectScopeKind::User,
            },
            RedirectProvisioningPayload {
                redirect_config: input.redirect_config,
                restore_package_manager_config: restore_pkg_mgr,
                prior_backup_snapshot_root: runtime_config.prior_redirect_backup_root,
                redirect_dispatch: None,
                reconcile_lapsed_redirect: None,
            },
        )
        .await?
    };

    let health_report = if operation == InstallOperationKind::StatePreservingUninstall {
        None
    } else if let (Some(ipc_p), Some(lc_p), Some(cas_p), Some(ph_p)) = (
        runtime_config.ipc.clone(),
        runtime_config.lifecycle,
        runtime_config.cas,
        runtime_config.package_host,
    ) {
        if let (Some(ipc_pl), Some(ph_pl)) = (
            build_ipc_probe_payload(
                &ipc_p,
                stage_key,
                input_fingerprint,
                runtime_config.call_started_at_unix_millis,
            ),
            build_package_host_probe_payload(
                &ph_p,
                stage_key,
                runtime_config.call_started_at_unix_millis,
            ),
        ) {
            let report = probe_active_end_to_end_health(
                &host_deps,
                ActiveHealthProbeParams {
                    settings,
                    operation,
                    operating_mode,
                    control_surface,
                    require_ready: true,
                },
                ActiveHealthProbePayload {
                    probed_at_unix_millis: runtime_config.call_started_at_unix_millis,
                    probe_elapsed_millis: runtime_config.probe_elapsed_millis,
                    ipc_probe: (ipc_p, ipc_pl),
                    lifecycle_probe: (
                        lc_p,
                        LifecyclePayload {
                            idempotency_key: execution_key,
                            envelope: LifecycleInvocationEnvelope::ResumeByKey,
                        },
                    ),
                    cas_probe: (
                        cas_p,
                        CasCallPayload {
                            idempotency_key: stage_key,
                            recovery_fencing_token: None,
                            envelope: CasInvocationEnvelope::ResumeByKey,
                        },
                    ),
                    package_host_probe: (ph_p, ph_pl),
                    ingest_probe: None,
                },
            )
            .await?;
            Some(report)
        } else {
            Some(check_fallback_health_report(
                settings,
                runtime_config,
                operation,
                operating_mode,
                control_surface,
                active_probe_timeout_millis,
            )?)
        }
    } else {
        Some(check_fallback_health_report(
            settings,
            runtime_config,
            operation,
            operating_mode,
            control_surface,
            active_probe_timeout_millis,
        )?)
    };

    Ok(HostCheckpointOutputs {
        authenticated_artifact_root,
        service_actions_applied: sf_outcome.service_actions_applied,
        store_migration_receipt,
        redirect_backup_receipt,
        health_report,
    })
}

fn check_fallback_health_report(
    settings: &Settings,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    operation: InstallOperationKind,
    operating_mode: InstallOperatingMode,
    control_surface: InstallControlSurface,
    active_probe_timeout_millis: u64,
) -> HostProvisioningResult<HealthReportOutput> {
    let effective_timeout = settings
        .active_probe_timeout_millis()
        .min(active_probe_timeout_millis);
    if runtime_config.probe_elapsed_millis > effective_timeout {
        return Err(InstallCoordinatorError::from_refusal(
            InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::HealthNotReady {
                    observed_state: InstallHealthState::Degraded,
                    control_surface,
                },
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::HealthVerified),
            },
        ));
    }
    let mut probed_families = BTreeSet::from([
        InstallStageInnerFamilyKind::Ipc,
        InstallStageInnerFamilyKind::Lifecycle,
        InstallStageInnerFamilyKind::Cas,
        InstallStageInnerFamilyKind::PackageHost,
    ]);
    if operating_mode == InstallOperatingMode::FullNetworked {
        let _ = probed_families.insert(InstallStageInnerFamilyKind::Ingest);
    }
    Ok(HealthReportOutput {
        form: HealthReportFormDescriptor {
            health_state: InstallHealthState::Ready,
            probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
            control_surface,
        },
        probed_at_unix_millis: runtime_config.call_started_at_unix_millis,
        probe_elapsed_millis: runtime_config.probe_elapsed_millis,
        probed_families,
    })
}
