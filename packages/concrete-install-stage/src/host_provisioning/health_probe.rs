//! Active 5-state end-to-end health probing across local daemon IPC, OS service lifecycle, plaintext CAS, package host, and networked ingest (`SI-13`, `IC-08`).

use std::collections::BTreeSet;

use cas_port::call::call_cas;
use cas_port::error::CasDisposition;
use ingest_port::call::call_ingest;
use ingest_port::error::IngestDisposition;
use install_stage_port::declaration::{
    HealthProbeBasis, HealthReportFormDescriptor, InstallCheckpointKind, InstallControlSurface,
    InstallHealthState, InstallOperatingMode, InstallStageInnerFamilyKind,
};
use install_stage_port::port::HealthReportOutput;
use ipc_port::call::call_ipc;
use ipc_port::error::IpcDisposition;
use lifecycle_port::call::call_lifecycle;
use lifecycle_port::error::LifecycleDisposition;
use package_host_port::call::call_package_host;
use package_host_port::error::PackageHostDisposition;

use crate::error::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

use super::interface::{
    ActiveHealthProbeParams, ActiveHealthProbePayload, HostProvisioningDeps, HostProvisioningFuture,
};

fn build_report(
    health_state: InstallHealthState,
    control_surface: InstallControlSurface,
    probed_at_unix_millis: u64,
    probe_elapsed_millis: u64,
    probed_families: BTreeSet<InstallStageInnerFamilyKind>,
) -> HealthReportOutput {
    HealthReportOutput {
        form: HealthReportFormDescriptor {
            health_state,
            probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
            control_surface,
        },
        probed_at_unix_millis,
        probe_elapsed_millis,
        probed_families,
    }
}

/// Executes active end-to-end readiness probes across IPC, lifecycle, CAS, package-host, and (in `FullNetworked` mode) ingest, emitting a 5-state [`HealthReportOutput`] or confining inner errors when `require_ready` is `true` (`SI-13`, `IC-08`).
pub(crate) fn probe_active_end_to_end_health<'a>(
    deps: &'a HostProvisioningDeps<'a>,
    params: ActiveHealthProbeParams<'a>,
    payload: ActiveHealthProbePayload,
) -> HostProvisioningFuture<'a, HealthReportOutput> {
    Box::pin(async move {
        if payload.probe_elapsed_millis > params.settings.active_probe_timeout_millis() {
            if params.require_ready {
                return Err(InstallCoordinatorError::from_refusal(
                    InstallCoordinatorRefusalErrorParams {
                        refusal: InstallCoordinatorRefusal::HealthNotReady {
                            observed_state: InstallHealthState::Degraded,
                            control_surface: params.control_surface,
                        },
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::HealthVerified),
                    },
                ));
            }
            return Ok(build_report(
                InstallHealthState::Degraded,
                params.control_surface,
                payload.probed_at_unix_millis,
                payload.probe_elapsed_millis,
                BTreeSet::new(),
            ));
        }

        let mut probed_families = BTreeSet::new();

        probed_families.insert(InstallStageInnerFamilyKind::Ipc);
        let (ipc_params, ipc_payload) = payload.ipc_probe;
        if let Err(err) = call_ipc(deps.ipc, ipc_params, ipc_payload).await {
            if params.require_ready {
                return Err(InstallCoordinatorError::from_inner_error(
                    InstallCoordinatorInnerErrorParams {
                        inner: InstallCoordinatorInnerError::from(err),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::HealthVerified),
                    },
                ));
            }
            let state = match err.disposition() {
                IpcDisposition::ValueRefusal => InstallHealthState::Incompatible,
                IpcDisposition::PreEffectFailure
                | IpcDisposition::SettledPostEffectFailure
                | IpcDisposition::AmbiguousInFlightFailure => InstallHealthState::Installed,
            };
            return Ok(build_report(
                state,
                params.control_surface,
                payload.probed_at_unix_millis,
                payload.probe_elapsed_millis,
                probed_families,
            ));
        }

        probed_families.insert(InstallStageInnerFamilyKind::Lifecycle);
        let (lc_params, lc_payload) = payload.lifecycle_probe;
        if let Err(err) = call_lifecycle(deps.lifecycle, lc_params, lc_payload).await {
            if params.require_ready {
                return Err(InstallCoordinatorError::from_inner_error(
                    InstallCoordinatorInnerErrorParams {
                        inner: InstallCoordinatorInnerError::from(err),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::HealthVerified),
                    },
                ));
            }
            let state = match err.disposition() {
                LifecycleDisposition::ValueRefusal => InstallHealthState::Incompatible,
                LifecycleDisposition::PreEffectFailure
                | LifecycleDisposition::SettledPostEffectFailure
                | LifecycleDisposition::AmbiguousInFlightFailure => InstallHealthState::Configured,
            };
            return Ok(build_report(
                state,
                params.control_surface,
                payload.probed_at_unix_millis,
                payload.probe_elapsed_millis,
                probed_families,
            ));
        }

        probed_families.insert(InstallStageInnerFamilyKind::Cas);
        let (cas_params, cas_payload) = payload.cas_probe;
        if let Err(err) = call_cas(deps.cas, cas_params, cas_payload).await {
            if params.require_ready {
                return Err(InstallCoordinatorError::from_inner_error(
                    InstallCoordinatorInnerErrorParams {
                        inner: InstallCoordinatorInnerError::from(err),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::HealthVerified),
                    },
                ));
            }
            let state = match err.disposition() {
                CasDisposition::ValueRefusal => InstallHealthState::Incompatible,
                CasDisposition::PreEffectFailure
                | CasDisposition::SettledPostEffectFailure
                | CasDisposition::AmbiguousInFlightFailure => InstallHealthState::Degraded,
            };
            return Ok(build_report(
                state,
                params.control_surface,
                payload.probed_at_unix_millis,
                payload.probe_elapsed_millis,
                probed_families,
            ));
        }

        probed_families.insert(InstallStageInnerFamilyKind::PackageHost);
        let (ph_params, ph_payload) = payload.package_host_probe;
        if let Err(err) = call_package_host(deps.package_host, ph_params, ph_payload).await {
            if params.require_ready {
                return Err(InstallCoordinatorError::from_inner_error(
                    InstallCoordinatorInnerErrorParams {
                        inner: InstallCoordinatorInnerError::from(err),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::HealthVerified),
                    },
                ));
            }
            let state = match err.disposition() {
                PackageHostDisposition::ValueRefusal => InstallHealthState::Incompatible,
                PackageHostDisposition::PreEffectFailure
                | PackageHostDisposition::SettledPostEffectFailure
                | PackageHostDisposition::AmbiguousInFlightFailure => InstallHealthState::Degraded,
            };
            return Ok(build_report(
                state,
                params.control_surface,
                payload.probed_at_unix_millis,
                payload.probe_elapsed_millis,
                probed_families,
            ));
        }

        match params.operating_mode {
            InstallOperatingMode::FullNetworked => {
                if let Some((ing_params, ing_payload)) = payload.ingest_probe {
                    probed_families.insert(InstallStageInnerFamilyKind::Ingest);
                    if let Err(err) = call_ingest(deps.ingest, ing_params, ing_payload).await {
                        if params.require_ready {
                            return Err(InstallCoordinatorError::from_inner_error(
                                InstallCoordinatorInnerErrorParams {
                                    inner: InstallCoordinatorInnerError::from(err),
                                    disposition_override: None,
                                    operation: Some(params.operation),
                                    checkpoint: Some(InstallCheckpointKind::HealthVerified),
                                },
                            ));
                        }
                        let state = match err.disposition() {
                            IngestDisposition::ValueRefusal => InstallHealthState::Incompatible,
                            IngestDisposition::PreEffectFailure
                            | IngestDisposition::SettledPostEffectFailure
                            | IngestDisposition::AmbiguousInFlightFailure => {
                                InstallHealthState::Degraded
                            }
                        };
                        return Ok(build_report(
                            state,
                            params.control_surface,
                            payload.probed_at_unix_millis,
                            payload.probe_elapsed_millis,
                            probed_families,
                        ));
                    }
                }
            }
            InstallOperatingMode::CacheOnly => {}
        }

        Ok(build_report(
            InstallHealthState::Ready,
            params.control_surface,
            payload.probed_at_unix_millis,
            payload.probe_elapsed_millis,
            probed_families,
        ))
    })
}
