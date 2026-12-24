//! Reusable `test-support` builders for `XA-11` trace export configs, metrics retention, job concurrency, and IPC endpoint configs in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use ipc_port::declaration::{
    IpcEndpointLabel, IpcEndpointLabelConstructorParamsOverrides, IpcIdentifier,
    IpcPresenceConfirmationSurface, build_ipc_endpoint_label,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    SettingIdentifier, TraceExportTargetIdentifier, WorkerPoolSizesConfig,
    WorkerPoolSizesConfigConstructorParamsOverrides, build_worker_pool_sizes_config,
};

use super::interface::{
    JobConcurrencyFromWorkerPoolParams, MetricsRetentionPreset, MetricsRetentionPresetParams,
    ValidatedHttpsEndpointUrl, ValidatedIpcEndpointConfig,
    ValidatedIpcEndpointConfigConstructorParams, ValidatedIpcEndpointConfigParams,
    ValidatedJobConcurrency, ValidatedJobConcurrencyConstructorParams,
    ValidatedMetricsRetentionHours, ValidatedMetricsRetentionHoursConstructorParams,
    ValidatedTraceExportConfig, ValidatedTraceExportConfigConstructorParams,
    ValidatedTraceExportConfigSpecParams, ValidatedTraceExportSpec,
};
use super::mock_values::{
    ValidatedHttpsEndpointUrlConstructorParamsOverrides, build_validated_https_endpoint_url,
};

/// Optional field overrides for [`build_validated_trace_export_config_constructor_params`] and [`build_validated_trace_export_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedTraceExportConfigConstructorParamsOverrides {
    /// Optional replacement trace export target identifier.
    pub target: Option<TraceExportTargetIdentifier>,
    /// Optional replacement `XA-11` TLS 1.3 profile form descriptor.
    pub tls_profile_form: Option<Option<TlsProfileDescriptorFormDescriptor>>,
    /// Optional replacement HTTPS collector endpoint URL.
    pub endpoint: Option<Option<ValidatedHttpsEndpointUrl>>,
}

/// Builds a valid [`ValidatedTraceExportConfigConstructorParams`] defaulting to disabled (`None`).
#[must_use]
pub fn build_validated_trace_export_config_constructor_params(
    overrides: ValidatedTraceExportConfigConstructorParamsOverrides,
) -> ValidatedTraceExportConfigConstructorParams {
    let target = overrides
        .target
        .unwrap_or(TraceExportTargetIdentifier::None);
    let tls_profile_form = overrides.tls_profile_form.unwrap_or(match target {
        TraceExportTargetIdentifier::None => None,
        TraceExportTargetIdentifier::OtlpGrpcTls13 | TraceExportTargetIdentifier::OtlpHttpTls13 => {
            Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel)
        }
    });
    let endpoint = overrides.endpoint.unwrap_or_else(|| match target {
        TraceExportTargetIdentifier::None => None,
        TraceExportTargetIdentifier::OtlpGrpcTls13 | TraceExportTargetIdentifier::OtlpHttpTls13 => {
            Some(build_validated_https_endpoint_url(
                ValidatedHttpsEndpointUrlConstructorParamsOverrides {
                    setting: Some(SettingIdentifier::DiagnosticsTraceExportTarget),
                    raw_url: Some("https://otlp.chaintorrent.example/v1/traces".to_owned()),
                },
            ))
        }
    });
    ValidatedTraceExportConfigConstructorParams {
        target,
        tls_profile_form,
        endpoint,
    }
}

/// Optional field overrides for [`build_validated_trace_export_config_spec_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedTraceExportConfigSpecParamsOverrides {
    /// Optional replacement closed trace export spec.
    pub spec: Option<ValidatedTraceExportSpec>,
}

/// Builds a valid [`ValidatedTraceExportConfigSpecParams`].
#[must_use]
pub fn build_validated_trace_export_config_spec_params(
    overrides: ValidatedTraceExportConfigSpecParamsOverrides,
) -> ValidatedTraceExportConfigSpecParams {
    ValidatedTraceExportConfigSpecParams {
        spec: overrides.spec.unwrap_or(ValidatedTraceExportSpec::Disabled),
    }
}

/// Builds a validated [`ValidatedTraceExportConfig`] via [`ValidatedTraceExportConfig::try_new`].
#[must_use]
pub fn build_validated_trace_export_config(
    overrides: ValidatedTraceExportConfigConstructorParamsOverrides,
) -> ValidatedTraceExportConfig {
    ValidatedTraceExportConfig::try_new(build_validated_trace_export_config_constructor_params(
        overrides,
    ))
    .expect("built ValidatedTraceExportConfigConstructorParams satisfy XA-11 TLS 1.3 rules")
}

/// Optional field overrides for [`build_validated_metrics_retention_hours_constructor_params`] and [`build_validated_metrics_retention_hours`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatedMetricsRetentionHoursConstructorParamsOverrides {
    /// Optional replacement retention hours (`1..=8_760`).
    pub hours: Option<u32>,
}

/// Builds a valid [`ValidatedMetricsRetentionHoursConstructorParams`] defaulting to `168` hours (`7` days).
#[must_use]
pub fn build_validated_metrics_retention_hours_constructor_params(
    overrides: ValidatedMetricsRetentionHoursConstructorParamsOverrides,
) -> ValidatedMetricsRetentionHoursConstructorParams {
    ValidatedMetricsRetentionHoursConstructorParams {
        hours: overrides.hours.unwrap_or(168),
    }
}

/// Optional field overrides for [`build_metrics_retention_preset_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MetricsRetentionPresetParamsOverrides {
    /// Optional replacement metrics retention preset.
    pub preset: Option<MetricsRetentionPreset>,
}

/// Builds a valid [`MetricsRetentionPresetParams`].
#[must_use]
pub fn build_metrics_retention_preset_params(
    overrides: MetricsRetentionPresetParamsOverrides,
) -> MetricsRetentionPresetParams {
    MetricsRetentionPresetParams {
        preset: overrides
            .preset
            .unwrap_or(MetricsRetentionPreset::SevenDays168h),
    }
}

/// Builds a validated [`ValidatedMetricsRetentionHours`] via [`ValidatedMetricsRetentionHours::try_new`].
#[must_use]
pub fn build_validated_metrics_retention_hours(
    overrides: ValidatedMetricsRetentionHoursConstructorParamsOverrides,
) -> ValidatedMetricsRetentionHours {
    ValidatedMetricsRetentionHours::try_new(
        build_validated_metrics_retention_hours_constructor_params(overrides),
    )
    .expect("built ValidatedMetricsRetentionHoursConstructorParams satisfy 1..=8760 hour bounds")
}

/// Optional field overrides for [`build_validated_job_concurrency_constructor_params`] and [`build_validated_job_concurrency`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatedJobConcurrencyConstructorParamsOverrides {
    /// Optional replacement maximum concurrent jobs (`1..=128`).
    pub max_concurrent_jobs: Option<u16>,
}

/// Builds a valid [`ValidatedJobConcurrencyConstructorParams`] defaulting to `16`.
#[must_use]
pub fn build_validated_job_concurrency_constructor_params(
    overrides: ValidatedJobConcurrencyConstructorParamsOverrides,
) -> ValidatedJobConcurrencyConstructorParams {
    ValidatedJobConcurrencyConstructorParams {
        max_concurrent_jobs: overrides.max_concurrent_jobs.unwrap_or(16),
    }
}

/// Optional field overrides for [`build_job_concurrency_from_worker_pool_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JobConcurrencyFromWorkerPoolParamsOverrides {
    /// Optional replacement validated worker pool sizes config.
    pub worker_pool_sizes: Option<WorkerPoolSizesConfig>,
}

/// Builds a valid [`JobConcurrencyFromWorkerPoolParams`].
#[must_use]
pub fn build_job_concurrency_from_worker_pool_params(
    overrides: JobConcurrencyFromWorkerPoolParamsOverrides,
) -> JobConcurrencyFromWorkerPoolParams {
    JobConcurrencyFromWorkerPoolParams {
        worker_pool_sizes: overrides.worker_pool_sizes.unwrap_or_else(|| {
            build_worker_pool_sizes_config(
                WorkerPoolSizesConfigConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a validated [`ValidatedJobConcurrency`] via [`ValidatedJobConcurrency::try_new`].
#[must_use]
pub fn build_validated_job_concurrency(
    overrides: ValidatedJobConcurrencyConstructorParamsOverrides,
) -> ValidatedJobConcurrency {
    ValidatedJobConcurrency::try_new(build_validated_job_concurrency_constructor_params(
        overrides,
    ))
    .expect("built ValidatedJobConcurrencyConstructorParams satisfy 1..=128 job bounds")
}

/// Optional field overrides for [`build_validated_ipc_endpoint_config_constructor_params`] and [`build_validated_ipc_endpoint_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedIpcEndpointConfigConstructorParamsOverrides {
    /// Optional replacement IPC transport member.
    pub ipc_member: Option<IpcIdentifier>,
    /// Optional replacement validated logical IPC endpoint label.
    pub endpoint_label: Option<IpcEndpointLabel>,
    /// Optional replacement non-empty daemon-owned presence surface set.
    pub presence_surfaces: Option<BTreeSet<IpcPresenceConfirmationSurface>>,
}

/// Builds a valid [`ValidatedIpcEndpointConfigConstructorParams`].
#[must_use]
pub fn build_validated_ipc_endpoint_config_constructor_params(
    overrides: ValidatedIpcEndpointConfigConstructorParamsOverrides,
) -> ValidatedIpcEndpointConfigConstructorParams {
    ValidatedIpcEndpointConfigConstructorParams {
        ipc_member: overrides.ipc_member.unwrap_or(IpcIdentifier::UnixSocket),
        endpoint_label: overrides.endpoint_label.unwrap_or_else(|| {
            build_ipc_endpoint_label(IpcEndpointLabelConstructorParamsOverrides::default())
        }),
        presence_surfaces: overrides.presence_surfaces.unwrap_or_else(|| {
            BTreeSet::from([IpcPresenceConfirmationSurface::DaemonDesktopDialog])
        }),
    }
}

/// Optional field overrides for [`build_validated_ipc_endpoint_config_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedIpcEndpointConfigParamsOverrides {
    /// Optional replacement IPC transport member.
    pub ipc_member: Option<IpcIdentifier>,
    /// Optional replacement validated logical IPC endpoint label.
    pub endpoint_label: Option<IpcEndpointLabel>,
    /// Optional replacement primary presence confirmation surface.
    pub primary_presence_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional replacement additional presence confirmation surfaces.
    pub additional_presence_surfaces: Option<BTreeSet<IpcPresenceConfirmationSurface>>,
}

/// Builds a valid [`ValidatedIpcEndpointConfigParams`].
#[must_use]
pub fn build_validated_ipc_endpoint_config_params(
    overrides: ValidatedIpcEndpointConfigParamsOverrides,
) -> ValidatedIpcEndpointConfigParams {
    ValidatedIpcEndpointConfigParams {
        ipc_member: overrides.ipc_member.unwrap_or(IpcIdentifier::UnixSocket),
        endpoint_label: overrides.endpoint_label.unwrap_or_else(|| {
            build_ipc_endpoint_label(IpcEndpointLabelConstructorParamsOverrides::default())
        }),
        primary_presence_surface: overrides
            .primary_presence_surface
            .unwrap_or(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
        additional_presence_surfaces: overrides.additional_presence_surfaces.unwrap_or_default(),
    }
}

/// Builds a validated [`ValidatedIpcEndpointConfig`] via [`ValidatedIpcEndpointConfig::try_new`].
#[must_use]
pub fn build_validated_ipc_endpoint_config(
    overrides: ValidatedIpcEndpointConfigConstructorParamsOverrides,
) -> ValidatedIpcEndpointConfig {
    ValidatedIpcEndpointConfig::try_new(build_validated_ipc_endpoint_config_constructor_params(
        overrides,
    ))
    .expect("built ValidatedIpcEndpointConfigConstructorParams contain non-empty presence surfaces")
}
