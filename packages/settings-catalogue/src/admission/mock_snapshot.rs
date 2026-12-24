//! Reusable `test-support` builders for `ProposedSettingsSnapshot`, representative multi-category `AdmittedSettingsSnapshot`, `AdmittedSettingUpdate`, `AdmittedSettingsMutation`, and `mock_admit_settings_mutation` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::declaration::{ArtifactUpdateChannel, ArtifactVerifierIdentifier};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::{
    CasQuotaBytesConstructorParamsOverrides, CasQuotaFormDescriptor, build_cas_quota_bytes,
};
use custody_port::declaration::{CustodyIdentifier, CustodyRecoveryMode, DeviceRole};
use discovery_port::declaration::DiscoveryIdentifier;
use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
};
use ipc_port::declaration::IpcCallerAuthorityTier;
use package_host_port::declaration::{
    CanonicalRegistryHostConstructorParamsOverrides, build_canonical_registry_host,
};
use platform_paths_port::declaration::StoreRootKind;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::{RedirectIdentifier, RedirectScope};
use seed_host_port::declaration::{
    SeedHostCapacityQuotaOverrides, SeedHostIdentifier, SeedHostQuotaMode, VoluntaryHoldingPolicy,
    build_seed_host_capacity_quota,
};
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::{
    AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides, BandwidthLimitDescriptor,
    BytesPerSecondLimitConstructorParamsOverrides, ChainNetworkProfileIdentifier,
    HedgedResolutionTimingConfigConstructorParamsOverrides, IdleCpuLimitDescriptor,
    IdleCpuPercentLimitConstructorParamsOverrides, InstrumentationLevelIdentifier,
    LogLevelIdentifier, PeerConnectionLimitsConfigConstructorParamsOverrides,
    PreParseIntakeBoundsConfigConstructorParamsOverrides, SettingIdentifier,
    SettingsLoopbackPortConstructorParamsOverrides, SettingsSurfaceIdentifier,
    WorkerPoolSizesConfigConstructorParamsOverrides, build_adapter_deadlines_and_retries_config,
    build_bytes_per_second_limit, build_hedged_resolution_timing_config,
    build_idle_cpu_percent_limit, build_peer_connection_limits_config,
    build_pre_parse_intake_bounds_config, build_settings_loopback_port,
    build_worker_pool_sizes_config,
};

use super::admit_settings_mutation;
use super::interface::{
    AdmittedSettingUpdate, AdmittedSettingsMutation, AdmittedSettingsMutationOutcome,
    AdmittedSettingsMutationParts, AdmittedSettingsSnapshot,
    AdmittedSettingsSnapshotConstructorParams, ProposedSettingTarget, ProposedSettingUpdate,
    ProposedSettingsSnapshot, SettingValue, SettingsAdmissionDeps, SettingsAdmissionParams,
    SettingsAdmissionPayload, SettingsAdmissionPolicyContext, SettingsAdmissionReturn,
    ValidatedFirewallPortSelection, ValidatedStoreRootSet,
};
use super::mock_admission::{
    SettingsAdmissionDepsOverrides, SettingsAdmissionParamsOverrides,
    SettingsAdmissionPolicyContextConstructorParamsOverrides, build_default_presence_nonce_wrapper,
    build_settings_admission_deps, build_settings_admission_params,
    build_settings_admission_policy_context,
};
use super::mock_lists_and_seeding::{
    ValidatedExplicitFirewallPortRangeConstructorParamsOverrides,
    ValidatedPerObjectSeedingPolicyConstructorParamsOverrides,
    ValidatedRpcEndpointListConstructorParamsOverrides,
    ValidatedScheduleWindowListConstructorParamsOverrides,
    ValidatedTrackerUrlListConstructorParamsOverrides,
    build_validated_explicit_firewall_port_range, build_validated_per_object_seeding_policy,
    build_validated_rpc_endpoint_list, build_validated_schedule_window_list,
    build_validated_tracker_url_list,
};
use super::mock_ops_and_ipc::{
    ValidatedIpcEndpointConfigConstructorParamsOverrides,
    ValidatedJobConcurrencyConstructorParamsOverrides,
    ValidatedMetricsRetentionHoursConstructorParamsOverrides,
    ValidatedTraceExportConfigConstructorParamsOverrides, build_validated_ipc_endpoint_config,
    build_validated_job_concurrency, build_validated_metrics_retention_hours,
    build_validated_trace_export_config,
};
use super::mock_policies::{
    ValidatedDevicePairingPolicyConstructorParamsOverrides,
    ValidatedNetworkContractBindingsConstructorParamsOverrides,
    ValidatedPublisherIssuancePolicyConstructorParamsOverrides,
    build_validated_device_pairing_policy, build_validated_network_contract_bindings,
    build_validated_publisher_issuance_policy,
};
use super::mock_values::{
    ValidatedHttpsEndpointUrlConstructorParamsOverrides,
    ValidatedStoreRootSetConstructorParamsOverrides, build_validated_https_endpoint_url,
    build_validated_store_root_set,
};

/// Optional field overrides for [`build_proposed_settings_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProposedSettingsSnapshotOverrides {
    /// Optional replacement setting entries map.
    pub entries: Option<BTreeMap<SettingIdentifier, SettingValue>>,
    /// Optional replacement extra proposed targets list.
    pub extra_targets: Option<Vec<ProposedSettingTarget>>,
}

/// Builds a valid [`ProposedSettingsSnapshot`] spanning all twelve mutable `SettingCategoryIdentifier` categories.
#[must_use]
pub fn build_proposed_settings_snapshot(
    overrides: ProposedSettingsSnapshotOverrides,
) -> ProposedSettingsSnapshot {
    ProposedSettingsSnapshot {
        entries: overrides
            .entries
            .unwrap_or_else(build_representative_snapshot_entries),
        extra_targets: overrides.extra_targets.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_admitted_setting_update`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmittedSettingUpdateOverrides {
    /// Optional replacement setting identifier.
    pub setting: Option<SettingIdentifier>,
    /// Optional replacement validated setting value.
    pub value: Option<SettingValue>,
}

/// Builds a valid [`AdmittedSettingUpdate`] through [`admit_settings_mutation`].
#[must_use]
pub fn build_admitted_setting_update(
    overrides: AdmittedSettingUpdateOverrides,
) -> AdmittedSettingUpdate {
    let setting = overrides
        .setting
        .unwrap_or(SettingIdentifier::PinLiveProjectArtifacts);
    let value = overrides.value.unwrap_or(SettingValue::BooleanToggle(true));
    let admitted = admit_settings_mutation(
        &build_settings_admission_deps(SettingsAdmissionDepsOverrides::default()),
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(setting),
            value,
        }),
    )
    .expect("built AdmittedSettingUpdate overrides satisfy admit_settings_mutation");
    match admitted.into_parts().outcome {
        AdmittedSettingsMutationOutcome::SingleUpdate(update) => update,
        AdmittedSettingsMutationOutcome::FullSnapshot(_) => {
            unreachable!("SingleUpdate payload always yields SingleUpdate outcome")
        }
    }
}

fn build_representative_snapshot_entries() -> BTreeMap<SettingIdentifier, SettingValue> {
    let store_roots =
        build_validated_store_root_set(ValidatedStoreRootSetConstructorParamsOverrides::default());
    let mut entries = BTreeMap::new();
    for root in StoreRootKind::ALL {
        entries.insert(
            SettingIdentifier::for_store_root_kind(root),
            SettingValue::StoreRootPath(store_roots.get(root).clone()),
        );
    }
    entries.insert(
        SettingIdentifier::PlaintextCasQuota,
        SettingValue::CasQuota(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: build_cas_quota_bytes(
                CasQuotaBytesConstructorParamsOverrides::default(),
            ),
        }),
    );
    entries.insert(
        SettingIdentifier::CiphertextStoreCapacity,
        SettingValue::SeedHostQuota(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::BoundedBytes),
                max_bytes: Some(Some(1_073_741_824)),
            },
        )),
    );
    entries.insert(
        SettingIdentifier::PinLiveProjectArtifacts,
        SettingValue::BooleanToggle(true),
    );
    entries.insert(
        SettingIdentifier::VoluntaryHoldingsPolicy,
        SettingValue::VoluntaryHoldingPolicy(VoluntaryHoldingPolicy::OwnClosure),
    );
    entries.insert(
        SettingIdentifier::ChainNetworkProfile,
        SettingValue::ChainNetworkProfile(ChainNetworkProfileIdentifier::BaseMainnet),
    );
    entries.insert(
        SettingIdentifier::ChainRpcEndpoints,
        SettingValue::RpcEndpointList(build_validated_rpc_endpoint_list(
            ValidatedRpcEndpointListConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::ChainArchiveEndpoint,
        SettingValue::EndpointUrl(build_validated_https_endpoint_url(
            ValidatedHttpsEndpointUrlConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::NetworkContractAddressesAndFreezeRoots,
        SettingValue::NetworkContractBindings(build_validated_network_contract_bindings(
            ValidatedNetworkContractBindingsConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::StricterLocalSettlementTier,
        SettingValue::OptionalSettlementTier(Some(SettlementTierIdentifier::Hard)),
    );
    entries.insert(
        SettingIdentifier::HedgedResolutionDelaysAndDeadlines,
        SettingValue::HedgedResolutionTiming(build_hedged_resolution_timing_config(
            HedgedResolutionTimingConfigConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::PackageHostLoopbackPort,
        SettingValue::LoopbackPort(build_settings_loopback_port(
            SettingsLoopbackPortConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::PackageManagerRedirectScope,
        SettingValue::RedirectScope(RedirectScope::User),
    );
    entries.insert(
        SettingIdentifier::RedirectedPackageManagers,
        SettingValue::RedirectMemberSet(BTreeSet::from([RedirectIdentifier::Npm])),
    );
    entries.insert(
        SettingIdentifier::UpstreamRegistryUrl,
        SettingValue::CanonicalRegistryHost(build_canonical_registry_host(
            CanonicalRegistryHostConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::SeedingUploadBandwidthLimit,
        SettingValue::BandwidthLimit(BandwidthLimitDescriptor::BoundedBytesPerSecond {
            max_bytes_per_second: build_bytes_per_second_limit(
                BytesPerSecondLimitConstructorParamsOverrides::default(),
            ),
        }),
    );
    entries.insert(
        SettingIdentifier::SeedingIdleCpuLimit,
        SettingValue::IdleCpuLimit(IdleCpuLimitDescriptor::BoundedPercent {
            max_percent: build_idle_cpu_percent_limit(
                IdleCpuPercentLimitConstructorParamsOverrides::default(),
            ),
        }),
    );
    entries.insert(
        SettingIdentifier::SeedingScheduleWindows,
        SettingValue::ScheduleWindowList(build_validated_schedule_window_list(
            ValidatedScheduleWindowListConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::SeedingListeningPortMode,
        SettingValue::FirewallPortSelection(ValidatedFirewallPortSelection::ExplicitRange {
            range: build_validated_explicit_firewall_port_range(
                ValidatedExplicitFirewallPortRangeConstructorParamsOverrides::default(),
            ),
        }),
    );
    entries.insert(
        SettingIdentifier::SeedingInterfaceScope,
        SettingValue::FirewallInterfaceScope(FirewallInterfaceScope::All),
    );
    entries.insert(
        SettingIdentifier::SeedingPortMappingPolicy,
        SettingValue::FirewallPortMappingPolicy(FirewallPortMappingPolicy::Off),
    );
    entries.insert(
        SettingIdentifier::SeedingFirewallConsentPolicy,
        SettingValue::FirewallConsentPolicy(FirewallConsentPolicy::Prompt),
    );
    entries.insert(
        SettingIdentifier::SeedHostMember,
        SettingValue::SeedHostMember(SeedHostIdentifier::Owned),
    );
    entries.insert(
        SettingIdentifier::SeedHostRqbitHttpEndpoint,
        SettingValue::OptionalEndpointUrl(None),
    );
    entries.insert(
        SettingIdentifier::PerObjectSeedingPolicy,
        SettingValue::ObjectSeedingDirective(build_validated_per_object_seeding_policy(
            ValidatedPerObjectSeedingPolicyConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::EnabledTransportMembers,
        SettingValue::TransportMemberSet(BTreeSet::from([TransportIdentifier::Rqbit])),
    );
    entries.insert(
        SettingIdentifier::EnabledDiscoveryMembers,
        SettingValue::DiscoveryMemberSet(BTreeSet::from(DiscoveryIdentifier::ALL)),
    );
    entries.insert(
        SettingIdentifier::DiscoveryTrackerUrls,
        SettingValue::TrackerUrlList(build_validated_tracker_url_list(
            ValidatedTrackerUrlListConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::NetworkPeerConnectionLimits,
        SettingValue::PeerConnectionLimits(build_peer_connection_limits_config(
            PeerConnectionLimitsConfigConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::IdentityCustodyMember,
        SettingValue::CustodyMember(CustodyIdentifier::Keyring),
    );
    entries.insert(
        SettingIdentifier::IdentityDeviceRole,
        SettingValue::DeviceRole(DeviceRole::Root),
    );
    entries.insert(
        SettingIdentifier::IdentityDevicePairingAction,
        SettingValue::DevicePairingPolicy(build_validated_device_pairing_policy(
            ValidatedDevicePairingPolicyConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::IdentityExternalWalletProvider,
        SettingValue::OptionalWalletMember(Some(WalletIdentifier::Eip1193)),
    );
    entries.insert(
        SettingIdentifier::IdentityRecoveryMethod,
        SettingValue::CustodyRecoveryMode(CustodyRecoveryMode::PreserveBindings),
    );
    entries.insert(
        SettingIdentifier::PublisherIssuancePolicy,
        SettingValue::PublisherIssuancePolicy(build_validated_publisher_issuance_policy(
            ValidatedPublisherIssuancePolicyConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::PublisherProofClassPreference,
        SettingValue::PublisherProofPreference(PublisherProofIdentifier::Provenance),
    );
    entries.insert(
        SettingIdentifier::PrivacyInstrumentationLevel,
        SettingValue::InstrumentationLevel(InstrumentationLevelIdentifier::LocalOnly),
    );
    entries.insert(
        SettingIdentifier::UpdatesChannel,
        SettingValue::UpdateChannel(ArtifactUpdateChannel::Stable),
    );
    entries.insert(
        SettingIdentifier::UpdatesArtifactVerificationPolicy,
        SettingValue::ArtifactVerifierMemberSet(BTreeSet::from([
            ArtifactVerifierIdentifier::Sigstore,
        ])),
    );
    entries.insert(
        SettingIdentifier::DiagnosticsLogLevel,
        SettingValue::LogLevel(LogLevelIdentifier::Info),
    );
    entries.insert(
        SettingIdentifier::DiagnosticsTraceExportTarget,
        SettingValue::TraceExportTarget(build_validated_trace_export_config(
            ValidatedTraceExportConfigConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::DiagnosticsMetricsRetention,
        SettingValue::MetricsRetention(build_validated_metrics_retention_hours(
            ValidatedMetricsRetentionHoursConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::AdvancedWorkerPoolSizes,
        SettingValue::WorkerPoolSizes(build_worker_pool_sizes_config(
            WorkerPoolSizesConfigConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::AdvancedJobConcurrency,
        SettingValue::JobConcurrency(build_validated_job_concurrency(
            ValidatedJobConcurrencyConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::AdvancedPreParseIntakeBounds,
        SettingValue::PreParseIntakeBounds(build_pre_parse_intake_bounds_config(
            PreParseIntakeBoundsConfigConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::AdvancedAdapterDeadlinesAndRetries,
        SettingValue::AdapterDeadlinesAndRetries(build_adapter_deadlines_and_retries_config(
            AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides::default(),
        )),
    );
    entries.insert(
        SettingIdentifier::AdvancedIpcEndpointPath,
        SettingValue::IpcEndpointConfig(build_validated_ipc_endpoint_config(
            ValidatedIpcEndpointConfigConstructorParamsOverrides::default(),
        )),
    );
    entries
}

/// Optional field overrides for [`build_admitted_settings_snapshot_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmittedSettingsSnapshotConstructorParamsOverrides {
    /// Optional replacement map of proposed setting entries.
    pub entries: Option<BTreeMap<SettingIdentifier, SettingValue>>,
    /// Optional replacement validated baseline admission policy context.
    pub policy_context: Option<SettingsAdmissionPolicyContext>,
    /// Optional replacement invoking control surface.
    pub surface: Option<SettingsSurfaceIdentifier>,
}

/// Builds valid [`AdmittedSettingsSnapshotConstructorParams`] spanning all twelve mutable `SettingCategoryIdentifier` categories.
#[must_use]
pub fn build_admitted_settings_snapshot_constructor_params(
    overrides: AdmittedSettingsSnapshotConstructorParamsOverrides,
) -> AdmittedSettingsSnapshotConstructorParams {
    AdmittedSettingsSnapshotConstructorParams {
        entries: overrides
            .entries
            .unwrap_or_else(build_representative_snapshot_entries),
        policy_context: overrides.policy_context.unwrap_or_else(|| {
            build_settings_admission_policy_context(
                SettingsAdmissionPolicyContextConstructorParamsOverrides::default(),
            )
        }),
        surface: overrides.surface.unwrap_or(SettingsSurfaceIdentifier::Cli),
    }
}

/// Optional field overrides for [`build_admitted_settings_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmittedSettingsSnapshotOverrides {
    /// Optional replacement map of admitted setting entries.
    pub entries: Option<BTreeMap<SettingIdentifier, SettingValue>>,
}

/// Builds a valid representative [`AdmittedSettingsSnapshot`] spanning all twelve mutable `SettingCategoryIdentifier` categories through [`admit_settings_mutation`].
#[must_use]
pub fn build_admitted_settings_snapshot(
    overrides: AdmittedSettingsSnapshotOverrides,
) -> AdmittedSettingsSnapshot {
    let entries = overrides
        .entries
        .unwrap_or_else(build_representative_snapshot_entries);
    let admitted = admit_settings_mutation(
        &build_settings_admission_deps(SettingsAdmissionDepsOverrides::default()),
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::FullSnapshot(ProposedSettingsSnapshot {
            entries,
            extra_targets: Vec::new(),
        }),
    )
    .expect("built AdmittedSettingsSnapshot entries satisfy admit_settings_mutation");
    match admitted.into_parts().outcome {
        AdmittedSettingsMutationOutcome::FullSnapshot(snapshot) => snapshot,
        AdmittedSettingsMutationOutcome::SingleUpdate(_) => {
            unreachable!("FullSnapshot payload always yields FullSnapshot outcome")
        }
    }
}

/// Optional field overrides for [`build_admitted_settings_mutation_parts`] and [`build_admitted_settings_mutation`].
#[derive(Debug, Default)]
pub struct AdmittedSettingsMutationPartsOverrides {
    /// Optional replacement admitted outcome.
    pub outcome: Option<AdmittedSettingsMutationOutcome>,
    /// Optional replacement effective six-store-root set.
    pub effective_store_roots: Option<ValidatedStoreRootSet>,
    /// Optional replacement effective cache-only mode flag.
    pub effective_cache_only_mode: Option<bool>,
    /// Optional replacement required IPC caller authority tier.
    pub required_authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement daemon restart requirement flag.
    pub requires_daemon_restart: Option<bool>,
    /// Optional replacement migration job requirement flag.
    pub requires_migration_job: Option<bool>,
    /// Optional replacement unconsumed presence nonce wrapper.
    pub presence_nonce: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`AdmittedSettingsMutationParts`].
#[must_use]
pub fn build_admitted_settings_mutation_parts(
    overrides: AdmittedSettingsMutationPartsOverrides,
) -> AdmittedSettingsMutationParts {
    AdmittedSettingsMutationParts {
        outcome: overrides.outcome.unwrap_or_else(|| {
            AdmittedSettingsMutationOutcome::SingleUpdate(build_admitted_setting_update(
                AdmittedSettingUpdateOverrides::default(),
            ))
        }),
        effective_store_roots: overrides.effective_store_roots.unwrap_or_else(|| {
            build_validated_store_root_set(
                ValidatedStoreRootSetConstructorParamsOverrides::default(),
            )
        }),
        effective_cache_only_mode: overrides.effective_cache_only_mode.unwrap_or(false),
        required_authority_tier: overrides
            .required_authority_tier
            .unwrap_or(IpcCallerAuthorityTier::ControlPrincipal),
        requires_daemon_restart: overrides.requires_daemon_restart.unwrap_or(false),
        requires_migration_job: overrides.requires_migration_job.unwrap_or(false),
        presence_nonce: overrides
            .presence_nonce
            .unwrap_or_else(|| Some(build_default_presence_nonce_wrapper())),
    }
}

/// Builds a valid move-only [`AdmittedSettingsMutation`].
#[must_use]
pub fn build_admitted_settings_mutation(
    overrides: AdmittedSettingsMutationPartsOverrides,
) -> AdmittedSettingsMutation {
    let parts = build_admitted_settings_mutation_parts(overrides);
    AdmittedSettingsMutation {
        outcome: parts.outcome,
        effective_store_roots: parts.effective_store_roots,
        effective_cache_only_mode: parts.effective_cache_only_mode,
        required_authority_tier: parts.required_authority_tier,
        requires_daemon_restart: parts.requires_daemon_restart,
        requires_migration_job: parts.requires_migration_job,
        presence_nonce: parts.presence_nonce,
    }
}

/// Standalone function mock matching [`super::AdmitSettingsMutationFn`], returning built defaults.
pub fn mock_admit_settings_mutation(
    _deps: &SettingsAdmissionDeps,
    _params: SettingsAdmissionParams,
    _payload: SettingsAdmissionPayload,
) -> SettingsAdmissionReturn {
    Ok(build_admitted_settings_mutation(
        AdmittedSettingsMutationPartsOverrides::default(),
    ))
}
