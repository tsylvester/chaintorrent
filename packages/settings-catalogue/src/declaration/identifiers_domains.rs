//! Closed-set `ALL` arrays, canonical spellings, wire codes, and boundary admissions for `SettingValueDomainKind` and `ShippedDefaultKind` in [`super`].

use super::identifiers_core::{admit_by_name, admit_by_wire_code};
use super::interface_constants::SettingsDeclarationError;
use super::interface_identifiers::SettingsDeclarationDomain;
use super::interface_setting_identifiers::{
    SettingValueDomainKind, SettingValueDomainKindAdmissionReturn, ShippedDefaultKind,
    ShippedDefaultKindAdmissionReturn,
};

impl SettingValueDomainKind {
    /// All `49` closed [`SettingValueDomainKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 49] = [
        Self::StoreRootPath,
        Self::CasQuota,
        Self::SeedHostQuota,
        Self::BooleanToggle,
        Self::VoluntaryHoldingPolicy,
        Self::ChainNetworkProfile,
        Self::RpcEndpointList,
        Self::EndpointUrl,
        Self::NetworkContractBindings,
        Self::OptionalSettlementTier,
        Self::HedgedResolutionTiming,
        Self::LoopbackPort,
        Self::RedirectScope,
        Self::RedirectMemberSet,
        Self::CanonicalRegistryHost,
        Self::BandwidthLimit,
        Self::IdleCpuLimit,
        Self::ScheduleWindowList,
        Self::FirewallPortSelection,
        Self::FirewallInterfaceScope,
        Self::FirewallPortMappingPolicy,
        Self::FirewallConsentPolicy,
        Self::SeedHostMember,
        Self::OptionalEndpointUrl,
        Self::ObjectSeedingDirective,
        Self::TransportMemberSet,
        Self::DiscoveryMemberSet,
        Self::TrackerUrlList,
        Self::PeerConnectionLimits,
        Self::CustodyMember,
        Self::DeviceRole,
        Self::DevicePairingPolicy,
        Self::OptionalWalletMember,
        Self::CustodyRecoveryMode,
        Self::PublisherIssuancePolicy,
        Self::PublisherProofPreference,
        Self::InstrumentationLevel,
        Self::DisclosureReplayAction,
        Self::UpdateChannel,
        Self::ArtifactVerifierMemberSet,
        Self::ReservedUnavailableConsent,
        Self::LogLevel,
        Self::TraceExportTarget,
        Self::MetricsRetention,
        Self::WorkerPoolSizes,
        Self::JobConcurrency,
        Self::PreParseIntakeBounds,
        Self::AdapterDeadlinesAndRetries,
        Self::IpcEndpointConfig,
    ];

    /// Returns the canonical lowercase snake-case spelling for this value domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StoreRootPath => "store_root_path",
            Self::CasQuota => "cas_quota",
            Self::SeedHostQuota => "seed_host_quota",
            Self::BooleanToggle => "boolean_toggle",
            Self::VoluntaryHoldingPolicy => "voluntary_holding_policy",
            Self::ChainNetworkProfile => "chain_network_profile",
            Self::RpcEndpointList => "rpc_endpoint_list",
            Self::EndpointUrl => "endpoint_url",
            Self::NetworkContractBindings => "network_contract_bindings",
            Self::OptionalSettlementTier => "optional_settlement_tier",
            Self::HedgedResolutionTiming => "hedged_resolution_timing",
            Self::LoopbackPort => "loopback_port",
            Self::RedirectScope => "redirect_scope",
            Self::RedirectMemberSet => "redirect_member_set",
            Self::CanonicalRegistryHost => "canonical_registry_host",
            Self::BandwidthLimit => "bandwidth_limit",
            Self::IdleCpuLimit => "idle_cpu_limit",
            Self::ScheduleWindowList => "schedule_window_list",
            Self::FirewallPortSelection => "firewall_port_selection",
            Self::FirewallInterfaceScope => "firewall_interface_scope",
            Self::FirewallPortMappingPolicy => "firewall_port_mapping_policy",
            Self::FirewallConsentPolicy => "firewall_consent_policy",
            Self::SeedHostMember => "seed_host_member",
            Self::OptionalEndpointUrl => "optional_endpoint_url",
            Self::ObjectSeedingDirective => "object_seeding_directive",
            Self::TransportMemberSet => "transport_member_set",
            Self::DiscoveryMemberSet => "discovery_member_set",
            Self::TrackerUrlList => "tracker_url_list",
            Self::PeerConnectionLimits => "peer_connection_limits",
            Self::CustodyMember => "custody_member",
            Self::DeviceRole => "device_role",
            Self::DevicePairingPolicy => "device_pairing_policy",
            Self::OptionalWalletMember => "optional_wallet_member",
            Self::CustodyRecoveryMode => "custody_recovery_mode",
            Self::PublisherIssuancePolicy => "publisher_issuance_policy",
            Self::PublisherProofPreference => "publisher_proof_preference",
            Self::InstrumentationLevel => "instrumentation_level",
            Self::DisclosureReplayAction => "disclosure_replay_action",
            Self::UpdateChannel => "update_channel",
            Self::ArtifactVerifierMemberSet => "artifact_verifier_member_set",
            Self::ReservedUnavailableConsent => "reserved_unavailable_consent",
            Self::LogLevel => "log_level",
            Self::TraceExportTarget => "trace_export_target",
            Self::MetricsRetention => "metrics_retention",
            Self::WorkerPoolSizes => "worker_pool_sizes",
            Self::JobConcurrency => "job_concurrency",
            Self::PreParseIntakeBounds => "pre_parse_intake_bounds",
            Self::AdapterDeadlinesAndRetries => "adapter_deadlines_and_retries",
            Self::IpcEndpointConfig => "ipc_endpoint_config",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=49_u8`) for this value domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StoreRootPath => 1_u8,
            Self::CasQuota => 2_u8,
            Self::SeedHostQuota => 3_u8,
            Self::BooleanToggle => 4_u8,
            Self::VoluntaryHoldingPolicy => 5_u8,
            Self::ChainNetworkProfile => 6_u8,
            Self::RpcEndpointList => 7_u8,
            Self::EndpointUrl => 8_u8,
            Self::NetworkContractBindings => 9_u8,
            Self::OptionalSettlementTier => 10_u8,
            Self::HedgedResolutionTiming => 11_u8,
            Self::LoopbackPort => 12_u8,
            Self::RedirectScope => 13_u8,
            Self::RedirectMemberSet => 14_u8,
            Self::CanonicalRegistryHost => 15_u8,
            Self::BandwidthLimit => 16_u8,
            Self::IdleCpuLimit => 17_u8,
            Self::ScheduleWindowList => 18_u8,
            Self::FirewallPortSelection => 19_u8,
            Self::FirewallInterfaceScope => 20_u8,
            Self::FirewallPortMappingPolicy => 21_u8,
            Self::FirewallConsentPolicy => 22_u8,
            Self::SeedHostMember => 23_u8,
            Self::OptionalEndpointUrl => 24_u8,
            Self::ObjectSeedingDirective => 25_u8,
            Self::TransportMemberSet => 26_u8,
            Self::DiscoveryMemberSet => 27_u8,
            Self::TrackerUrlList => 28_u8,
            Self::PeerConnectionLimits => 29_u8,
            Self::CustodyMember => 30_u8,
            Self::DeviceRole => 31_u8,
            Self::DevicePairingPolicy => 32_u8,
            Self::OptionalWalletMember => 33_u8,
            Self::CustodyRecoveryMode => 34_u8,
            Self::PublisherIssuancePolicy => 35_u8,
            Self::PublisherProofPreference => 36_u8,
            Self::InstrumentationLevel => 37_u8,
            Self::DisclosureReplayAction => 38_u8,
            Self::UpdateChannel => 39_u8,
            Self::ArtifactVerifierMemberSet => 40_u8,
            Self::ReservedUnavailableConsent => 41_u8,
            Self::LogLevel => 42_u8,
            Self::TraceExportTarget => 43_u8,
            Self::MetricsRetention => 44_u8,
            Self::WorkerPoolSizes => 45_u8,
            Self::JobConcurrency => 46_u8,
            Self::PreParseIntakeBounds => 47_u8,
            Self::AdapterDeadlinesAndRetries => 48_u8,
            Self::IpcEndpointConfig => 49_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingValueDomainKind`].
    pub fn try_from_name(name: &str) -> SettingValueDomainKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::ValueDomain,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingValueDomainKind`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingValueDomainKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::ValueDomain,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SettingValueDomainKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingValueDomainKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingValueDomainKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingValueDomainKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ShippedDefaultKind {
    /// All `17` closed [`ShippedDefaultKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 17] = [
        Self::ProviderRpcEndpoints,
        Self::ProviderArchiveEndpoint,
        Self::ReleaseDeploymentContractBindings,
        Self::ProjectRelayerEndpoint,
        Self::HedgedResolutionTiming,
        Self::RandomInstallLoopbackPort,
        Self::DefaultNpmUpstreamRegistry,
        Self::ProjectTrackerUrls,
        Self::PeerConnectionLimits,
        Self::DevicePairingPolicy,
        Self::NotAvailableForSaleIssuance,
        Self::CollectorMetricsRetention,
        Self::WorkerPoolSizes,
        Self::JobConcurrency,
        Self::PreParseIntakeBounds,
        Self::AdapterDeadlinesAndRetries,
        Self::PlatformIpcEndpoint,
    ];

    /// Returns the canonical lowercase snake-case spelling for this shipped default kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProviderRpcEndpoints => "provider_rpc_endpoints",
            Self::ProviderArchiveEndpoint => "provider_archive_endpoint",
            Self::ReleaseDeploymentContractBindings => "release_deployment_contract_bindings",
            Self::ProjectRelayerEndpoint => "project_relayer_endpoint",
            Self::HedgedResolutionTiming => "hedged_resolution_timing",
            Self::RandomInstallLoopbackPort => "random_install_loopback_port",
            Self::DefaultNpmUpstreamRegistry => "default_npm_upstream_registry",
            Self::ProjectTrackerUrls => "project_tracker_urls",
            Self::PeerConnectionLimits => "peer_connection_limits",
            Self::DevicePairingPolicy => "device_pairing_policy",
            Self::NotAvailableForSaleIssuance => "not_available_for_sale_issuance",
            Self::CollectorMetricsRetention => "collector_metrics_retention",
            Self::WorkerPoolSizes => "worker_pool_sizes",
            Self::JobConcurrency => "job_concurrency",
            Self::PreParseIntakeBounds => "pre_parse_intake_bounds",
            Self::AdapterDeadlinesAndRetries => "adapter_deadlines_and_retries",
            Self::PlatformIpcEndpoint => "platform_ipc_endpoint",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=17_u8`) for this shipped default kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProviderRpcEndpoints => 1_u8,
            Self::ProviderArchiveEndpoint => 2_u8,
            Self::ReleaseDeploymentContractBindings => 3_u8,
            Self::ProjectRelayerEndpoint => 4_u8,
            Self::HedgedResolutionTiming => 5_u8,
            Self::RandomInstallLoopbackPort => 6_u8,
            Self::DefaultNpmUpstreamRegistry => 7_u8,
            Self::ProjectTrackerUrls => 8_u8,
            Self::PeerConnectionLimits => 9_u8,
            Self::DevicePairingPolicy => 10_u8,
            Self::NotAvailableForSaleIssuance => 11_u8,
            Self::CollectorMetricsRetention => 12_u8,
            Self::WorkerPoolSizes => 13_u8,
            Self::JobConcurrency => 14_u8,
            Self::PreParseIntakeBounds => 15_u8,
            Self::AdapterDeadlinesAndRetries => 16_u8,
            Self::PlatformIpcEndpoint => 17_u8,
        }
    }

    /// Admits canonical boundary text into [`ShippedDefaultKind`].
    pub fn try_from_name(name: &str) -> ShippedDefaultKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::ShippedDefault,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`ShippedDefaultKind`].
    pub fn try_from_wire_code(wire_code: u8) -> ShippedDefaultKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::ShippedDefault,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ShippedDefaultKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> ShippedDefaultKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ShippedDefaultKind {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> ShippedDefaultKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
