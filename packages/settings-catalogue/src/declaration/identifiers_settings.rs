//! Closed-set `ALL` array, canonical spellings, wire codes, and boundary admissions for the `70`-member `SettingIdentifier` in [`super`].

use super::identifiers_core::{admit_by_name, admit_by_wire_code};
use super::interface_constants::{SETTINGS_CATALOGUE_COUNT, SettingsDeclarationError};
use super::interface_identifiers::SettingsDeclarationDomain;
use super::interface_setting_identifiers::{SettingIdentifier, SettingIdentifierAdmissionReturn};

impl SettingIdentifier {
    /// All `70` closed [`SettingIdentifier`] variants in strictly ascending `Ord` and `wire_code` order (`ST-01`).
    pub const ALL: [Self; SETTINGS_CATALOGUE_COUNT] = [
        Self::ConfigDirectoryRoot,
        Self::PlaintextCasRoot,
        Self::CiphertextStoreRoot,
        Self::JobStoreRoot,
        Self::LogsAndMetricsRoot,
        Self::TemporaryRoot,
        Self::PlaintextCasQuota,
        Self::CiphertextStoreCapacity,
        Self::PinLiveProjectArtifacts,
        Self::WarnBeforeNonReauthorizableEviction,
        Self::VoluntaryHoldingsPolicy,
        Self::PrefetchCiphertextPendingGrants,
        Self::AutomaticGrantRequests,
        Self::CacheOnlyMode,
        Self::ChainNetworkProfile,
        Self::ChainRpcEndpoints,
        Self::ChainArchiveEndpoint,
        Self::ChainPreferOwnNode,
        Self::NetworkContractAddressesAndFreezeRoots,
        Self::RelayerSponsorshipEndpoint,
        Self::StricterLocalSettlementTier,
        Self::HedgedResolutionDelaysAndDeadlines,
        Self::PackageHostLoopbackPort,
        Self::PackageManagerRedirectScope,
        Self::RedirectedPackageManagers,
        Self::UpstreamRegistryUrl,
        Self::ScopedPrivateRegistryPassthrough,
        Self::UpstreamFallbackAllowed,
        Self::FirstFinderBootstrapAllowed,
        Self::SeedingUploadBandwidthLimit,
        Self::SeedingDownloadBandwidthLimit,
        Self::SeedingIdleCpuLimit,
        Self::SeedingScheduleWindows,
        Self::SeedingPauseOnBattery,
        Self::SeedingPauseOnMeteredConnection,
        Self::SeedingListeningPortMode,
        Self::SeedingInterfaceScope,
        Self::SeedingPortMappingPolicy,
        Self::SeedingFirewallConsentPolicy,
        Self::SeedHostMember,
        Self::SeedHostRqbitHttpEndpoint,
        Self::PerObjectSeedingPolicy,
        Self::EnabledTransportMembers,
        Self::EnabledDiscoveryMembers,
        Self::DiscoveryTrackerUrls,
        Self::NetworkPeerConnectionLimits,
        Self::NetworkPeerEncryptionRequired,
        Self::IdentityCustodyMember,
        Self::IdentityDeviceRole,
        Self::IdentityDevicePairingAction,
        Self::IdentityExternalWalletProvider,
        Self::IdentityRecoveryMethod,
        Self::PublisherIssuancePolicy,
        Self::PublisherSeedCustody,
        Self::PublisherProofClassPreference,
        Self::PrivacyPreferOwnNodeStateReads,
        Self::PrivacyInstrumentationLevel,
        Self::PrivacyFirstRunDisclosureReplay,
        Self::UpdatesChannel,
        Self::UpdatesAutomaticEnabled,
        Self::UpdatesArtifactVerificationPolicy,
        Self::ConsentWebsiteAccountLink,
        Self::DiagnosticsLogLevel,
        Self::DiagnosticsTraceExportTarget,
        Self::DiagnosticsMetricsRetention,
        Self::AdvancedWorkerPoolSizes,
        Self::AdvancedJobConcurrency,
        Self::AdvancedPreParseIntakeBounds,
        Self::AdvancedAdapterDeadlinesAndRetries,
        Self::AdvancedIpcEndpointPath,
    ];

    /// Returns the canonical lowercase snake-case spelling for this setting identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConfigDirectoryRoot => "config_directory_root",
            Self::PlaintextCasRoot => "plaintext_cas_root",
            Self::CiphertextStoreRoot => "ciphertext_store_root",
            Self::JobStoreRoot => "job_store_root",
            Self::LogsAndMetricsRoot => "logs_and_metrics_root",
            Self::TemporaryRoot => "temporary_root",
            Self::PlaintextCasQuota => "plaintext_cas_quota",
            Self::CiphertextStoreCapacity => "ciphertext_store_capacity",
            Self::PinLiveProjectArtifacts => "pin_live_project_artifacts",
            Self::WarnBeforeNonReauthorizableEviction => "warn_before_non_reauthorizable_eviction",
            Self::VoluntaryHoldingsPolicy => "voluntary_holdings_policy",
            Self::PrefetchCiphertextPendingGrants => "prefetch_ciphertext_pending_grants",
            Self::AutomaticGrantRequests => "automatic_grant_requests",
            Self::CacheOnlyMode => "cache_only_mode",
            Self::ChainNetworkProfile => "chain_network_profile",
            Self::ChainRpcEndpoints => "chain_rpc_endpoints",
            Self::ChainArchiveEndpoint => "chain_archive_endpoint",
            Self::ChainPreferOwnNode => "chain_prefer_own_node",
            Self::NetworkContractAddressesAndFreezeRoots => {
                "network_contract_addresses_and_freeze_roots"
            }
            Self::RelayerSponsorshipEndpoint => "relayer_sponsorship_endpoint",
            Self::StricterLocalSettlementTier => "stricter_local_settlement_tier",
            Self::HedgedResolutionDelaysAndDeadlines => "hedged_resolution_delays_and_deadlines",
            Self::PackageHostLoopbackPort => "package_host_loopback_port",
            Self::PackageManagerRedirectScope => "package_manager_redirect_scope",
            Self::RedirectedPackageManagers => "redirected_package_managers",
            Self::UpstreamRegistryUrl => "upstream_registry_url",
            Self::ScopedPrivateRegistryPassthrough => "scoped_private_registry_passthrough",
            Self::UpstreamFallbackAllowed => "upstream_fallback_allowed",
            Self::FirstFinderBootstrapAllowed => "first_finder_bootstrap_allowed",
            Self::SeedingUploadBandwidthLimit => "seeding_upload_bandwidth_limit",
            Self::SeedingDownloadBandwidthLimit => "seeding_download_bandwidth_limit",
            Self::SeedingIdleCpuLimit => "seeding_idle_cpu_limit",
            Self::SeedingScheduleWindows => "seeding_schedule_windows",
            Self::SeedingPauseOnBattery => "seeding_pause_on_battery",
            Self::SeedingPauseOnMeteredConnection => "seeding_pause_on_metered_connection",
            Self::SeedingListeningPortMode => "seeding_listening_port_mode",
            Self::SeedingInterfaceScope => "seeding_interface_scope",
            Self::SeedingPortMappingPolicy => "seeding_port_mapping_policy",
            Self::SeedingFirewallConsentPolicy => "seeding_firewall_consent_policy",
            Self::SeedHostMember => "seed_host_member",
            Self::SeedHostRqbitHttpEndpoint => "seed_host_rqbit_http_endpoint",
            Self::PerObjectSeedingPolicy => "per_object_seeding_policy",
            Self::EnabledTransportMembers => "enabled_transport_members",
            Self::EnabledDiscoveryMembers => "enabled_discovery_members",
            Self::DiscoveryTrackerUrls => "discovery_tracker_urls",
            Self::NetworkPeerConnectionLimits => "network_peer_connection_limits",
            Self::NetworkPeerEncryptionRequired => "network_peer_encryption_required",
            Self::IdentityCustodyMember => "identity_custody_member",
            Self::IdentityDeviceRole => "identity_device_role",
            Self::IdentityDevicePairingAction => "identity_device_pairing_action",
            Self::IdentityExternalWalletProvider => "identity_external_wallet_provider",
            Self::IdentityRecoveryMethod => "identity_recovery_method",
            Self::PublisherIssuancePolicy => "publisher_issuance_policy",
            Self::PublisherSeedCustody => "publisher_seed_custody",
            Self::PublisherProofClassPreference => "publisher_proof_class_preference",
            Self::PrivacyPreferOwnNodeStateReads => "privacy_prefer_own_node_state_reads",
            Self::PrivacyInstrumentationLevel => "privacy_instrumentation_level",
            Self::PrivacyFirstRunDisclosureReplay => "privacy_first_run_disclosure_replay",
            Self::UpdatesChannel => "updates_channel",
            Self::UpdatesAutomaticEnabled => "updates_automatic_enabled",
            Self::UpdatesArtifactVerificationPolicy => "updates_artifact_verification_policy",
            Self::ConsentWebsiteAccountLink => "consent_website_account_link",
            Self::DiagnosticsLogLevel => "diagnostics_log_level",
            Self::DiagnosticsTraceExportTarget => "diagnostics_trace_export_target",
            Self::DiagnosticsMetricsRetention => "diagnostics_metrics_retention",
            Self::AdvancedWorkerPoolSizes => "advanced_worker_pool_sizes",
            Self::AdvancedJobConcurrency => "advanced_job_concurrency",
            Self::AdvancedPreParseIntakeBounds => "advanced_pre_parse_intake_bounds",
            Self::AdvancedAdapterDeadlinesAndRetries => "advanced_adapter_deadlines_and_retries",
            Self::AdvancedIpcEndpointPath => "advanced_ipc_endpoint_path",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=70_u8`) for this setting identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ConfigDirectoryRoot => 1_u8,
            Self::PlaintextCasRoot => 2_u8,
            Self::CiphertextStoreRoot => 3_u8,
            Self::JobStoreRoot => 4_u8,
            Self::LogsAndMetricsRoot => 5_u8,
            Self::TemporaryRoot => 6_u8,
            Self::PlaintextCasQuota => 7_u8,
            Self::CiphertextStoreCapacity => 8_u8,
            Self::PinLiveProjectArtifacts => 9_u8,
            Self::WarnBeforeNonReauthorizableEviction => 10_u8,
            Self::VoluntaryHoldingsPolicy => 11_u8,
            Self::PrefetchCiphertextPendingGrants => 12_u8,
            Self::AutomaticGrantRequests => 13_u8,
            Self::CacheOnlyMode => 14_u8,
            Self::ChainNetworkProfile => 15_u8,
            Self::ChainRpcEndpoints => 16_u8,
            Self::ChainArchiveEndpoint => 17_u8,
            Self::ChainPreferOwnNode => 18_u8,
            Self::NetworkContractAddressesAndFreezeRoots => 19_u8,
            Self::RelayerSponsorshipEndpoint => 20_u8,
            Self::StricterLocalSettlementTier => 21_u8,
            Self::HedgedResolutionDelaysAndDeadlines => 22_u8,
            Self::PackageHostLoopbackPort => 23_u8,
            Self::PackageManagerRedirectScope => 24_u8,
            Self::RedirectedPackageManagers => 25_u8,
            Self::UpstreamRegistryUrl => 26_u8,
            Self::ScopedPrivateRegistryPassthrough => 27_u8,
            Self::UpstreamFallbackAllowed => 28_u8,
            Self::FirstFinderBootstrapAllowed => 29_u8,
            Self::SeedingUploadBandwidthLimit => 30_u8,
            Self::SeedingDownloadBandwidthLimit => 31_u8,
            Self::SeedingIdleCpuLimit => 32_u8,
            Self::SeedingScheduleWindows => 33_u8,
            Self::SeedingPauseOnBattery => 34_u8,
            Self::SeedingPauseOnMeteredConnection => 35_u8,
            Self::SeedingListeningPortMode => 36_u8,
            Self::SeedingInterfaceScope => 37_u8,
            Self::SeedingPortMappingPolicy => 38_u8,
            Self::SeedingFirewallConsentPolicy => 39_u8,
            Self::SeedHostMember => 40_u8,
            Self::SeedHostRqbitHttpEndpoint => 41_u8,
            Self::PerObjectSeedingPolicy => 42_u8,
            Self::EnabledTransportMembers => 43_u8,
            Self::EnabledDiscoveryMembers => 44_u8,
            Self::DiscoveryTrackerUrls => 45_u8,
            Self::NetworkPeerConnectionLimits => 46_u8,
            Self::NetworkPeerEncryptionRequired => 47_u8,
            Self::IdentityCustodyMember => 48_u8,
            Self::IdentityDeviceRole => 49_u8,
            Self::IdentityDevicePairingAction => 50_u8,
            Self::IdentityExternalWalletProvider => 51_u8,
            Self::IdentityRecoveryMethod => 52_u8,
            Self::PublisherIssuancePolicy => 53_u8,
            Self::PublisherSeedCustody => 54_u8,
            Self::PublisherProofClassPreference => 55_u8,
            Self::PrivacyPreferOwnNodeStateReads => 56_u8,
            Self::PrivacyInstrumentationLevel => 57_u8,
            Self::PrivacyFirstRunDisclosureReplay => 58_u8,
            Self::UpdatesChannel => 59_u8,
            Self::UpdatesAutomaticEnabled => 60_u8,
            Self::UpdatesArtifactVerificationPolicy => 61_u8,
            Self::ConsentWebsiteAccountLink => 62_u8,
            Self::DiagnosticsLogLevel => 63_u8,
            Self::DiagnosticsTraceExportTarget => 64_u8,
            Self::DiagnosticsMetricsRetention => 65_u8,
            Self::AdvancedWorkerPoolSizes => 66_u8,
            Self::AdvancedJobConcurrency => 67_u8,
            Self::AdvancedPreParseIntakeBounds => 68_u8,
            Self::AdvancedAdapterDeadlinesAndRetries => 69_u8,
            Self::AdvancedIpcEndpointPath => 70_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingIdentifier`].
    pub fn try_from_name(name: &str) -> SettingIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::Setting,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::Setting,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SettingIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
