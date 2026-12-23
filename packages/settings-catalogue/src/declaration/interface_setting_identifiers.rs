//! Closed setting value-domain, shipped-default, and `70`-member catalogue setting identifiers in [`super`].

use super::interface_constants::SettingsDeclarationError;

/// Closed value-domain classification for every catalogue setting (carrying zero raw-secret variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingValueDomainKind {
    /// Repointable `ST-02` store-root directory path (`"store_root_path"`, `1_u8`).
    StoreRootPath,
    /// Plaintext CAS quota configuration (`"cas_quota"`, `2_u8`).
    CasQuota,
    /// Ciphertext store capacity configuration (`"seed_host_quota"`, `3_u8`).
    SeedHostQuota,
    /// Secret-free boolean toggle (`"boolean_toggle"`, `4_u8`).
    BooleanToggle,
    /// Voluntary holding retention policy (`"voluntary_holding_policy"`, `5_u8`).
    VoluntaryHoldingPolicy,
    /// Stage-1 `Base` or Stage-2 `Chain_PQ` network profile (`"chain_network_profile"`, `6_u8`).
    ChainNetworkProfile,
    /// Quorum RPC endpoint list (`"rpc_endpoint_list"`, `7_u8`).
    RpcEndpointList,
    /// Required remote endpoint URL (`"endpoint_url"`, `8_u8`).
    EndpointUrl,
    /// Network contract addresses and `B_freeze` snapshot roots (`"network_contract_bindings"`, `9_u8`).
    NetworkContractBindings,
    /// Optional stricter local settlement tier (`"optional_settlement_tier"`, `10_u8`).
    OptionalSettlementTier,
    /// Five-stage hedged resolution delays and deadlines (`"hedged_resolution_timing"`, `11_u8`).
    HedgedResolutionTiming,
    /// Unprivileged package-host loopback port (`"loopback_port"`, `12_u8`).
    LoopbackPort,
    /// Package-manager redirect scope (`"redirect_scope"`, `13_u8`).
    RedirectScope,
    /// Set of redirected package-manager members (`"redirect_member_set"`, `14_u8`).
    RedirectMemberSet,
    /// Canonical upstream registry host URL (`"canonical_registry_host"`, `15_u8`).
    CanonicalRegistryHost,
    /// `RO-07` upload or download bandwidth limit (`"bandwidth_limit"`, `16_u8`).
    BandwidthLimit,
    /// `RO-07` idle-CPU limit (`"idle_cpu_limit"`, `17_u8`).
    IdleCpuLimit,
    /// Per-day seeding schedule windows (`"schedule_window_list"`, `18_u8`).
    ScheduleWindowList,
    /// Swarm listening port selection mode (`"firewall_port_selection"`, `19_u8`).
    FirewallPortSelection,
    /// Host network interface binding scope (`"firewall_interface_scope"`, `20_u8`).
    FirewallInterfaceScope,
    /// Automatic port-mapping policy (`"firewall_port_mapping_policy"`, `21_u8`).
    FirewallPortMappingPolicy,
    /// Consented host firewall rule policy (`"firewall_consent_policy"`, `22_u8`).
    FirewallConsentPolicy,
    /// Selected `seed-host-port` member (`"seed_host_member"`, `23_u8`).
    SeedHostMember,
    /// Optional external `rqbit` HTTP endpoint URL (`"optional_endpoint_url"`, `24_u8`).
    OptionalEndpointUrl,
    /// Per-object seeding directive (`"object_seeding_directive"`, `25_u8`).
    ObjectSeedingDirective,
    /// Enabled swarm transport member set (`"transport_member_set"`, `26_u8`).
    TransportMemberSet,
    /// Enabled peer discovery member set (`"discovery_member_set"`, `27_u8`).
    DiscoveryMemberSet,
    /// Discovery tracker URL list (`"tracker_url_list"`, `28_u8`).
    TrackerUrlList,
    /// Global and per-swarm peer connection limits (`"peer_connection_limits"`, `29_u8`).
    PeerConnectionLimits,
    /// Selected `custody-port` member (`"custody_member"`, `30_u8`).
    CustodyMember,
    /// Device authority role (`"device_role"`, `31_u8`).
    DeviceRole,
    /// Device pairing and signer administration policy (`"device_pairing_policy"`, `32_u8`).
    DevicePairingPolicy,
    /// Optional external wallet provider member (`"optional_wallet_member"`, `33_u8`).
    OptionalWalletMember,
    /// Custody recovery mode (`"custody_recovery_mode"`, `34_u8`).
    CustodyRecoveryMode,
    /// Publisher issuance policy (`"publisher_issuance_policy"`, `35_u8`).
    PublisherIssuancePolicy,
    /// Publisher proof-class preference (`"publisher_proof_preference"`, `36_u8`).
    PublisherProofPreference,
    /// Privacy instrumentation level (`"instrumentation_level"`, `37_u8`).
    InstrumentationLevel,
    /// Informational first-run disclosure replay action (`"disclosure_replay_action"`, `38_u8`).
    DisclosureReplayAction,
    /// Software update release channel (`"update_channel"`, `39_u8`).
    UpdateChannel,
    /// Enabled artifact verifier member set (`"artifact_verifier_member_set"`, `40_u8`).
    ArtifactVerifierMemberSet,
    /// Reserved unavailable MVP consent item (`"reserved_unavailable_consent"`, `41_u8`).
    ReservedUnavailableConsent,
    /// Diagnostic log level (`"log_level"`, `42_u8`).
    LogLevel,
    /// `XA-11` TLS 1.3 trace export target (`"trace_export_target"`, `43_u8`).
    TraceExportTarget,
    /// Local metrics retention policy (`"metrics_retention"`, `44_u8`).
    MetricsRetention,
    /// Attempt and decryption worker pool sizes (`"worker_pool_sizes"`, `45_u8`).
    WorkerPoolSizes,
    /// Maximum concurrent job limits (`"job_concurrency"`, `46_u8`).
    JobConcurrency,
    /// Pre-parse intake byte ceilings (`"pre_parse_intake_bounds"`, `47_u8`).
    PreParseIntakeBounds,
    /// Adapter call deadlines, retries, backoff, and shutdown drain deadline (`"adapter_deadlines_and_retries"`, `48_u8`).
    AdapterDeadlinesAndRetries,
    /// Platform IPC socket or named-pipe endpoint configuration (`"ipc_endpoint_config"`, `49_u8`).
    IpcEndpointConfig,
}

/// Two-arm boundary admission return type for [`SettingValueDomainKind`].
pub type SettingValueDomainKindAdmissionReturn =
    Result<SettingValueDomainKind, SettingsDeclarationError>;

/// Closed classification of non-scalar shipped defaults resolved at installation or composition time without inventing runtime credentials or host paths (`ST-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShippedDefaultKind {
    /// Three shipped provider quorum RPC endpoints (`"provider_rpc_endpoints"`, `1_u8`).
    ProviderRpcEndpoints,
    /// Shipped provider archive endpoint for `E_n` recovery (`"provider_archive_endpoint"`, `2_u8`).
    ProviderArchiveEndpoint,
    /// Release deployment record contract addresses and `B_freeze` roots (`"release_deployment_contract_bindings"`, `3_u8`).
    ReleaseDeploymentContractBindings,
    /// Shipped project relayer sponsorship endpoint (`"project_relayer_endpoint"`, `4_u8`).
    ProjectRelayerEndpoint,
    /// Shipped five-stage hedged resolution timing tuned from instrumentation (`"hedged_resolution_timing"`, `5_u8`).
    HedgedResolutionTiming,
    /// Random unprivileged loopback port chosen once at install (`"random_install_loopback_port"`, `6_u8`).
    RandomInstallLoopbackPort,
    /// Default canonical upstream npm registry URL (`"default_npm_upstream_registry"`, `7_u8`).
    DefaultNpmUpstreamRegistry,
    /// Shipped project tracker URL list (`"project_tracker_urls"`, `8_u8`).
    ProjectTrackerUrls,
    /// Shipped adapter peer connection limits (`"peer_connection_limits"`, `9_u8`).
    PeerConnectionLimits,
    /// Shipped device pairing policy for `DeviceRole::Root` (`"device_pairing_policy"`, `10_u8`).
    DevicePairingPolicy,
    /// Default publisher issuance policy marking packages not available for sale (`"not_available_for_sale_issuance"`, `11_u8`).
    NotAvailableForSaleIssuance,
    /// Shipped local metrics collector retention default (`"collector_metrics_retention"`, `12_u8`).
    CollectorMetricsRetention,
    /// Shipped attempt and decryption worker pool sizes (`"worker_pool_sizes"`, `13_u8`).
    WorkerPoolSizes,
    /// Shipped concurrent daemon job ceiling (`"job_concurrency"`, `14_u8`).
    JobConcurrency,
    /// Shipped pre-parse intake byte ceilings (`"pre_parse_intake_bounds"`, `15_u8`).
    PreParseIntakeBounds,
    /// Shipped adapter deadlines, retry/backoff ceilings, and shutdown drain deadline (`"adapter_deadlines_and_retries"`, `16_u8`).
    AdapterDeadlinesAndRetries,
    /// Platform-derived local IPC socket or named-pipe endpoint (`"platform_ipc_endpoint"`, `17_u8`).
    PlatformIpcEndpoint,
}

/// Two-arm boundary admission return type for [`ShippedDefaultKind`].
pub type ShippedDefaultKindAdmissionReturn = Result<ShippedDefaultKind, SettingsDeclarationError>;

/// Closed, totally ordered identifier enumerating all `70` user-configurable settings declared in the unified catalogue (`ST-01`, `ST-02`, `ST-07`, `SI-19`, `SI-20`, `IC-04`, `RO-07`, `PCN-CACHE-ONLY-MODE`).
///
/// # Examples
///
/// ```
/// // Covers: ST-01, ST-02, ST-07, IC-04, BRANCH-SETTING-FOR-STORE-ROOT-BIJECTION, BRANCH-CATALOGUE-ALL-ENTRIES, BRANCH-CATALOGUE-DEFAULT-SNAPSHOT
/// use platform_paths_port::declaration::StoreRootKind;
/// use settings_catalogue::declaration::{
///     SETTINGS_CATALOGUE_COUNT, SettingIdentifier, build_default_settings_catalogue_snapshot,
///     catalogue_entries,
/// };
///
/// assert_eq!(catalogue_entries().len(), SETTINGS_CATALOGUE_COUNT);
/// assert_eq!(
///     build_default_settings_catalogue_snapshot().len(),
///     SETTINGS_CATALOGUE_COUNT
/// );
/// assert_eq!(
///     SettingIdentifier::for_store_root_kind(StoreRootKind::PlaintextCas).store_root_kind(),
///     Some(StoreRootKind::PlaintextCas)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingIdentifier {
    /// `ST-02` root 1 of 6: configuration directory (`"config_directory_root"`, `1_u8`).
    ConfigDirectoryRoot,
    /// `ST-02` root 2 of 6: plaintext CAS directory (`"plaintext_cas_root"`, `2_u8`).
    PlaintextCasRoot,
    /// `ST-02` root 3 of 6: owned ciphertext store directory (`"ciphertext_store_root"`, `3_u8`).
    CiphertextStoreRoot,
    /// `ST-02` root 4 of 6: durable job store directory (`"job_store_root"`, `4_u8`).
    JobStoreRoot,
    /// `ST-02` root 5 of 6: logs and metrics directory (`"logs_and_metrics_root"`, `5_u8`).
    LogsAndMetricsRoot,
    /// `ST-02` root 6 of 6: repointable temporary directory (`"temporary_root"`, `6_u8`).
    TemporaryRoot,
    /// Plaintext CAS quota (`"plaintext_cas_quota"`, `7_u8`).
    PlaintextCasQuota,
    /// Ciphertext store capacity (`"ciphertext_store_capacity"`, `8_u8`).
    CiphertextStoreCapacity,
    /// Pin artifacts resolved by a live project (`"pin_live_project_artifacts"`, `9_u8`).
    PinLiveProjectArtifacts,
    /// Warn before evicting non-reauthorizable holdings (`"warn_before_non_reauthorizable_eviction"`, `10_u8`).
    WarnBeforeNonReauthorizableEviction,
    /// Voluntary holdings retention policy (`"voluntary_holdings_policy"`, `11_u8`).
    VoluntaryHoldingsPolicy,
    /// Prefetch ciphertext while grant requests are pending (`"prefetch_ciphertext_pending_grants"`, `12_u8`).
    PrefetchCiphertextPendingGrants,
    /// Automatic grant requests for unheld ledger-known assets (`"automatic_grant_requests"`, `13_u8`).
    AutomaticGrantRequests,
    /// Zero-identity, zero-network `PCN-CACHE-ONLY-MODE` (`"cache_only_mode"`, `14_u8`).
    CacheOnlyMode,
    /// Stage-1 `Base` or Stage-2 `Chain_PQ` network profile (`"chain_network_profile"`, `15_u8`).
    ChainNetworkProfile,
    /// Quorum RPC endpoint list (`"chain_rpc_endpoints"`, `16_u8`).
    ChainRpcEndpoints,
    /// Archive RPC endpoint for `E_n` recovery (`"chain_archive_endpoint"`, `17_u8`).
    ChainArchiveEndpoint,
    /// Prefer local/own blockchain node (`"chain_prefer_own_node"`, `18_u8`).
    ChainPreferOwnNode,
    /// Per-network contract addresses and `B_freeze` snapshot roots (`"network_contract_addresses_and_freeze_roots"`, `19_u8`).
    NetworkContractAddressesAndFreezeRoots,
    /// Relayer / `LC07` sponsorship endpoint (`"relayer_sponsorship_endpoint"`, `20_u8`).
    RelayerSponsorshipEndpoint,
    /// Stricter local settlement-tier policy (`"stricter_local_settlement_tier"`, `21_u8`).
    StricterLocalSettlementTier,
    /// Strict five-stage hedged `PR-03` delays and deadlines (`"hedged_resolution_delays_and_deadlines"`, `22_u8`).
    HedgedResolutionDelaysAndDeadlines,
    /// Package-host loopback listening port (`"package_host_loopback_port"`, `23_u8`).
    PackageHostLoopbackPort,
    /// Package-manager redirect scope (`"package_manager_redirect_scope"`, `24_u8`).
    PackageManagerRedirectScope,
    /// Redirected package managers (`"redirected_package_managers"`, `25_u8`).
    RedirectedPackageManagers,
    /// Canonical upstream registry URL (`"upstream_registry_url"`, `26_u8`).
    UpstreamRegistryUrl,
    /// Scoped and private registry passthrough (`"scoped_private_registry_passthrough"`, `27_u8`).
    ScopedPrivateRegistryPassthrough,
    /// Upstream fallback permitted when resolution misses (`"upstream_fallback_allowed"`, `28_u8`).
    UpstreamFallbackAllowed,
    /// First Finder bootstrap permitted (`"first_finder_bootstrap_allowed"`, `29_u8`).
    FirstFinderBootstrapAllowed,
    /// Active `RO-07` upload bandwidth limit (`"seeding_upload_bandwidth_limit"`, `30_u8`).
    SeedingUploadBandwidthLimit,
    /// Download bandwidth limit (`"seeding_download_bandwidth_limit"`, `31_u8`).
    SeedingDownloadBandwidthLimit,
    /// Active `RO-07` idle-CPU limit (`"seeding_idle_cpu_limit"`, `32_u8`).
    SeedingIdleCpuLimit,
    /// Per-day seeding schedule windows (`"seeding_schedule_windows"`, `33_u8`).
    SeedingScheduleWindows,
    /// Pause seeding while on battery power (`"seeding_pause_on_battery"`, `34_u8`).
    SeedingPauseOnBattery,
    /// Pause seeding while on a metered connection (`"seeding_pause_on_metered_connection"`, `35_u8`).
    SeedingPauseOnMeteredConnection,
    /// Swarm listening port selection mode (`"seeding_listening_port_mode"`, `36_u8`).
    SeedingListeningPortMode,
    /// Host interface binding scope (`"seeding_interface_scope"`, `37_u8`).
    SeedingInterfaceScope,
    /// Automatic port-mapping policy (`"seeding_port_mapping_policy"`, `38_u8`).
    SeedingPortMappingPolicy,
    /// Consented host firewall rule policy (`"seeding_firewall_consent_policy"`, `39_u8`).
    SeedingFirewallConsentPolicy,
    /// Active `seed-host-port` member (`"seed_host_member"`, `40_u8`).
    SeedHostMember,
    /// External `rqbit` HTTP endpoint (`"seed_host_rqbit_http_endpoint"`, `41_u8`).
    SeedHostRqbitHttpEndpoint,
    /// Per-object seeding directive (`"per_object_seeding_policy"`, `42_u8`).
    PerObjectSeedingPolicy,
    /// Enabled swarm transport members (`"enabled_transport_members"`, `43_u8`).
    EnabledTransportMembers,
    /// Enabled peer discovery members (`"enabled_discovery_members"`, `44_u8`).
    EnabledDiscoveryMembers,
    /// Discovery tracker URLs (`"discovery_tracker_urls"`, `45_u8`).
    DiscoveryTrackerUrls,
    /// Global and per-swarm peer connection limits (`"network_peer_connection_limits"`, `46_u8`).
    NetworkPeerConnectionLimits,
    /// Peer encryption requirement for compatibility peers (`"network_peer_encryption_required"`, `47_u8`).
    NetworkPeerEncryptionRequired,
    /// Local custody adapter member (`"identity_custody_member"`, `48_u8`).
    IdentityCustodyMember,
    /// Local device authority role (`"identity_device_role"`, `49_u8`).
    IdentityDeviceRole,
    /// Device pairing and signer lifecycle action policy (`"identity_device_pairing_action"`, `50_u8`).
    IdentityDevicePairingAction,
    /// External wallet provider selection (`"identity_external_wallet_provider"`, `51_u8`).
    IdentityExternalWalletProvider,
    /// Custody recovery method (`"identity_recovery_method"`, `52_u8`).
    IdentityRecoveryMethod,
    /// Publisher issuance policy (`"publisher_issuance_policy"`, `53_u8`).
    PublisherIssuancePolicy,
    /// Publisher seed custody member (`"publisher_seed_custody"`, `54_u8`).
    PublisherSeedCustody,
    /// Publisher proof-class preference (`"publisher_proof_class_preference"`, `55_u8`).
    PublisherProofClassPreference,
    /// Prefer own-node ledger state reads (`"privacy_prefer_own_node_state_reads"`, `56_u8`).
    PrivacyPreferOwnNodeStateReads,
    /// Privacy instrumentation level (`"privacy_instrumentation_level"`, `57_u8`).
    PrivacyInstrumentationLevel,
    /// Informational replay of first-run ~2x disclosure (`"privacy_first_run_disclosure_replay"`, `58_u8`).
    PrivacyFirstRunDisclosureReplay,
    /// Release update channel (`"updates_channel"`, `59_u8`).
    UpdatesChannel,
    /// Automatic updates toggle (`"updates_automatic_enabled"`, `60_u8`).
    UpdatesAutomaticEnabled,
    /// Required artifact verification policy (`"updates_artifact_verification_policy"`, `61_u8`).
    UpdatesArtifactVerificationPolicy,
    /// Reserved unavailable website `account-link` consent item (`"consent_website_account_link"`, `62_u8`).
    ConsentWebsiteAccountLink,
    /// Diagnostic log level (`"diagnostics_log_level"`, `63_u8`).
    DiagnosticsLogLevel,
    /// Remote trace export target (`"diagnostics_trace_export_target"`, `64_u8`).
    DiagnosticsTraceExportTarget,
    /// Local metrics retention duration (`"diagnostics_metrics_retention"`, `65_u8`).
    DiagnosticsMetricsRetention,
    /// Attempt and decryption worker pool sizes (`"advanced_worker_pool_sizes"`, `66_u8`).
    AdvancedWorkerPoolSizes,
    /// Maximum concurrent daemon jobs (`"advanced_job_concurrency"`, `67_u8`).
    AdvancedJobConcurrency,
    /// Pre-parse intake byte ceilings (`"advanced_pre_parse_intake_bounds"`, `68_u8`).
    AdvancedPreParseIntakeBounds,
    /// Per-adapter deadlines, retry/backoff ceilings, and shutdown drain deadline (`"advanced_adapter_deadlines_and_retries"`, `69_u8`).
    AdvancedAdapterDeadlinesAndRetries,
    /// Local IPC socket or named-pipe endpoint path (`"advanced_ipc_endpoint_path"`, `70_u8`).
    AdvancedIpcEndpointPath,
}

/// Two-arm boundary admission return type for [`SettingIdentifier`].
pub type SettingIdentifierAdmissionReturn = Result<SettingIdentifier, SettingsDeclarationError>;
