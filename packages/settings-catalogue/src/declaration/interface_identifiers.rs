//! Closed-set identifiers for domains, categories, scopes, apply modes, exposures, surfaces, network profiles, diagnostics, consent, forbidden settings, protocol-fixed fields, and bounded field kinds in [`super`].

use super::interface_constants::SettingsDeclarationError;

/// Closed identifier domain typing boundary admission refusals without holding domain names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsDeclarationDomain {
    /// [`SettingsDeclarationDomain`] (`"domain"`, `1_u8`).
    Domain,
    /// [`super::SettingIdentifier`] (`"setting"`, `2_u8`).
    Setting,
    /// [`SettingCategoryIdentifier`] (`"category"`, `3_u8`).
    Category,
    /// [`SettingScopeIdentifier`] (`"scope"`, `4_u8`).
    Scope,
    /// [`SettingApplyModeIdentifier`] (`"apply_mode"`, `5_u8`).
    ApplyMode,
    /// [`SettingExposureIdentifier`] (`"exposure"`, `6_u8`).
    Exposure,
    /// [`SettingsSurfaceIdentifier`] (`"surface"`, `7_u8`).
    Surface,
    /// [`ChainNetworkProfileIdentifier`] (`"network_profile"`, `8_u8`).
    NetworkProfile,
    /// [`InstrumentationLevelIdentifier`] (`"instrumentation_level"`, `9_u8`).
    InstrumentationLevel,
    /// [`TraceExportTargetIdentifier`] (`"trace_export_target"`, `10_u8`).
    TraceExportTarget,
    /// [`LogLevelIdentifier`] (`"log_level"`, `11_u8`).
    LogLevel,
    /// [`ConsentItemIdentifier`] (`"consent_item"`, `12_u8`).
    ConsentItem,
    /// [`ConsentTraceOperationKind`] (`"consent_trace_operation"`, `13_u8`).
    ConsentTraceOperation,
    /// [`ForbiddenSettingKind`] (`"forbidden_setting"`, `14_u8`).
    ForbiddenSetting,
    /// [`ProtocolFixedFieldKind`] (`"protocol_fixed_field"`, `15_u8`).
    ProtocolFixedField,
    /// [`SettingsDocumentVersion`] (`"document_version"`, `16_u8`).
    DocumentVersion,
    /// [`BandwidthLimitMode`] (`"bandwidth_limit_mode"`, `17_u8`).
    BandwidthLimitMode,
    /// [`IdleCpuLimitMode`] (`"idle_cpu_limit_mode"`, `18_u8`).
    IdleCpuLimitMode,
    /// [`SettingsBoundFieldKind`] (`"bound_field"`, `19_u8`).
    BoundField,
    /// [`super::SettingValueDomainKind`] (`"value_domain"`, `20_u8`).
    ValueDomain,
    /// [`super::ShippedDefaultKind`] (`"shipped_default"`, `21_u8`).
    ShippedDefault,
}

/// Two-arm boundary admission return type for [`SettingsDeclarationDomain`].
pub type SettingsDeclarationDomainAdmissionReturn =
    Result<SettingsDeclarationDomain, SettingsDeclarationError>;

/// Closed settings-catalogue category grouping all `70` declared settings (`ST-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingCategoryIdentifier {
    /// Six `ST-02` repointable store-root paths (`"paths"`, `1_u8`).
    Paths,
    /// Plaintext CAS, ciphertext capacity, pinning, holdings, and prefetch settings (`"storage"`, `2_u8`).
    Storage,
    /// Grant requests, cache-only mode, network profile, RPC/archive/relayer, and stricter tier (`"chain"`, `3_u8`).
    Chain,
    /// Hedged timing, loopback port, redirects, upstream registry, and fallback settings (`"package_host"`, `4_u8`).
    PackageHost,
    /// `RO-07` bandwidth/CPU limits, schedule, firewall, seed host, and per-object seeding (`"seeding"`, `5_u8`).
    Seeding,
    /// Transport/discovery members, trackers, peer limits, and encryption (`"network"`, `6_u8`).
    Network,
    /// Custody member, device role, pairing, external wallet, and recovery (`"identity"`, `7_u8`).
    Identity,
    /// Publisher issuance policy, publisher seed custody, and proof-class preference (`"publisher"`, `8_u8`).
    Publisher,
    /// Own-node reads, instrumentation level, and first-run ~2x disclosure replay (`"privacy"`, `9_u8`).
    Privacy,
    /// Release channel, automatic updates, and artifact verification policy (`"updates"`, `10_u8`).
    Updates,
    /// Reserved unavailable `account-link` consent visibility (`"consent"`, `11_u8`).
    Consent,
    /// Log level, `XA-11` TLS 1.3 trace export target, and metrics retention (`"diagnostics"`, `12_u8`).
    Diagnostics,
    /// Worker pools, job concurrency, pre-parse bounds, adapter deadlines/retries, and IPC path (`"advanced"`, `13_u8`).
    Advanced,
}

/// Two-arm boundary admission return type for [`SettingCategoryIdentifier`].
pub type SettingCategoryIdentifierAdmissionReturn =
    Result<SettingCategoryIdentifier, SettingsDeclarationError>;

/// Closed settings scope classifying machine, identity, and project ownership (`ST-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingScopeIdentifier {
    /// Local host scope requiring control principal and `XA-02` local presence (`"machine"`, `1_u8`).
    Machine,
    /// Holder identity scope following admitted devices (`"identity"`, `2_u8`).
    Identity,
    /// Project directory scope aligned with package-manager redirects (`"project"`, `3_u8`).
    Project,
}

/// Two-arm boundary admission return type for [`SettingScopeIdentifier`].
pub type SettingScopeIdentifierAdmissionReturn =
    Result<SettingScopeIdentifier, SettingsDeclarationError>;

/// Closed apply-mode lifecycle governing how an admitted setting change takes effect (`ST-01`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingApplyModeIdentifier {
    /// Takes effect immediately without restarting the daemon (`"live"`, `1_u8`).
    Live,
    /// Takes effect on the next newly scheduled daemon job (`"next_job"`, `2_u8`).
    NextJob,
    /// Runs a reversible `ST-02` store-root migration saga without daemon restart (`"migration_job"`, `3_u8`).
    MigrationJob,
    /// Runs a reversible `ST-02` store-root migration saga and requires daemon restart (`"migration_job_with_restart"`, `4_u8`).
    MigrationJobWithRestart,
    /// Takes effect after daemon restart (`"restart"`, `5_u8`).
    Restart,
    /// Non-mutating informational replay action such as the first-run ~2x disclosure (`"informational_only"`, `6_u8`).
    InformationalOnly,
    /// Reserved unavailable item visible in `consent_trace` and refused for mutation (`"reserved_unavailable"`, `7_u8`).
    ReservedUnavailable,
}

/// Two-arm boundary admission return type for [`SettingApplyModeIdentifier`].
pub type SettingApplyModeIdentifierAdmissionReturn =
    Result<SettingApplyModeIdentifier, SettingsDeclarationError>;

/// Closed MVP exposure tier classifying where a setting appears across control surfaces (`ST-01`, `ST-07`, `SI-19`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingExposureIdentifier {
    /// Shown during onboarding/install and in standard settings surfaces (`"install_and_settings"`, `1_u8`).
    InstallAndSettings,
    /// Shown in standard settings surfaces after install (`"default_surface"`, `2_u8`).
    DefaultSurface,
    /// Shown under the advanced settings section (`"advanced_section"`, `3_u8`).
    AdvancedSection,
    /// Shown only when this device holds `DeviceRole::Root` (`"root_device_only"`, `4_u8`).
    RootDeviceOnly,
    /// Declared in the catalogue mechanism and surfaced only under advanced/diagnostics (`"mechanism_only"`, `5_u8`).
    MechanismOnly,
    /// Visible in `consent_trace` only and non-editable in MVP (`"consent_trace_only_not_editable"`, `6_u8`).
    ConsentTraceOnlyNotEditable,
}

/// Two-arm boundary admission return type for [`SettingExposureIdentifier`].
pub type SettingExposureIdentifierAdmissionReturn =
    Result<SettingExposureIdentifier, SettingsDeclarationError>;

/// Closed control-surface identifier shared identically across CLI, desktop, VS Code, and IPC (`IC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsSurfaceIdentifier {
    /// Command-line interface (`"cli"`, `1_u8`).
    Cli,
    /// Desktop application (`"desktop"`, `2_u8`).
    Desktop,
    /// VS Code extension shell (`"vscode_extension"`, `3_u8`).
    VscodeExtension,
    /// Authenticated local daemon IPC (`"ipc"`, `4_u8`).
    Ipc,
}

/// Two-arm boundary admission return type for [`SettingsSurfaceIdentifier`].
pub type SettingsSurfaceIdentifierAdmissionReturn =
    Result<SettingsSurfaceIdentifier, SettingsDeclarationError>;

/// Closed chain network profile covering Stage-1 `Base` and Stage-2 `Chain_PQ` targets (`ST-01`, `ST-07`).
///
/// # Examples
///
/// ```
/// // Covers: ST-01, ST-07, BRANCH-NETWORK-PROFILE-BASE, BRANCH-NETWORK-PROFILE-CHAIN-PQ, BRANCH-NETWORK-PROFILE-UPSTREAM-PROJECTIONS
/// use chain_port::ledger_views::ChainIdentifier;
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use settings_catalogue::declaration::ChainNetworkProfileIdentifier;
///
/// assert_eq!(
///     ChainNetworkProfileIdentifier::BaseMainnet.chain_identifier(),
///     ChainIdentifier::Base
/// );
/// assert_eq!(
///     ChainNetworkProfileIdentifier::ChainPqMainnet.caip2_namespace(),
///     Caip2ChainNamespace::ChainPq
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainNetworkProfileIdentifier {
    /// Stage-1 launch `$0.00` public-plaintext `Base` mainnet (`"base_mainnet"`, `1_u8`).
    BaseMainnet,
    /// Stage-1 `Base` Sepolia testnet (`"base_sepolia"`, `2_u8`).
    BaseSepolia,
    /// Local EVM `Anvil` development network (`"local_anvil"`, `3_u8`).
    LocalAnvil,
    /// Stage-2 post-quantum `Chain_PQ` mainnet (`"chain_pq_mainnet"`, `4_u8`).
    ChainPqMainnet,
    /// Stage-2 post-quantum `Chain_PQ` testnet (`"chain_pq_testnet"`, `5_u8`).
    ChainPqTestnet,
    /// Local post-quantum `Chain_PQ` development network (`"local_chain_pq_devnet"`, `6_u8`).
    LocalChainPqDevnet,
}

/// Two-arm boundary admission return type for [`ChainNetworkProfileIdentifier`].
pub type ChainNetworkProfileIdentifierAdmissionReturn =
    Result<ChainNetworkProfileIdentifier, SettingsDeclarationError>;

/// Closed privacy instrumentation level (`"off"`, `"local_only"`, `"export"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstrumentationLevelIdentifier {
    /// Telemetry disabled (`"off"`, `1_u8`).
    Off,
    /// Local-only diagnostics without remote export (`"local_only"`, `2_u8`).
    LocalOnly,
    /// Export diagnostics over `0-RTT`-rejecting `XA-11` TLS 1.3 (`"export"`, `3_u8`).
    Export,
}

/// Two-arm boundary admission return type for [`InstrumentationLevelIdentifier`].
pub type InstrumentationLevelIdentifierAdmissionReturn =
    Result<InstrumentationLevelIdentifier, SettingsDeclarationError>;

/// Closed remote trace export target enforcing `0-RTT`-rejecting `XA-11` TLS 1.3 whenever enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceExportTargetIdentifier {
    /// Remote trace export disabled (`"none"`, `1_u8`).
    None,
    /// OTLP over gRPC requiring `0-RTT`-rejecting `XA-11` TLS 1.3 (`"otlp_grpc_tls13"`, `2_u8`).
    OtlpGrpcTls13,
    /// OTLP over HTTP requiring `0-RTT`-rejecting `XA-11` TLS 1.3 (`"otlp_http_tls13"`, `3_u8`).
    OtlpHttpTls13,
}

/// Two-arm boundary admission return type for [`TraceExportTargetIdentifier`].
pub type TraceExportTargetIdentifierAdmissionReturn =
    Result<TraceExportTargetIdentifier, SettingsDeclarationError>;

/// Closed diagnostic log verbosity level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevelIdentifier {
    /// Errors only (`"error"`, `1_u8`).
    Error,
    /// Warnings and errors (`"warn"`, `2_u8`).
    Warn,
    /// Standard informational diagnostics (`"info"`, `3_u8`).
    Info,
    /// Verbose secret-free debugging diagnostics (`"debug"`, `4_u8`).
    Debug,
    /// Full secret-free trace diagnostics (`"trace"`, `5_u8`).
    Trace,
}

/// Two-arm boundary admission return type for [`LogLevelIdentifier`].
pub type LogLevelIdentifierAdmissionReturn = Result<LogLevelIdentifier, SettingsDeclarationError>;

/// Closed `SI-19`/`SI-20` consent-item identifier including `PCN-CACHE-ONLY-MODE`, first-run ~2x disclosure, and reserved unavailable `account-link`.
///
/// # Examples
///
/// ```
/// // Covers: SI-19, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-CONSENT-ITEM-AVAILABLE, BRANCH-CONSENT-ITEM-RESERVED-UNAVAILABLE
/// use settings_catalogue::declaration::ConsentItemIdentifier;
///
/// assert!(ConsentItemIdentifier::CacheOnlyMode.is_available_in_mvp());
/// assert!(!ConsentItemIdentifier::AccountLink.is_available_in_mvp());
/// assert!(!ConsentItemIdentifier::AccountLink.is_editable_in_mvp());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsentItemIdentifier {
    /// Automatic grant requests for unheld ledger-known assets (`"automatic_grant_requests"`, `1_u8`).
    AutomaticGrantRequests,
    /// Ciphertext prefetch while grant requests are pending (`"ciphertext_prefetch"`, `2_u8`).
    CiphertextPrefetch,
    /// Zero-identity, zero-network `PCN-CACHE-ONLY-MODE` (`"cache_only_mode"`, `3_u8`).
    CacheOnlyMode,
    /// First-run ~2x disk/bandwidth and public-request disclosure (`"first_run_closure_doubling_disclosure"`, `4_u8`).
    FirstRunClosureDoublingDisclosure,
    /// OS permission or host firewall rule consent (`"os_permission_or_firewall"`, `5_u8`).
    OsPermissionOrFirewall,
    /// Package-manager configuration redirect consent (`"package_manager_redirect"`, `6_u8`).
    PackageManagerRedirect,
    /// Interactive custody user-presence confirmation (`"custody_user_presence"`, `7_u8`).
    CustodyUserPresence,
    /// Custody recovery confirmation (`"recovery_confirmation"`, `8_u8`).
    RecoveryConfirmation,
    /// Paid dogfood funding consent (`"paid_dogfood_funding"`, `9_u8`).
    PaidDogfoodFunding,
    /// Reserved unavailable website `account-link` item visible in `consent_trace` (`"account_link"`, `10_u8`).
    AccountLink,
}

/// Two-arm boundary admission return type for [`ConsentItemIdentifier`].
pub type ConsentItemIdentifierAdmissionReturn =
    Result<ConsentItemIdentifier, SettingsDeclarationError>;

/// Closed `consent_trace` audit operation kind (`SI-19`, `SI-20`, `IC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsentTraceOperationKind {
    /// Initial default catalogue population (`"initialize_default"`, `1_u8`).
    InitializeDefault,
    /// Onboarding/install consent capture (`"install_consent"`, `2_u8`).
    InstallConsent,
    /// Validated setting update (`"update_setting"`, `3_u8`).
    UpdateSetting,
    /// Setting reset to catalogue default (`"reset_setting"`, `4_u8`).
    ResetSetting,
    /// Validated cross-machine JSON settings import (`"import_settings"`, `5_u8`).
    ImportSettings,
    /// Exact restore from a secret-free backup document (`"restore_backup"`, `6_u8`).
    RestoreBackup,
    /// Reversible `ST-02` store-root repointing migration (`"repoint_store_root"`, `7_u8`).
    RepointStoreRoot,
    /// Informational replay of the first-run ~2x disclosure (`"replay_disclosure"`, `8_u8`).
    ReplayDisclosure,
    /// Refused edit attempt against reserved unavailable `account-link` (`"refused_reserved_account_link_edit"`, `9_u8`).
    RefusedReservedAccountLinkEdit,
}

/// Two-arm boundary admission return type for [`ConsentTraceOperationKind`].
pub type ConsentTraceOperationKindAdmissionReturn =
    Result<ConsentTraceOperationKind, SettingsDeclarationError>;

/// Closed classification of specification-forbidden settings unconditionally refused on admission (`ST-01`, `ST-08`, `LC-03`, `LC-11`, `FF-04`, `S40`, `X31`, `X33`, `XA-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForbiddenSettingKind {
    /// Skipping the per-attempt 2-of-3 quorum view (`"skip_per_attempt_quorum_view"`, `1_u8`).
    SkipPerAttemptQuorumView,
    /// Weakening deployment freshness bounds below the deployment record (`"weaken_deployment_freshness_bound"`, `2_u8`).
    WeakenDeploymentFreshnessBound,
    /// Persisting `SecretCustodyClass::MemoryOnly` decrypt-capable material (`"persist_decrypt_capable_material"`, `3_u8`).
    PersistDecryptCapableMaterial,
    /// Disabling hard zeroization of ephemeral decrypt-capable material (`"disable_hard_zeroization"`, `4_u8`).
    DisableHardZeroization,
    /// Serving ciphertext-derived plaintext prior to verification (`"serve_unverified_ciphertext_plaintext"`, `5_u8`).
    ServeUnverifiedCiphertextPlaintext,
    /// Publishing confidential paid catalogs on classical `Base` (`"publish_confidential_paid_catalog_on_base"`, `6_u8`).
    PublishConfidentialPaidCatalogOnBase,
    /// Permitting non-delivery or envelopeless token transitions (`"permit_non_delivery_or_envelopeless_transition"`, `7_u8`).
    PermitNonDeliveryOrEnvelopelessTransition,
    /// Locally choosing or reusing `deployment_id` (`"local_deployment_id_choice_or_reuse"`, `8_u8`).
    LocalDeploymentIdChoiceOrReuse,
    /// Enabling classical-only ECDHE on `XA-11` TLS endpoints (`"enable_classical_only_ecdhe"`, `9_u8`).
    EnableClassicalOnlyEcdhe,
    /// Enabling deprecated `KyberDraft` TLS parameters (`"enable_kyber_draft_tls"`, `10_u8`).
    EnableKyberDraftTls,
    /// Enabling `0-RTT` state-mutating replay (`"enable_zero_rtt_replay"`, `11_u8`).
    EnableZeroRttReplay,
    /// Reusing `RFC 10073` composite component keys outside their composite key (`"reuse_composite_component_key"`, `12_u8`).
    ReuseCompositeComponentKey,
    /// Applying outer Fiat-Shamir parallel repetition (`"apply_outer_fiat_shamir_parallel_repetition"`, `13_u8`).
    ApplyOuterFiatShamirParallelRepetition,
    /// Keying replay protection on signature bytes (`"key_replay_protection_on_signature_bytes"`, `14_u8`).
    KeyReplayProtectionOnSignatureBytes,
}

/// Two-arm boundary admission return type for [`ForbiddenSettingKind`].
pub type ForbiddenSettingKindAdmissionReturn =
    Result<ForbiddenSettingKind, SettingsDeclarationError>;

/// Closed classification of hash-card-fixed protocol fields refused from configuration (`ST-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolFixedFieldKind {
    /// Deployment-declared piece-group size (`"piece_group_size"`, `1_u8`).
    PieceGroupSize,
    /// Deployment-declared payload cipher IV (`"payload_cipher_iv"`, `2_u8`).
    PayloadCipherIv,
    /// Deployment-declared soft freshness window `tau_soft` (`"tau_soft_freshness_window"`, `3_u8`).
    TauSoftFreshnessWindow,
    /// Deployment-declared wallet freshness window `tau_wallet` (`"tau_wallet_freshness_window"`, `4_u8`).
    TauWalletFreshnessWindow,
    /// Deployment-declared minimum settlement tier (`"deployment_min_settlement_tier"`, `5_u8`).
    DeploymentMinSettlementTier,
    /// Registry-assigned non-reusable `deployment_id` (`"registry_deployment_id"`, `6_u8`).
    RegistryDeploymentId,
    /// Immutable deployment compatibility suite (`"compatibility_suite"`, `7_u8`).
    CompatibilitySuite,
}

/// Two-arm boundary admission return type for [`ProtocolFixedFieldKind`].
pub type ProtocolFixedFieldKindAdmissionReturn =
    Result<ProtocolFixedFieldKind, SettingsDeclarationError>;

/// Closed additive schema version tag for JSON settings backup/export/import documents (`IC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsDocumentVersion {
    /// Initial v1 secret-free settings document format (`"v1"`, `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`SettingsDocumentVersion`].
pub type SettingsDocumentVersionAdmissionReturn =
    Result<SettingsDocumentVersion, SettingsDeclarationError>;

/// Closed mode tag for `RO-07` upload and download bandwidth limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BandwidthLimitMode {
    /// Uncapped bandwidth (`"unlimited"`, `1_u8`).
    Unlimited,
    /// Bounded bytes-per-second ceiling (`"bounded_bytes_per_second"`, `2_u8`).
    BoundedBytesPerSecond,
}

/// Two-arm boundary admission return type for [`BandwidthLimitMode`].
pub type BandwidthLimitModeAdmissionReturn = Result<BandwidthLimitMode, SettingsDeclarationError>;

/// Closed mode tag for `RO-07` idle-CPU limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdleCpuLimitMode {
    /// Uncapped idle CPU (`"unlimited"`, `1_u8`).
    Unlimited,
    /// Bounded integer percentage ceiling (`"bounded_percent"`, `2_u8`).
    BoundedPercent,
}

/// Two-arm boundary admission return type for [`IdleCpuLimitMode`].
pub type IdleCpuLimitModeAdmissionReturn = Result<IdleCpuLimitMode, SettingsDeclarationError>;

/// Closed bounded numeric operational field identifier typing range refusals without raw field strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsBoundFieldKind {
    /// `RO-07` upload/download bandwidth ceiling in bytes per second (`"bandwidth_bytes_per_second"`, `1_u8`).
    BandwidthBytesPerSecond,
    /// `RO-07` idle-CPU integer percentage (`"idle_cpu_percent"`, `2_u8`).
    IdleCpuPercent,
    /// Unprivileged package-host loopback TCP port (`"loopback_port"`, `3_u8`).
    LoopbackPort,
    /// Quorum RPC endpoint count (`"quorum_endpoint_count"`, `4_u8`).
    QuorumEndpointCount,
    /// Per-stage hedged resolution delay in milliseconds (`"hedged_stage_delay_millis"`, `5_u8`).
    HedgedStageDelayMillis,
    /// Per-source hedged resolution deadline in milliseconds (`"hedged_source_deadline_millis"`, `6_u8`).
    HedgedSourceDeadlineMillis,
    /// Stage-5 bounded grant wait in milliseconds (`"hedged_stage_five_grant_wait_millis"`, `7_u8`).
    HedgedStageFiveGrantWaitMillis,
    /// Global swarm peer connection limit (`"max_peer_connections"`, `8_u8`).
    MaxPeerConnections,
    /// Per-swarm peer connection limit (`"max_peers_per_swarm"`, `9_u8`).
    MaxPeersPerSwarm,
    /// Worker pool thread count (`"worker_pool_threads"`, `10_u8`).
    WorkerPoolThreads,
    /// Maximum concurrent daemon jobs (`"max_concurrent_jobs"`, `11_u8`).
    MaxConcurrentJobs,
    /// Pre-parse JSON settings document byte ceiling (`"pre_parse_settings_document_bytes"`, `12_u8`).
    PreParseSettingsDocumentBytes,
    /// Pre-parse daemon IPC frame byte ceiling (`"pre_parse_ipc_frame_bytes"`, `13_u8`).
    PreParseIpcFrameBytes,
    /// Pre-parse loopback package-host request byte ceiling (`"pre_parse_loopback_request_bytes"`, `14_u8`).
    PreParseLoopbackRequestBytes,
    /// Adapter call deadline in milliseconds (`"adapter_deadline_millis"`, `15_u8`).
    AdapterDeadlineMillis,
    /// Adapter maximum retry attempts (`"adapter_retry_attempts"`, `16_u8`).
    AdapterRetryAttempts,
    /// Adapter base retry backoff in milliseconds (`"adapter_retry_backoff_millis"`, `17_u8`).
    AdapterRetryBackoffMillis,
    /// Graceful shutdown drain deadline in milliseconds (`"shutdown_drain_deadline_millis"`, `18_u8`).
    ShutdownDrainDeadlineMillis,
    /// Local metrics retention duration in hours (`"metrics_retention_hours"`, `19_u8`).
    MetricsRetentionHours,
}

/// Two-arm boundary admission return type for [`SettingsBoundFieldKind`].
pub type SettingsBoundFieldKindAdmissionReturn =
    Result<SettingsBoundFieldKind, SettingsDeclarationError>;
