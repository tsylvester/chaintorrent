//! Unit tests covering closed-set canonical `Ord`, `ALL`, `wire_code`, and `name()` tables in [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{ArtifactUpdateChannel, ArtifactVerifierIdentifier};
use cas_port::declaration::CasQuotaMode;
use custody_port::declaration::{CustodyIdentifier, CustodyRecoveryMode, DeviceRole};
use discovery_port::declaration::DiscoveryIdentifier;
use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
    FirewallPortSelectionMode,
};
use platform_paths_port::declaration::StoreRootKind;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::{RedirectIdentifier, RedirectScope};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostIdentifier, SeedHostQuotaMode, VoluntaryHoldingPolicy,
};
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use super::{
    BandwidthLimitDescriptor, BandwidthLimitMode, BytesPerSecondLimitConstructorParamsOverrides,
    ChainNetworkProfileIdentifier, ConsentItemIdentifier, ConsentTraceOperationKind,
    ForbiddenSettingKind, IdleCpuLimitDescriptor, IdleCpuLimitMode,
    IdleCpuPercentLimitConstructorParamsOverrides, InstrumentationLevelIdentifier,
    LogLevelIdentifier, ProtocolFixedFieldKind, SETTINGS_CATALOGUE_COUNT,
    SettingApplyModeIdentifier, SettingCatalogueEntryOverrides, SettingCategoryIdentifier,
    SettingDefaultValue, SettingExposureIdentifier, SettingIdentifier, SettingScopeIdentifier,
    SettingValueDomainKind, SettingsBoundFieldKind, SettingsDeclarationDomain,
    SettingsDocumentVersion, SettingsSurfaceIdentifier, ShippedDefaultKind,
    TraceExportTargetIdentifier, build_bytes_per_second_limit, build_idle_cpu_percent_limit,
    build_setting_catalogue_entry,
};

fn assert_unit_identifier_order<T>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    assert_eq!(wire_fn(all[0]), 1_u8, "{label}: wire codes start at 1_u8");
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must ascend strictly under Ord"
        );
        assert!(
            wire_fn(pair[0]) < wire_fn(pair[1]),
            "{label}: wire_code must ascend strictly over ALL"
        );
    }
    for (idx, &member) in all.iter().enumerate() {
        let expected_wire =
            u8::try_from(idx.saturating_add(1)).expect("identifier cardinality fits in u8");
        assert_eq!(
            wire_fn(member),
            expected_wire,
            "{label}: wire_code must be contiguous 1_u8..=N_u8"
        );
        let spelling = name_fn(member);
        assert!(!spelling.is_empty(), "{label}: name must be non-empty");
        assert!(
            spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{label}: spelling {spelling} must be lowercase ASCII snake_case"
        );
        assert!(
            seen_names.insert(spelling),
            "{label}: duplicate canonical spelling {spelling}"
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().rev().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered, all, "{label}: BTreeSet order must equal ALL");
}

/// Covers: ST-01, ST-02, ST-07, SI-19, SI-20, IC-04, RO-07, PCN-CACHE-ONLY-MODE, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed-set identifier's ALL slice is strictly ascending under derived Ord and contiguous 1_u8..=N_u8 wire codes matching BTreeSet iteration order, and parameterized descriptors order deterministically by variant then fields.
/// Arrange: ALL slices for all 21 unit closed-set identifiers plus ordered samples of BandwidthLimitDescriptor, IdleCpuLimitDescriptor, SettingCatalogueEntry, and SettingDefaultValue built via test-support builders.
/// Act: check adjacent Ord/wire_code order, BTreeSet iteration order, and parameterized descriptor ordering across reversed BTreeSet insertion.
/// Assert: all 21 unit closed sets satisfy strict Ord, contiguous 1_u8..=N_u8 wire codes, unique snake_case spellings, and SettingIdentifier::ALL length == SETTINGS_CATALOGUE_COUNT (70); parameterized descriptors sort identically to declaration order.
#[test]
fn closed_set_identifiers_and_descriptors_follow_canonical_ord_and_all_order() {
    // Arrange
    let bw_low = build_bytes_per_second_limit(BytesPerSecondLimitConstructorParamsOverrides {
        max_bytes_per_second: Some(2_048),
    });
    let bw_high = build_bytes_per_second_limit(BytesPerSecondLimitConstructorParamsOverrides {
        max_bytes_per_second: Some(4_096),
    });
    let bw_descriptors = [
        BandwidthLimitDescriptor::Unlimited,
        BandwidthLimitDescriptor::BoundedBytesPerSecond {
            max_bytes_per_second: bw_low,
        },
        BandwidthLimitDescriptor::BoundedBytesPerSecond {
            max_bytes_per_second: bw_high,
        },
    ];
    let cpu_low = build_idle_cpu_percent_limit(IdleCpuPercentLimitConstructorParamsOverrides {
        max_percent: Some(10),
    });
    let cpu_high = build_idle_cpu_percent_limit(IdleCpuPercentLimitConstructorParamsOverrides {
        max_percent: Some(50),
    });
    let cpu_descriptors = [
        IdleCpuLimitDescriptor::Unlimited,
        IdleCpuLimitDescriptor::BoundedPercent {
            max_percent: cpu_low,
        },
        IdleCpuLimitDescriptor::BoundedPercent {
            max_percent: cpu_high,
        },
    ];
    let entry_first = build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
        identifier: Some(SettingIdentifier::ConfigDirectoryRoot),
        ..Default::default()
    });
    let entry_second = build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
        identifier: Some(SettingIdentifier::PlaintextCasQuota),
        ..Default::default()
    });
    let entries = [entry_first, entry_second];
    let defaults = [
        SettingDefaultValue::StoreRootDefault(StoreRootKind::Config),
        SettingDefaultValue::CasQuotaMode(CasQuotaMode::UnboundedRetention),
        SettingDefaultValue::SeedHostQuotaMode(SeedHostQuotaMode::Unbounded),
        SettingDefaultValue::Bool(false),
        SettingDefaultValue::Bool(true),
        SettingDefaultValue::VoluntaryHoldingPolicy(VoluntaryHoldingPolicy::OwnClosure),
        SettingDefaultValue::ChainNetworkProfile(ChainNetworkProfileIdentifier::BaseMainnet),
        SettingDefaultValue::StricterSettlementTier(None),
        SettingDefaultValue::StricterSettlementTier(Some(SettlementTierIdentifier::Settled)),
        SettingDefaultValue::RedirectScope(RedirectScope::User),
        SettingDefaultValue::RedirectMembers(BTreeSet::from([RedirectIdentifier::Npm])),
        SettingDefaultValue::BandwidthLimit(BandwidthLimitDescriptor::Unlimited),
        SettingDefaultValue::IdleCpuLimit(IdleCpuLimitDescriptor::Unlimited),
        SettingDefaultValue::EmptyScheduleWindows,
        SettingDefaultValue::FirewallPortSelection(FirewallPortSelectionMode::Random),
        SettingDefaultValue::FirewallInterfaceScope(FirewallInterfaceScope::All),
        SettingDefaultValue::FirewallPortMappingPolicy(FirewallPortMappingPolicy::On),
        SettingDefaultValue::FirewallConsentPolicy(FirewallConsentPolicy::Prompt),
        SettingDefaultValue::SeedHostMember(SeedHostIdentifier::Owned),
        SettingDefaultValue::NoRqbitEndpoint,
        SettingDefaultValue::ObjectSeedingDirective(ObjectSeedingDirective::Seed),
        SettingDefaultValue::TransportMembers(BTreeSet::from([TransportIdentifier::Rqbit])),
        SettingDefaultValue::DiscoveryMembers(BTreeSet::from(DiscoveryIdentifier::ALL)),
        SettingDefaultValue::CustodyMember(CustodyIdentifier::Keyring),
        SettingDefaultValue::DeviceRole(DeviceRole::Root),
        SettingDefaultValue::ExternalWallet(None),
        SettingDefaultValue::ExternalWallet(Some(WalletIdentifier::Eip1193)),
        SettingDefaultValue::CustodyRecoveryMode(CustodyRecoveryMode::PreserveBindings),
        SettingDefaultValue::PublisherProofPreference(PublisherProofIdentifier::Provenance),
        SettingDefaultValue::InstrumentationLevel(InstrumentationLevelIdentifier::LocalOnly),
        SettingDefaultValue::UpdateChannel(ArtifactUpdateChannel::Stable),
        SettingDefaultValue::ArtifactVerifierMembers(BTreeSet::from(
            ArtifactVerifierIdentifier::ALL,
        )),
        SettingDefaultValue::LogLevel(LogLevelIdentifier::Info),
        SettingDefaultValue::TraceExportTarget(TraceExportTargetIdentifier::None),
        SettingDefaultValue::InformationalAction,
        SettingDefaultValue::ReservedUnavailable,
        SettingDefaultValue::ShippedDefault(ShippedDefaultKind::ProviderRpcEndpoints),
        SettingDefaultValue::ShippedDefault(ShippedDefaultKind::PlatformIpcEndpoint),
    ];

    // Act
    let bw_sorted: Vec<_> = bw_descriptors
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cpu_sorted: Vec<_> = cpu_descriptors
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let entry_sorted: Vec<_> = entries
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let default_sorted: Vec<_> = defaults
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_unit_identifier_order(
        "SettingsDeclarationDomain",
        &SettingsDeclarationDomain::ALL,
        SettingsDeclarationDomain::name,
        SettingsDeclarationDomain::wire_code,
    );
    assert_unit_identifier_order(
        "SettingCategoryIdentifier",
        &SettingCategoryIdentifier::ALL,
        SettingCategoryIdentifier::name,
        SettingCategoryIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "SettingScopeIdentifier",
        &SettingScopeIdentifier::ALL,
        SettingScopeIdentifier::name,
        SettingScopeIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "SettingApplyModeIdentifier",
        &SettingApplyModeIdentifier::ALL,
        SettingApplyModeIdentifier::name,
        SettingApplyModeIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "SettingExposureIdentifier",
        &SettingExposureIdentifier::ALL,
        SettingExposureIdentifier::name,
        SettingExposureIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "SettingsSurfaceIdentifier",
        &SettingsSurfaceIdentifier::ALL,
        SettingsSurfaceIdentifier::name,
        SettingsSurfaceIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "ChainNetworkProfileIdentifier",
        &ChainNetworkProfileIdentifier::ALL,
        ChainNetworkProfileIdentifier::name,
        ChainNetworkProfileIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "InstrumentationLevelIdentifier",
        &InstrumentationLevelIdentifier::ALL,
        InstrumentationLevelIdentifier::name,
        InstrumentationLevelIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "TraceExportTargetIdentifier",
        &TraceExportTargetIdentifier::ALL,
        TraceExportTargetIdentifier::name,
        TraceExportTargetIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "LogLevelIdentifier",
        &LogLevelIdentifier::ALL,
        LogLevelIdentifier::name,
        LogLevelIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "ConsentItemIdentifier",
        &ConsentItemIdentifier::ALL,
        ConsentItemIdentifier::name,
        ConsentItemIdentifier::wire_code,
    );
    assert_unit_identifier_order(
        "ConsentTraceOperationKind",
        &ConsentTraceOperationKind::ALL,
        ConsentTraceOperationKind::name,
        ConsentTraceOperationKind::wire_code,
    );
    assert_unit_identifier_order(
        "ForbiddenSettingKind",
        &ForbiddenSettingKind::ALL,
        ForbiddenSettingKind::name,
        ForbiddenSettingKind::wire_code,
    );
    assert_unit_identifier_order(
        "ProtocolFixedFieldKind",
        &ProtocolFixedFieldKind::ALL,
        ProtocolFixedFieldKind::name,
        ProtocolFixedFieldKind::wire_code,
    );
    assert_unit_identifier_order(
        "SettingsDocumentVersion",
        &SettingsDocumentVersion::ALL,
        SettingsDocumentVersion::name,
        SettingsDocumentVersion::wire_code,
    );
    assert_unit_identifier_order(
        "BandwidthLimitMode",
        &BandwidthLimitMode::ALL,
        BandwidthLimitMode::name,
        BandwidthLimitMode::wire_code,
    );
    assert_unit_identifier_order(
        "IdleCpuLimitMode",
        &IdleCpuLimitMode::ALL,
        IdleCpuLimitMode::name,
        IdleCpuLimitMode::wire_code,
    );
    assert_unit_identifier_order(
        "SettingsBoundFieldKind",
        &SettingsBoundFieldKind::ALL,
        SettingsBoundFieldKind::name,
        SettingsBoundFieldKind::wire_code,
    );
    assert_unit_identifier_order(
        "SettingValueDomainKind",
        &SettingValueDomainKind::ALL,
        SettingValueDomainKind::name,
        SettingValueDomainKind::wire_code,
    );
    assert_unit_identifier_order(
        "ShippedDefaultKind",
        &ShippedDefaultKind::ALL,
        ShippedDefaultKind::name,
        ShippedDefaultKind::wire_code,
    );
    assert_unit_identifier_order(
        "SettingIdentifier",
        &SettingIdentifier::ALL,
        SettingIdentifier::name,
        SettingIdentifier::wire_code,
    );
    assert_eq!(SettingIdentifier::ALL.len(), SETTINGS_CATALOGUE_COUNT);
    assert_eq!(bw_sorted, bw_descriptors);
    assert_eq!(cpu_sorted, cpu_descriptors);
    assert_eq!(entry_sorted, entries);
    for pair in defaults.windows(2) {
        assert!(
            pair[0] < pair[1],
            "SettingDefaultValue variants and fields must ascend strictly under Ord"
        );
    }
    assert_eq!(default_sorted, defaults);
} // closed_set_identifiers_and_descriptors_follow_canonical_ord_and_all_order

/// Covers: ST-01, ST-02, ST-07, SI-19, SI-20, IC-04, RO-07, PCN-CACHE-ONLY-MODE, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every unit closed-set identifier's name() and wire_code() match its exact declared lowercase snake_case canonical spelling and 1_u8..=N_u8 wire code.
/// Arrange: ALL arrays across the unit closed-set identifiers owned by this folder.
/// Act: project name() and wire_code() across each identifier's ALL slice.
/// Assert: exact spelling tables match for 19 closed sets, and exact cardinalities plus first/last endpoint spellings and wire codes match for SettingValueDomainKind (49) and SettingIdentifier (70).
#[test]
fn identifier_spellings_and_wire_codes_match_canonical_tables() {
    // Arrange
    let domain_count = SettingsDeclarationDomain::ALL.len();

    // Act
    let domain_names = SettingsDeclarationDomain::ALL.map(SettingsDeclarationDomain::name);
    let category_names = SettingCategoryIdentifier::ALL.map(SettingCategoryIdentifier::name);
    let scope_names = SettingScopeIdentifier::ALL.map(SettingScopeIdentifier::name);
    let apply_names = SettingApplyModeIdentifier::ALL.map(SettingApplyModeIdentifier::name);
    let exposure_names = SettingExposureIdentifier::ALL.map(SettingExposureIdentifier::name);
    let surface_names = SettingsSurfaceIdentifier::ALL.map(SettingsSurfaceIdentifier::name);
    let profile_names = ChainNetworkProfileIdentifier::ALL.map(ChainNetworkProfileIdentifier::name);
    let level_names = InstrumentationLevelIdentifier::ALL.map(InstrumentationLevelIdentifier::name);
    let target_names = TraceExportTargetIdentifier::ALL.map(TraceExportTargetIdentifier::name);
    let log_names = LogLevelIdentifier::ALL.map(LogLevelIdentifier::name);
    let consent_names = ConsentItemIdentifier::ALL.map(ConsentItemIdentifier::name);
    let op_names = ConsentTraceOperationKind::ALL.map(ConsentTraceOperationKind::name);
    let forbidden_names = ForbiddenSettingKind::ALL.map(ForbiddenSettingKind::name);
    let fixed_names = ProtocolFixedFieldKind::ALL.map(ProtocolFixedFieldKind::name);
    let version_names = SettingsDocumentVersion::ALL.map(SettingsDocumentVersion::name);
    let bw_names = BandwidthLimitMode::ALL.map(BandwidthLimitMode::name);
    let cpu_names = IdleCpuLimitMode::ALL.map(IdleCpuLimitMode::name);
    let bound_field_names = SettingsBoundFieldKind::ALL.map(SettingsBoundFieldKind::name);
    let shipped_names = ShippedDefaultKind::ALL.map(ShippedDefaultKind::name);

    // Assert
    assert_eq!(domain_count, 21);
    assert_eq!(
        domain_names,
        [
            "domain",
            "setting",
            "category",
            "scope",
            "apply_mode",
            "exposure",
            "surface",
            "network_profile",
            "instrumentation_level",
            "trace_export_target",
            "log_level",
            "consent_item",
            "consent_trace_operation",
            "forbidden_setting",
            "protocol_fixed_field",
            "document_version",
            "bandwidth_limit_mode",
            "idle_cpu_limit_mode",
            "bound_field",
            "value_domain",
            "shipped_default",
        ]
    );
    assert_eq!(
        category_names,
        [
            "paths",
            "storage",
            "chain",
            "package_host",
            "seeding",
            "network",
            "identity",
            "publisher",
            "privacy",
            "updates",
            "consent",
            "diagnostics",
            "advanced",
        ]
    );
    assert_eq!(scope_names, ["machine", "identity", "project"]);
    assert_eq!(
        apply_names,
        [
            "live",
            "next_job",
            "migration_job",
            "migration_job_with_restart",
            "restart",
            "informational_only",
            "reserved_unavailable",
        ]
    );
    assert_eq!(
        exposure_names,
        [
            "install_and_settings",
            "default_surface",
            "advanced_section",
            "root_device_only",
            "mechanism_only",
            "consent_trace_only_not_editable",
        ]
    );
    assert_eq!(surface_names, ["cli", "desktop", "vscode_extension", "ipc"]);
    assert_eq!(
        profile_names,
        [
            "base_mainnet",
            "base_sepolia",
            "local_anvil",
            "chain_pq_mainnet",
            "chain_pq_testnet",
            "local_chain_pq_devnet",
        ]
    );
    assert_eq!(level_names, ["off", "local_only", "export"]);
    assert_eq!(target_names, ["none", "otlp_grpc_tls13", "otlp_http_tls13"]);
    assert_eq!(log_names, ["error", "warn", "info", "debug", "trace"]);
    assert_eq!(
        consent_names,
        [
            "automatic_grant_requests",
            "ciphertext_prefetch",
            "cache_only_mode",
            "first_run_closure_doubling_disclosure",
            "os_permission_or_firewall",
            "package_manager_redirect",
            "custody_user_presence",
            "recovery_confirmation",
            "paid_dogfood_funding",
            "account_link",
        ]
    );
    assert_eq!(
        op_names,
        [
            "initialize_default",
            "install_consent",
            "update_setting",
            "reset_setting",
            "import_settings",
            "restore_backup",
            "repoint_store_root",
            "replay_disclosure",
            "refused_reserved_account_link_edit",
        ]
    );
    assert_eq!(
        forbidden_names,
        [
            "skip_per_attempt_quorum_view",
            "weaken_deployment_freshness_bound",
            "persist_decrypt_capable_material",
            "disable_hard_zeroization",
            "serve_unverified_ciphertext_plaintext",
            "publish_confidential_paid_catalog_on_base",
            "permit_non_delivery_or_envelopeless_transition",
            "local_deployment_id_choice_or_reuse",
            "enable_classical_only_ecdhe",
            "enable_kyber_draft_tls",
            "enable_zero_rtt_replay",
            "reuse_composite_component_key",
            "apply_outer_fiat_shamir_parallel_repetition",
            "key_replay_protection_on_signature_bytes",
        ]
    );
    assert_eq!(
        fixed_names,
        [
            "piece_group_size",
            "payload_cipher_iv",
            "tau_soft_freshness_window",
            "tau_wallet_freshness_window",
            "deployment_min_settlement_tier",
            "registry_deployment_id",
            "compatibility_suite",
        ]
    );
    assert_eq!(version_names, ["v1"]);
    assert_eq!(bw_names, ["unlimited", "bounded_bytes_per_second"]);
    assert_eq!(cpu_names, ["unlimited", "bounded_percent"]);
    assert_eq!(
        bound_field_names,
        [
            "bandwidth_bytes_per_second",
            "idle_cpu_percent",
            "loopback_port",
            "quorum_endpoint_count",
            "hedged_stage_delay_millis",
            "hedged_source_deadline_millis",
            "hedged_stage_five_grant_wait_millis",
            "max_peer_connections",
            "max_peers_per_swarm",
            "worker_pool_threads",
            "max_concurrent_jobs",
            "pre_parse_settings_document_bytes",
            "pre_parse_ipc_frame_bytes",
            "pre_parse_loopback_request_bytes",
            "adapter_deadline_millis",
            "adapter_retry_attempts",
            "adapter_retry_backoff_millis",
            "shutdown_drain_deadline_millis",
            "metrics_retention_hours",
        ]
    );
    assert_eq!(
        shipped_names,
        [
            "provider_rpc_endpoints",
            "provider_archive_endpoint",
            "release_deployment_contract_bindings",
            "project_relayer_endpoint",
            "hedged_resolution_timing",
            "random_install_loopback_port",
            "default_npm_upstream_registry",
            "project_tracker_urls",
            "peer_connection_limits",
            "device_pairing_policy",
            "not_available_for_sale_issuance",
            "collector_metrics_retention",
            "worker_pool_sizes",
            "job_concurrency",
            "pre_parse_intake_bounds",
            "adapter_deadlines_and_retries",
            "platform_ipc_endpoint",
        ]
    );
    assert_eq!(SettingValueDomainKind::ALL.len(), 49);
    assert_eq!(
        SettingValueDomainKind::StoreRootPath.name(),
        "store_root_path"
    );
    assert_eq!(SettingValueDomainKind::StoreRootPath.wire_code(), 1_u8);
    assert_eq!(
        SettingValueDomainKind::IpcEndpointConfig.name(),
        "ipc_endpoint_config"
    );
    assert_eq!(SettingValueDomainKind::IpcEndpointConfig.wire_code(), 49_u8);
    assert_eq!(SettingIdentifier::ALL.len(), SETTINGS_CATALOGUE_COUNT);
    assert_eq!(
        SettingIdentifier::ConfigDirectoryRoot.name(),
        "config_directory_root"
    );
    assert_eq!(SettingIdentifier::ConfigDirectoryRoot.wire_code(), 1_u8);
    assert_eq!(
        SettingIdentifier::AdvancedIpcEndpointPath.name(),
        "advanced_ipc_endpoint_path"
    );
    assert_eq!(
        SettingIdentifier::AdvancedIpcEndpointPath.wire_code(),
        70_u8
    );
} // identifier_spellings_and_wire_codes_match_canonical_tables
