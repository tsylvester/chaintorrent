//! Unit tests for `SettingValue::value_domain`, canonical `to_json_value`, `AdmittedSettingsSnapshot::to_json_entries`, and untrusted `SettingValue::try_new` decoding across all `49` value domains in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{ArtifactUpdateChannel, ArtifactVerifierIdentifier};
use cas_port::declaration::{
    CasQuotaBytesConstructorParamsOverrides, CasQuotaFormDescriptor, build_cas_quota_bytes,
};
use chain_port::ledger_views::ChainIdentifier;
use custody_port::declaration::{CustodyIdentifier, CustodyRecoveryMode, DeviceRole};
use discovery_port::declaration::DiscoveryIdentifier;
use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
};
use package_host_port::declaration::{
    CanonicalRegistryHostConstructorParamsOverrides, build_canonical_registry_host,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::{RedirectIdentifier, RedirectScope};
use seed_host_port::declaration::{
    SeedHostCapacityQuotaOverrides, SeedHostIdentifier, SeedHostQuotaMode, VoluntaryHoldingPolicy,
    build_seed_host_capacity_quota,
};
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::ForbiddenSettingKind;
use crate::declaration::{
    AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides, BandwidthLimitDescriptor,
    BytesPerSecondLimitConstructorParamsOverrides, ChainNetworkProfileIdentifier,
    HedgedResolutionTimingConfigConstructorParamsOverrides, IdleCpuLimitDescriptor,
    IdleCpuPercentLimitConstructorParamsOverrides, InstrumentationLevelIdentifier,
    LogLevelIdentifier, PeerConnectionLimitsConfigConstructorParamsOverrides,
    PreParseIntakeBoundsConfigConstructorParamsOverrides, SettingIdentifier,
    SettingValueDomainKind, SettingsLoopbackPortConstructorParamsOverrides,
    TraceExportTargetIdentifier, WorkerPoolSizesConfigConstructorParamsOverrides,
    build_adapter_deadlines_and_retries_config, build_bytes_per_second_limit,
    build_hedged_resolution_timing_config, build_idle_cpu_percent_limit,
    build_peer_connection_limits_config, build_pre_parse_intake_bounds_config,
    build_settings_loopback_port, build_worker_pool_sizes_config,
};
use crate::error::{SettingsDocumentParseFailureKind, SettingsLocalRefusalCause};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

use super::test::expected_setting_local_error;

use super::{
    AdmittedSettingsSnapshotOverrides, PublisherCatalogDisclosureKind, SettingValue,
    SettingValueJsonConstructorParamsOverrides,
    ValidatedDevicePairingPolicyConstructorParamsOverrides,
    ValidatedExplicitFirewallPortRangeConstructorParamsOverrides, ValidatedFirewallPortSelection,
    ValidatedHttpsEndpointUrlConstructorParamsOverrides,
    ValidatedIpcEndpointConfigConstructorParamsOverrides,
    ValidatedJobConcurrencyConstructorParamsOverrides,
    ValidatedMetricsRetentionHoursConstructorParamsOverrides,
    ValidatedNetworkContractBindingsConstructorParamsOverrides,
    ValidatedPerObjectSeedingPolicyConstructorParamsOverrides,
    ValidatedPricedPaymentBindingConstructorParamsOverrides,
    ValidatedPublisherIssuancePolicyConstructorParamsOverrides,
    ValidatedRpcEndpointListConstructorParamsOverrides,
    ValidatedScheduleWindowListConstructorParamsOverrides,
    ValidatedServiceEndpointUrlConstructorParamsOverrides,
    ValidatedStoreRootPathConstructorParamsOverrides,
    ValidatedTraceExportConfigConstructorParamsOverrides,
    ValidatedTrackerUrlListConstructorParamsOverrides, build_admitted_settings_snapshot,
    build_setting_value_json_constructor_params, build_validated_device_pairing_policy,
    build_validated_explicit_firewall_port_range, build_validated_https_endpoint_url,
    build_validated_ipc_endpoint_config, build_validated_job_concurrency,
    build_validated_metrics_retention_hours, build_validated_network_contract_bindings,
    build_validated_per_object_seeding_policy, build_validated_priced_payment_binding,
    build_validated_publisher_issuance_policy, build_validated_rpc_endpoint_list,
    build_validated_schedule_window_list, build_validated_service_endpoint_url,
    build_validated_store_root_path, build_validated_trace_export_config,
    build_validated_tracker_url_list,
};

/// Covers: ST-01, ST-03@v2, ST-08, XA-01, BRANCH-SETTING-VALUE-DOMAIN-PROJECTION, BRANCH-SETTING-VALUE-TO-JSON-CANONICAL, BRANCH-ADMITTED-SNAPSHOT-TO-JSON-ENTRIES, BRANCH-UNTRUSTED-ENTRY-VALUE-DECODE-VALID, BRANCH-UNTRUSTED-ENTRY-VALUE-DECODE-REFUSED
/// Contract: SettingValue::value_domain bijects all 49 variants onto SettingValueDomainKind, SettingValue::to_json_value and SettingValue::try_new round-trip all 49 domains losslessly without secrets, AdmittedSettingsSnapshot::to_json_entries emits ascending SettingIdentifier order, and malformed/secret JSON values fail closed.
/// Arrange: one representative (SettingIdentifier, SettingValue) covering all 49 SettingValueDomainKind variants, a representative AdmittedSettingsSnapshot, and malformed/secret JSON values.
/// Act: evaluate value_domain(), to_json_value(), SettingValue::try_new(), and to_json_entries().
/// Assert: all 49 domains match bijectively and round-trip identically, snapshot entries are strictly ascending and lossless, and malformed/secret JSON inputs fail with expected causes.
#[test]
fn setting_value_covers_all_49_domains_and_lossless_json_round_trip() {
    // Arrange: all 49 domains
    let all_49_samples: Vec<(SettingIdentifier, SettingValue)> = vec![
        (
            SettingIdentifier::PlaintextCasRoot,
            SettingValue::StoreRootPath(build_validated_store_root_path(
                ValidatedStoreRootPathConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::PlaintextCasQuota,
            SettingValue::CasQuota(CasQuotaFormDescriptor::BoundedBytes {
                max_retained_bytes: build_cas_quota_bytes(
                    CasQuotaBytesConstructorParamsOverrides::default(),
                ),
            }),
        ),
        (
            SettingIdentifier::CiphertextStoreCapacity,
            SettingValue::SeedHostQuota(build_seed_host_capacity_quota(
                SeedHostCapacityQuotaOverrides {
                    mode: Some(SeedHostQuotaMode::BoundedBytes),
                    max_bytes: Some(Some(2_048)),
                },
            )),
        ),
        (
            SettingIdentifier::PinLiveProjectArtifacts,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::VoluntaryHoldingsPolicy,
            SettingValue::VoluntaryHoldingPolicy(VoluntaryHoldingPolicy::OwnClosure),
        ),
        (
            SettingIdentifier::ChainNetworkProfile,
            SettingValue::ChainNetworkProfile(ChainNetworkProfileIdentifier::BaseMainnet),
        ),
        (
            SettingIdentifier::ChainRpcEndpoints,
            SettingValue::RpcEndpointList(build_validated_rpc_endpoint_list(
                ValidatedRpcEndpointListConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::ChainArchiveEndpoint,
            SettingValue::EndpointUrl(build_validated_https_endpoint_url(
                ValidatedHttpsEndpointUrlConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::NetworkContractAddressesAndFreezeRoots,
            SettingValue::NetworkContractBindings(build_validated_network_contract_bindings(
                ValidatedNetworkContractBindingsConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::StricterLocalSettlementTier,
            SettingValue::OptionalSettlementTier(Some(SettlementTierIdentifier::Hard)),
        ),
        (
            SettingIdentifier::HedgedResolutionDelaysAndDeadlines,
            SettingValue::HedgedResolutionTiming(build_hedged_resolution_timing_config(
                HedgedResolutionTimingConfigConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::PackageHostLoopbackPort,
            SettingValue::LoopbackPort(build_settings_loopback_port(
                SettingsLoopbackPortConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::PackageManagerRedirectScope,
            SettingValue::RedirectScope(RedirectScope::User),
        ),
        (
            SettingIdentifier::RedirectedPackageManagers,
            SettingValue::RedirectMemberSet(BTreeSet::from([RedirectIdentifier::Npm])),
        ),
        (
            SettingIdentifier::UpstreamRegistryUrl,
            SettingValue::CanonicalRegistryHost(build_canonical_registry_host(
                CanonicalRegistryHostConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::SeedingUploadBandwidthLimit,
            SettingValue::BandwidthLimit(BandwidthLimitDescriptor::BoundedBytesPerSecond {
                max_bytes_per_second: build_bytes_per_second_limit(
                    BytesPerSecondLimitConstructorParamsOverrides::default(),
                ),
            }),
        ),
        (
            SettingIdentifier::SeedingIdleCpuLimit,
            SettingValue::IdleCpuLimit(IdleCpuLimitDescriptor::BoundedPercent {
                max_percent: build_idle_cpu_percent_limit(
                    IdleCpuPercentLimitConstructorParamsOverrides::default(),
                ),
            }),
        ),
        (
            SettingIdentifier::SeedingScheduleWindows,
            SettingValue::ScheduleWindowList(build_validated_schedule_window_list(
                ValidatedScheduleWindowListConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::SeedingListeningPortMode,
            SettingValue::FirewallPortSelection(ValidatedFirewallPortSelection::ExplicitRange {
                range: build_validated_explicit_firewall_port_range(
                    ValidatedExplicitFirewallPortRangeConstructorParamsOverrides::default(),
                ),
            }),
        ),
        (
            SettingIdentifier::SeedingInterfaceScope,
            SettingValue::FirewallInterfaceScope(FirewallInterfaceScope::All),
        ),
        (
            SettingIdentifier::SeedingPortMappingPolicy,
            SettingValue::FirewallPortMappingPolicy(FirewallPortMappingPolicy::Off),
        ),
        (
            SettingIdentifier::SeedingFirewallConsentPolicy,
            SettingValue::FirewallConsentPolicy(FirewallConsentPolicy::Prompt),
        ),
        (
            SettingIdentifier::SeedHostMember,
            SettingValue::SeedHostMember(SeedHostIdentifier::Owned),
        ),
        (
            SettingIdentifier::SeedHostRqbitHttpEndpoint,
            SettingValue::OptionalEndpointUrl(Some(build_validated_service_endpoint_url(
                ValidatedServiceEndpointUrlConstructorParamsOverrides::default(),
            ))),
        ),
        (
            SettingIdentifier::PerObjectSeedingPolicy,
            SettingValue::ObjectSeedingDirective(build_validated_per_object_seeding_policy(
                ValidatedPerObjectSeedingPolicyConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::EnabledTransportMembers,
            SettingValue::TransportMemberSet(BTreeSet::from([TransportIdentifier::Rqbit])),
        ),
        (
            SettingIdentifier::EnabledDiscoveryMembers,
            SettingValue::DiscoveryMemberSet(BTreeSet::from(DiscoveryIdentifier::ALL)),
        ),
        (
            SettingIdentifier::DiscoveryTrackerUrls,
            SettingValue::TrackerUrlList(build_validated_tracker_url_list(
                ValidatedTrackerUrlListConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::NetworkPeerConnectionLimits,
            SettingValue::PeerConnectionLimits(build_peer_connection_limits_config(
                PeerConnectionLimitsConfigConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::IdentityCustodyMember,
            SettingValue::CustodyMember(CustodyIdentifier::Keyring),
        ),
        (
            SettingIdentifier::IdentityDeviceRole,
            SettingValue::DeviceRole(DeviceRole::Root),
        ),
        (
            SettingIdentifier::IdentityDevicePairingAction,
            SettingValue::DevicePairingPolicy(build_validated_device_pairing_policy(
                ValidatedDevicePairingPolicyConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::IdentityExternalWalletProvider,
            SettingValue::OptionalWalletMember(Some(WalletIdentifier::Eip1193)),
        ),
        (
            SettingIdentifier::IdentityRecoveryMethod,
            SettingValue::CustodyRecoveryMode(CustodyRecoveryMode::PreserveBindings),
        ),
        (
            SettingIdentifier::PublisherIssuancePolicy,
            SettingValue::PublisherIssuancePolicy(build_validated_publisher_issuance_policy(
                ValidatedPublisherIssuancePolicyConstructorParamsOverrides {
                    target_chain: Some(ChainIdentifier::ChainPq),
                    available_for_sale: Some(true),
                    disclosure: Some(PublisherCatalogDisclosureKind::ConfidentialEncrypted),
                    base_pricing_policy: Some(None),
                    payment: Some(Some(build_validated_priced_payment_binding(
                        ValidatedPricedPaymentBindingConstructorParamsOverrides::default(),
                    ))),
                    require_per_request_approval: Some(true),
                },
            )),
        ),
        (
            SettingIdentifier::PublisherProofClassPreference,
            SettingValue::PublisherProofPreference(PublisherProofIdentifier::Provenance),
        ),
        (
            SettingIdentifier::PrivacyInstrumentationLevel,
            SettingValue::InstrumentationLevel(InstrumentationLevelIdentifier::LocalOnly),
        ),
        (
            SettingIdentifier::PrivacyFirstRunDisclosureReplay,
            SettingValue::DisclosureReplayAction,
        ),
        (
            SettingIdentifier::UpdatesChannel,
            SettingValue::UpdateChannel(ArtifactUpdateChannel::Stable),
        ),
        (
            SettingIdentifier::UpdatesArtifactVerificationPolicy,
            SettingValue::ArtifactVerifierMemberSet(BTreeSet::from([
                ArtifactVerifierIdentifier::Sigstore,
            ])),
        ),
        (
            SettingIdentifier::ConsentWebsiteAccountLink,
            SettingValue::ReservedUnavailableConsent,
        ),
        (
            SettingIdentifier::DiagnosticsLogLevel,
            SettingValue::LogLevel(LogLevelIdentifier::Info),
        ),
        (
            SettingIdentifier::DiagnosticsTraceExportTarget,
            SettingValue::TraceExportTarget(build_validated_trace_export_config(
                ValidatedTraceExportConfigConstructorParamsOverrides {
                    target: Some(TraceExportTargetIdentifier::OtlpGrpcTls13),
                    tls_profile_form: None,
                    endpoint: None,
                },
            )),
        ),
        (
            SettingIdentifier::DiagnosticsMetricsRetention,
            SettingValue::MetricsRetention(build_validated_metrics_retention_hours(
                ValidatedMetricsRetentionHoursConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::AdvancedWorkerPoolSizes,
            SettingValue::WorkerPoolSizes(build_worker_pool_sizes_config(
                WorkerPoolSizesConfigConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::AdvancedJobConcurrency,
            SettingValue::JobConcurrency(build_validated_job_concurrency(
                ValidatedJobConcurrencyConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::AdvancedPreParseIntakeBounds,
            SettingValue::PreParseIntakeBounds(build_pre_parse_intake_bounds_config(
                PreParseIntakeBoundsConfigConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::AdvancedAdapterDeadlinesAndRetries,
            SettingValue::AdapterDeadlinesAndRetries(build_adapter_deadlines_and_retries_config(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides::default(),
            )),
        ),
        (
            SettingIdentifier::AdvancedIpcEndpointPath,
            SettingValue::IpcEndpointConfig(build_validated_ipc_endpoint_config(
                ValidatedIpcEndpointConfigConstructorParamsOverrides::default(),
            )),
        ),
    ];

    // Act & Assert: all 49 domains covered and round-trip losslessly
    let mut seen_domains = BTreeSet::new();
    for (setting, value) in all_49_samples {
        let domain = value.value_domain();
        assert_eq!(domain, setting.catalogue_entry().value_domain);
        assert!(seen_domains.insert(domain));
        let json_val = value.to_json_value();
        let decoded = SettingValue::try_new(build_setting_value_json_constructor_params(
            &json_val,
            SettingValueJsonConstructorParamsOverrides {
                setting: Some(setting),
            },
        ))
        .expect(
            "canonical to_json_value output must round-trip losslessly via SettingValue::try_new",
        );
        assert_eq!(decoded, value);
    }
    assert_eq!(seen_domains.len(), SettingValueDomainKind::ALL.len());

    // Act & Assert: AdmittedSettingsSnapshot::to_json_entries ascending order & lossless decode
    let snapshot = build_admitted_settings_snapshot(AdmittedSettingsSnapshotOverrides::default());
    let json_entries = snapshot.to_json_entries();
    assert_eq!(json_entries.len(), snapshot.entries().len());
    let mut prev_setting: Option<SettingIdentifier> = None;
    for entry in &json_entries {
        let key_str = entry
            .get("key")
            .and_then(serde_json::Value::as_str)
            .expect("snapshot json entry carries string key");
        let raw_val = entry
            .get("value")
            .expect("snapshot json entry carries value");
        let setting = SettingIdentifier::try_from_name(key_str)
            .expect("snapshot entry key is a canonical SettingIdentifier");
        if let Some(prev) = prev_setting {
            assert!(prev < setting);
        }
        prev_setting = Some(setting);
        let decoded = SettingValue::try_new(build_setting_value_json_constructor_params(
            raw_val,
            SettingValueJsonConstructorParamsOverrides {
                setting: Some(setting),
            },
        ))
        .expect("snapshot entry decodes losslessly");
        assert_eq!(snapshot.get(setting), Some(&decoded));
    }

    // Act & Assert: untrusted malformed / secret / stray-field JSON values refused with whole-error equality
    let wrong_type = serde_json::json!("not_a_bool");
    let wrong_type_err = SettingValue::try_new(build_setting_value_json_constructor_params(
        &wrong_type,
        SettingValueJsonConstructorParamsOverrides {
            setting: Some(SettingIdentifier::PinLiveProjectArtifacts),
        },
    ));
    assert_eq!(
        wrong_type_err,
        Err(expected_setting_local_error(
            SettingIdentifier::PinLiveProjectArtifacts,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(SettingIdentifier::PinLiveProjectArtifacts),
            },
        ))
    );

    let secret_embedded = serde_json::json!({
        "path_syntax": "posix_absolute",
        "path": "/var/ct/cas",
        "holder_seed": "deadbeef"
    });
    let secret_embedded_err = SettingValue::try_new(build_setting_value_json_constructor_params(
        &secret_embedded,
        SettingValueJsonConstructorParamsOverrides {
            setting: Some(SettingIdentifier::PlaintextCasRoot),
        },
    ));
    assert_eq!(
        secret_embedded_err,
        Err(expected_setting_local_error(
            SettingIdentifier::PlaintextCasRoot,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::HolderSeed),
                custody_class: Some(SecretCustodyClass::CustodyProtected),
            },
        ))
    );

    let bad_spelling = serde_json::json!("not_a_log_level");
    let bad_spelling_err = SettingValue::try_new(build_setting_value_json_constructor_params(
        &bad_spelling,
        SettingValueJsonConstructorParamsOverrides {
            setting: Some(SettingIdentifier::DiagnosticsLogLevel),
        },
    ));
    assert_eq!(
        bad_spelling_err,
        Err(expected_setting_local_error(
            SettingIdentifier::DiagnosticsLogLevel,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                setting: Some(SettingIdentifier::DiagnosticsLogLevel),
            },
        ))
    );

    // Stray variant-disallowed fields, embedded secret override keys, credential registry URLs, and confidential paid Base JSON
    let stray_port_field = serde_json::json!({
        "mode": "explicit_port",
        "port": 41000,
        "start_port": 41000
    });
    assert_eq!(
        SettingValue::try_new(build_setting_value_json_constructor_params(
            &stray_port_field,
            SettingValueJsonConstructorParamsOverrides {
                setting: Some(SettingIdentifier::SeedingListeningPortMode),
            },
        )),
        Err(expected_setting_local_error(
            SettingIdentifier::SeedingListeningPortMode,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(SettingIdentifier::SeedingListeningPortMode),
            },
        ))
    );

    let confidential_paid_base_json = serde_json::json!({
        "kind": "base_project_dogfood_flow_proof",
        "base_pricing_policy": "project_dogfood_flow_proof",
        "disclosure": "confidential_encrypted",
        "require_per_request_approval": false
    });
    assert_eq!(
        SettingValue::try_new(build_setting_value_json_constructor_params(
            &confidential_paid_base_json,
            SettingValueJsonConstructorParamsOverrides {
                setting: Some(SettingIdentifier::PublisherIssuancePolicy),
            },
        )),
        Err(expected_setting_local_error(
            SettingIdentifier::PublisherIssuancePolicy,
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::PublishConfidentialPaidCatalogOnBase,
            },
        ))
    );

    let secret_seeding_override = serde_json::json!({
        "default_directive": "seed",
        "overrides": {
            "private_key": {
                "holding_kind": "voluntary",
                "directive": "seed"
            }
        }
    });
    assert_eq!(
        SettingValue::try_new(build_setting_value_json_constructor_params(
            &secret_seeding_override,
            SettingValueJsonConstructorParamsOverrides {
                setting: Some(SettingIdentifier::PerObjectSeedingPolicy),
            },
        )),
        Err(expected_setting_local_error(
            SettingIdentifier::PerObjectSeedingPolicy,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: None,
                custody_class: None,
            },
        ))
    );

    let cred_registry_url = serde_json::json!("https://user:pass@registry.npmjs.org");
    assert_eq!(
        SettingValue::try_new(build_setting_value_json_constructor_params(
            &cred_registry_url,
            SettingValueJsonConstructorParamsOverrides {
                setting: Some(SettingIdentifier::UpstreamRegistryUrl),
            },
        )),
        Err(expected_setting_local_error(
            SettingIdentifier::UpstreamRegistryUrl,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: None,
                custody_class: None,
            },
        ))
    );
} // setting_value_covers_all_49_domains_and_lossless_json_round_trip
