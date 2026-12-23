//! Secret-free typed catalogue defaults (`SettingIdentifier::default_value`) and `build_default_settings_catalogue_snapshot()` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::declaration::{ArtifactUpdateChannel, ArtifactVerifierIdentifier};
use cas_port::declaration::CasQuotaMode;
use custody_port::declaration::{CustodyIdentifier, CustodyRecoveryMode, DeviceRole};
use discovery_port::declaration::DiscoveryIdentifier;
use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
    FirewallPortSelectionMode,
};
use platform_paths_port::declaration::StoreRootKind;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::{RedirectIdentifier, RedirectScope};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostIdentifier, SeedHostQuotaMode, VoluntaryHoldingPolicy,
};
use transport_port::declaration::TransportIdentifier;

use super::interface_constants::DEFAULT_CHAIN_NETWORK_PROFILE;
use super::interface_descriptors::{
    BandwidthLimitDescriptor, IdleCpuLimitDescriptor, SettingDefaultValue,
};
use super::interface_identifiers::{
    InstrumentationLevelIdentifier, LogLevelIdentifier, TraceExportTargetIdentifier,
};
use super::interface_setting_identifiers::{SettingIdentifier, ShippedDefaultKind};

impl SettingIdentifier {
    /// Returns this setting's secret-free `ST-01`/`ST-07` typed [`SettingDefaultValue`] referencing upstream `*-port` identifiers directly.
    #[must_use]
    pub fn default_value(self) -> SettingDefaultValue {
        match self {
            Self::ConfigDirectoryRoot => {
                SettingDefaultValue::StoreRootDefault(StoreRootKind::Config)
            }
            Self::PlaintextCasRoot => {
                SettingDefaultValue::StoreRootDefault(StoreRootKind::PlaintextCas)
            }
            Self::CiphertextStoreRoot => {
                SettingDefaultValue::StoreRootDefault(StoreRootKind::CiphertextStore)
            }
            Self::JobStoreRoot => SettingDefaultValue::StoreRootDefault(StoreRootKind::JobStore),
            Self::LogsAndMetricsRoot => {
                SettingDefaultValue::StoreRootDefault(StoreRootKind::LogsAndMetrics)
            }
            Self::TemporaryRoot => SettingDefaultValue::StoreRootDefault(StoreRootKind::Temporary),
            Self::PlaintextCasQuota => {
                SettingDefaultValue::CasQuotaMode(CasQuotaMode::UnboundedRetention)
            }
            Self::CiphertextStoreCapacity => {
                SettingDefaultValue::SeedHostQuotaMode(SeedHostQuotaMode::Unbounded)
            }
            Self::PinLiveProjectArtifacts
            | Self::WarnBeforeNonReauthorizableEviction
            | Self::PrefetchCiphertextPendingGrants
            | Self::AutomaticGrantRequests
            | Self::ScopedPrivateRegistryPassthrough
            | Self::UpstreamFallbackAllowed
            | Self::FirstFinderBootstrapAllowed
            | Self::SeedingPauseOnBattery
            | Self::SeedingPauseOnMeteredConnection
            | Self::NetworkPeerEncryptionRequired
            | Self::UpdatesAutomaticEnabled => SettingDefaultValue::Bool(true),
            Self::CacheOnlyMode
            | Self::ChainPreferOwnNode
            | Self::PrivacyPreferOwnNodeStateReads => SettingDefaultValue::Bool(false),
            Self::VoluntaryHoldingsPolicy => {
                SettingDefaultValue::VoluntaryHoldingPolicy(VoluntaryHoldingPolicy::OwnClosure)
            }
            Self::ChainNetworkProfile => {
                SettingDefaultValue::ChainNetworkProfile(DEFAULT_CHAIN_NETWORK_PROFILE)
            }
            Self::ChainRpcEndpoints => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::ProviderRpcEndpoints)
            }
            Self::ChainArchiveEndpoint => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::ProviderArchiveEndpoint)
            }
            Self::NetworkContractAddressesAndFreezeRoots => SettingDefaultValue::ShippedDefault(
                ShippedDefaultKind::ReleaseDeploymentContractBindings,
            ),
            Self::RelayerSponsorshipEndpoint => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::ProjectRelayerEndpoint)
            }
            Self::StricterLocalSettlementTier => SettingDefaultValue::StricterSettlementTier(None),
            Self::HedgedResolutionDelaysAndDeadlines => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::HedgedResolutionTiming)
            }
            Self::PackageHostLoopbackPort => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::RandomInstallLoopbackPort)
            }
            Self::PackageManagerRedirectScope => {
                SettingDefaultValue::RedirectScope(RedirectScope::User)
            }
            Self::RedirectedPackageManagers => {
                SettingDefaultValue::RedirectMembers(BTreeSet::from([RedirectIdentifier::Npm]))
            }
            Self::UpstreamRegistryUrl => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::DefaultNpmUpstreamRegistry)
            }
            Self::SeedingUploadBandwidthLimit | Self::SeedingDownloadBandwidthLimit => {
                SettingDefaultValue::BandwidthLimit(BandwidthLimitDescriptor::Unlimited)
            }
            Self::SeedingIdleCpuLimit => {
                SettingDefaultValue::IdleCpuLimit(IdleCpuLimitDescriptor::Unlimited)
            }
            Self::SeedingScheduleWindows => SettingDefaultValue::EmptyScheduleWindows,
            Self::SeedingListeningPortMode => {
                SettingDefaultValue::FirewallPortSelection(FirewallPortSelectionMode::Random)
            }
            Self::SeedingInterfaceScope => {
                SettingDefaultValue::FirewallInterfaceScope(FirewallInterfaceScope::All)
            }
            Self::SeedingPortMappingPolicy => {
                SettingDefaultValue::FirewallPortMappingPolicy(FirewallPortMappingPolicy::On)
            }
            Self::SeedingFirewallConsentPolicy => {
                SettingDefaultValue::FirewallConsentPolicy(FirewallConsentPolicy::Prompt)
            }
            Self::SeedHostMember => SettingDefaultValue::SeedHostMember(SeedHostIdentifier::Owned),
            Self::SeedHostRqbitHttpEndpoint => SettingDefaultValue::NoRqbitEndpoint,
            Self::PerObjectSeedingPolicy => {
                SettingDefaultValue::ObjectSeedingDirective(ObjectSeedingDirective::Seed)
            }
            Self::EnabledTransportMembers => {
                SettingDefaultValue::TransportMembers(BTreeSet::from([TransportIdentifier::Rqbit]))
            }
            Self::EnabledDiscoveryMembers => {
                SettingDefaultValue::DiscoveryMembers(BTreeSet::from(DiscoveryIdentifier::ALL))
            }
            Self::DiscoveryTrackerUrls => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::ProjectTrackerUrls)
            }
            Self::NetworkPeerConnectionLimits => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::PeerConnectionLimits)
            }
            Self::IdentityCustodyMember | Self::PublisherSeedCustody => {
                SettingDefaultValue::CustodyMember(CustodyIdentifier::Keyring)
            }
            Self::IdentityDeviceRole => SettingDefaultValue::DeviceRole(DeviceRole::Root),
            Self::IdentityDevicePairingAction => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::DevicePairingPolicy)
            }
            Self::IdentityExternalWalletProvider => SettingDefaultValue::ExternalWallet(None),
            Self::IdentityRecoveryMethod => {
                SettingDefaultValue::CustodyRecoveryMode(CustodyRecoveryMode::PreserveBindings)
            }
            Self::PublisherIssuancePolicy => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::NotAvailableForSaleIssuance)
            }
            Self::PublisherProofClassPreference => {
                SettingDefaultValue::PublisherProofPreference(PublisherProofIdentifier::Provenance)
            }
            Self::PrivacyInstrumentationLevel => {
                SettingDefaultValue::InstrumentationLevel(InstrumentationLevelIdentifier::LocalOnly)
            }
            Self::PrivacyFirstRunDisclosureReplay => SettingDefaultValue::InformationalAction,
            Self::UpdatesChannel => {
                SettingDefaultValue::UpdateChannel(ArtifactUpdateChannel::Stable)
            }
            Self::UpdatesArtifactVerificationPolicy => {
                SettingDefaultValue::ArtifactVerifierMembers(BTreeSet::from(
                    ArtifactVerifierIdentifier::ALL,
                ))
            }
            Self::ConsentWebsiteAccountLink => SettingDefaultValue::ReservedUnavailable,
            Self::DiagnosticsLogLevel => SettingDefaultValue::LogLevel(LogLevelIdentifier::Info),
            Self::DiagnosticsTraceExportTarget => {
                SettingDefaultValue::TraceExportTarget(TraceExportTargetIdentifier::None)
            }
            Self::DiagnosticsMetricsRetention => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::CollectorMetricsRetention)
            }
            Self::AdvancedWorkerPoolSizes => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::WorkerPoolSizes)
            }
            Self::AdvancedJobConcurrency => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::JobConcurrency)
            }
            Self::AdvancedPreParseIntakeBounds => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::PreParseIntakeBounds)
            }
            Self::AdvancedAdapterDeadlinesAndRetries => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::AdapterDeadlinesAndRetries)
            }
            Self::AdvancedIpcEndpointPath => {
                SettingDefaultValue::ShippedDefault(ShippedDefaultKind::PlatformIpcEndpoint)
            }
        }
    }
}

/// Initializes a complete, deterministic secret-free snapshot mapping every setting in [`SettingIdentifier::ALL`] to its catalogue default (`ST-07`).
#[must_use]
pub fn build_default_settings_catalogue_snapshot()
-> BTreeMap<SettingIdentifier, SettingDefaultValue> {
    let mut snapshot = BTreeMap::new();
    for setting in SettingIdentifier::ALL {
        snapshot.insert(setting, setting.default_value());
    }
    snapshot
}
