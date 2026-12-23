//! Catalogue metadata projection (`SettingIdentifier::catalogue_entry`) in [`super`].

use super::catalogue_entries_meta::{
    linked_consent_item_of, presence_required_of, value_domain_of,
};
use super::interface_descriptors::SettingCatalogueEntry;
use super::interface_identifiers::{
    SettingApplyModeIdentifier, SettingCategoryIdentifier, SettingExposureIdentifier,
    SettingScopeIdentifier,
};
use super::interface_setting_identifiers::SettingIdentifier;

const fn category_of(identifier: SettingIdentifier) -> SettingCategoryIdentifier {
    match identifier {
        SettingIdentifier::ConfigDirectoryRoot
        | SettingIdentifier::PlaintextCasRoot
        | SettingIdentifier::CiphertextStoreRoot
        | SettingIdentifier::JobStoreRoot
        | SettingIdentifier::LogsAndMetricsRoot
        | SettingIdentifier::TemporaryRoot => SettingCategoryIdentifier::Paths,
        SettingIdentifier::PlaintextCasQuota
        | SettingIdentifier::CiphertextStoreCapacity
        | SettingIdentifier::PinLiveProjectArtifacts
        | SettingIdentifier::WarnBeforeNonReauthorizableEviction
        | SettingIdentifier::VoluntaryHoldingsPolicy
        | SettingIdentifier::PrefetchCiphertextPendingGrants => SettingCategoryIdentifier::Storage,
        SettingIdentifier::AutomaticGrantRequests
        | SettingIdentifier::CacheOnlyMode
        | SettingIdentifier::ChainNetworkProfile
        | SettingIdentifier::ChainRpcEndpoints
        | SettingIdentifier::ChainArchiveEndpoint
        | SettingIdentifier::ChainPreferOwnNode
        | SettingIdentifier::NetworkContractAddressesAndFreezeRoots
        | SettingIdentifier::RelayerSponsorshipEndpoint
        | SettingIdentifier::StricterLocalSettlementTier => SettingCategoryIdentifier::Chain,
        SettingIdentifier::HedgedResolutionDelaysAndDeadlines
        | SettingIdentifier::PackageHostLoopbackPort
        | SettingIdentifier::PackageManagerRedirectScope
        | SettingIdentifier::RedirectedPackageManagers
        | SettingIdentifier::UpstreamRegistryUrl
        | SettingIdentifier::ScopedPrivateRegistryPassthrough
        | SettingIdentifier::UpstreamFallbackAllowed
        | SettingIdentifier::FirstFinderBootstrapAllowed => SettingCategoryIdentifier::PackageHost,
        SettingIdentifier::SeedingUploadBandwidthLimit
        | SettingIdentifier::SeedingDownloadBandwidthLimit
        | SettingIdentifier::SeedingIdleCpuLimit
        | SettingIdentifier::SeedingScheduleWindows
        | SettingIdentifier::SeedingPauseOnBattery
        | SettingIdentifier::SeedingPauseOnMeteredConnection
        | SettingIdentifier::SeedingListeningPortMode
        | SettingIdentifier::SeedingInterfaceScope
        | SettingIdentifier::SeedingPortMappingPolicy
        | SettingIdentifier::SeedingFirewallConsentPolicy
        | SettingIdentifier::SeedHostMember
        | SettingIdentifier::SeedHostRqbitHttpEndpoint
        | SettingIdentifier::PerObjectSeedingPolicy => SettingCategoryIdentifier::Seeding,
        SettingIdentifier::EnabledTransportMembers
        | SettingIdentifier::EnabledDiscoveryMembers
        | SettingIdentifier::DiscoveryTrackerUrls
        | SettingIdentifier::NetworkPeerConnectionLimits
        | SettingIdentifier::NetworkPeerEncryptionRequired => SettingCategoryIdentifier::Network,
        SettingIdentifier::IdentityCustodyMember
        | SettingIdentifier::IdentityDeviceRole
        | SettingIdentifier::IdentityDevicePairingAction
        | SettingIdentifier::IdentityExternalWalletProvider
        | SettingIdentifier::IdentityRecoveryMethod => SettingCategoryIdentifier::Identity,
        SettingIdentifier::PublisherIssuancePolicy
        | SettingIdentifier::PublisherSeedCustody
        | SettingIdentifier::PublisherProofClassPreference => SettingCategoryIdentifier::Publisher,
        SettingIdentifier::PrivacyPreferOwnNodeStateReads
        | SettingIdentifier::PrivacyInstrumentationLevel
        | SettingIdentifier::PrivacyFirstRunDisclosureReplay => SettingCategoryIdentifier::Privacy,
        SettingIdentifier::UpdatesChannel
        | SettingIdentifier::UpdatesAutomaticEnabled
        | SettingIdentifier::UpdatesArtifactVerificationPolicy => {
            SettingCategoryIdentifier::Updates
        }
        SettingIdentifier::ConsentWebsiteAccountLink => SettingCategoryIdentifier::Consent,
        SettingIdentifier::DiagnosticsLogLevel
        | SettingIdentifier::DiagnosticsTraceExportTarget
        | SettingIdentifier::DiagnosticsMetricsRetention => SettingCategoryIdentifier::Diagnostics,
        SettingIdentifier::AdvancedWorkerPoolSizes
        | SettingIdentifier::AdvancedJobConcurrency
        | SettingIdentifier::AdvancedPreParseIntakeBounds
        | SettingIdentifier::AdvancedAdapterDeadlinesAndRetries
        | SettingIdentifier::AdvancedIpcEndpointPath => SettingCategoryIdentifier::Advanced,
    }
}

const fn scope_of(identifier: SettingIdentifier) -> SettingScopeIdentifier {
    match identifier {
        SettingIdentifier::PackageManagerRedirectScope
        | SettingIdentifier::RedirectedPackageManagers
        | SettingIdentifier::UpstreamRegistryUrl
        | SettingIdentifier::ScopedPrivateRegistryPassthrough => SettingScopeIdentifier::Project,
        SettingIdentifier::VoluntaryHoldingsPolicy
        | SettingIdentifier::PrefetchCiphertextPendingGrants
        | SettingIdentifier::AutomaticGrantRequests
        | SettingIdentifier::StricterLocalSettlementTier
        | SettingIdentifier::UpstreamFallbackAllowed
        | SettingIdentifier::FirstFinderBootstrapAllowed
        | SettingIdentifier::PerObjectSeedingPolicy
        | SettingIdentifier::IdentityDevicePairingAction
        | SettingIdentifier::IdentityExternalWalletProvider
        | SettingIdentifier::IdentityRecoveryMethod
        | SettingIdentifier::PublisherIssuancePolicy
        | SettingIdentifier::PublisherSeedCustody
        | SettingIdentifier::PublisherProofClassPreference
        | SettingIdentifier::PrivacyPreferOwnNodeStateReads
        | SettingIdentifier::PrivacyInstrumentationLevel
        | SettingIdentifier::ConsentWebsiteAccountLink => SettingScopeIdentifier::Identity,
        SettingIdentifier::ConfigDirectoryRoot
        | SettingIdentifier::PlaintextCasRoot
        | SettingIdentifier::CiphertextStoreRoot
        | SettingIdentifier::JobStoreRoot
        | SettingIdentifier::LogsAndMetricsRoot
        | SettingIdentifier::TemporaryRoot
        | SettingIdentifier::PlaintextCasQuota
        | SettingIdentifier::CiphertextStoreCapacity
        | SettingIdentifier::PinLiveProjectArtifacts
        | SettingIdentifier::WarnBeforeNonReauthorizableEviction
        | SettingIdentifier::CacheOnlyMode
        | SettingIdentifier::ChainNetworkProfile
        | SettingIdentifier::ChainRpcEndpoints
        | SettingIdentifier::ChainArchiveEndpoint
        | SettingIdentifier::ChainPreferOwnNode
        | SettingIdentifier::NetworkContractAddressesAndFreezeRoots
        | SettingIdentifier::RelayerSponsorshipEndpoint
        | SettingIdentifier::HedgedResolutionDelaysAndDeadlines
        | SettingIdentifier::PackageHostLoopbackPort
        | SettingIdentifier::SeedingUploadBandwidthLimit
        | SettingIdentifier::SeedingDownloadBandwidthLimit
        | SettingIdentifier::SeedingIdleCpuLimit
        | SettingIdentifier::SeedingScheduleWindows
        | SettingIdentifier::SeedingPauseOnBattery
        | SettingIdentifier::SeedingPauseOnMeteredConnection
        | SettingIdentifier::SeedingListeningPortMode
        | SettingIdentifier::SeedingInterfaceScope
        | SettingIdentifier::SeedingPortMappingPolicy
        | SettingIdentifier::SeedingFirewallConsentPolicy
        | SettingIdentifier::SeedHostMember
        | SettingIdentifier::SeedHostRqbitHttpEndpoint
        | SettingIdentifier::EnabledTransportMembers
        | SettingIdentifier::EnabledDiscoveryMembers
        | SettingIdentifier::DiscoveryTrackerUrls
        | SettingIdentifier::NetworkPeerConnectionLimits
        | SettingIdentifier::NetworkPeerEncryptionRequired
        | SettingIdentifier::IdentityCustodyMember
        | SettingIdentifier::IdentityDeviceRole
        | SettingIdentifier::PrivacyFirstRunDisclosureReplay
        | SettingIdentifier::UpdatesChannel
        | SettingIdentifier::UpdatesAutomaticEnabled
        | SettingIdentifier::UpdatesArtifactVerificationPolicy
        | SettingIdentifier::DiagnosticsLogLevel
        | SettingIdentifier::DiagnosticsTraceExportTarget
        | SettingIdentifier::DiagnosticsMetricsRetention
        | SettingIdentifier::AdvancedWorkerPoolSizes
        | SettingIdentifier::AdvancedJobConcurrency
        | SettingIdentifier::AdvancedPreParseIntakeBounds
        | SettingIdentifier::AdvancedAdapterDeadlinesAndRetries
        | SettingIdentifier::AdvancedIpcEndpointPath => SettingScopeIdentifier::Machine,
    }
}

const fn apply_mode_of(identifier: SettingIdentifier) -> SettingApplyModeIdentifier {
    match identifier {
        SettingIdentifier::PlaintextCasRoot | SettingIdentifier::CiphertextStoreRoot => {
            SettingApplyModeIdentifier::MigrationJob
        }
        SettingIdentifier::ConfigDirectoryRoot
        | SettingIdentifier::JobStoreRoot
        | SettingIdentifier::LogsAndMetricsRoot
        | SettingIdentifier::TemporaryRoot => SettingApplyModeIdentifier::MigrationJobWithRestart,
        SettingIdentifier::CacheOnlyMode
        | SettingIdentifier::ChainNetworkProfile
        | SettingIdentifier::NetworkContractAddressesAndFreezeRoots
        | SettingIdentifier::PackageHostLoopbackPort
        | SettingIdentifier::SeedingListeningPortMode
        | SettingIdentifier::SeedingInterfaceScope
        | SettingIdentifier::SeedingPortMappingPolicy
        | SettingIdentifier::SeedingFirewallConsentPolicy
        | SettingIdentifier::SeedHostMember
        | SettingIdentifier::SeedHostRqbitHttpEndpoint
        | SettingIdentifier::EnabledTransportMembers
        | SettingIdentifier::EnabledDiscoveryMembers
        | SettingIdentifier::DiscoveryTrackerUrls
        | SettingIdentifier::IdentityCustodyMember
        | SettingIdentifier::IdentityDeviceRole
        | SettingIdentifier::AdvancedWorkerPoolSizes
        | SettingIdentifier::AdvancedJobConcurrency
        | SettingIdentifier::AdvancedPreParseIntakeBounds
        | SettingIdentifier::AdvancedAdapterDeadlinesAndRetries
        | SettingIdentifier::AdvancedIpcEndpointPath => SettingApplyModeIdentifier::Restart,
        SettingIdentifier::PrivacyFirstRunDisclosureReplay => {
            SettingApplyModeIdentifier::InformationalOnly
        }
        SettingIdentifier::ConsentWebsiteAccountLink => {
            SettingApplyModeIdentifier::ReservedUnavailable
        }
        SettingIdentifier::PlaintextCasQuota
        | SettingIdentifier::CiphertextStoreCapacity
        | SettingIdentifier::PinLiveProjectArtifacts
        | SettingIdentifier::WarnBeforeNonReauthorizableEviction
        | SettingIdentifier::VoluntaryHoldingsPolicy
        | SettingIdentifier::PrefetchCiphertextPendingGrants
        | SettingIdentifier::AutomaticGrantRequests
        | SettingIdentifier::ChainRpcEndpoints
        | SettingIdentifier::ChainArchiveEndpoint
        | SettingIdentifier::ChainPreferOwnNode
        | SettingIdentifier::RelayerSponsorshipEndpoint
        | SettingIdentifier::StricterLocalSettlementTier
        | SettingIdentifier::HedgedResolutionDelaysAndDeadlines
        | SettingIdentifier::PackageManagerRedirectScope
        | SettingIdentifier::RedirectedPackageManagers
        | SettingIdentifier::UpstreamRegistryUrl
        | SettingIdentifier::ScopedPrivateRegistryPassthrough
        | SettingIdentifier::UpstreamFallbackAllowed
        | SettingIdentifier::FirstFinderBootstrapAllowed
        | SettingIdentifier::SeedingUploadBandwidthLimit
        | SettingIdentifier::SeedingDownloadBandwidthLimit
        | SettingIdentifier::SeedingIdleCpuLimit
        | SettingIdentifier::SeedingScheduleWindows
        | SettingIdentifier::SeedingPauseOnBattery
        | SettingIdentifier::SeedingPauseOnMeteredConnection
        | SettingIdentifier::PerObjectSeedingPolicy
        | SettingIdentifier::NetworkPeerConnectionLimits
        | SettingIdentifier::NetworkPeerEncryptionRequired
        | SettingIdentifier::IdentityDevicePairingAction
        | SettingIdentifier::IdentityExternalWalletProvider
        | SettingIdentifier::IdentityRecoveryMethod
        | SettingIdentifier::PublisherIssuancePolicy
        | SettingIdentifier::PublisherSeedCustody
        | SettingIdentifier::PublisherProofClassPreference
        | SettingIdentifier::PrivacyPreferOwnNodeStateReads
        | SettingIdentifier::PrivacyInstrumentationLevel
        | SettingIdentifier::UpdatesChannel
        | SettingIdentifier::UpdatesAutomaticEnabled
        | SettingIdentifier::UpdatesArtifactVerificationPolicy
        | SettingIdentifier::DiagnosticsLogLevel
        | SettingIdentifier::DiagnosticsTraceExportTarget
        | SettingIdentifier::DiagnosticsMetricsRetention => SettingApplyModeIdentifier::Live,
    }
}

const fn exposure_of(identifier: SettingIdentifier) -> SettingExposureIdentifier {
    match identifier {
        SettingIdentifier::ConfigDirectoryRoot
        | SettingIdentifier::PlaintextCasRoot
        | SettingIdentifier::CiphertextStoreRoot
        | SettingIdentifier::JobStoreRoot
        | SettingIdentifier::LogsAndMetricsRoot
        | SettingIdentifier::TemporaryRoot
        | SettingIdentifier::PrefetchCiphertextPendingGrants
        | SettingIdentifier::AutomaticGrantRequests
        | SettingIdentifier::CacheOnlyMode
        | SettingIdentifier::PackageHostLoopbackPort
        | SettingIdentifier::PackageManagerRedirectScope
        | SettingIdentifier::RedirectedPackageManagers
        | SettingIdentifier::UpstreamRegistryUrl
        | SettingIdentifier::ScopedPrivateRegistryPassthrough
        | SettingIdentifier::SeedingFirewallConsentPolicy
        | SettingIdentifier::PrivacyFirstRunDisclosureReplay => {
            SettingExposureIdentifier::InstallAndSettings
        }
        SettingIdentifier::ChainNetworkProfile
        | SettingIdentifier::RelayerSponsorshipEndpoint
        | SettingIdentifier::HedgedResolutionDelaysAndDeadlines => {
            SettingExposureIdentifier::AdvancedSection
        }
        SettingIdentifier::IdentityDevicePairingAction => SettingExposureIdentifier::RootDeviceOnly,
        SettingIdentifier::NetworkContractAddressesAndFreezeRoots
        | SettingIdentifier::StricterLocalSettlementTier
        | SettingIdentifier::EnabledTransportMembers
        | SettingIdentifier::NetworkPeerConnectionLimits
        | SettingIdentifier::NetworkPeerEncryptionRequired
        | SettingIdentifier::PublisherIssuancePolicy
        | SettingIdentifier::PublisherSeedCustody
        | SettingIdentifier::PublisherProofClassPreference
        | SettingIdentifier::AdvancedWorkerPoolSizes
        | SettingIdentifier::AdvancedJobConcurrency
        | SettingIdentifier::AdvancedPreParseIntakeBounds
        | SettingIdentifier::AdvancedAdapterDeadlinesAndRetries
        | SettingIdentifier::AdvancedIpcEndpointPath => SettingExposureIdentifier::MechanismOnly,
        SettingIdentifier::ConsentWebsiteAccountLink => {
            SettingExposureIdentifier::ConsentTraceOnlyNotEditable
        }
        SettingIdentifier::PlaintextCasQuota
        | SettingIdentifier::CiphertextStoreCapacity
        | SettingIdentifier::PinLiveProjectArtifacts
        | SettingIdentifier::WarnBeforeNonReauthorizableEviction
        | SettingIdentifier::VoluntaryHoldingsPolicy
        | SettingIdentifier::ChainRpcEndpoints
        | SettingIdentifier::ChainArchiveEndpoint
        | SettingIdentifier::ChainPreferOwnNode
        | SettingIdentifier::UpstreamFallbackAllowed
        | SettingIdentifier::FirstFinderBootstrapAllowed
        | SettingIdentifier::SeedingUploadBandwidthLimit
        | SettingIdentifier::SeedingDownloadBandwidthLimit
        | SettingIdentifier::SeedingIdleCpuLimit
        | SettingIdentifier::SeedingScheduleWindows
        | SettingIdentifier::SeedingPauseOnBattery
        | SettingIdentifier::SeedingPauseOnMeteredConnection
        | SettingIdentifier::SeedingListeningPortMode
        | SettingIdentifier::SeedingInterfaceScope
        | SettingIdentifier::SeedingPortMappingPolicy
        | SettingIdentifier::SeedHostMember
        | SettingIdentifier::SeedHostRqbitHttpEndpoint
        | SettingIdentifier::PerObjectSeedingPolicy
        | SettingIdentifier::EnabledDiscoveryMembers
        | SettingIdentifier::DiscoveryTrackerUrls
        | SettingIdentifier::IdentityCustodyMember
        | SettingIdentifier::IdentityDeviceRole
        | SettingIdentifier::IdentityExternalWalletProvider
        | SettingIdentifier::IdentityRecoveryMethod
        | SettingIdentifier::PrivacyPreferOwnNodeStateReads
        | SettingIdentifier::PrivacyInstrumentationLevel
        | SettingIdentifier::UpdatesChannel
        | SettingIdentifier::UpdatesAutomaticEnabled
        | SettingIdentifier::UpdatesArtifactVerificationPolicy
        | SettingIdentifier::DiagnosticsLogLevel
        | SettingIdentifier::DiagnosticsTraceExportTarget
        | SettingIdentifier::DiagnosticsMetricsRetention => {
            SettingExposureIdentifier::DefaultSurface
        }
    }
}

impl SettingIdentifier {
    /// Projects this setting onto its authoritative [`SettingCatalogueEntry`] (`ST-01`, `ST-02`, `ST-07`, `SI-19`, `SI-20`, `IC-04`, `RO-07`, `PCN-CACHE-ONLY-MODE`).
    #[must_use]
    pub const fn catalogue_entry(self) -> SettingCatalogueEntry {
        SettingCatalogueEntry {
            identifier: self,
            category: category_of(self),
            scope: scope_of(self),
            apply_mode: apply_mode_of(self),
            exposure: exposure_of(self),
            presence_required: presence_required_of(self),
            value_domain: value_domain_of(self),
            linked_consent_item: linked_consent_item_of(self),
            linked_store_root: self.store_root_kind(),
        }
    }
}
