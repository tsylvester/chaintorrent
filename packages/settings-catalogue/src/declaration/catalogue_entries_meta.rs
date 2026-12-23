//! Private `const` metadata projections (`presence_required_of`, `value_domain_of`, and `linked_consent_item_of`) backing `SettingIdentifier::catalogue_entry` in [`super`].

use super::interface_identifiers::ConsentItemIdentifier;
use super::interface_setting_identifiers::{SettingIdentifier, SettingValueDomainKind};

pub(super) const fn presence_required_of(identifier: SettingIdentifier) -> bool {
    match identifier {
        SettingIdentifier::PrefetchCiphertextPendingGrants
        | SettingIdentifier::AutomaticGrantRequests
        | SettingIdentifier::CacheOnlyMode
        | SettingIdentifier::ChainNetworkProfile
        | SettingIdentifier::ChainRpcEndpoints
        | SettingIdentifier::ChainArchiveEndpoint
        | SettingIdentifier::ChainPreferOwnNode
        | SettingIdentifier::NetworkContractAddressesAndFreezeRoots
        | SettingIdentifier::RelayerSponsorshipEndpoint
        | SettingIdentifier::PackageHostLoopbackPort
        | SettingIdentifier::PackageManagerRedirectScope
        | SettingIdentifier::RedirectedPackageManagers
        | SettingIdentifier::UpstreamRegistryUrl
        | SettingIdentifier::ScopedPrivateRegistryPassthrough
        | SettingIdentifier::SeedingListeningPortMode
        | SettingIdentifier::SeedingInterfaceScope
        | SettingIdentifier::SeedingPortMappingPolicy
        | SettingIdentifier::SeedingFirewallConsentPolicy
        | SettingIdentifier::SeedHostMember
        | SettingIdentifier::SeedHostRqbitHttpEndpoint
        | SettingIdentifier::EnabledDiscoveryMembers
        | SettingIdentifier::DiscoveryTrackerUrls
        | SettingIdentifier::IdentityCustodyMember
        | SettingIdentifier::IdentityDeviceRole
        | SettingIdentifier::IdentityDevicePairingAction
        | SettingIdentifier::IdentityExternalWalletProvider
        | SettingIdentifier::IdentityRecoveryMethod
        | SettingIdentifier::PublisherSeedCustody
        | SettingIdentifier::UpdatesChannel
        | SettingIdentifier::UpdatesAutomaticEnabled
        | SettingIdentifier::UpdatesArtifactVerificationPolicy => true,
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
        | SettingIdentifier::VoluntaryHoldingsPolicy
        | SettingIdentifier::StricterLocalSettlementTier
        | SettingIdentifier::HedgedResolutionDelaysAndDeadlines
        | SettingIdentifier::UpstreamFallbackAllowed
        | SettingIdentifier::FirstFinderBootstrapAllowed
        | SettingIdentifier::SeedingUploadBandwidthLimit
        | SettingIdentifier::SeedingDownloadBandwidthLimit
        | SettingIdentifier::SeedingIdleCpuLimit
        | SettingIdentifier::SeedingScheduleWindows
        | SettingIdentifier::SeedingPauseOnBattery
        | SettingIdentifier::SeedingPauseOnMeteredConnection
        | SettingIdentifier::PerObjectSeedingPolicy
        | SettingIdentifier::EnabledTransportMembers
        | SettingIdentifier::NetworkPeerConnectionLimits
        | SettingIdentifier::NetworkPeerEncryptionRequired
        | SettingIdentifier::PublisherIssuancePolicy
        | SettingIdentifier::PublisherProofClassPreference
        | SettingIdentifier::PrivacyPreferOwnNodeStateReads
        | SettingIdentifier::PrivacyInstrumentationLevel
        | SettingIdentifier::PrivacyFirstRunDisclosureReplay
        | SettingIdentifier::ConsentWebsiteAccountLink
        | SettingIdentifier::DiagnosticsLogLevel
        | SettingIdentifier::DiagnosticsTraceExportTarget
        | SettingIdentifier::DiagnosticsMetricsRetention
        | SettingIdentifier::AdvancedWorkerPoolSizes
        | SettingIdentifier::AdvancedJobConcurrency
        | SettingIdentifier::AdvancedPreParseIntakeBounds
        | SettingIdentifier::AdvancedAdapterDeadlinesAndRetries
        | SettingIdentifier::AdvancedIpcEndpointPath => false,
    }
}

pub(super) const fn value_domain_of(identifier: SettingIdentifier) -> SettingValueDomainKind {
    match identifier {
        SettingIdentifier::ConfigDirectoryRoot
        | SettingIdentifier::PlaintextCasRoot
        | SettingIdentifier::CiphertextStoreRoot
        | SettingIdentifier::JobStoreRoot
        | SettingIdentifier::LogsAndMetricsRoot
        | SettingIdentifier::TemporaryRoot => SettingValueDomainKind::StoreRootPath,
        SettingIdentifier::PlaintextCasQuota => SettingValueDomainKind::CasQuota,
        SettingIdentifier::CiphertextStoreCapacity => SettingValueDomainKind::SeedHostQuota,
        SettingIdentifier::PinLiveProjectArtifacts
        | SettingIdentifier::WarnBeforeNonReauthorizableEviction
        | SettingIdentifier::PrefetchCiphertextPendingGrants
        | SettingIdentifier::AutomaticGrantRequests
        | SettingIdentifier::CacheOnlyMode
        | SettingIdentifier::ChainPreferOwnNode
        | SettingIdentifier::ScopedPrivateRegistryPassthrough
        | SettingIdentifier::UpstreamFallbackAllowed
        | SettingIdentifier::FirstFinderBootstrapAllowed
        | SettingIdentifier::SeedingPauseOnBattery
        | SettingIdentifier::SeedingPauseOnMeteredConnection
        | SettingIdentifier::NetworkPeerEncryptionRequired
        | SettingIdentifier::PrivacyPreferOwnNodeStateReads
        | SettingIdentifier::UpdatesAutomaticEnabled => SettingValueDomainKind::BooleanToggle,
        SettingIdentifier::VoluntaryHoldingsPolicy => {
            SettingValueDomainKind::VoluntaryHoldingPolicy
        }
        SettingIdentifier::ChainNetworkProfile => SettingValueDomainKind::ChainNetworkProfile,
        SettingIdentifier::ChainRpcEndpoints => SettingValueDomainKind::RpcEndpointList,
        SettingIdentifier::ChainArchiveEndpoint | SettingIdentifier::RelayerSponsorshipEndpoint => {
            SettingValueDomainKind::EndpointUrl
        }
        SettingIdentifier::NetworkContractAddressesAndFreezeRoots => {
            SettingValueDomainKind::NetworkContractBindings
        }
        SettingIdentifier::StricterLocalSettlementTier => {
            SettingValueDomainKind::OptionalSettlementTier
        }
        SettingIdentifier::HedgedResolutionDelaysAndDeadlines => {
            SettingValueDomainKind::HedgedResolutionTiming
        }
        SettingIdentifier::PackageHostLoopbackPort => SettingValueDomainKind::LoopbackPort,
        SettingIdentifier::PackageManagerRedirectScope => SettingValueDomainKind::RedirectScope,
        SettingIdentifier::RedirectedPackageManagers => SettingValueDomainKind::RedirectMemberSet,
        SettingIdentifier::UpstreamRegistryUrl => SettingValueDomainKind::CanonicalRegistryHost,
        SettingIdentifier::SeedingUploadBandwidthLimit
        | SettingIdentifier::SeedingDownloadBandwidthLimit => {
            SettingValueDomainKind::BandwidthLimit
        }
        SettingIdentifier::SeedingIdleCpuLimit => SettingValueDomainKind::IdleCpuLimit,
        SettingIdentifier::SeedingScheduleWindows => SettingValueDomainKind::ScheduleWindowList,
        SettingIdentifier::SeedingListeningPortMode => {
            SettingValueDomainKind::FirewallPortSelection
        }
        SettingIdentifier::SeedingInterfaceScope => SettingValueDomainKind::FirewallInterfaceScope,
        SettingIdentifier::SeedingPortMappingPolicy => {
            SettingValueDomainKind::FirewallPortMappingPolicy
        }
        SettingIdentifier::SeedingFirewallConsentPolicy => {
            SettingValueDomainKind::FirewallConsentPolicy
        }
        SettingIdentifier::SeedHostMember => SettingValueDomainKind::SeedHostMember,
        SettingIdentifier::SeedHostRqbitHttpEndpoint => SettingValueDomainKind::OptionalEndpointUrl,
        SettingIdentifier::PerObjectSeedingPolicy => SettingValueDomainKind::ObjectSeedingDirective,
        SettingIdentifier::EnabledTransportMembers => SettingValueDomainKind::TransportMemberSet,
        SettingIdentifier::EnabledDiscoveryMembers => SettingValueDomainKind::DiscoveryMemberSet,
        SettingIdentifier::DiscoveryTrackerUrls => SettingValueDomainKind::TrackerUrlList,
        SettingIdentifier::NetworkPeerConnectionLimits => {
            SettingValueDomainKind::PeerConnectionLimits
        }
        SettingIdentifier::IdentityCustodyMember | SettingIdentifier::PublisherSeedCustody => {
            SettingValueDomainKind::CustodyMember
        }
        SettingIdentifier::IdentityDeviceRole => SettingValueDomainKind::DeviceRole,
        SettingIdentifier::IdentityDevicePairingAction => {
            SettingValueDomainKind::DevicePairingPolicy
        }
        SettingIdentifier::IdentityExternalWalletProvider => {
            SettingValueDomainKind::OptionalWalletMember
        }
        SettingIdentifier::IdentityRecoveryMethod => SettingValueDomainKind::CustodyRecoveryMode,
        SettingIdentifier::PublisherIssuancePolicy => {
            SettingValueDomainKind::PublisherIssuancePolicy
        }
        SettingIdentifier::PublisherProofClassPreference => {
            SettingValueDomainKind::PublisherProofPreference
        }
        SettingIdentifier::PrivacyInstrumentationLevel => {
            SettingValueDomainKind::InstrumentationLevel
        }
        SettingIdentifier::PrivacyFirstRunDisclosureReplay => {
            SettingValueDomainKind::DisclosureReplayAction
        }
        SettingIdentifier::UpdatesChannel => SettingValueDomainKind::UpdateChannel,
        SettingIdentifier::UpdatesArtifactVerificationPolicy => {
            SettingValueDomainKind::ArtifactVerifierMemberSet
        }
        SettingIdentifier::ConsentWebsiteAccountLink => {
            SettingValueDomainKind::ReservedUnavailableConsent
        }
        SettingIdentifier::DiagnosticsLogLevel => SettingValueDomainKind::LogLevel,
        SettingIdentifier::DiagnosticsTraceExportTarget => {
            SettingValueDomainKind::TraceExportTarget
        }
        SettingIdentifier::DiagnosticsMetricsRetention => SettingValueDomainKind::MetricsRetention,
        SettingIdentifier::AdvancedWorkerPoolSizes => SettingValueDomainKind::WorkerPoolSizes,
        SettingIdentifier::AdvancedJobConcurrency => SettingValueDomainKind::JobConcurrency,
        SettingIdentifier::AdvancedPreParseIntakeBounds => {
            SettingValueDomainKind::PreParseIntakeBounds
        }
        SettingIdentifier::AdvancedAdapterDeadlinesAndRetries => {
            SettingValueDomainKind::AdapterDeadlinesAndRetries
        }
        SettingIdentifier::AdvancedIpcEndpointPath => SettingValueDomainKind::IpcEndpointConfig,
    }
}

pub(super) const fn linked_consent_item_of(
    identifier: SettingIdentifier,
) -> Option<ConsentItemIdentifier> {
    match identifier {
        SettingIdentifier::PrefetchCiphertextPendingGrants => {
            Some(ConsentItemIdentifier::CiphertextPrefetch)
        }
        SettingIdentifier::AutomaticGrantRequests => {
            Some(ConsentItemIdentifier::AutomaticGrantRequests)
        }
        SettingIdentifier::CacheOnlyMode => Some(ConsentItemIdentifier::CacheOnlyMode),
        SettingIdentifier::PackageManagerRedirectScope => {
            Some(ConsentItemIdentifier::PackageManagerRedirect)
        }
        SettingIdentifier::SeedingFirewallConsentPolicy => {
            Some(ConsentItemIdentifier::OsPermissionOrFirewall)
        }
        SettingIdentifier::IdentityRecoveryMethod => {
            Some(ConsentItemIdentifier::RecoveryConfirmation)
        }
        SettingIdentifier::PrivacyFirstRunDisclosureReplay => {
            Some(ConsentItemIdentifier::FirstRunClosureDoublingDisclosure)
        }
        SettingIdentifier::ConsentWebsiteAccountLink => Some(ConsentItemIdentifier::AccountLink),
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
        | SettingIdentifier::VoluntaryHoldingsPolicy
        | SettingIdentifier::ChainNetworkProfile
        | SettingIdentifier::ChainRpcEndpoints
        | SettingIdentifier::ChainArchiveEndpoint
        | SettingIdentifier::ChainPreferOwnNode
        | SettingIdentifier::NetworkContractAddressesAndFreezeRoots
        | SettingIdentifier::RelayerSponsorshipEndpoint
        | SettingIdentifier::StricterLocalSettlementTier
        | SettingIdentifier::HedgedResolutionDelaysAndDeadlines
        | SettingIdentifier::PackageHostLoopbackPort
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
        | SettingIdentifier::SeedingListeningPortMode
        | SettingIdentifier::SeedingInterfaceScope
        | SettingIdentifier::SeedingPortMappingPolicy
        | SettingIdentifier::SeedHostMember
        | SettingIdentifier::SeedHostRqbitHttpEndpoint
        | SettingIdentifier::PerObjectSeedingPolicy
        | SettingIdentifier::EnabledTransportMembers
        | SettingIdentifier::EnabledDiscoveryMembers
        | SettingIdentifier::DiscoveryTrackerUrls
        | SettingIdentifier::NetworkPeerConnectionLimits
        | SettingIdentifier::NetworkPeerEncryptionRequired
        | SettingIdentifier::IdentityCustodyMember
        | SettingIdentifier::IdentityDeviceRole
        | SettingIdentifier::IdentityDevicePairingAction
        | SettingIdentifier::IdentityExternalWalletProvider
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
        | SettingIdentifier::DiagnosticsMetricsRetention
        | SettingIdentifier::AdvancedWorkerPoolSizes
        | SettingIdentifier::AdvancedJobConcurrency
        | SettingIdentifier::AdvancedPreParseIntakeBounds
        | SettingIdentifier::AdvancedAdapterDeadlinesAndRetries
        | SettingIdentifier::AdvancedIpcEndpointPath => None,
    }
}
