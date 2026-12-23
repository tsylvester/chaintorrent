//! Static `catalogue_entries()` table, `ST-02` store-root bijection (`store_root_kind`, `for_store_root_kind`), and `SettingCatalogueEntry` predicates in [`super`].

use ipc_port::declaration::IpcCallerAuthorityTier;
use platform_paths_port::declaration::StoreRootKind;

use super::interface_constants::SETTINGS_CATALOGUE_COUNT;
use super::interface_descriptors::SettingCatalogueEntry;
use super::interface_identifiers::SettingScopeIdentifier;
use super::interface_setting_identifiers::SettingIdentifier;

impl SettingIdentifier {
    /// Projects this setting bijectively onto its `ST-02` [`StoreRootKind`] when it is one of the six repointable path settings.
    #[must_use]
    pub const fn store_root_kind(self) -> Option<StoreRootKind> {
        match self {
            Self::ConfigDirectoryRoot => Some(StoreRootKind::Config),
            Self::PlaintextCasRoot => Some(StoreRootKind::PlaintextCas),
            Self::CiphertextStoreRoot => Some(StoreRootKind::CiphertextStore),
            Self::JobStoreRoot => Some(StoreRootKind::JobStore),
            Self::LogsAndMetricsRoot => Some(StoreRootKind::LogsAndMetrics),
            Self::TemporaryRoot => Some(StoreRootKind::Temporary),
            Self::PlaintextCasQuota
            | Self::CiphertextStoreCapacity
            | Self::PinLiveProjectArtifacts
            | Self::WarnBeforeNonReauthorizableEviction
            | Self::VoluntaryHoldingsPolicy
            | Self::PrefetchCiphertextPendingGrants
            | Self::AutomaticGrantRequests
            | Self::CacheOnlyMode
            | Self::ChainNetworkProfile
            | Self::ChainRpcEndpoints
            | Self::ChainArchiveEndpoint
            | Self::ChainPreferOwnNode
            | Self::NetworkContractAddressesAndFreezeRoots
            | Self::RelayerSponsorshipEndpoint
            | Self::StricterLocalSettlementTier
            | Self::HedgedResolutionDelaysAndDeadlines
            | Self::PackageHostLoopbackPort
            | Self::PackageManagerRedirectScope
            | Self::RedirectedPackageManagers
            | Self::UpstreamRegistryUrl
            | Self::ScopedPrivateRegistryPassthrough
            | Self::UpstreamFallbackAllowed
            | Self::FirstFinderBootstrapAllowed
            | Self::SeedingUploadBandwidthLimit
            | Self::SeedingDownloadBandwidthLimit
            | Self::SeedingIdleCpuLimit
            | Self::SeedingScheduleWindows
            | Self::SeedingPauseOnBattery
            | Self::SeedingPauseOnMeteredConnection
            | Self::SeedingListeningPortMode
            | Self::SeedingInterfaceScope
            | Self::SeedingPortMappingPolicy
            | Self::SeedingFirewallConsentPolicy
            | Self::SeedHostMember
            | Self::SeedHostRqbitHttpEndpoint
            | Self::PerObjectSeedingPolicy
            | Self::EnabledTransportMembers
            | Self::EnabledDiscoveryMembers
            | Self::DiscoveryTrackerUrls
            | Self::NetworkPeerConnectionLimits
            | Self::NetworkPeerEncryptionRequired
            | Self::IdentityCustodyMember
            | Self::IdentityDeviceRole
            | Self::IdentityDevicePairingAction
            | Self::IdentityExternalWalletProvider
            | Self::IdentityRecoveryMethod
            | Self::PublisherIssuancePolicy
            | Self::PublisherSeedCustody
            | Self::PublisherProofClassPreference
            | Self::PrivacyPreferOwnNodeStateReads
            | Self::PrivacyInstrumentationLevel
            | Self::PrivacyFirstRunDisclosureReplay
            | Self::UpdatesChannel
            | Self::UpdatesAutomaticEnabled
            | Self::UpdatesArtifactVerificationPolicy
            | Self::ConsentWebsiteAccountLink
            | Self::DiagnosticsLogLevel
            | Self::DiagnosticsTraceExportTarget
            | Self::DiagnosticsMetricsRetention
            | Self::AdvancedWorkerPoolSizes
            | Self::AdvancedJobConcurrency
            | Self::AdvancedPreParseIntakeBounds
            | Self::AdvancedAdapterDeadlinesAndRetries
            | Self::AdvancedIpcEndpointPath => None,
        }
    }

    /// Maps each `ST-02` [`StoreRootKind`] bijectively to its unique [`SettingIdentifier`].
    #[must_use]
    pub const fn for_store_root_kind(root: StoreRootKind) -> Self {
        match root {
            StoreRootKind::Config => Self::ConfigDirectoryRoot,
            StoreRootKind::PlaintextCas => Self::PlaintextCasRoot,
            StoreRootKind::CiphertextStore => Self::CiphertextStoreRoot,
            StoreRootKind::JobStore => Self::JobStoreRoot,
            StoreRootKind::LogsAndMetrics => Self::LogsAndMetricsRoot,
            StoreRootKind::Temporary => Self::TemporaryRoot,
        }
    }
}

impl SettingCatalogueEntry {
    /// Returns the required [`IpcCallerAuthorityTier`] from [`ipc_port::declaration`] for mutating this setting (`XA-02`).
    #[must_use]
    pub const fn required_ipc_authority_tier(self) -> IpcCallerAuthorityTier {
        let is_machine_scope = match self.scope {
            SettingScopeIdentifier::Machine => true,
            SettingScopeIdentifier::Identity | SettingScopeIdentifier::Project => false,
        };
        if self.apply_mode.is_mutable() && (is_machine_scope || self.presence_required) {
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
        } else {
            IpcCallerAuthorityTier::ControlPrincipal
        }
    }

    /// Returns `true` when this setting owns one of the six `ST-02` repointable store roots.
    #[must_use]
    pub const fn is_store_root(self) -> bool {
        self.linked_store_root.is_some()
    }

    /// Returns `true` when this setting is linked to a `SI-19`/`SI-20` consent item.
    #[must_use]
    pub const fn is_consent_item(self) -> bool {
        self.linked_consent_item.is_some()
    }
}

const CATALOGUE_ENTRIES: [SettingCatalogueEntry; SETTINGS_CATALOGUE_COUNT] = [
    SettingIdentifier::ConfigDirectoryRoot.catalogue_entry(),
    SettingIdentifier::PlaintextCasRoot.catalogue_entry(),
    SettingIdentifier::CiphertextStoreRoot.catalogue_entry(),
    SettingIdentifier::JobStoreRoot.catalogue_entry(),
    SettingIdentifier::LogsAndMetricsRoot.catalogue_entry(),
    SettingIdentifier::TemporaryRoot.catalogue_entry(),
    SettingIdentifier::PlaintextCasQuota.catalogue_entry(),
    SettingIdentifier::CiphertextStoreCapacity.catalogue_entry(),
    SettingIdentifier::PinLiveProjectArtifacts.catalogue_entry(),
    SettingIdentifier::WarnBeforeNonReauthorizableEviction.catalogue_entry(),
    SettingIdentifier::VoluntaryHoldingsPolicy.catalogue_entry(),
    SettingIdentifier::PrefetchCiphertextPendingGrants.catalogue_entry(),
    SettingIdentifier::AutomaticGrantRequests.catalogue_entry(),
    SettingIdentifier::CacheOnlyMode.catalogue_entry(),
    SettingIdentifier::ChainNetworkProfile.catalogue_entry(),
    SettingIdentifier::ChainRpcEndpoints.catalogue_entry(),
    SettingIdentifier::ChainArchiveEndpoint.catalogue_entry(),
    SettingIdentifier::ChainPreferOwnNode.catalogue_entry(),
    SettingIdentifier::NetworkContractAddressesAndFreezeRoots.catalogue_entry(),
    SettingIdentifier::RelayerSponsorshipEndpoint.catalogue_entry(),
    SettingIdentifier::StricterLocalSettlementTier.catalogue_entry(),
    SettingIdentifier::HedgedResolutionDelaysAndDeadlines.catalogue_entry(),
    SettingIdentifier::PackageHostLoopbackPort.catalogue_entry(),
    SettingIdentifier::PackageManagerRedirectScope.catalogue_entry(),
    SettingIdentifier::RedirectedPackageManagers.catalogue_entry(),
    SettingIdentifier::UpstreamRegistryUrl.catalogue_entry(),
    SettingIdentifier::ScopedPrivateRegistryPassthrough.catalogue_entry(),
    SettingIdentifier::UpstreamFallbackAllowed.catalogue_entry(),
    SettingIdentifier::FirstFinderBootstrapAllowed.catalogue_entry(),
    SettingIdentifier::SeedingUploadBandwidthLimit.catalogue_entry(),
    SettingIdentifier::SeedingDownloadBandwidthLimit.catalogue_entry(),
    SettingIdentifier::SeedingIdleCpuLimit.catalogue_entry(),
    SettingIdentifier::SeedingScheduleWindows.catalogue_entry(),
    SettingIdentifier::SeedingPauseOnBattery.catalogue_entry(),
    SettingIdentifier::SeedingPauseOnMeteredConnection.catalogue_entry(),
    SettingIdentifier::SeedingListeningPortMode.catalogue_entry(),
    SettingIdentifier::SeedingInterfaceScope.catalogue_entry(),
    SettingIdentifier::SeedingPortMappingPolicy.catalogue_entry(),
    SettingIdentifier::SeedingFirewallConsentPolicy.catalogue_entry(),
    SettingIdentifier::SeedHostMember.catalogue_entry(),
    SettingIdentifier::SeedHostRqbitHttpEndpoint.catalogue_entry(),
    SettingIdentifier::PerObjectSeedingPolicy.catalogue_entry(),
    SettingIdentifier::EnabledTransportMembers.catalogue_entry(),
    SettingIdentifier::EnabledDiscoveryMembers.catalogue_entry(),
    SettingIdentifier::DiscoveryTrackerUrls.catalogue_entry(),
    SettingIdentifier::NetworkPeerConnectionLimits.catalogue_entry(),
    SettingIdentifier::NetworkPeerEncryptionRequired.catalogue_entry(),
    SettingIdentifier::IdentityCustodyMember.catalogue_entry(),
    SettingIdentifier::IdentityDeviceRole.catalogue_entry(),
    SettingIdentifier::IdentityDevicePairingAction.catalogue_entry(),
    SettingIdentifier::IdentityExternalWalletProvider.catalogue_entry(),
    SettingIdentifier::IdentityRecoveryMethod.catalogue_entry(),
    SettingIdentifier::PublisherIssuancePolicy.catalogue_entry(),
    SettingIdentifier::PublisherSeedCustody.catalogue_entry(),
    SettingIdentifier::PublisherProofClassPreference.catalogue_entry(),
    SettingIdentifier::PrivacyPreferOwnNodeStateReads.catalogue_entry(),
    SettingIdentifier::PrivacyInstrumentationLevel.catalogue_entry(),
    SettingIdentifier::PrivacyFirstRunDisclosureReplay.catalogue_entry(),
    SettingIdentifier::UpdatesChannel.catalogue_entry(),
    SettingIdentifier::UpdatesAutomaticEnabled.catalogue_entry(),
    SettingIdentifier::UpdatesArtifactVerificationPolicy.catalogue_entry(),
    SettingIdentifier::ConsentWebsiteAccountLink.catalogue_entry(),
    SettingIdentifier::DiagnosticsLogLevel.catalogue_entry(),
    SettingIdentifier::DiagnosticsTraceExportTarget.catalogue_entry(),
    SettingIdentifier::DiagnosticsMetricsRetention.catalogue_entry(),
    SettingIdentifier::AdvancedWorkerPoolSizes.catalogue_entry(),
    SettingIdentifier::AdvancedJobConcurrency.catalogue_entry(),
    SettingIdentifier::AdvancedPreParseIntakeBounds.catalogue_entry(),
    SettingIdentifier::AdvancedAdapterDeadlinesAndRetries.catalogue_entry(),
    SettingIdentifier::AdvancedIpcEndpointPath.catalogue_entry(),
];

/// Returns all `70` declared [`SettingCatalogueEntry`] records in ascending [`SettingIdentifier::ALL`] order (`ST-01`, `IC-04`).
#[must_use]
pub fn catalogue_entries() -> &'static [SettingCatalogueEntry; SETTINGS_CATALOGUE_COUNT] {
    &CATALOGUE_ENTRIES
}
