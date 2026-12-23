//! Implementations for [`CoincidingStoreRootsPair`] and [`SettingsCatalogueFailureContext`] in [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use storage_port::declaration::{StorageRootIdentifier, StorageTableId};

use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
    SettingsSurfaceIdentifier,
};

use super::interface::{
    CoincidingStoreRootsPair, CoincidingStoreRootsPairConstructorParams,
    CoincidingStoreRootsPairTryNewReturn, DistinctStoreRootPair, DistinctStoreRootPairParams,
    ScopedSettingsCatalogueFailureContextParams, SettingsCatalogueFailureContext,
    SettingsCatalogueFailureContextConstructorParams, SettingsCatalogueFailureContextTryNewReturn,
    SettingsCatalogueFailureScope, SettingsErrorConstructionReason,
};

impl CoincidingStoreRootsPair {
    /// Total bijective mapping from each `ST-02` [`StorageRootIdentifier`] to its path [`SettingIdentifier`].
    #[must_use]
    pub const fn setting_for_storage_root(root: StorageRootIdentifier) -> SettingIdentifier {
        match root {
            StorageRootIdentifier::Configuration => SettingIdentifier::ConfigDirectoryRoot,
            StorageRootIdentifier::PlaintextCas => SettingIdentifier::PlaintextCasRoot,
            StorageRootIdentifier::OwnedCiphertext => SettingIdentifier::CiphertextStoreRoot,
            StorageRootIdentifier::JobStore => SettingIdentifier::JobStoreRoot,
            StorageRootIdentifier::LogsAndMetrics => SettingIdentifier::LogsAndMetricsRoot,
            StorageRootIdentifier::Temporary => SettingIdentifier::TemporaryRoot,
        }
    }

    /// Total inverse mapping returning `Some(StorageRootIdentifier)` for the six `ST-02` path settings and `None`
    /// for all sixty-four non-store-root settings.
    #[must_use]
    pub const fn storage_root_for_setting(
        setting: SettingIdentifier,
    ) -> Option<StorageRootIdentifier> {
        match setting {
            SettingIdentifier::ConfigDirectoryRoot => Some(StorageRootIdentifier::Configuration),
            SettingIdentifier::PlaintextCasRoot => Some(StorageRootIdentifier::PlaintextCas),
            SettingIdentifier::CiphertextStoreRoot => Some(StorageRootIdentifier::OwnedCiphertext),
            SettingIdentifier::JobStoreRoot => Some(StorageRootIdentifier::JobStore),
            SettingIdentifier::LogsAndMetricsRoot => Some(StorageRootIdentifier::LogsAndMetrics),
            SettingIdentifier::TemporaryRoot => Some(StorageRootIdentifier::Temporary),
            SettingIdentifier::PlaintextCasQuota
            | SettingIdentifier::CiphertextStoreCapacity
            | SettingIdentifier::PinLiveProjectArtifacts
            | SettingIdentifier::WarnBeforeNonReauthorizableEviction
            | SettingIdentifier::VoluntaryHoldingsPolicy
            | SettingIdentifier::PrefetchCiphertextPendingGrants
            | SettingIdentifier::AutomaticGrantRequests
            | SettingIdentifier::CacheOnlyMode
            | SettingIdentifier::ChainNetworkProfile
            | SettingIdentifier::ChainRpcEndpoints
            | SettingIdentifier::ChainArchiveEndpoint
            | SettingIdentifier::ChainPreferOwnNode
            | SettingIdentifier::NetworkContractAddressesAndFreezeRoots
            | SettingIdentifier::RelayerSponsorshipEndpoint
            | SettingIdentifier::StricterLocalSettlementTier
            | SettingIdentifier::HedgedResolutionDelaysAndDeadlines
            | SettingIdentifier::PackageHostLoopbackPort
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
            | SettingIdentifier::SeedingListeningPortMode
            | SettingIdentifier::SeedingInterfaceScope
            | SettingIdentifier::SeedingPortMappingPolicy
            | SettingIdentifier::SeedingFirewallConsentPolicy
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
            | SettingIdentifier::IdentityRecoveryMethod
            | SettingIdentifier::PublisherIssuancePolicy
            | SettingIdentifier::PublisherSeedCustody
            | SettingIdentifier::PublisherProofClassPreference
            | SettingIdentifier::PrivacyPreferOwnNodeStateReads
            | SettingIdentifier::PrivacyInstrumentationLevel
            | SettingIdentifier::PrivacyFirstRunDisclosureReplay
            | SettingIdentifier::UpdatesChannel
            | SettingIdentifier::UpdatesAutomaticEnabled
            | SettingIdentifier::UpdatesArtifactVerificationPolicy
            | SettingIdentifier::ConsentWebsiteAccountLink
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

    /// Infallibly constructs a canonicalized [`CoincidingStoreRootsPair`] from a closed [`DistinctStoreRootPair`].
    #[must_use]
    pub const fn from_distinct_pair(params: DistinctStoreRootPairParams) -> Self {
        let (lower_root, higher_root) = match params.pair {
            DistinctStoreRootPair::ConfigurationAndPlaintextCas => (
                StorageRootIdentifier::Configuration,
                StorageRootIdentifier::PlaintextCas,
            ),
            DistinctStoreRootPair::ConfigurationAndOwnedCiphertext => (
                StorageRootIdentifier::Configuration,
                StorageRootIdentifier::OwnedCiphertext,
            ),
            DistinctStoreRootPair::ConfigurationAndJobStore => (
                StorageRootIdentifier::Configuration,
                StorageRootIdentifier::JobStore,
            ),
            DistinctStoreRootPair::ConfigurationAndLogsAndMetrics => (
                StorageRootIdentifier::Configuration,
                StorageRootIdentifier::LogsAndMetrics,
            ),
            DistinctStoreRootPair::ConfigurationAndTemporary => (
                StorageRootIdentifier::Configuration,
                StorageRootIdentifier::Temporary,
            ),
            DistinctStoreRootPair::PlaintextCasAndOwnedCiphertext => (
                StorageRootIdentifier::PlaintextCas,
                StorageRootIdentifier::OwnedCiphertext,
            ),
            DistinctStoreRootPair::PlaintextCasAndJobStore => (
                StorageRootIdentifier::PlaintextCas,
                StorageRootIdentifier::JobStore,
            ),
            DistinctStoreRootPair::PlaintextCasAndLogsAndMetrics => (
                StorageRootIdentifier::PlaintextCas,
                StorageRootIdentifier::LogsAndMetrics,
            ),
            DistinctStoreRootPair::PlaintextCasAndTemporary => (
                StorageRootIdentifier::PlaintextCas,
                StorageRootIdentifier::Temporary,
            ),
            DistinctStoreRootPair::OwnedCiphertextAndJobStore => (
                StorageRootIdentifier::OwnedCiphertext,
                StorageRootIdentifier::JobStore,
            ),
            DistinctStoreRootPair::OwnedCiphertextAndLogsAndMetrics => (
                StorageRootIdentifier::OwnedCiphertext,
                StorageRootIdentifier::LogsAndMetrics,
            ),
            DistinctStoreRootPair::OwnedCiphertextAndTemporary => (
                StorageRootIdentifier::OwnedCiphertext,
                StorageRootIdentifier::Temporary,
            ),
            DistinctStoreRootPair::JobStoreAndLogsAndMetrics => (
                StorageRootIdentifier::JobStore,
                StorageRootIdentifier::LogsAndMetrics,
            ),
            DistinctStoreRootPair::JobStoreAndTemporary => (
                StorageRootIdentifier::JobStore,
                StorageRootIdentifier::Temporary,
            ),
            DistinctStoreRootPair::LogsAndMetricsAndTemporary => (
                StorageRootIdentifier::LogsAndMetrics,
                StorageRootIdentifier::Temporary,
            ),
        };
        Self {
            distinct_pair: params.pair,
            lower_root,
            higher_root,
            lower_setting: Self::setting_for_storage_root(lower_root),
            higher_setting: Self::setting_for_storage_root(higher_root),
        }
    }

    /// Validates that two `ST-02` store roots are distinct and canonicalizes them in strictly ascending order.
    pub const fn try_new(
        params: CoincidingStoreRootsPairConstructorParams,
    ) -> CoincidingStoreRootsPairTryNewReturn {
        let pair = match (params.first_root, params.second_root) {
            (StorageRootIdentifier::Configuration, StorageRootIdentifier::Configuration)
            | (StorageRootIdentifier::PlaintextCas, StorageRootIdentifier::PlaintextCas)
            | (StorageRootIdentifier::OwnedCiphertext, StorageRootIdentifier::OwnedCiphertext)
            | (StorageRootIdentifier::JobStore, StorageRootIdentifier::JobStore)
            | (StorageRootIdentifier::LogsAndMetrics, StorageRootIdentifier::LogsAndMetrics)
            | (StorageRootIdentifier::Temporary, StorageRootIdentifier::Temporary) => {
                return Err(
                    SettingsErrorConstructionReason::IdenticalStoreRootsInCollisionPair {
                        root: params.first_root,
                    },
                );
            }
            (StorageRootIdentifier::Configuration, StorageRootIdentifier::PlaintextCas)
            | (StorageRootIdentifier::PlaintextCas, StorageRootIdentifier::Configuration) => {
                DistinctStoreRootPair::ConfigurationAndPlaintextCas
            }
            (StorageRootIdentifier::Configuration, StorageRootIdentifier::OwnedCiphertext)
            | (StorageRootIdentifier::OwnedCiphertext, StorageRootIdentifier::Configuration) => {
                DistinctStoreRootPair::ConfigurationAndOwnedCiphertext
            }
            (StorageRootIdentifier::Configuration, StorageRootIdentifier::JobStore)
            | (StorageRootIdentifier::JobStore, StorageRootIdentifier::Configuration) => {
                DistinctStoreRootPair::ConfigurationAndJobStore
            }
            (StorageRootIdentifier::Configuration, StorageRootIdentifier::LogsAndMetrics)
            | (StorageRootIdentifier::LogsAndMetrics, StorageRootIdentifier::Configuration) => {
                DistinctStoreRootPair::ConfigurationAndLogsAndMetrics
            }
            (StorageRootIdentifier::Configuration, StorageRootIdentifier::Temporary)
            | (StorageRootIdentifier::Temporary, StorageRootIdentifier::Configuration) => {
                DistinctStoreRootPair::ConfigurationAndTemporary
            }
            (StorageRootIdentifier::PlaintextCas, StorageRootIdentifier::OwnedCiphertext)
            | (StorageRootIdentifier::OwnedCiphertext, StorageRootIdentifier::PlaintextCas) => {
                DistinctStoreRootPair::PlaintextCasAndOwnedCiphertext
            }
            (StorageRootIdentifier::PlaintextCas, StorageRootIdentifier::JobStore)
            | (StorageRootIdentifier::JobStore, StorageRootIdentifier::PlaintextCas) => {
                DistinctStoreRootPair::PlaintextCasAndJobStore
            }
            (StorageRootIdentifier::PlaintextCas, StorageRootIdentifier::LogsAndMetrics)
            | (StorageRootIdentifier::LogsAndMetrics, StorageRootIdentifier::PlaintextCas) => {
                DistinctStoreRootPair::PlaintextCasAndLogsAndMetrics
            }
            (StorageRootIdentifier::PlaintextCas, StorageRootIdentifier::Temporary)
            | (StorageRootIdentifier::Temporary, StorageRootIdentifier::PlaintextCas) => {
                DistinctStoreRootPair::PlaintextCasAndTemporary
            }
            (StorageRootIdentifier::OwnedCiphertext, StorageRootIdentifier::JobStore)
            | (StorageRootIdentifier::JobStore, StorageRootIdentifier::OwnedCiphertext) => {
                DistinctStoreRootPair::OwnedCiphertextAndJobStore
            }
            (StorageRootIdentifier::OwnedCiphertext, StorageRootIdentifier::LogsAndMetrics)
            | (StorageRootIdentifier::LogsAndMetrics, StorageRootIdentifier::OwnedCiphertext) => {
                DistinctStoreRootPair::OwnedCiphertextAndLogsAndMetrics
            }
            (StorageRootIdentifier::OwnedCiphertext, StorageRootIdentifier::Temporary)
            | (StorageRootIdentifier::Temporary, StorageRootIdentifier::OwnedCiphertext) => {
                DistinctStoreRootPair::OwnedCiphertextAndTemporary
            }
            (StorageRootIdentifier::JobStore, StorageRootIdentifier::LogsAndMetrics)
            | (StorageRootIdentifier::LogsAndMetrics, StorageRootIdentifier::JobStore) => {
                DistinctStoreRootPair::JobStoreAndLogsAndMetrics
            }
            (StorageRootIdentifier::JobStore, StorageRootIdentifier::Temporary)
            | (StorageRootIdentifier::Temporary, StorageRootIdentifier::JobStore) => {
                DistinctStoreRootPair::JobStoreAndTemporary
            }
            (StorageRootIdentifier::LogsAndMetrics, StorageRootIdentifier::Temporary)
            | (StorageRootIdentifier::Temporary, StorageRootIdentifier::LogsAndMetrics) => {
                DistinctStoreRootPair::LogsAndMetricsAndTemporary
            }
        };
        Ok(Self::from_distinct_pair(DistinctStoreRootPairParams {
            pair,
        }))
    }

    /// Reads the closed [`DistinctStoreRootPair`] identifier for this collision pair.
    #[must_use]
    pub const fn distinct_pair(self) -> DistinctStoreRootPair {
        self.distinct_pair
    }

    /// Reads the lower-ordered colliding [`StorageRootIdentifier`].
    #[must_use]
    pub const fn lower_root(self) -> StorageRootIdentifier {
        self.lower_root
    }

    /// Reads the higher-ordered colliding [`StorageRootIdentifier`].
    #[must_use]
    pub const fn higher_root(self) -> StorageRootIdentifier {
        self.higher_root
    }

    /// Reads the [`SettingIdentifier`] owning `lower_root`.
    #[must_use]
    pub const fn lower_setting(self) -> SettingIdentifier {
        self.lower_setting
    }

    /// Reads the [`SettingIdentifier`] owning `higher_root`.
    #[must_use]
    pub const fn higher_setting(self) -> SettingIdentifier {
        self.higher_setting
    }
}

impl Display for CoincidingStoreRootsPair {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}) coincides with {} ({})",
            self.lower_root.name(),
            self.lower_setting.name(),
            self.higher_root.name(),
            self.higher_setting.name()
        )
    }
}

impl SettingsCatalogueFailureContext {
    /// Validates setting coherence against explicit scope, consent item, and store root while keeping `table_id` independent.
    pub fn try_new(
        params: SettingsCatalogueFailureContextConstructorParams,
    ) -> SettingsCatalogueFailureContextTryNewReturn {
        if let Some(setting) = params.setting {
            let entry = setting.catalogue_entry();
            if let Some(provided_scope) = params.scope
                && entry.scope != provided_scope
            {
                return Err(SettingsErrorConstructionReason::SettingScopeMismatch {
                    setting,
                    expected_scope: entry.scope,
                    provided_scope,
                });
            }
            if let Some(provided_consent_item) = params.consent_item
                && entry.linked_consent_item != Some(provided_consent_item)
            {
                return Err(
                    SettingsErrorConstructionReason::SettingConsentItemMismatch {
                        setting,
                        expected_consent_item: entry.linked_consent_item,
                        provided_consent_item,
                    },
                );
            }
            let expected_store_root = CoincidingStoreRootsPair::storage_root_for_setting(setting);
            if let Some(provided_store_root) = params.store_root
                && expected_store_root != Some(provided_store_root)
            {
                return Err(SettingsErrorConstructionReason::SettingStoreRootMismatch {
                    setting,
                    expected_store_root,
                    provided_store_root,
                });
            }
        }
        Ok(Self {
            setting: params.setting,
            scope: params.scope,
            surface: params.surface,
            consent_item: params.consent_item,
            consent_operation: params.consent_operation,
            store_root: params.store_root,
            table_id: params.table_id,
            stage_idempotency_key: params.stage_idempotency_key,
            fencing_token: params.fencing_token,
        })
    }

    /// Infallibly constructs a coherent [`SettingsCatalogueFailureContext`] from [`ScopedSettingsCatalogueFailureContextParams`].
    #[must_use]
    pub const fn from_scope(params: ScopedSettingsCatalogueFailureContextParams) -> Self {
        let (setting, scope, consent_item, store_root) = match params.scope {
            SettingsCatalogueFailureScope::Unscoped {
                scope,
                consent_item,
                store_root,
            } => (None, scope, consent_item, store_root),
            SettingsCatalogueFailureScope::Setting(setting) => {
                let entry = setting.catalogue_entry();
                (
                    Some(setting),
                    Some(entry.scope),
                    entry.linked_consent_item,
                    CoincidingStoreRootsPair::storage_root_for_setting(setting),
                )
            }
        };
        Self {
            setting,
            scope,
            surface: params.surface,
            consent_item,
            consent_operation: params.consent_operation,
            store_root,
            table_id: params.table_id,
            stage_idempotency_key: params.stage_idempotency_key,
            fencing_token: params.fencing_token,
        }
    }

    /// Reads the optional attributed [`SettingIdentifier`].
    #[must_use]
    pub const fn setting(&self) -> Option<SettingIdentifier> {
        self.setting
    }

    /// Reads the optional attributed [`SettingScopeIdentifier`].
    #[must_use]
    pub const fn scope(&self) -> Option<SettingScopeIdentifier> {
        self.scope
    }

    /// Reads the optional attributed [`SettingsSurfaceIdentifier`].
    #[must_use]
    pub const fn surface(&self) -> Option<SettingsSurfaceIdentifier> {
        self.surface
    }

    /// Reads the optional attributed [`ConsentItemIdentifier`].
    #[must_use]
    pub const fn consent_item(&self) -> Option<ConsentItemIdentifier> {
        self.consent_item
    }

    /// Reads the optional attributed [`ConsentTraceOperationKind`].
    #[must_use]
    pub const fn consent_operation(&self) -> Option<ConsentTraceOperationKind> {
        self.consent_operation
    }

    /// Reads the optional attributed `ST-02` [`StorageRootIdentifier`].
    #[must_use]
    pub const fn store_root(&self) -> Option<StorageRootIdentifier> {
        self.store_root
    }

    /// Reads the optional attributed [`StorageTableId`].
    #[must_use]
    pub const fn table_id(&self) -> Option<StorageTableId> {
        self.table_id
    }

    /// Reads the optional attributed [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<StageIdempotencyKey> {
        self.stage_idempotency_key
    }

    /// Reads the optional attributed [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> Option<FencingToken> {
        self.fencing_token
    }
}

fn write_named_field(
    f: &mut Formatter<'_>,
    wrote_any: &mut bool,
    label: &str,
    value: &str,
) -> std::fmt::Result {
    if *wrote_any {
        f.write_str(", ")?;
    }
    write!(f, "{label}={value}")?;
    *wrote_any = true;
    Ok(())
}

impl Display for SettingsCatalogueFailureContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("SettingsCatalogueFailureContext(")?;
        let mut wrote_any = false;
        if let Some(setting) = self.setting {
            write_named_field(f, &mut wrote_any, "setting", setting.name())?;
        }
        if let Some(scope) = self.scope {
            write_named_field(f, &mut wrote_any, "scope", scope.name())?;
        }
        if let Some(surface) = self.surface {
            write_named_field(f, &mut wrote_any, "surface", surface.name())?;
        }
        if let Some(consent_item) = self.consent_item {
            write_named_field(f, &mut wrote_any, "consent_item", consent_item.name())?;
        }
        if let Some(consent_operation) = self.consent_operation {
            write_named_field(
                f,
                &mut wrote_any,
                "consent_operation",
                consent_operation.name(),
            )?;
        }
        if let Some(store_root) = self.store_root {
            write_named_field(f, &mut wrote_any, "store_root", store_root.name())?;
        }
        if let Some(table_id) = self.table_id {
            write_named_field(f, &mut wrote_any, "table_id", table_id.name())?;
        }
        if let Some(stage_key) = self.stage_idempotency_key {
            write_named_field(
                f,
                &mut wrote_any,
                "idempotency_scope",
                stage_key.scope_kind().name(),
            )?;
        }
        if let Some(token) = self.fencing_token {
            if wrote_any {
                f.write_str(", ")?;
            }
            write!(f, "fencing_token={token}")?;
            wrote_any = true;
        }
        if !wrote_any {
            f.write_str("empty")?;
        }
        f.write_str(")")
    }
}
