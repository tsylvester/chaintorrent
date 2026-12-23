//! Unit tests covering `SettingIdentifier` catalogue entries, `ST-02` store-root bijection, secret-free defaults, `SettingCatalogueEntry` predicates, standalone entrypoints, and standalone function mocks in [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{ArtifactUpdateChannel, ArtifactVerifierIdentifier};
use cas_port::declaration::CasQuotaMode;
use custody_port::declaration::{CustodyIdentifier, CustodyRecoveryMode, DeviceRole};
use discovery_port::declaration::DiscoveryIdentifier;
use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
    FirewallPortSelectionMode,
};
use ipc_port::declaration::IpcCallerAuthorityTier;
use platform_paths_port::declaration::{ST02_STORE_ROOT_COUNT, StoreRootKind};
use publisher_proof_port::declaration::PublisherProofIdentifier;
use redirect_port::declaration::{RedirectIdentifier, RedirectScope};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostIdentifier, SeedHostQuotaMode, VoluntaryHoldingPolicy,
};
use transport_port::declaration::TransportIdentifier;

use super::{
    BandwidthLimitDescriptor, BuildDefaultSettingsCatalogueSnapshotFn, CatalogueEntriesFn,
    ChainNetworkProfileIdentifier, ConsentItemIdentifier, DEFAULT_CHAIN_NETWORK_PROFILE,
    IdleCpuLimitDescriptor, InstrumentationLevelIdentifier, LogLevelIdentifier,
    SETTINGS_CATALOGUE_COUNT, SettingApplyModeIdentifier, SettingCatalogueEntryOverrides,
    SettingCategoryIdentifier, SettingDefaultValue, SettingExposureIdentifier, SettingIdentifier,
    SettingScopeIdentifier, SettingValueDomainKind, ShippedDefaultKind,
    TraceExportTargetIdentifier, build_default_settings_catalogue_snapshot,
    build_setting_catalogue_entry, catalogue_entries,
    mock_build_default_settings_catalogue_snapshot, mock_catalogue_entries,
};

/// Covers: ST-01, ST-02, ST-07, SI-19, SI-20, IC-04, RO-07, PCN-CACHE-ONLY-MODE, BRANCH-SETTING-CATALOGUE-ENTRY-LOOKUP, BRANCH-CATALOGUE-ALL-ENTRIES
/// Contract: SettingIdentifier::catalogue_entry returns a consistent SettingCatalogueEntry for every setting in SettingIdentifier::ALL covering all 13 categories, all 49 value domains, and all 8 linked consent items, and catalogue_entries() returns all 70 entries aligned index-for-index with SettingIdentifier::ALL.
/// Arrange: SettingIdentifier::ALL and catalogue_entries() / mock_catalogue_entries function pointer.
/// Act: inspect every entry in catalogue_entries(), compare index-for-index against SettingIdentifier::catalogue_entry(), and collect covered categories, domains, and consent links.
/// Assert: catalogue_entries() length is SETTINGS_CATALOGUE_COUNT (70), index-aligned with SettingIdentifier::ALL, covers all 13 categories and all 49 value domains, aligns consent-item linkage bidirectionally with ConsentItemIdentifier::linked_setting(), and mock_catalogue_entries matches CatalogueEntriesFn and returns identical entries.
#[test]
fn catalogue_entries_align_with_setting_identifier_and_cover_every_domain() {
    // Arrange
    let entries_fn: CatalogueEntriesFn = mock_catalogue_entries;

    // Act
    let entries = catalogue_entries();
    let mock_entries = entries_fn();
    let looked_up: Vec<_> = SettingIdentifier::ALL
        .iter()
        .map(|&setting| (setting, setting.catalogue_entry()))
        .collect();
    let mut categories = BTreeSet::new();
    let mut domains = BTreeSet::new();
    let mut consent_links = Vec::new();
    for (_, entry) in &looked_up {
        categories.insert(entry.category);
        domains.insert(entry.value_domain);
        if let Some(consent) = entry.linked_consent_item {
            consent_links.push((consent, entry.identifier));
        }
    }

    // Assert
    assert_eq!(entries.len(), SETTINGS_CATALOGUE_COUNT);
    assert_eq!(mock_entries, entries);
    for (idx, &(setting, entry)) in looked_up.iter().enumerate() {
        assert_eq!(
            entries[idx], entry,
            "entry {idx} must match SettingIdentifier::catalogue_entry()"
        );
        assert_eq!(entry.identifier, setting);
    }
    let mut unique_consents = BTreeSet::new();
    for (consent, setting) in consent_links {
        assert_eq!(
            consent.linked_setting(),
            Some(setting),
            "consent link must be bidirectional for {}",
            setting.name()
        );
        assert!(
            unique_consents.insert(consent),
            "each consent item must link to at most one setting"
        );
    }
    assert_eq!(
        categories,
        BTreeSet::from(SettingCategoryIdentifier::ALL),
        "all 13 categories must be populated"
    );
    assert_eq!(
        domains,
        BTreeSet::from(SettingValueDomainKind::ALL),
        "all 49 value domains must be used across the 70 settings"
    );
    assert_eq!(unique_consents.len(), 8);
    assert_eq!(
        SettingIdentifier::ConsentWebsiteAccountLink
            .catalogue_entry()
            .apply_mode,
        SettingApplyModeIdentifier::ReservedUnavailable
    );
    assert_eq!(
        SettingIdentifier::ConsentWebsiteAccountLink
            .catalogue_entry()
            .exposure,
        SettingExposureIdentifier::ConsentTraceOnlyNotEditable
    );
    assert_eq!(
        SettingIdentifier::PrivacyFirstRunDisclosureReplay
            .catalogue_entry()
            .apply_mode,
        SettingApplyModeIdentifier::InformationalOnly
    );
} // catalogue_entries_align_with_setting_identifier_and_cover_every_domain

/// Covers: ST-02, BRANCH-SETTING-STORE-ROOT-SOME, BRANCH-SETTING-STORE-ROOT-NONE, BRANCH-SETTING-FOR-STORE-ROOT-BIJECTION
/// Contract: the six Paths settings project bijectively onto StoreRootKind::ALL via store_root_kind() and for_store_root_kind(), and every other SettingIdentifier returns None from store_root_kind().
/// Arrange: StoreRootKind::ALL (6 variants) and SettingIdentifier::ALL (70 variants).
/// Act: invoke for_store_root_kind on all 6 StoreRootKind variants and store_root_kind on all 70 SettingIdentifier variants.
/// Assert: exactly 6 settings return Some(root), each round-trips through for_store_root_kind(root).store_root_kind() == Some(root) and matches catalogue_entry().linked_store_root, and all 64 other settings return None.
#[test]
fn store_root_projection_is_bijective_over_all_six_st02_roots() {
    // Arrange
    let roots = StoreRootKind::ALL;

    // Act
    let mapped_pairs: Vec<_> = roots
        .iter()
        .map(|&root| {
            let setting = SettingIdentifier::for_store_root_kind(root);
            (
                root,
                setting,
                setting.store_root_kind(),
                setting.catalogue_entry(),
            )
        })
        .collect();
    let mapped_settings: BTreeSet<_> = mapped_pairs.iter().map(|&(_, s, _, _)| s).collect();
    let non_root_count = SettingIdentifier::ALL
        .iter()
        .filter(|setting| setting.store_root_kind().is_none())
        .count();

    // Assert
    for (root, _, roundtripped, entry) in mapped_pairs {
        assert_eq!(roundtripped, Some(root));
        assert_eq!(entry.linked_store_root, Some(root));
        assert_eq!(entry.category, SettingCategoryIdentifier::Paths);
    }
    assert_eq!(mapped_settings.len(), ST02_STORE_ROOT_COUNT);
    assert_eq!(
        non_root_count,
        SETTINGS_CATALOGUE_COUNT - ST02_STORE_ROOT_COUNT
    );
    assert_eq!(
        SettingIdentifier::ConfigDirectoryRoot.store_root_kind(),
        Some(StoreRootKind::Config)
    );
    assert_eq!(
        SettingIdentifier::PlaintextCasRoot.store_root_kind(),
        Some(StoreRootKind::PlaintextCas)
    );
    assert_eq!(
        SettingIdentifier::CiphertextStoreRoot.store_root_kind(),
        Some(StoreRootKind::CiphertextStore)
    );
    assert_eq!(
        SettingIdentifier::JobStoreRoot.store_root_kind(),
        Some(StoreRootKind::JobStore)
    );
    assert_eq!(
        SettingIdentifier::LogsAndMetricsRoot.store_root_kind(),
        Some(StoreRootKind::LogsAndMetrics)
    );
    assert_eq!(
        SettingIdentifier::TemporaryRoot.store_root_kind(),
        Some(StoreRootKind::Temporary)
    );
    assert_eq!(SettingIdentifier::CacheOnlyMode.store_root_kind(), None);
} // store_root_projection_is_bijective_over_all_six_st02_roots

/// Covers: ST-01, ST-02, ST-07, SI-19, SI-20, RO-07, PCN-CACHE-ONLY-MODE, BRANCH-SETTING-DEFAULT-VALUE, BRANCH-CATALOGUE-DEFAULT-SNAPSHOT
/// Contract: SettingIdentifier::default_value() and build_default_settings_catalogue_snapshot() produce the exact secret-free ST-01/ST-07 typed defaults across all 70 settings, referencing upstream family-port identifiers directly.
/// Arrange: build_default_settings_catalogue_snapshot() and mock_build_default_settings_catalogue_snapshot function pointer.
/// Act: build the default snapshot, verify every key against SettingIdentifier::default_value(), and check every specific shipped default.
/// Assert: snapshot contains all 70 settings, matches mock_build_default_settings_catalogue_snapshot, covers every ShippedDefaultKind, and matches every documented upstream identifier and boolean default.
#[test]
fn default_settings_snapshot_populates_all_seventy_secret_free_defaults() {
    // Arrange
    let snapshot_fn: BuildDefaultSettingsCatalogueSnapshotFn =
        mock_build_default_settings_catalogue_snapshot;

    // Act
    let snapshot = build_default_settings_catalogue_snapshot();
    let mock_snapshot = snapshot_fn();
    let shipped_defaults: BTreeSet<_> = snapshot
        .values()
        .filter_map(|value| match value {
            SettingDefaultValue::ShippedDefault(kind) => Some(*kind),
            SettingDefaultValue::StoreRootDefault(_)
            | SettingDefaultValue::CasQuotaMode(_)
            | SettingDefaultValue::SeedHostQuotaMode(_)
            | SettingDefaultValue::Bool(_)
            | SettingDefaultValue::VoluntaryHoldingPolicy(_)
            | SettingDefaultValue::ChainNetworkProfile(_)
            | SettingDefaultValue::StricterSettlementTier(_)
            | SettingDefaultValue::RedirectScope(_)
            | SettingDefaultValue::RedirectMembers(_)
            | SettingDefaultValue::BandwidthLimit(_)
            | SettingDefaultValue::IdleCpuLimit(_)
            | SettingDefaultValue::EmptyScheduleWindows
            | SettingDefaultValue::FirewallPortSelection(_)
            | SettingDefaultValue::FirewallInterfaceScope(_)
            | SettingDefaultValue::FirewallPortMappingPolicy(_)
            | SettingDefaultValue::FirewallConsentPolicy(_)
            | SettingDefaultValue::SeedHostMember(_)
            | SettingDefaultValue::NoRqbitEndpoint
            | SettingDefaultValue::ObjectSeedingDirective(_)
            | SettingDefaultValue::TransportMembers(_)
            | SettingDefaultValue::DiscoveryMembers(_)
            | SettingDefaultValue::CustodyMember(_)
            | SettingDefaultValue::DeviceRole(_)
            | SettingDefaultValue::ExternalWallet(_)
            | SettingDefaultValue::CustodyRecoveryMode(_)
            | SettingDefaultValue::PublisherProofPreference(_)
            | SettingDefaultValue::InstrumentationLevel(_)
            | SettingDefaultValue::UpdateChannel(_)
            | SettingDefaultValue::ArtifactVerifierMembers(_)
            | SettingDefaultValue::LogLevel(_)
            | SettingDefaultValue::TraceExportTarget(_)
            | SettingDefaultValue::InformationalAction
            | SettingDefaultValue::ReservedUnavailable => None,
        })
        .collect();

    // Assert
    assert_eq!(snapshot.len(), SETTINGS_CATALOGUE_COUNT);
    assert_eq!(mock_snapshot, snapshot);
    assert_eq!(shipped_defaults, BTreeSet::from(ShippedDefaultKind::ALL));
    assert_eq!(
        DEFAULT_CHAIN_NETWORK_PROFILE,
        ChainNetworkProfileIdentifier::BaseMainnet
    );
    let expected_roots = [
        (
            SettingIdentifier::ConfigDirectoryRoot,
            StoreRootKind::Config,
        ),
        (
            SettingIdentifier::PlaintextCasRoot,
            StoreRootKind::PlaintextCas,
        ),
        (
            SettingIdentifier::CiphertextStoreRoot,
            StoreRootKind::CiphertextStore,
        ),
        (SettingIdentifier::JobStoreRoot, StoreRootKind::JobStore),
        (
            SettingIdentifier::LogsAndMetricsRoot,
            StoreRootKind::LogsAndMetrics,
        ),
        (SettingIdentifier::TemporaryRoot, StoreRootKind::Temporary),
    ];
    for (setting, root) in expected_roots {
        let expected_value = SettingDefaultValue::StoreRootDefault(root);
        assert_eq!(
            snapshot.get(&setting),
            Some(&expected_value),
            "{}",
            setting.name()
        );
        assert_eq!(
            setting.default_value(),
            expected_value,
            "{}",
            setting.name()
        );
    }
    let expected_bools = [
        (SettingIdentifier::PinLiveProjectArtifacts, true),
        (SettingIdentifier::WarnBeforeNonReauthorizableEviction, true),
        (SettingIdentifier::PrefetchCiphertextPendingGrants, true),
        (SettingIdentifier::AutomaticGrantRequests, true),
        (SettingIdentifier::CacheOnlyMode, false),
        (SettingIdentifier::ChainPreferOwnNode, false),
        (SettingIdentifier::ScopedPrivateRegistryPassthrough, true),
        (SettingIdentifier::UpstreamFallbackAllowed, true),
        (SettingIdentifier::FirstFinderBootstrapAllowed, true),
        (SettingIdentifier::SeedingPauseOnBattery, true),
        (SettingIdentifier::SeedingPauseOnMeteredConnection, true),
        (SettingIdentifier::NetworkPeerEncryptionRequired, true),
        (SettingIdentifier::PrivacyPreferOwnNodeStateReads, false),
        (SettingIdentifier::UpdatesAutomaticEnabled, true),
    ];
    for (setting, expected_flag) in expected_bools {
        let expected_value = SettingDefaultValue::Bool(expected_flag);
        assert_eq!(
            snapshot.get(&setting),
            Some(&expected_value),
            "{}",
            setting.name()
        );
        assert_eq!(
            setting.default_value(),
            expected_value,
            "{}",
            setting.name()
        );
    }
    let expected_defaults = [
        (
            SettingIdentifier::PlaintextCasQuota,
            SettingDefaultValue::CasQuotaMode(CasQuotaMode::UnboundedRetention),
        ),
        (
            SettingIdentifier::CiphertextStoreCapacity,
            SettingDefaultValue::SeedHostQuotaMode(SeedHostQuotaMode::Unbounded),
        ),
        (
            SettingIdentifier::VoluntaryHoldingsPolicy,
            SettingDefaultValue::VoluntaryHoldingPolicy(VoluntaryHoldingPolicy::OwnClosure),
        ),
        (
            SettingIdentifier::ChainNetworkProfile,
            SettingDefaultValue::ChainNetworkProfile(DEFAULT_CHAIN_NETWORK_PROFILE),
        ),
        (
            SettingIdentifier::StricterLocalSettlementTier,
            SettingDefaultValue::StricterSettlementTier(None),
        ),
        (
            SettingIdentifier::PackageManagerRedirectScope,
            SettingDefaultValue::RedirectScope(RedirectScope::User),
        ),
        (
            SettingIdentifier::RedirectedPackageManagers,
            SettingDefaultValue::RedirectMembers(BTreeSet::from([RedirectIdentifier::Npm])),
        ),
        (
            SettingIdentifier::SeedingUploadBandwidthLimit,
            SettingDefaultValue::BandwidthLimit(BandwidthLimitDescriptor::Unlimited),
        ),
        (
            SettingIdentifier::SeedingDownloadBandwidthLimit,
            SettingDefaultValue::BandwidthLimit(BandwidthLimitDescriptor::Unlimited),
        ),
        (
            SettingIdentifier::SeedingIdleCpuLimit,
            SettingDefaultValue::IdleCpuLimit(IdleCpuLimitDescriptor::Unlimited),
        ),
        (
            SettingIdentifier::SeedingScheduleWindows,
            SettingDefaultValue::EmptyScheduleWindows,
        ),
        (
            SettingIdentifier::SeedingListeningPortMode,
            SettingDefaultValue::FirewallPortSelection(FirewallPortSelectionMode::Random),
        ),
        (
            SettingIdentifier::SeedingInterfaceScope,
            SettingDefaultValue::FirewallInterfaceScope(FirewallInterfaceScope::All),
        ),
        (
            SettingIdentifier::SeedingPortMappingPolicy,
            SettingDefaultValue::FirewallPortMappingPolicy(FirewallPortMappingPolicy::On),
        ),
        (
            SettingIdentifier::SeedingFirewallConsentPolicy,
            SettingDefaultValue::FirewallConsentPolicy(FirewallConsentPolicy::Prompt),
        ),
        (
            SettingIdentifier::SeedHostMember,
            SettingDefaultValue::SeedHostMember(SeedHostIdentifier::Owned),
        ),
        (
            SettingIdentifier::SeedHostRqbitHttpEndpoint,
            SettingDefaultValue::NoRqbitEndpoint,
        ),
        (
            SettingIdentifier::PerObjectSeedingPolicy,
            SettingDefaultValue::ObjectSeedingDirective(ObjectSeedingDirective::Seed),
        ),
        (
            SettingIdentifier::EnabledTransportMembers,
            SettingDefaultValue::TransportMembers(BTreeSet::from([TransportIdentifier::Rqbit])),
        ),
        (
            SettingIdentifier::EnabledDiscoveryMembers,
            SettingDefaultValue::DiscoveryMembers(BTreeSet::from(DiscoveryIdentifier::ALL)),
        ),
        (
            SettingIdentifier::IdentityCustodyMember,
            SettingDefaultValue::CustodyMember(CustodyIdentifier::Keyring),
        ),
        (
            SettingIdentifier::IdentityDeviceRole,
            SettingDefaultValue::DeviceRole(DeviceRole::Root),
        ),
        (
            SettingIdentifier::IdentityExternalWalletProvider,
            SettingDefaultValue::ExternalWallet(None),
        ),
        (
            SettingIdentifier::IdentityRecoveryMethod,
            SettingDefaultValue::CustodyRecoveryMode(CustodyRecoveryMode::PreserveBindings),
        ),
        (
            SettingIdentifier::PublisherSeedCustody,
            SettingDefaultValue::CustodyMember(CustodyIdentifier::Keyring),
        ),
        (
            SettingIdentifier::PublisherProofClassPreference,
            SettingDefaultValue::PublisherProofPreference(PublisherProofIdentifier::Provenance),
        ),
        (
            SettingIdentifier::PrivacyInstrumentationLevel,
            SettingDefaultValue::InstrumentationLevel(InstrumentationLevelIdentifier::LocalOnly),
        ),
        (
            SettingIdentifier::PrivacyFirstRunDisclosureReplay,
            SettingDefaultValue::InformationalAction,
        ),
        (
            SettingIdentifier::UpdatesChannel,
            SettingDefaultValue::UpdateChannel(ArtifactUpdateChannel::Stable),
        ),
        (
            SettingIdentifier::UpdatesArtifactVerificationPolicy,
            SettingDefaultValue::ArtifactVerifierMembers(BTreeSet::from(
                ArtifactVerifierIdentifier::ALL,
            )),
        ),
        (
            SettingIdentifier::ConsentWebsiteAccountLink,
            SettingDefaultValue::ReservedUnavailable,
        ),
        (
            SettingIdentifier::DiagnosticsLogLevel,
            SettingDefaultValue::LogLevel(LogLevelIdentifier::Info),
        ),
        (
            SettingIdentifier::DiagnosticsTraceExportTarget,
            SettingDefaultValue::TraceExportTarget(TraceExportTargetIdentifier::None),
        ),
    ];
    for (setting, expected_value) in expected_defaults {
        assert_eq!(
            snapshot.get(&setting),
            Some(&expected_value),
            "default mismatch for {}",
            setting.name()
        );
        assert_eq!(
            setting.default_value(),
            expected_value,
            "default_value() mismatch for {}",
            setting.name()
        );
    }
} // default_settings_snapshot_populates_all_seventy_secret_free_defaults

/// Covers: ST-01, ST-02, SI-19, IC-04, BRANCH-IPC-TIER-PRESENCE-REQUIRED, BRANCH-IPC-TIER-CONTROL-PRINCIPAL, BRANCH-CATALOGUE-ENTRY-LINKAGE-PREDICATES
/// Contract: SettingCatalogueEntry::required_ipc_authority_tier returns ControlPrincipalWithLocalPresence when apply_mode.is_mutable() and (scope == Machine or presence_required), and ControlPrincipal otherwise; is_store_root and is_consent_item reflect linked_store_root and linked_consent_item presence.
/// Arrange: built SettingCatalogueEntry rows covering mutable machine (no presence flag), mutable identity with presence flag, mutable project with presence flag, mutable identity without presence flag, mutable project without presence flag, informational machine, and reserved identity, plus store-root and consent-linked variants.
/// Act: invoke required_ipc_authority_tier(), is_store_root(), and is_consent_item() on each row.
/// Assert: every row returns the exact expected IpcCallerAuthorityTier and linkage boolean flags.
#[test]
fn catalogue_entry_authority_tier_and_linkage_predicates_match_contract() {
    // Arrange
    let cases = [
        (
            "mutable_machine_without_flag",
            build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
                scope: Some(SettingScopeIdentifier::Machine),
                apply_mode: Some(SettingApplyModeIdentifier::Live),
                presence_required: Some(false),
                linked_store_root: Some(Some(StoreRootKind::Config)),
                linked_consent_item: Some(None),
                ..Default::default()
            }),
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            true,
            false,
        ),
        (
            "mutable_identity_with_presence_flag",
            build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
                scope: Some(SettingScopeIdentifier::Identity),
                apply_mode: Some(SettingApplyModeIdentifier::Live),
                presence_required: Some(true),
                linked_store_root: Some(None),
                linked_consent_item: Some(Some(ConsentItemIdentifier::AutomaticGrantRequests)),
                ..Default::default()
            }),
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            false,
            true,
        ),
        (
            "mutable_project_with_presence_flag",
            build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
                scope: Some(SettingScopeIdentifier::Project),
                apply_mode: Some(SettingApplyModeIdentifier::Live),
                presence_required: Some(true),
                ..Default::default()
            }),
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            false,
            false,
        ),
        (
            "mutable_identity_without_presence_flag",
            build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
                scope: Some(SettingScopeIdentifier::Identity),
                apply_mode: Some(SettingApplyModeIdentifier::Live),
                presence_required: Some(false),
                ..Default::default()
            }),
            IpcCallerAuthorityTier::ControlPrincipal,
            false,
            false,
        ),
        (
            "mutable_project_without_presence_flag",
            build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
                scope: Some(SettingScopeIdentifier::Project),
                apply_mode: Some(SettingApplyModeIdentifier::NextJob),
                presence_required: Some(false),
                ..Default::default()
            }),
            IpcCallerAuthorityTier::ControlPrincipal,
            false,
            false,
        ),
        (
            "informational_machine_not_mutable",
            build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
                scope: Some(SettingScopeIdentifier::Machine),
                apply_mode: Some(SettingApplyModeIdentifier::InformationalOnly),
                presence_required: Some(true),
                linked_consent_item: Some(Some(
                    ConsentItemIdentifier::FirstRunClosureDoublingDisclosure,
                )),
                ..Default::default()
            }),
            IpcCallerAuthorityTier::ControlPrincipal,
            false,
            true,
        ),
        (
            "reserved_unavailable_identity_not_mutable",
            build_setting_catalogue_entry(SettingCatalogueEntryOverrides {
                scope: Some(SettingScopeIdentifier::Identity),
                apply_mode: Some(SettingApplyModeIdentifier::ReservedUnavailable),
                presence_required: Some(false),
                linked_consent_item: Some(Some(ConsentItemIdentifier::AccountLink)),
                ..Default::default()
            }),
            IpcCallerAuthorityTier::ControlPrincipal,
            false,
            true,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(_, entry, _, _, _)| {
            (
                entry.required_ipc_authority_tier(),
                entry.is_store_root(),
                entry.is_consent_item(),
            )
        })
        .collect();

    // Assert
    for (
        (label, _, expected_tier, expected_store_root, expected_consent),
        (actual_tier, actual_store_root, actual_consent),
    ) in cases.into_iter().zip(actual)
    {
        assert_eq!(
            actual_tier, expected_tier,
            "{label}: authority tier mismatch"
        );
        assert_eq!(
            actual_store_root, expected_store_root,
            "{label}: is_store_root mismatch"
        );
        assert_eq!(
            actual_consent, expected_consent,
            "{label}: is_consent_item mismatch"
        );
    }
} // catalogue_entry_authority_tier_and_linkage_predicates_match_contract
