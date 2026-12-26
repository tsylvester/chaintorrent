//! Unit tests for read-only boundary constructor [`AdmittedSettingsSnapshot::try_new`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use custody_port::declaration::DeviceRole;
use firewall_port::declaration::FirewallPortMappingPolicy;
use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::{
    ChainNetworkProfileIdentifier, ConsentItemIdentifier, InstrumentationLevelIdentifier,
    SettingIdentifier, SettingValueDomainKind, SettingsSurfaceIdentifier,
};
use crate::error::{
    CacheOnlyConflictKind, CoincidingStoreRootsPair, DistinctStoreRootPair,
    DistinctStoreRootPairParams, LocalRefusalSettingsErrorParams,
    ScopedSettingsCatalogueFailureContextParams, SettingsCatalogueError,
    SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsConstraintViolationKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::{
    AdmittedSettingsSnapshot, AdmittedSettingsSnapshotConstructorParamsOverrides,
    AdmittedSettingsSnapshotReturn, SettingValue,
    SettingsAdmissionPolicyContextConstructorParamsOverrides,
    ValidatedDevicePairingPolicyConstructorParamsOverrides,
    ValidatedStoreRootPathConstructorParamsOverrides,
    build_admitted_settings_snapshot_constructor_params, build_settings_admission_policy_context,
    build_validated_device_pairing_policy, build_validated_store_root_path,
};

fn expected_snapshot_refusal(
    surface: SettingsSurfaceIdentifier,
    setting: Option<SettingIdentifier>,
    stage_idempotency_key: Option<StageIdempotencyKey>,
    fencing_token: Option<FencingToken>,
    cause: SettingsLocalRefusalCause,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause,
        context: Some(SettingsCatalogueFailureContext::from_scope(
            ScopedSettingsCatalogueFailureContextParams {
                scope: match setting {
                    Some(id) => SettingsCatalogueFailureScope::Setting(id),
                    None => SettingsCatalogueFailureScope::Unscoped {
                        scope: None,
                        consent_item: None,
                        store_root: None,
                    },
                },
                surface: Some(surface),
                consent_operation: None,
                table_id: None,
                stage_idempotency_key,
                fencing_token,
            },
        )),
        unconsumed_single_use_input: None,
    })
}

fn try_snapshot_with_entries(
    entries: BTreeMap<SettingIdentifier, SettingValue>,
    policy_context: &super::SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> AdmittedSettingsSnapshotReturn {
    AdmittedSettingsSnapshot::try_new(build_admitted_settings_snapshot_constructor_params(
        AdmittedSettingsSnapshotConstructorParamsOverrides {
            entries: Some(entries),
            policy_context: Some(policy_context.clone()),
            surface: Some(surface),
        },
    ))
}

fn try_single_entry_snapshot(
    setting: SettingIdentifier,
    value: SettingValue,
    policy_context: &super::SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> AdmittedSettingsSnapshotReturn {
    let mut entries = BTreeMap::new();
    entries.insert(setting, value);
    try_snapshot_with_entries(entries, policy_context, surface)
}

/// Covers: ST-01, ST-02, ST-03@v2, ST-08, SI-19, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-ADMITTED-SNAPSHOT-TRY-NEW-REFUSED
/// Contract: AdmittedSettingsSnapshot::try_new refuses empty snapshots, non-mutable settings (ConsentWebsiteAccountLink and PrivacyFirstRunDisclosureReplay), value-domain mismatches, empty required member sets, looser local settlement tiers, coinciding or syntax-mismatched ST-02 store roots, incompatible composition policies, and PCN-CACHE-ONLY-MODE conflicts fail-closed, attributing every refusal to params.surface and params.policy_context correlation metadata.
/// Arrange: AdmittedSettingsSnapshotConstructorParams cases triggering every pure snapshot invariant refusal with surface Desktop and explicit StageIdempotencyKey + FencingToken correlation metadata.
/// Act: call AdmittedSettingsSnapshot::try_new on each invalid snapshot.
/// Assert: every call returns the exact expected whole SettingsCatalogueError carrying surface and correlation metadata with zero single-use recovery input.
#[test]
fn admitted_snapshot_try_new_refuses_every_invariant_violation_with_attributed_context() {
    // Arrange
    let surface = SettingsSurfaceIdentifier::Desktop;
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fencing = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let base_policy = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            stage_idempotency_key: Some(Some(stage_key)),
            fencing_token: Some(Some(fencing)),
            ..Default::default()
        },
    );

    // Act & Assert: 1. Empty entries -> EmptyDocument
    assert_eq!(
        try_snapshot_with_entries(BTreeMap::new(), &base_policy, surface),
        Err(expected_snapshot_refusal(
            surface,
            None,
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::EmptyDocument,
                setting: None,
            },
        ))
    );

    // Act & Assert: 2. Reserved unavailable account-link consent item
    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::ConsentWebsiteAccountLink,
            SettingValue::ReservedUnavailableConsent,
            &base_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            Some(SettingIdentifier::ConsentWebsiteAccountLink),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                setting: SettingIdentifier::ConsentWebsiteAccountLink,
                consent_item: ConsentItemIdentifier::AccountLink,
            },
        ))
    );

    // Act & Assert: 3. Immutable informational setting
    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::PrivacyFirstRunDisclosureReplay,
            SettingValue::DisclosureReplayAction,
            &base_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            Some(SettingIdentifier::PrivacyFirstRunDisclosureReplay),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PrivacyFirstRunDisclosureReplay,
                violation: SettingsConstraintViolationKind::ImmutableInformationalSetting,
                expected_domain: Some(SettingValueDomainKind::DisclosureReplayAction),
                bound_field: None,
            },
        ))
    );

    // Act & Assert: 4. Value-domain mismatch
    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::DiagnosticsLogLevel,
            SettingValue::BooleanToggle(true),
            &base_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            Some(SettingIdentifier::DiagnosticsLogLevel),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::DiagnosticsLogLevel,
                violation: SettingsConstraintViolationKind::ValueDomainMismatch,
                expected_domain: Some(SettingValueDomainKind::LogLevel),
                bound_field: None,
            },
        ))
    );

    // Act & Assert: 5. Empty required member set
    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::EnabledTransportMembers,
            SettingValue::TransportMemberSet(BTreeSet::new()),
            &base_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            Some(SettingIdentifier::EnabledTransportMembers),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::EnabledTransportMembers,
                violation: SettingsConstraintViolationKind::EmptyRequiredMemberSet,
                expected_domain: Some(SettingValueDomainKind::TransportMemberSet),
                bound_field: None,
            },
        ))
    );

    // Act & Assert: 6. Looser local settlement tier
    let hard_policy = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            deployment_is_priced: Some(true),
            deployment_minimum_tier: Some(SettlementTierIdentifier::Hard),
            stage_idempotency_key: Some(Some(stage_key)),
            fencing_token: Some(Some(fencing)),
            ..Default::default()
        },
    );
    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::StricterLocalSettlementTier,
            SettingValue::OptionalSettlementTier(Some(SettlementTierIdentifier::Soft)),
            &hard_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            Some(SettingIdentifier::StricterLocalSettlementTier),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::StricterLocalSettlementTier,
                violation: SettingsConstraintViolationKind::LooserLocalSettlementTier,
                expected_domain: Some(SettingValueDomainKind::OptionalSettlementTier),
                bound_field: None,
            },
        ))
    );

    // Act & Assert: 7. Single coinciding ST-02 store root (enriched with surface & correlation metadata)
    let config_path = base_policy
        .current_store_roots()
        .get(StoreRootKind::Config)
        .clone();
    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::TemporaryRoot,
            SettingValue::StoreRootPath(config_path),
            &base_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            None,
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::CoincidingStoreRoots {
                pair: CoincidingStoreRootsPair::from_distinct_pair(DistinctStoreRootPairParams {
                    pair: DistinctStoreRootPair::ConfigurationAndTemporary,
                }),
            },
        ))
    );

    // Act & Assert: 8. Store-root syntax mismatch against policy_context.path_syntax()
    let windows_cas =
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::PlaintextCas),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            raw_path: Some("D:\\chaintorrent\\cas".to_owned()),
        });
    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::PlaintextCasRoot,
            SettingValue::StoreRootPath(windows_cas),
            &base_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            Some(SettingIdentifier::PlaintextCasRoot),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PlaintextCasRoot,
                violation: SettingsConstraintViolationKind::InvalidStoreRootPath,
                expected_domain: Some(SettingValueDomainKind::StoreRootPath),
                bound_field: None,
            },
        ))
    );

    // Act & Assert: 9. Multi-root collision between two updated store roots
    let shared_path =
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::JobStore),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            raw_path: Some("/mnt/shared/collision".to_owned()),
        });
    let mut multi_collide_entries = BTreeMap::new();
    multi_collide_entries.insert(
        SettingIdentifier::JobStoreRoot,
        SettingValue::StoreRootPath(shared_path.clone()),
    );
    multi_collide_entries.insert(
        SettingIdentifier::LogsAndMetricsRoot,
        SettingValue::StoreRootPath(shared_path),
    );
    assert_eq!(
        try_snapshot_with_entries(multi_collide_entries, &base_policy, surface),
        Err(expected_snapshot_refusal(
            surface,
            None,
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::CoincidingStoreRoots {
                pair: CoincidingStoreRootsPair::from_distinct_pair(DistinctStoreRootPairParams {
                    pair: DistinctStoreRootPair::JobStoreAndLogsAndMetrics,
                }),
            },
        ))
    );

    // Act & Assert: 10. Incompatible composition policies (wallet/chain and export/trace-target)
    let pq_policy = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            current_network_profile: Some(ChainNetworkProfileIdentifier::ChainPqMainnet),
            stage_idempotency_key: Some(Some(stage_key)),
            fencing_token: Some(Some(fencing)),
            ..Default::default()
        },
    );
    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::IdentityExternalWalletProvider,
            SettingValue::OptionalWalletMember(Some(WalletIdentifier::Eip1193)),
            &pq_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            Some(SettingIdentifier::IdentityExternalWalletProvider),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::IdentityExternalWalletProvider,
                violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                expected_domain: Some(SettingValueDomainKind::OptionalWalletMember),
                bound_field: None,
            },
        ))
    );

    assert_eq!(
        try_single_entry_snapshot(
            SettingIdentifier::PrivacyInstrumentationLevel,
            SettingValue::InstrumentationLevel(InstrumentationLevelIdentifier::Export),
            &base_policy,
            surface,
        ),
        Err(expected_snapshot_refusal(
            surface,
            Some(SettingIdentifier::PrivacyInstrumentationLevel),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PrivacyInstrumentationLevel,
                violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                expected_domain: Some(SettingValueDomainKind::InstrumentationLevel),
                bound_field: None,
            },
        ))
    );

    // Act & Assert: 11. PCN-CACHE-ONLY-MODE conflicts
    let cache_only_policy = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            current_cache_only_mode: Some(true),
            stage_idempotency_key: Some(Some(stage_key)),
            fencing_token: Some(Some(fencing)),
            ..Default::default()
        },
    );
    let cache_cases = [
        (
            SettingIdentifier::AutomaticGrantRequests,
            SettingValue::BooleanToggle(true),
            CacheOnlyConflictKind::AutomaticGrantRequestsEnabled,
        ),
        (
            SettingIdentifier::PrefetchCiphertextPendingGrants,
            SettingValue::BooleanToggle(true),
            CacheOnlyConflictKind::CiphertextPrefetchEnabled,
        ),
        (
            SettingIdentifier::SeedingPortMappingPolicy,
            SettingValue::FirewallPortMappingPolicy(FirewallPortMappingPolicy::On),
            CacheOnlyConflictKind::NetworkOrChainActivityEnabled,
        ),
        (
            SettingIdentifier::IdentityExternalWalletProvider,
            SettingValue::OptionalWalletMember(Some(WalletIdentifier::Eip1193)),
            CacheOnlyConflictKind::IdentityOperationDisallowed,
        ),
    ];
    for (setting, value, conflict) in cache_cases {
        assert_eq!(
            try_single_entry_snapshot(setting, value, &cache_only_policy, surface),
            Err(expected_snapshot_refusal(
                surface,
                Some(setting),
                Some(stage_key),
                Some(fencing),
                SettingsLocalRefusalCause::CacheOnlyModeConflict {
                    conflicting_setting: setting,
                    conflict,
                },
            ))
        );
    }
} // admitted_snapshot_try_new_refuses_every_invariant_violation_with_attributed_context

/// Covers: ST-01, ST-02, ST-03@v2, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-ADMITTED-SNAPSHOT-TRY-NEW-VALID
/// Contract: AdmittedSettingsSnapshot::try_new admits non-empty valid persisted snapshots without requiring XA-02 mutation local-presence or RootDeviceOnly mutator authority, including representative multi-category snapshots, RootDeviceOnly settings read on a DeviceRole::Reader context, and atomic multi-root swaps.
/// Arrange: default representative constructor params, a Reader policy context with RootDeviceOnly IdentityDevicePairingAction, and an atomic Config/Temporary store-root swap.
/// Act: invoke AdmittedSettingsSnapshot::try_new on all three valid snapshots.
/// Assert: all three succeed with exact entries(), get(), and ascending to_json_entries() output.
#[test]
fn admitted_snapshot_try_new_admits_valid_reader_and_atomic_swap_snapshots_without_presence() {
    // Arrange
    let representative_params = build_admitted_settings_snapshot_constructor_params(
        AdmittedSettingsSnapshotConstructorParamsOverrides::default(),
    );
    let expected_representative_entries = representative_params.entries.clone();

    let reader_policy = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            device_role: Some(DeviceRole::Reader),
            ..Default::default()
        },
    );
    let pairing_value = SettingValue::DevicePairingPolicy(build_validated_device_pairing_policy(
        ValidatedDevicePairingPolicyConstructorParamsOverrides::default(),
    ));
    let mut reader_entries = BTreeMap::new();
    reader_entries.insert(
        SettingIdentifier::IdentityDevicePairingAction,
        pairing_value.clone(),
    );

    let baseline_policy = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides::default(),
    );
    let old_config = baseline_policy
        .current_store_roots()
        .get(StoreRootKind::Config)
        .clone();
    let old_temp = baseline_policy
        .current_store_roots()
        .get(StoreRootKind::Temporary)
        .clone();
    let mut swap_entries = BTreeMap::new();
    swap_entries.insert(
        SettingIdentifier::ConfigDirectoryRoot,
        SettingValue::StoreRootPath(old_temp.clone()),
    );
    swap_entries.insert(
        SettingIdentifier::TemporaryRoot,
        SettingValue::StoreRootPath(old_config.clone()),
    );

    // Act
    let representative = AdmittedSettingsSnapshot::try_new(representative_params)
        .expect("representative multi-category snapshot must succeed without presence nonce");
    let reader_snapshot =
        AdmittedSettingsSnapshot::try_new(build_admitted_settings_snapshot_constructor_params(
            AdmittedSettingsSnapshotConstructorParamsOverrides {
                entries: Some(reader_entries),
                policy_context: Some(reader_policy),
                surface: Some(SettingsSurfaceIdentifier::VscodeExtension),
            },
        ))
        .expect("read-only snapshot with RootDeviceOnly setting must succeed on Reader device");
    let swapped_snapshot =
        AdmittedSettingsSnapshot::try_new(build_admitted_settings_snapshot_constructor_params(
            AdmittedSettingsSnapshotConstructorParamsOverrides {
                entries: Some(swap_entries),
                policy_context: Some(baseline_policy),
                surface: Some(SettingsSurfaceIdentifier::Ipc),
            },
        ))
        .expect("atomic two-root swap snapshot must succeed");

    // Assert
    assert_eq!(representative.entries(), &expected_representative_entries);
    assert_eq!(
        representative.to_json_entries().len(),
        expected_representative_entries.len()
    );
    assert_eq!(
        reader_snapshot.get(SettingIdentifier::IdentityDevicePairingAction),
        Some(&pairing_value)
    );
    assert_eq!(reader_snapshot.entries().len(), 1);
    assert_eq!(
        swapped_snapshot.get(SettingIdentifier::ConfigDirectoryRoot),
        Some(&SettingValue::StoreRootPath(old_temp))
    );
    assert_eq!(
        swapped_snapshot.get(SettingIdentifier::TemporaryRoot),
        Some(&SettingValue::StoreRootPath(old_config))
    );
} // admitted_snapshot_try_new_admits_valid_reader_and_atomic_swap_snapshots_without_presence
