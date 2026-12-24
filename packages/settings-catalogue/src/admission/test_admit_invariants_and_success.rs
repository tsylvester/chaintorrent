//! Unit tests for `admit_settings_mutation` domain/tier/member-set/store-root/composition/`PCN-CACHE-ONLY-MODE` invariants, telemetry capture, and full admission success in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use firewall_port::declaration::FirewallPortMappingPolicy;
use ipc_port::declaration::IpcCallerAuthorityTier;
use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use telemetry_capture::capture::{ArmCaptureParams, arm};
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::{
    ChainNetworkProfileIdentifier, InstrumentationLevelIdentifier, SettingIdentifier,
    SettingValueDomainKind, SettingsSurfaceIdentifier,
};
use crate::error::{
    CacheOnlyConflictKind, CoincidingStoreRootsPair, DistinctStoreRootPair,
    DistinctStoreRootPairParams, SettingsConstraintViolationKind, SettingsLocalRefusalCause,
};

use super::test::{assert_default_nonce_recovered_intact, expected_admit_local_error};
use super::{
    AdmitSettingsMutationFn, AdmittedSettingsMutationOutcome, ProposedSettingTarget,
    ProposedSettingUpdate, ProposedSettingsSnapshot, ProposedSettingsSnapshotOverrides,
    SettingValue, SettingsAdmissionDepsOverrides, SettingsAdmissionParamsOverrides,
    SettingsAdmissionPayload, SettingsAdmissionPolicyContextConstructorParamsOverrides,
    ValidatedStoreRootPathConstructorParamsOverrides, admit_settings_mutation,
    build_proposed_settings_snapshot, build_settings_admission_deps,
    build_settings_admission_params, build_settings_admission_policy_context,
    build_validated_service_endpoint_url, build_validated_store_root_path,
    mock_admit_settings_mutation,
};

/// Covers: ST-01, ST-02, ST-03, SI-20, LC-03, XA-11, PCN-CACHE-ONLY-MODE, BRANCH-ADMIT-VALUE-DOMAIN-MISMATCH-REFUSED, BRANCH-ADMIT-LOOSER-SETTLEMENT-TIER-REFUSED, BRANCH-ADMIT-EMPTY-MEMBER-SET-REFUSED, BRANCH-ADMIT-COINCIDING-STORE-ROOTS-REFUSED, BRANCH-ADMIT-INCOMPATIBLE-COMPOSITION-POLICY-REFUSED, BRANCH-ADMIT-CACHE-ONLY-MODE-CONFLICT-REFUSED
/// Contract: admit_settings_mutation refuses domain mismatches, looser local settlement tiers, empty required member sets, coinciding store roots, incompatible cross-setting compositions, and all four PCN-CACHE-ONLY-MODE conflicts, emitting refusal telemetry and returning any caller presence nonce unconsumed.
/// Arrange: payloads triggering each invariant failure one by one.
/// Act: invoke admit_settings_mutation on every invalid mutation.
/// Assert: exact whole SettingsCatalogueError equality, refusal telemetry on coinciding roots, and exact unconsumed presence nonce recovery hold for every case.
#[test]
fn admit_refuses_domain_tier_empty_set_coinciding_roots_composition_and_cache_only_conflicts() {
    // Arrange
    let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());

    // Act & Assert: 1. Domain mismatch
    let domain_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::DiagnosticsLogLevel),
            value: SettingValue::BooleanToggle(true),
        }),
    )
    .expect_err("domain mismatch must be refused");
    assert_eq!(
        domain_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::DiagnosticsLogLevel),
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::DiagnosticsLogLevel,
                violation: SettingsConstraintViolationKind::ValueDomainMismatch,
                expected_domain: Some(SettingValueDomainKind::LogLevel),
                bound_field: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(domain_err);

    // Act & Assert: 2. Looser local settlement tier
    let hard_ctx = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            deployment_is_priced: Some(true),
            deployment_minimum_tier: Some(SettlementTierIdentifier::Hard),
            ..Default::default()
        },
    );
    let tier_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            policy_context: Some(hard_ctx),
            ..Default::default()
        }),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::StricterLocalSettlementTier),
            value: SettingValue::OptionalSettlementTier(Some(SettlementTierIdentifier::Soft)),
        }),
    )
    .expect_err("looser local settlement tier must be refused");
    assert_eq!(
        tier_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::StricterLocalSettlementTier),
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::StricterLocalSettlementTier,
                violation: SettingsConstraintViolationKind::LooserLocalSettlementTier,
                expected_domain: Some(SettingValueDomainKind::OptionalSettlementTier),
                bound_field: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(tier_err);

    // Act & Assert: 3. Empty required member set
    let empty_set_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::EnabledTransportMembers),
            value: SettingValue::TransportMemberSet(BTreeSet::new()),
        }),
    )
    .expect_err("empty required member set must be refused");
    assert_eq!(
        empty_set_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::EnabledTransportMembers),
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::EnabledTransportMembers,
                violation: SettingsConstraintViolationKind::EmptyRequiredMemberSet,
                expected_domain: Some(SettingValueDomainKind::TransportMemberSet),
                bound_field: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(empty_set_err);

    // Act & Assert: 4. Coinciding store roots (with telemetry capture verifying refusal event + enriched context)
    let default_ctx = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides::default(),
    );
    let colliding_path = default_ctx
        .current_store_roots()
        .get(StoreRootKind::Config)
        .clone();
    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::admission".to_owned()],
        max_records: 32,
    });
    let coinciding_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            policy_context: Some(default_ctx),
            ..Default::default()
        }),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::TemporaryRoot),
            value: SettingValue::StoreRootPath(colliding_path),
        }),
    )
    .expect_err("coinciding store roots must be refused");
    let coinciding_rec = guard.finish();
    assert_eq!(
        coinciding_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            SettingsLocalRefusalCause::CoincidingStoreRoots {
                pair: CoincidingStoreRootsPair::from_distinct_pair(DistinctStoreRootPairParams {
                    pair: DistinctStoreRootPair::ConfigurationAndTemporary,
                }),
            },
            true,
        )
    );
    assert_eq!(coinciding_rec.events.len(), 1);
    assert_eq!(
        coinciding_rec.events[0].field("message"),
        Some("settings_admission_refused")
    );
    assert_eq!(
        coinciding_rec.events[0].field("refusal_kind"),
        Some("coinciding_store_roots")
    );
    assert_default_nonce_recovered_intact(coinciding_err);

    // Act & Assert: 5. Incompatible composition policies
    let pq_ctx = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            current_network_profile: Some(ChainNetworkProfileIdentifier::ChainPqMainnet),
            ..Default::default()
        },
    );
    let wallet_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            policy_context: Some(pq_ctx),
            ..Default::default()
        }),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(
                SettingIdentifier::IdentityExternalWalletProvider,
            ),
            value: SettingValue::OptionalWalletMember(Some(WalletIdentifier::Eip1193)),
        }),
    )
    .expect_err("Eip1193 on ChainPq must be refused");
    assert_eq!(
        wallet_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::IdentityExternalWalletProvider),
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::IdentityExternalWalletProvider,
                violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                expected_domain: Some(SettingValueDomainKind::OptionalWalletMember),
                bound_field: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(wallet_err);

    let rqbit_on_owned_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::SeedHostRqbitHttpEndpoint),
            value: SettingValue::OptionalEndpointUrl(Some(build_validated_service_endpoint_url(
                Default::default(),
            ))),
        }),
    )
    .expect_err("Owned seed host carrying rqbit endpoint must be refused");
    assert_eq!(
        rqbit_on_owned_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::SeedHostRqbitHttpEndpoint),
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::SeedHostRqbitHttpEndpoint,
                violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                expected_domain: Some(SettingValueDomainKind::OptionalEndpointUrl),
                bound_field: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(rqbit_on_owned_err);

    let export_no_target_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::PrivacyInstrumentationLevel),
            value: SettingValue::InstrumentationLevel(InstrumentationLevelIdentifier::Export),
        }),
    )
    .expect_err("Export instrumentation with None trace target must be refused");
    assert_eq!(
        export_no_target_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PrivacyInstrumentationLevel),
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PrivacyInstrumentationLevel,
                violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                expected_domain: Some(SettingValueDomainKind::InstrumentationLevel),
                bound_field: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(export_no_target_err);

    // Act & Assert: 6. All four PCN-CACHE-ONLY-MODE conflicts
    let cache_only_ctx = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            current_cache_only_mode: Some(true),
            ..Default::default()
        },
    );
    let cache_conflict_cases = [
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
    for (setting, value, expected_conflict) in cache_conflict_cases {
        let err = admit_settings_mutation(
            &deps,
            build_settings_admission_params(SettingsAdmissionParamsOverrides {
                policy_context: Some(cache_only_ctx.clone()),
                ..Default::default()
            }),
            SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
                target: ProposedSettingTarget::Declared(setting),
                value,
            }),
        )
        .expect_err("cache-only conflict must be refused");
        assert_eq!(
            err,
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                Some(setting),
                None,
                SettingsLocalRefusalCause::CacheOnlyModeConflict {
                    conflicting_setting: setting,
                    conflict: expected_conflict,
                },
                true,
            )
        );
        assert_default_nonce_recovered_intact(err);
    }
} // admit_refuses_domain_tier_empty_set_coinciding_roots_composition_and_cache_only_conflicts

/// Covers: ST-01, ST-02, ST-03, XA-02, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-ADMIT-SUCCESS
/// Contract: admit_settings_mutation (matching AdmitSettingsMutationFn) admits valid single updates, store-root repointings, atomic two-root swaps in FullSnapshot, full snapshots, and narrowed untrusted boundary bytes, setting restart/migration flags accurately, preserving unconsumed presence nonces, and emitting secret-free tracing spans and success events; mock_admit_settings_mutation returns built defaults matching AdmitSettingsMutationFn.
/// Arrange: valid SingleUpdate (repointing PlaintextCasRoot -> migration job), atomic FullSnapshot swapping Config and Temporary roots, valid representative FullSnapshot, and valid UntrustedBoundaryBytes plus armed telemetry capture.
/// Act: invoke admit_settings_mutation and verify mock_admit_settings_mutation separately.
/// Assert: all return Ok with exact effective store roots, authority tier, restart/migration flags, unconsumed presence nonce, and exact recorded telemetry span and success event fields.
#[test]
fn admit_succeeds_for_repointing_full_snapshot_and_untrusted_bytes_with_telemetry() {
    // Arrange
    let prod_fn: AdmitSettingsMutationFn = admit_settings_mutation;
    let mock_fn: AdmitSettingsMutationFn = mock_admit_settings_mutation;
    let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());
    let new_cas_path =
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::PlaintextCas),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            raw_path: Some("/mnt/fast/chaintorrent-cas".to_owned()),
        });
    let raw_json_bytes = serde_json::json!({
        "mode": "single_update",
        "key": "upstream_fallback_allowed",
        "value": false
    })
    .to_string()
    .into_bytes();
    let baseline_ctx = build_settings_admission_policy_context(
        SettingsAdmissionPolicyContextConstructorParamsOverrides::default(),
    );
    let old_config = baseline_ctx
        .current_store_roots()
        .get(StoreRootKind::Config)
        .clone();
    let old_temp = baseline_ctx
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

    // Act: repoint PlaintextCasRoot under armed telemetry capture
    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::admission".to_owned()],
        max_records: 32,
    });
    let repointed = prod_fn(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::PlaintextCasRoot),
            value: SettingValue::StoreRootPath(new_cas_path.clone()),
        }),
    )
    .expect("repointing PlaintextCasRoot to distinct path must succeed");
    let captured = guard.finish();

    let swapped = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            policy_context: Some(baseline_ctx),
            ..Default::default()
        }),
        SettingsAdmissionPayload::FullSnapshot(ProposedSettingsSnapshot {
            entries: swap_entries,
            extra_targets: Vec::new(),
        }),
    )
    .expect("atomic two-root swap in FullSnapshot must succeed");

    let snapshot_admitted = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::FullSnapshot(build_proposed_settings_snapshot(
            ProposedSettingsSnapshotOverrides::default(),
        )),
    )
    .expect("representative FullSnapshot must succeed");

    let boundary_admitted = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::UntrustedBoundaryBytes(raw_json_bytes),
    )
    .expect("valid UntrustedBoundaryBytes must succeed");

    let mock_admitted = mock_fn(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::UntrustedBoundaryBytes(Vec::new()),
    )
    .expect("standalone function mock returns built default Ok");

    // Assert
    assert!(repointed.requires_migration_job());
    assert!(!repointed.requires_daemon_restart());
    assert!(!repointed.effective_cache_only_mode());
    assert!(repointed.has_presence_nonce());
    assert_eq!(
        repointed.required_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert_eq!(
        repointed
            .effective_store_roots()
            .get(StoreRootKind::PlaintextCas),
        &new_cas_path
    );
    assert!(repointed.into_parts().presence_nonce.is_some());
    assert_eq!(captured.spans.len(), 1);
    assert_eq!(captured.spans[0].name, "admit_settings_mutation");
    assert_eq!(captured.spans[0].field("stage"), Some("settings_admission"));
    assert_eq!(captured.spans[0].field("surface"), Some("cli"));
    assert_eq!(captured.events.len(), 1);
    assert_eq!(captured.events[0].level, tracing::Level::INFO);
    assert_eq!(
        captured.events[0].field("message"),
        Some("settings_admission_succeeded")
    );
    assert_eq!(
        captured.events[0].field("requires_migration_job"),
        Some("true")
    );
    assert_eq!(
        captured.events[0].parent_span_id,
        Some(captured.spans[0].id)
    );

    assert_eq!(
        swapped.effective_store_roots().get(StoreRootKind::Config),
        &old_temp
    );
    assert_eq!(
        swapped
            .effective_store_roots()
            .get(StoreRootKind::Temporary),
        &old_config
    );
    assert!(swapped.requires_migration_job());

    assert_eq!(
        snapshot_admitted.required_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert!(snapshot_admitted.requires_migration_job());
    assert!(snapshot_admitted.requires_daemon_restart());
    assert!(!snapshot_admitted.effective_cache_only_mode());
    assert!(snapshot_admitted.has_presence_nonce());
    assert!(matches!(
        snapshot_admitted.outcome(),
        AdmittedSettingsMutationOutcome::FullSnapshot(_)
    ));

    assert_eq!(
        boundary_admitted.required_authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipal
    );
    assert!(!boundary_admitted.requires_migration_job());
    assert!(!boundary_admitted.requires_daemon_restart());
    assert!(!boundary_admitted.effective_cache_only_mode());
    assert!(boundary_admitted.has_presence_nonce());
    assert!(matches!(
        boundary_admitted.outcome(),
        AdmittedSettingsMutationOutcome::SingleUpdate(_)
    ));

    assert!(matches!(
        mock_admitted.outcome(),
        AdmittedSettingsMutationOutcome::SingleUpdate(_)
    ));
} // admit_succeeds_for_repointing_full_snapshot_and_untrusted_bytes_with_telemetry
