//! Unit tests for [`super::Settings::try_new`] and read-only [`super::Settings`] accessors.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use resolution_stage_port::declaration::{
    HealthProbeComponent, MAX_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_WAIT_BUDGET_MILLIS,
    MAX_HEALTH_PROBE_DEADLINE_MILLIS, MAX_HEDGE_DELAY_MILLIS, MAX_OUTAGE_PACKUMENT_VERSIONS,
    MAX_PREFETCH_CONCURRENCY, ResolutionOperatingMode, ResolutionStageDeclarationError,
    ResolutionStageIdentifier,
};

use super::interface::{
    DEFAULT_BOUNDED_GRANT_WAIT_MILLIS, DEFAULT_GRANT_REQUEST_BATCH_SIZE,
    DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS, DEFAULT_HEDGE_DELAY_MILLIS,
    DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS, DEFAULT_PREFETCH_CONCURRENCY,
    MIN_OUTAGE_PACKUMENT_VERSIONS, ResolutionSettingsError, SETTINGS_SCHEMA_VERSION_V1, Settings,
};
use super::mock::{
    GrantBatchSettingsInputOverrides, PrefetchSettingsInputOverrides,
    SettingsConstructorParamsOverrides, build_grant_batch_settings_input,
    build_prefetch_settings_input, build_settings_constructor_params,
};

/// Covers: XA-01, BRANCH-TRY-NEW-UNSUPPORTED-SCHEMA-VERSION
/// Contract: Settings::try_new refuses any schema_version other than SETTINGS_SCHEMA_VERSION_V1.
/// Arrange: SettingsConstructorParams with schema_version 0 and schema_version 2.
/// Act: call Settings::try_new on both parameter sets.
/// Assert: both return Err(UnsupportedSchemaVersion) carrying the actual version and expected version 1.
#[test]
fn try_new_refuses_unsupported_schema_version() {
    // Arrange
    let zero_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        schema_version: Some(0_u16),
        ..Default::default()
    });
    let v2_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        schema_version: Some(2_u16),
        ..Default::default()
    });

    // Act
    let zero_result = Settings::try_new(zero_params);
    let v2_result = Settings::try_new(v2_params);

    // Assert
    assert_eq!(
        zero_result,
        Err(ResolutionSettingsError::UnsupportedSchemaVersion {
            actual_version: 0_u16,
            expected_version: SETTINGS_SCHEMA_VERSION_V1,
        })
    );
    assert_eq!(
        v2_result,
        Err(ResolutionSettingsError::UnsupportedSchemaVersion {
            actual_version: 2_u16,
            expected_version: SETTINGS_SCHEMA_VERSION_V1,
        })
    );
} // try_new_refuses_unsupported_schema_version

/// Covers: SI-20, BRANCH-TRY-NEW-CACHE-ONLY-FORBIDS-GRANT-OR-PREFETCH
/// Contract: Settings::try_new refuses grant_batch or prefetch policy presence when operating_mode is CacheOnly.
/// Arrange: two CacheOnly SettingsConstructorParams, one supplying grant_batch and one supplying prefetch.
/// Act: invoke Settings::try_new on both parameter sets.
/// Assert: both return Err(ResolutionSettingsError::CacheOnlyForbidsGrantOrPrefetchPolicy).
#[test]
fn try_new_cache_only_forbids_grant_or_prefetch_policy() {
    // Arrange
    let with_grant = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        grant_batch: Some(Some(build_grant_batch_settings_input(
            GrantBatchSettingsInputOverrides::default(),
        ))),
        ..Default::default()
    });
    let with_prefetch = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        prefetch: Some(Some(build_prefetch_settings_input(
            PrefetchSettingsInputOverrides::default(),
        ))),
        ..Default::default()
    });

    // Act
    let grant_result = Settings::try_new(with_grant);
    let prefetch_result = Settings::try_new(with_prefetch);

    // Assert
    assert_eq!(
        grant_result,
        Err(ResolutionSettingsError::CacheOnlyForbidsGrantOrPrefetchPolicy)
    );
    assert_eq!(
        prefetch_result,
        Err(ResolutionSettingsError::CacheOnlyForbidsGrantOrPrefetchPolicy)
    );
} // try_new_cache_only_forbids_grant_or_prefetch_policy

/// Covers: PR-10, PR-11, LC-12, BRANCH-TRY-NEW-DEFAULT-HEDGED-REQUIRES-GRANT-AND-PREFETCH
/// Contract: Settings::try_new refuses DefaultHedged parameters omitting grant_batch or prefetch policy.
/// Arrange: two DefaultHedged SettingsConstructorParams, one with grant_batch None and one with prefetch None.
/// Act: invoke Settings::try_new on both parameter sets.
/// Assert: both return Err(ResolutionSettingsError::DefaultHedgedRequiresGrantAndPrefetchPolicy).
#[test]
fn try_new_default_hedged_requires_grant_and_prefetch_policy() {
    // Arrange
    let missing_grant = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
        grant_batch: Some(None),
        ..Default::default()
    });
    let missing_prefetch = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
        prefetch: Some(None),
        ..Default::default()
    });

    // Act
    let grant_result = Settings::try_new(missing_grant);
    let prefetch_result = Settings::try_new(missing_prefetch);

    // Assert
    assert_eq!(
        grant_result,
        Err(ResolutionSettingsError::DefaultHedgedRequiresGrantAndPrefetchPolicy)
    );
    assert_eq!(
        prefetch_result,
        Err(ResolutionSettingsError::DefaultHedgedRequiresGrantAndPrefetchPolicy)
    );
} // try_new_default_hedged_requires_grant_and_prefetch_policy

/// Covers: PR-09, BRANCH-TRY-NEW-OUTAGE-PACKUMENT-VERSION-LIMIT-OUT-OF-BOUNDS
/// Contract: Settings::try_new refuses outage_packument_max_versions below MIN_OUTAGE_PACKUMENT_VERSIONS or above MAX_OUTAGE_PACKUMENT_VERSIONS.
/// Arrange: SettingsConstructorParams with outage_packument_max_versions set to 0 and MAX_OUTAGE_PACKUMENT_VERSIONS + 1.
/// Act: call Settings::try_new on both parameter sets.
/// Assert: both return Err(OutagePackumentVersionLimitOutOfBounds) carrying exact actual, min, and max limits.
#[test]
fn try_new_refuses_outage_packument_version_limit_out_of_bounds() {
    // Arrange
    let too_high = MAX_OUTAGE_PACKUMENT_VERSIONS.saturating_add(1_u16);
    let zero_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        outage_packument_max_versions: Some(0_u16),
        ..Default::default()
    });
    let high_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        outage_packument_max_versions: Some(too_high),
        ..Default::default()
    });

    // Act
    let zero_result = Settings::try_new(zero_params);
    let high_result = Settings::try_new(high_params);

    // Assert
    assert_eq!(
        zero_result,
        Err(
            ResolutionSettingsError::OutagePackumentVersionLimitOutOfBounds {
                actual_limit: 0_u16,
                min_limit: MIN_OUTAGE_PACKUMENT_VERSIONS,
                max_limit: MAX_OUTAGE_PACKUMENT_VERSIONS,
            }
        )
    );
    assert_eq!(
        high_result,
        Err(
            ResolutionSettingsError::OutagePackumentVersionLimitOutOfBounds {
                actual_limit: too_high,
                min_limit: MIN_OUTAGE_PACKUMENT_VERSIONS,
                max_limit: MAX_OUTAGE_PACKUMENT_VERSIONS,
            }
        )
    );
} // try_new_refuses_outage_packument_version_limit_out_of_bounds

/// Covers: PR-03, PR-10, PR-11, LC-12, SI-13, SI-20, BRANCH-TRY-NEW-DECLARATION-POLICY-REFUSED
/// Contract: Settings::try_new propagates upstream declaration policy refusals wrapped in ResolutionSettingsError::DeclarationPolicy.
/// Arrange: seven parameter sets violating consent disclosure, hedge delay, grant wait budget, grant batch size, prefetch concurrency, probe deadline, and cache-only remote probe component.
/// Act: invoke Settings::try_new on each violating parameter set.
/// Assert: each returns Err(ResolutionSettingsError::DeclarationPolicy(expected_declaration_error)).
#[test]
fn try_new_propagates_declaration_policy_refusals() {
    // Arrange
    let cases = [
        (
            build_settings_constructor_params(SettingsConstructorParamsOverrides {
                first_run_doubling_disclosed: Some(false),
                ..Default::default()
            }),
            ResolutionStageDeclarationError::FirstRunDoublingDisclosureRequired,
        ),
        (
            build_settings_constructor_params(SettingsConstructorParamsOverrides {
                hedge_delay_millis: Some(0_u64),
                ..Default::default()
            }),
            ResolutionStageDeclarationError::HedgeDelayOutOfBounds {
                actual_millis: 0_u64,
                min_millis: 1_u64,
                max_millis: MAX_HEDGE_DELAY_MILLIS,
            },
        ),
        (
            build_settings_constructor_params(SettingsConstructorParamsOverrides {
                bounded_grant_wait_millis: Some(MAX_GRANT_WAIT_BUDGET_MILLIS.saturating_add(1_u64)),
                ..Default::default()
            }),
            ResolutionStageDeclarationError::GrantWaitBudgetOutOfBounds {
                actual_millis: MAX_GRANT_WAIT_BUDGET_MILLIS.saturating_add(1_u64),
                min_millis: 1_u64,
                max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS,
            },
        ),
        (
            build_settings_constructor_params(SettingsConstructorParamsOverrides {
                grant_batch: Some(Some(build_grant_batch_settings_input(
                    GrantBatchSettingsInputOverrides {
                        max_batch_size: Some(MAX_GRANT_REQUEST_BATCH_SIZE.saturating_add(1_u16)),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds {
                actual_size: MAX_GRANT_REQUEST_BATCH_SIZE.saturating_add(1_u16),
                min_size: 1_u16,
                max_size: MAX_GRANT_REQUEST_BATCH_SIZE,
            },
        ),
        (
            build_settings_constructor_params(SettingsConstructorParamsOverrides {
                prefetch: Some(Some(build_prefetch_settings_input(
                    PrefetchSettingsInputOverrides {
                        max_concurrency: Some(MAX_PREFETCH_CONCURRENCY.saturating_add(1_u16)),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            ResolutionStageDeclarationError::PrefetchConcurrencyOutOfBounds {
                actual_concurrency: MAX_PREFETCH_CONCURRENCY.saturating_add(1_u16),
                min_concurrency: 1_u16,
                max_concurrency: MAX_PREFETCH_CONCURRENCY,
            },
        ),
        (
            build_settings_constructor_params(SettingsConstructorParamsOverrides {
                health_probe_deadline_millis: Some(
                    MAX_HEALTH_PROBE_DEADLINE_MILLIS.saturating_add(1_u64),
                ),
                ..Default::default()
            }),
            ResolutionStageDeclarationError::HealthProbeDeadlineOutOfBounds {
                actual_millis: MAX_HEALTH_PROBE_DEADLINE_MILLIS.saturating_add(1_u64),
                min_millis: 1_u64,
                max_millis: MAX_HEALTH_PROBE_DEADLINE_MILLIS,
            },
        ),
        (
            build_settings_constructor_params(SettingsConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                required_health_probe_components: Some(BTreeSet::from([
                    HealthProbeComponent::LedgerQuorum,
                ])),
                ..Default::default()
            }),
            ResolutionStageDeclarationError::CacheOnlyDisallowsRemoteHealthComponent {
                component: HealthProbeComponent::LedgerQuorum,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(params, expected)| (Settings::try_new(params), expected))
        .collect();

    // Assert
    for (result, expected_inner) in outcomes {
        assert_eq!(
            result,
            Err(ResolutionSettingsError::DeclarationPolicy(expected_inner))
        );
    }
} // try_new_propagates_declaration_policy_refusals

/// Covers: PR-03, PR-09, PR-10, PR-11, LC-12, SI-13, SI-20, BRANCH-TRY-NEW-VALID-DEFAULT-HEDGED, BRANCH-TRY-NEW-VALID-CACHE-ONLY, BRANCH-SETTINGS-ACCESSORS-PROJECTION
/// Contract: Settings::try_new constructs validated DefaultHedged and CacheOnly Settings and every read-only accessor projects exact validated state.
/// Arrange: valid DefaultHedged params (both Eip155 and ChainPq) and valid CacheOnly params.
/// Act: construct Settings via Settings::try_new and read all fourteen accessors.
/// Assert: DefaultHedged binds CustodyProtected, remote traffic, require_zero_price_on_base matching Eip155, and all policies; CacheOnly binds MemoryOnly, zero remote traffic, and None grant/prefetch policies.
#[test]
fn try_new_valid_modes_and_accessors_project_exact_policies() {
    // Arrange
    let hedged_eip155_params =
        build_settings_constructor_params(SettingsConstructorParamsOverrides::default());
    let hedged_pq_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        grant_batch: Some(Some(build_grant_batch_settings_input(
            GrantBatchSettingsInputOverrides {
                max_batch_size: Some(64_u16),
                caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
            },
        ))),
        ..Default::default()
    });
    let cache_only_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });

    // Act
    let hedged_eip155 = Settings::try_new(hedged_eip155_params);
    let hedged_pq = Settings::try_new(hedged_pq_params);
    let cache_only = Settings::try_new(cache_only_params);

    // Assert
    let Ok(hedged) = hedged_eip155 else {
        assert!(hedged_eip155.is_ok());
        return;
    };
    assert_eq!(hedged.schema_version(), SETTINGS_SCHEMA_VERSION_V1);
    assert_eq!(
        hedged.member_id(),
        ResolutionStageIdentifier::HedgedResolution
    );
    assert_eq!(
        hedged.operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert!(hedged.consent_state().automatic_grant_requests_consented());
    assert_eq!(
        hedged.hedge_policy().source_sequence(),
        ResolutionOperatingMode::DefaultHedged.canonical_source_sequence()
    );
    assert_eq!(hedged.hedge_delay_millis(), DEFAULT_HEDGE_DELAY_MILLIS);
    assert_eq!(
        hedged.bounded_grant_wait_millis(),
        DEFAULT_BOUNDED_GRANT_WAIT_MILLIS
    );
    assert_eq!(
        hedged.health_probe_deadline_millis(),
        DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS
    );
    assert_eq!(
        hedged.health_probe_policy().required_components().len(),
        HealthProbeComponent::ALL.len()
    );
    assert_eq!(
        hedged.outage_packument_max_versions(),
        DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS
    );
    assert_eq!(
        hedged.health_probe_secret_custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert!(hedged.permits_chain_relayer_or_swarm_traffic());
    if let Some(grant_batch) = hedged.grant_batch_policy() {
        assert_eq!(
            grant_batch.max_batch_size(),
            DEFAULT_GRANT_REQUEST_BATCH_SIZE
        );
        assert_eq!(grant_batch.caip2_namespace(), Caip2ChainNamespace::Eip155);
        assert!(grant_batch.require_zero_price_on_base());
        assert!(grant_batch.skip_held_absent_and_dead_roots());
        assert!(grant_batch.priced_assets_notice_only());
        assert!(grant_batch.require_key_and_pop_registration_ahead());
    } else {
        assert!(hedged.grant_batch_policy().is_some());
    }
    if let Some(prefetch) = hedged.prefetch_policy() {
        assert_eq!(prefetch.max_concurrency(), DEFAULT_PREFETCH_CONCURRENCY);
        assert!(prefetch.respect_bandwidth_limit());
        assert!(prefetch.enforce_ciphertext_store_quota());
        assert!(prefetch.pin_and_seed_until_grant_lands());
        assert!(prefetch.refetch_on_set_mismatch());
    } else {
        assert!(hedged.prefetch_policy().is_some());
    }

    let Ok(pq) = hedged_pq else {
        assert!(hedged_pq.is_ok());
        return;
    };
    if let Some(pq_batch) = pq.grant_batch_policy() {
        assert_eq!(pq_batch.caip2_namespace(), Caip2ChainNamespace::ChainPq);
        assert!(!pq_batch.require_zero_price_on_base());
    } else {
        assert!(pq.grant_batch_policy().is_some());
    }

    let Ok(cache) = cache_only else {
        assert!(cache_only.is_ok());
        return;
    };
    assert_eq!(cache.operating_mode(), ResolutionOperatingMode::CacheOnly);
    assert_eq!(
        cache.health_probe_secret_custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    assert!(!cache.permits_chain_relayer_or_swarm_traffic());
    assert!(cache.grant_batch_policy().is_none());
    assert!(cache.prefetch_policy().is_none());
    assert_eq!(
        cache.hedge_policy().source_sequence(),
        ResolutionOperatingMode::CacheOnly.canonical_source_sequence()
    );
} // try_new_valid_modes_and_accessors_project_exact_policies
