//! Unit tests for `QuerySchema` and `ReadEffectiveSettings` surface parity and `RO-07` diagnostics in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use platform_paths_port::declaration::{StoreRootKind, StoreRootRelocationMode};

use crate::admission::{ProposedSettingTarget, ProposedSettingUpdate, SettingValue};
use crate::declaration::{
    BandwidthLimitDescriptor, BytesPerSecondLimit, BytesPerSecondLimitConstructorParams,
    ConsentItemIdentifier, IdleCpuLimitDescriptor, IdleCpuPercentLimit,
    IdleCpuPercentLimitConstructorParams, SETTINGS_CATALOGUE_COUNT, SettingCategoryIdentifier,
    SettingExposureIdentifier, SettingIdentifier, SettingsSurfaceIdentifier,
};

use super::test::{params_with_presence, poll_ready};
use super::{
    QuerySchemaRequest, ReadEffectiveSettingsRequest, SettingsCatalogueOutcome,
    SettingsCatalogueParamsOverrides, SettingsCataloguePayload, UpdateSettingRequestOverrides,
    build_query_schema_request, build_read_effective_settings_request,
    build_settings_catalogue_deps, build_settings_catalogue_params, build_update_setting_request,
    execute_settings_catalogue,
};

// Covers: ST-01, ST-05, ST-06, ST-08, SI-19, SI-20, IC-04, RO-07, PCN-CACHE-ONLY-MODE, BRANCH-CATALOGUE-QUERY-SCHEMA-IDENTICAL@v2
// Contract: QuerySchema returns identical schema metadata across Cli, Desktop, VscodeExtension, and Ipc with zero storage calls, all 70 declared settings, all 10 consent items including reserved unavailable AccountLink, all 6 ST-02 store roots, and deterministic category/exposure filtering.
// Arrange: QuerySchema requests (unfiltered and filtered by category=Paths and exposure=InstallAndSettings) across all four surfaces.
// Act: invoke execute_settings_catalogue across all four SettingsSurfaceIdentifier values.
// Assert: all four surfaces return bit-for-bit identical SettingsSchemaView with 70 items, AccountLink marked is_editable_in_mvp == false, PlaintextCasRoot marked RepointableMigrationRequired, and filtered queries returning exact subsets.
#[test]
fn query_schema_returns_identical_views_across_all_four_surfaces() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let mut views = Vec::new();

    // Act
    for surface in SettingsSurfaceIdentifier::ALL {
        let params = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
            surface: Some(surface),
            ..Default::default()
        });
        let outcome = poll_ready(execute_settings_catalogue(
            &deps,
            params,
            SettingsCataloguePayload::QuerySchema(build_query_schema_request(Default::default())),
        ))
        .expect("QuerySchema must succeed");
        let SettingsCatalogueOutcome::Schema(view) = outcome else {
            panic!("expected Schema outcome");
        };
        views.push(view);
    }
    let filtered = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::QuerySchema(QuerySchemaRequest {
            category_filter: Some(SettingCategoryIdentifier::Paths),
            exposure_filter: Some(SettingExposureIdentifier::InstallAndSettings),
        }),
    ))
    .expect("filtered QuerySchema must succeed");

    // Assert
    for view in &views[1..] {
        assert_eq!(&views[0], view);
    }
    let full = &views[0];
    assert_eq!(full.total_declared_settings, SETTINGS_CATALOGUE_COUNT);
    assert_eq!(full.items.len(), SETTINGS_CATALOGUE_COUNT);
    assert_eq!(full.consent_items.len(), ConsentItemIdentifier::ALL.len());
    assert!(
        full.consent_items
            .contains(&ConsentItemIdentifier::AccountLink)
    );
    assert_eq!(full.store_root_settings.len(), StoreRootKind::ALL.len());

    let account_link = full
        .items
        .iter()
        .find(|i| i.entry.identifier == SettingIdentifier::ConsentWebsiteAccountLink)
        .expect("AccountLink item present");
    assert!(!account_link.is_editable_in_mvp);

    let cas_root = full
        .items
        .iter()
        .find(|i| i.entry.identifier == SettingIdentifier::PlaintextCasRoot)
        .expect("PlaintextCasRoot item present");
    assert_eq!(
        cas_root.store_root_relocation_mode,
        Some(StoreRootRelocationMode::RepointableMigrationRequired)
    );

    let SettingsCatalogueOutcome::Schema(filtered_view) = filtered else {
        panic!("expected Schema outcome");
    };
    assert!(!filtered_view.items.is_empty());
    assert!(filtered_view.items.iter().all(|i| {
        i.entry.category == SettingCategoryIdentifier::Paths
            && i.entry.exposure == SettingExposureIdentifier::InstallAndSettings
    }));
} // query_schema_returns_identical_views_across_all_four_surfaces

// Covers: ST-01, ST-05, ST-06, ST-07, IC-04, RO-05@v2, RO-07, PCN-CACHE-ONLY-MODE, BRANCH-CATALOGUE-READ-EFFECTIVE-SETTINGS-SUCCESS@v2
// Contract: ReadEffectiveSettings merges persisted overrides over catalogue defaults, filters by optional filter_settings, computes accurate RO-07 bandwidth/idle-CPU and restart/store-root diagnostics, and returns identical views across all four surfaces.
// Arrange: store with persisted SeedingUploadBandwidthLimit (1_048_576 B/s) and SeedingIdleCpuLimit (25%).
// Act: call ReadEffectiveSettings unfiltered across all four surfaces and filtered to SeedingUploadBandwidthLimit.
// Assert: all four surfaces return identical EffectiveSettingsView with active RO-07 diagnostics, stored_record_count == 2, and filtered query returns only the requested setting.
#[test]
fn read_effective_settings_projects_ro07_diagnostics_identically_across_surfaces() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let bw_limit = BandwidthLimitDescriptor::BoundedBytesPerSecond {
        max_bytes_per_second: BytesPerSecondLimit::try_new(BytesPerSecondLimitConstructorParams {
            max_bytes_per_second: 1_048_576,
        })
        .expect("bw limit"),
    };
    let cpu_limit = IdleCpuLimitDescriptor::BoundedPercent {
        max_percent: IdleCpuPercentLimit::try_new(IdleCpuPercentLimitConstructorParams {
            max_percent: 25,
        })
        .expect("cpu limit"),
    };

    poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(1, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::SeedingUploadBandwidthLimit,
                    ),
                    value: SettingValue::BandwidthLimit(bw_limit),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect("upload bandwidth update must succeed");

    poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(2, SettingsSurfaceIdentifier::Desktop),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(SettingIdentifier::SeedingIdleCpuLimit),
                    value: SettingValue::IdleCpuLimit(cpu_limit),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect("idle cpu update must succeed");

    // Act
    let mut views = Vec::new();
    for surface in SettingsSurfaceIdentifier::ALL {
        let out = poll_ready(execute_settings_catalogue(
            &deps,
            build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
                surface: Some(surface),
                ..Default::default()
            }),
            SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
                Default::default(),
            )),
        ))
        .expect("ReadEffectiveSettings must succeed");
        let SettingsCatalogueOutcome::EffectiveSettings(view) = out else {
            panic!("expected EffectiveSettings");
        };
        views.push(view);
    }
    let filtered = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(ReadEffectiveSettingsRequest {
            filter_settings: Some(BTreeSet::from([
                SettingIdentifier::SeedingUploadBandwidthLimit,
            ])),
        }),
    ))
    .expect("filtered ReadEffectiveSettings must succeed");

    // Assert
    for view in &views[1..] {
        assert_eq!(&views[0], view);
    }
    assert_eq!(
        views[0].diagnostics.declared_setting_count,
        SETTINGS_CATALOGUE_COUNT
    );
    assert_eq!(views[0].diagnostics.stored_record_count, 2);
    assert_eq!(views[0].diagnostics.user_override_count, 2);
    assert_eq!(views[0].diagnostics.upload_bandwidth_limit, bw_limit);
    assert_eq!(views[0].diagnostics.idle_cpu_limit, cpu_limit);
    assert!(!views[0].diagnostics.cache_only_mode);

    let SettingsCatalogueOutcome::EffectiveSettings(filtered_view) = filtered else {
        panic!("expected EffectiveSettings");
    };
    assert_eq!(filtered_view.entries.len(), 1);
    assert_eq!(filtered_view.defaults.len(), 1);
    assert!(
        filtered_view
            .entries
            .contains_key(&SettingIdentifier::SeedingUploadBandwidthLimit)
    );
} // read_effective_settings_projects_ro07_diagnostics_identically_across_surfaces
