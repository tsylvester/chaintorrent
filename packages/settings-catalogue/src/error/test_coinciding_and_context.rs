//! Unit tests for `CoincidingStoreRootsPair` bijection/validation/canonicalization and
//! `SettingsCatalogueFailureContext` validation, infallible `from_scope`, accessors, and secret-free `Display`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use storage_port::declaration::{StorageRootIdentifier, StorageTableId};

use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
    SettingsSurfaceIdentifier,
};

use super::interface::{
    CoincidingStoreRootsPair, DistinctStoreRootPair, SettingsCatalogueFailureContext,
    SettingsCatalogueFailureContextConstructorParams, SettingsCatalogueFailureScope,
    SettingsErrorConstructionReason,
};
use super::mock::{
    CoincidingStoreRootsPairConstructorParamsOverrides, DistinctStoreRootPairParamsOverrides,
    ScopedSettingsCatalogueFailureContextParamsOverrides,
    SettingsCatalogueFailureContextConstructorParamsOverrides, build_coinciding_store_roots_pair,
    build_coinciding_store_roots_pair_constructor_params, build_distinct_store_root_pair_params,
    build_scoped_settings_catalogue_failure_context_params,
    build_settings_catalogue_failure_context,
    build_settings_catalogue_failure_context_constructor_params,
};

/// Covers: ST-03, BRANCH-STORE-ROOT-SETTING-BIJECTION
/// Contract: setting_for_storage_root and storage_root_for_setting form an exact bijection between all six ST-02 StorageRootIdentifier variants and the six path SettingIdentifier variants while returning None for all 64 non-store-root settings.
/// Arrange: all six StorageRootIdentifier::ALL variants and all seventy SettingIdentifier::ALL variants.
/// Act: evaluate setting_for_storage_root and storage_root_for_setting across every root and every setting.
/// Assert: every StorageRootIdentifier maps to its exact path setting and round-trips cleanly, and exactly six settings return Some while the remaining 64 return None.
#[test]
fn store_root_setting_bijection_maps_all_six_roots_and_rejects_non_root_settings() {
    // Arrange
    let expected = [
        (
            StorageRootIdentifier::Configuration,
            SettingIdentifier::ConfigDirectoryRoot,
        ),
        (
            StorageRootIdentifier::PlaintextCas,
            SettingIdentifier::PlaintextCasRoot,
        ),
        (
            StorageRootIdentifier::OwnedCiphertext,
            SettingIdentifier::CiphertextStoreRoot,
        ),
        (
            StorageRootIdentifier::JobStore,
            SettingIdentifier::JobStoreRoot,
        ),
        (
            StorageRootIdentifier::LogsAndMetrics,
            SettingIdentifier::LogsAndMetricsRoot,
        ),
        (
            StorageRootIdentifier::Temporary,
            SettingIdentifier::TemporaryRoot,
        ),
    ];

    // Act
    let mapped: Vec<_> = StorageRootIdentifier::ALL
        .iter()
        .copied()
        .map(|root| {
            (
                root,
                CoincidingStoreRootsPair::setting_for_storage_root(root),
            )
        })
        .collect();
    let reverse_some_count = SettingIdentifier::ALL
        .iter()
        .copied()
        .filter(|setting| CoincidingStoreRootsPair::storage_root_for_setting(*setting).is_some())
        .count();

    // Assert
    assert_eq!(mapped.as_slice(), expected.as_slice());
    assert_eq!(reverse_some_count, 6);
    for (root, setting) in expected {
        assert_eq!(
            CoincidingStoreRootsPair::storage_root_for_setting(setting),
            Some(root)
        );
    }
    assert_eq!(
        CoincidingStoreRootsPair::storage_root_for_setting(SettingIdentifier::CacheOnlyMode),
        None
    );
    assert_eq!(
        CoincidingStoreRootsPair::storage_root_for_setting(
            SettingIdentifier::AdvancedIpcEndpointPath
        ),
        None
    );
} // store_root_setting_bijection_maps_all_six_roots_and_rejects_non_root_settings

/// Covers: ST-03, BRANCH-COINCIDING-ROOTS-IDENTICAL-REFUSED
/// Contract: CoincidingStoreRootsPair::try_new refuses any pair where first_root == second_root with SettingsErrorConstructionReason::IdenticalStoreRootsInCollisionPair.
/// Arrange: all six StorageRootIdentifier variants paired with themselves via build_coinciding_store_roots_pair_constructor_params.
/// Act: invoke CoincidingStoreRootsPair::try_new on each identical-root parameter bundle.
/// Assert: every call returns Err(SettingsErrorConstructionReason::IdenticalStoreRootsInCollisionPair { root }).
#[test]
fn coinciding_store_roots_try_new_refuses_every_identical_root_pair() {
    // Arrange
    let roots = StorageRootIdentifier::ALL;

    // Act
    let results: Vec<_> = roots
        .iter()
        .copied()
        .map(|root| {
            let params = build_coinciding_store_roots_pair_constructor_params(
                CoincidingStoreRootsPairConstructorParamsOverrides {
                    first_root: Some(root),
                    second_root: Some(root),
                },
            );
            (root, CoincidingStoreRootsPair::try_new(params))
        })
        .collect();

    // Assert
    for (root, result) in results {
        assert_eq!(
            result,
            Err(SettingsErrorConstructionReason::IdenticalStoreRootsInCollisionPair { root })
        );
    }
} // coinciding_store_roots_try_new_refuses_every_identical_root_pair

/// Covers: ST-03, BRANCH-COINCIDING-ROOTS-VALID-CANONICALIZED
/// Contract: CoincidingStoreRootsPair::try_new canonicalizes every distinct ordered pair identically to CoincidingStoreRootsPair::from_distinct_pair, exposes strictly ascending roots and matching settings, and renders canonical spellings in Display.
/// Arrange: independent fifteen-entry table mapping every DistinctStoreRootPair to its expected ascending (lower_root, higher_root) pair.
/// Act: construct every pair via from_distinct_pair and via try_new in both forward and reversed root orders, and render Display.
/// Assert: both try_new orders equal from_distinct_pair with exact expected lower_root < higher_root, matching settings, matching distinct_pair, and Display containing canonical root and setting names.
#[test]
fn coinciding_store_roots_canonicalizes_all_fifteen_distinct_pairs_and_formats_display() {
    // Arrange
    use DistinctStoreRootPair as P;
    use StorageRootIdentifier as R;
    let expected_pairs = [
        (
            P::ConfigurationAndPlaintextCas,
            R::Configuration,
            R::PlaintextCas,
        ),
        (
            P::ConfigurationAndOwnedCiphertext,
            R::Configuration,
            R::OwnedCiphertext,
        ),
        (P::ConfigurationAndJobStore, R::Configuration, R::JobStore),
        (
            P::ConfigurationAndLogsAndMetrics,
            R::Configuration,
            R::LogsAndMetrics,
        ),
        (P::ConfigurationAndTemporary, R::Configuration, R::Temporary),
        (
            P::PlaintextCasAndOwnedCiphertext,
            R::PlaintextCas,
            R::OwnedCiphertext,
        ),
        (P::PlaintextCasAndJobStore, R::PlaintextCas, R::JobStore),
        (
            P::PlaintextCasAndLogsAndMetrics,
            R::PlaintextCas,
            R::LogsAndMetrics,
        ),
        (P::PlaintextCasAndTemporary, R::PlaintextCas, R::Temporary),
        (
            P::OwnedCiphertextAndJobStore,
            R::OwnedCiphertext,
            R::JobStore,
        ),
        (
            P::OwnedCiphertextAndLogsAndMetrics,
            R::OwnedCiphertext,
            R::LogsAndMetrics,
        ),
        (
            P::OwnedCiphertextAndTemporary,
            R::OwnedCiphertext,
            R::Temporary,
        ),
        (P::JobStoreAndLogsAndMetrics, R::JobStore, R::LogsAndMetrics),
        (P::JobStoreAndTemporary, R::JobStore, R::Temporary),
        (
            P::LogsAndMetricsAndTemporary,
            R::LogsAndMetrics,
            R::Temporary,
        ),
    ];

    // Act
    let results: Vec<_> = expected_pairs
        .iter()
        .copied()
        .map(|(pair_id, expected_lower, expected_higher)| {
            let from_infallible = CoincidingStoreRootsPair::from_distinct_pair(
                build_distinct_store_root_pair_params(DistinctStoreRootPairParamsOverrides {
                    pair: Some(pair_id),
                }),
            );
            let forward = CoincidingStoreRootsPair::try_new(
                build_coinciding_store_roots_pair_constructor_params(
                    CoincidingStoreRootsPairConstructorParamsOverrides {
                        first_root: Some(expected_lower),
                        second_root: Some(expected_higher),
                    },
                ),
            );
            let reversed = build_coinciding_store_roots_pair(
                CoincidingStoreRootsPairConstructorParamsOverrides {
                    first_root: Some(expected_higher),
                    second_root: Some(expected_lower),
                },
            );
            let rendered = from_infallible.to_string();
            (
                pair_id,
                expected_lower,
                expected_higher,
                from_infallible,
                forward,
                reversed,
                rendered,
            )
        })
        .collect();

    // Assert
    assert_eq!(results.len(), DistinctStoreRootPair::ALL.len());
    for (pair_id, expected_lower, expected_higher, from_infallible, forward, reversed, rendered) in
        results
    {
        assert_eq!(forward, Ok(from_infallible));
        assert_eq!(reversed, from_infallible);
        assert_eq!(from_infallible.lower_root(), expected_lower);
        assert_eq!(from_infallible.higher_root(), expected_higher);
        assert!(from_infallible.lower_root() < from_infallible.higher_root());
        assert_eq!(from_infallible.distinct_pair(), pair_id);
        assert_eq!(
            from_infallible.lower_setting(),
            CoincidingStoreRootsPair::setting_for_storage_root(expected_lower)
        );
        assert_eq!(
            from_infallible.higher_setting(),
            CoincidingStoreRootsPair::setting_for_storage_root(expected_higher)
        );
        assert!(rendered.contains(expected_lower.name()));
        assert!(rendered.contains(expected_higher.name()));
        assert!(rendered.contains(from_infallible.lower_setting().name()));
        assert!(rendered.contains(from_infallible.higher_setting().name()));
    }
} // coinciding_store_roots_canonicalizes_all_fifteen_distinct_pairs_and_formats_display

/// Covers: ST-03, BRANCH-FAILURE-CONTEXT-SETTING-SCOPE-MISMATCH
/// Contract: SettingsCatalogueFailureContext::try_new refuses a scope that disagrees with setting.catalogue_entry().scope.
/// Arrange: PlaintextCasRoot (Machine scope) paired with SettingScopeIdentifier::Project.
/// Act: call SettingsCatalogueFailureContext::try_new on the mismatched parameters.
/// Assert: returns Err(SettingsErrorConstructionReason::SettingScopeMismatch) naming setting, expected Machine, and provided Project.
#[test]
fn failure_context_try_new_refuses_setting_scope_mismatch() {
    // Arrange
    let params = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::PlaintextCasRoot)),
            scope: Some(Some(SettingScopeIdentifier::Project)),
            ..Default::default()
        },
    );

    // Act
    let result = SettingsCatalogueFailureContext::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(SettingsErrorConstructionReason::SettingScopeMismatch {
            setting: SettingIdentifier::PlaintextCasRoot,
            expected_scope: SettingScopeIdentifier::Machine,
            provided_scope: SettingScopeIdentifier::Project,
        })
    );
} // failure_context_try_new_refuses_setting_scope_mismatch

/// Covers: ST-03, BRANCH-FAILURE-CONTEXT-SETTING-CONSENT-ITEM-MISMATCH
/// Contract: SettingsCatalogueFailureContext::try_new refuses a consent_item that disagrees with setting.catalogue_entry().linked_consent_item (both when None and when a different Some).
/// Arrange: PlaintextCasRoot (no linked consent item) with ConsentItemIdentifier::CacheOnlyMode, and CacheOnlyMode (linked to CacheOnlyMode) with ConsentItemIdentifier::AccountLink.
/// Act: invoke SettingsCatalogueFailureContext::try_new on both parameter bundles.
/// Assert: each returns the exact expected SettingsErrorConstructionReason::SettingConsentItemMismatch.
#[test]
fn failure_context_try_new_refuses_setting_consent_item_mismatch() {
    // Arrange
    let none_expected_params = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::PlaintextCasRoot)),
            consent_item: Some(Some(ConsentItemIdentifier::CacheOnlyMode)),
            ..Default::default()
        },
    );
    let some_expected_params = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::CacheOnlyMode)),
            consent_item: Some(Some(ConsentItemIdentifier::AccountLink)),
            ..Default::default()
        },
    );

    // Act
    let none_expected_result = SettingsCatalogueFailureContext::try_new(none_expected_params);
    let some_expected_result = SettingsCatalogueFailureContext::try_new(some_expected_params);

    // Assert
    assert_eq!(
        none_expected_result,
        Err(
            SettingsErrorConstructionReason::SettingConsentItemMismatch {
                setting: SettingIdentifier::PlaintextCasRoot,
                expected_consent_item: None,
                provided_consent_item: ConsentItemIdentifier::CacheOnlyMode,
            }
        )
    );
    assert_eq!(
        some_expected_result,
        Err(
            SettingsErrorConstructionReason::SettingConsentItemMismatch {
                setting: SettingIdentifier::CacheOnlyMode,
                expected_consent_item: Some(ConsentItemIdentifier::CacheOnlyMode),
                provided_consent_item: ConsentItemIdentifier::AccountLink,
            }
        )
    );
} // failure_context_try_new_refuses_setting_consent_item_mismatch

/// Covers: ST-03, BRANCH-FAILURE-CONTEXT-SETTING-STORE-ROOT-MISMATCH
/// Contract: SettingsCatalogueFailureContext::try_new refuses a store_root that disagrees with CoincidingStoreRootsPair::storage_root_for_setting(setting).
/// Arrange: PlaintextCasRoot with StorageRootIdentifier::Temporary, and CacheOnlyMode (not a store root) with StorageRootIdentifier::Configuration.
/// Act: invoke SettingsCatalogueFailureContext::try_new on both parameter bundles.
/// Assert: each returns the exact expected SettingsErrorConstructionReason::SettingStoreRootMismatch.
#[test]
fn failure_context_try_new_refuses_setting_store_root_mismatch() {
    // Arrange
    let wrong_root_params = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::PlaintextCasRoot)),
            store_root: Some(Some(StorageRootIdentifier::Temporary)),
            ..Default::default()
        },
    );
    let non_root_setting_params = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::CacheOnlyMode)),
            store_root: Some(Some(StorageRootIdentifier::Configuration)),
            ..Default::default()
        },
    );

    // Act
    let wrong_root_result = SettingsCatalogueFailureContext::try_new(wrong_root_params);
    let non_root_setting_result = SettingsCatalogueFailureContext::try_new(non_root_setting_params);

    // Assert
    assert_eq!(
        wrong_root_result,
        Err(SettingsErrorConstructionReason::SettingStoreRootMismatch {
            setting: SettingIdentifier::PlaintextCasRoot,
            expected_store_root: Some(StorageRootIdentifier::PlaintextCas),
            provided_store_root: StorageRootIdentifier::Temporary,
        })
    );
    assert_eq!(
        non_root_setting_result,
        Err(SettingsErrorConstructionReason::SettingStoreRootMismatch {
            setting: SettingIdentifier::CacheOnlyMode,
            expected_store_root: None,
            provided_store_root: StorageRootIdentifier::Configuration,
        })
    );
} // failure_context_try_new_refuses_setting_store_root_mismatch

fn assert_context_fields(
    context: &SettingsCatalogueFailureContext,
    expected: &SettingsCatalogueFailureContextConstructorParams,
) {
    assert_eq!(context.setting(), expected.setting);
    assert_eq!(context.scope(), expected.scope);
    assert_eq!(context.surface(), expected.surface);
    assert_eq!(context.consent_item(), expected.consent_item);
    assert_eq!(context.consent_operation(), expected.consent_operation);
    assert_eq!(context.store_root(), expected.store_root);
    assert_eq!(context.table_id(), expected.table_id);
    assert_eq!(
        context.stage_idempotency_key(),
        expected.stage_idempotency_key
    );
    assert_eq!(context.fencing_token(), expected.fencing_token);
}

/// Covers: ST-03, BRANCH-FAILURE-CONTEXT-INFALLIBLE-FROM-SCOPE
/// Contract: SettingsCatalogueFailureContext::from_scope binds Unscoped fields directly with setting = None and derives Setting(setting) scope, linked_consent_item, and store_root directly without backfilling or panicking.
/// Arrange: one Unscoped params bundle carrying scope/consent_item/store_root, one Setting(CacheOnlyMode) bundle, and one Setting(JobStoreRoot) bundle.
/// Act: construct all three contexts via SettingsCatalogueFailureContext::from_scope.
/// Assert: every accessor on all three contexts matches the exact expected derived or passed values.
#[test]
fn failure_context_from_scope_derives_unscoped_and_setting_attributes_infallibly() {
    // Arrange
    let unscoped_params = build_scoped_settings_catalogue_failure_context_params(
        ScopedSettingsCatalogueFailureContextParamsOverrides {
            scope: Some(SettingsCatalogueFailureScope::Unscoped {
                scope: Some(SettingScopeIdentifier::Identity),
                consent_item: Some(ConsentItemIdentifier::AccountLink),
                store_root: Some(StorageRootIdentifier::LogsAndMetrics),
            }),
            surface: Some(Some(SettingsSurfaceIdentifier::Desktop)),
            consent_operation: Some(Some(
                ConsentTraceOperationKind::RefusedReservedAccountLinkEdit,
            )),
            table_id: Some(Some(StorageTableId::ConsentTrace)),
            ..Default::default()
        },
    );
    let consent_setting_params = build_scoped_settings_catalogue_failure_context_params(
        ScopedSettingsCatalogueFailureContextParamsOverrides {
            scope: Some(SettingsCatalogueFailureScope::Setting(
                SettingIdentifier::CacheOnlyMode,
            )),
            surface: Some(Some(SettingsSurfaceIdentifier::VscodeExtension)),
            consent_operation: Some(Some(ConsentTraceOperationKind::UpdateSetting)),
            table_id: Some(Some(StorageTableId::ConsentTrace)),
            stage_idempotency_key: Some(None),
            fencing_token: Some(None),
        },
    );
    let root_setting_params = build_scoped_settings_catalogue_failure_context_params(
        ScopedSettingsCatalogueFailureContextParamsOverrides {
            scope: Some(SettingsCatalogueFailureScope::Setting(
                SettingIdentifier::JobStoreRoot,
            )),
            surface: Some(Some(SettingsSurfaceIdentifier::Ipc)),
            consent_operation: Some(Some(ConsentTraceOperationKind::RepointStoreRoot)),
            table_id: Some(Some(StorageTableId::Settings)),
            stage_idempotency_key: Some(None),
            fencing_token: Some(None),
        },
    );
    let expected_unscoped = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(None),
            scope: Some(Some(SettingScopeIdentifier::Identity)),
            surface: Some(Some(SettingsSurfaceIdentifier::Desktop)),
            consent_item: Some(Some(ConsentItemIdentifier::AccountLink)),
            consent_operation: Some(Some(
                ConsentTraceOperationKind::RefusedReservedAccountLinkEdit,
            )),
            store_root: Some(Some(StorageRootIdentifier::LogsAndMetrics)),
            table_id: Some(Some(StorageTableId::ConsentTrace)),
            ..Default::default()
        },
    );
    let expected_consent_setting = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::CacheOnlyMode)),
            scope: Some(Some(SettingScopeIdentifier::Machine)),
            surface: Some(Some(SettingsSurfaceIdentifier::VscodeExtension)),
            consent_item: Some(Some(ConsentItemIdentifier::CacheOnlyMode)),
            consent_operation: Some(Some(ConsentTraceOperationKind::UpdateSetting)),
            store_root: Some(None),
            table_id: Some(Some(StorageTableId::ConsentTrace)),
            stage_idempotency_key: Some(None),
            fencing_token: Some(None),
        },
    );
    let expected_root_setting = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::JobStoreRoot)),
            scope: Some(Some(SettingScopeIdentifier::Machine)),
            surface: Some(Some(SettingsSurfaceIdentifier::Ipc)),
            consent_item: Some(None),
            consent_operation: Some(Some(ConsentTraceOperationKind::RepointStoreRoot)),
            store_root: Some(Some(StorageRootIdentifier::JobStore)),
            table_id: Some(Some(StorageTableId::Settings)),
            stage_idempotency_key: Some(None),
            fencing_token: Some(None),
        },
    );

    // Act
    let unscoped = SettingsCatalogueFailureContext::from_scope(unscoped_params);
    let consent_setting = SettingsCatalogueFailureContext::from_scope(consent_setting_params);
    let root_setting = SettingsCatalogueFailureContext::from_scope(root_setting_params);

    // Assert
    assert_context_fields(&unscoped, &expected_unscoped);
    assert_context_fields(&consent_setting, &expected_consent_setting);
    assert_context_fields(&root_setting, &expected_root_setting);
} // failure_context_from_scope_derives_unscoped_and_setting_attributes_infallibly

/// Covers: ST-03, XA-04@v2, BRANCH-FAILURE-CONTEXT-VALID
/// Contract: SettingsCatalogueFailureContext::try_new admits empty metadata, preserves explicit None fields without backfilling, allows table_id independent of store_root, exposes all accessors, and formats canonical names and FencingToken::fmt in Display.
/// Arrange: an all-None parameter bundle, a setting-only bundle without backfilling, and a populated bundle pairing PlaintextCasRoot with StorageTableId::ConsentTrace, StageIdempotencyKey, and FencingToken.
/// Act: construct all three contexts, read all nine accessors, and render Display on empty and populated contexts.
/// Assert: all three succeed without backfilling, all nine accessors match expected values, table_id is accepted independently of store_root, and Display renders canonical identifier spellings and fencing token text.
#[test]
fn failure_context_try_new_admits_coherent_and_empty_metadata_with_secret_free_display() {
    // Arrange
    let empty_params = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(None),
            scope: Some(None),
            surface: Some(None),
            consent_item: Some(None),
            consent_operation: Some(None),
            store_root: Some(None),
            table_id: Some(None),
            stage_idempotency_key: Some(None),
            fencing_token: Some(None),
        },
    );
    let no_backfill_params = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::CacheOnlyMode)),
            scope: Some(None),
            surface: Some(None),
            consent_item: Some(None),
            consent_operation: Some(None),
            store_root: Some(None),
            table_id: Some(None),
            stage_idempotency_key: Some(None),
            fencing_token: Some(None),
        },
    );
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let expected_populated = build_settings_catalogue_failure_context_constructor_params(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::PlaintextCasRoot)),
            scope: Some(Some(SettingScopeIdentifier::Machine)),
            surface: Some(Some(SettingsSurfaceIdentifier::Cli)),
            consent_item: Some(None),
            consent_operation: Some(Some(ConsentTraceOperationKind::UpdateSetting)),
            store_root: Some(Some(StorageRootIdentifier::PlaintextCas)),
            table_id: Some(Some(StorageTableId::ConsentTrace)),
            stage_idempotency_key: Some(Some(stage_key)),
            fencing_token: Some(Some(token)),
        },
    );
    let populated = build_settings_catalogue_failure_context(
        SettingsCatalogueFailureContextConstructorParamsOverrides {
            setting: Some(Some(SettingIdentifier::PlaintextCasRoot)),
            table_id: Some(Some(StorageTableId::ConsentTrace)),
            stage_idempotency_key: Some(Some(stage_key)),
            fencing_token: Some(Some(token)),
            ..Default::default()
        },
    );

    // Act
    let empty = SettingsCatalogueFailureContext::try_new(empty_params)
        .expect("all-None failure context is valid");
    let no_backfill = SettingsCatalogueFailureContext::try_new(no_backfill_params)
        .expect("setting-only failure context is valid without backfilling");
    let empty_rendered = empty.to_string();
    let populated_rendered = populated.to_string();

    // Assert
    assert_context_fields(&empty, &empty_params);
    assert!(empty_rendered.contains("empty"));
    assert_context_fields(&no_backfill, &no_backfill_params);
    assert_context_fields(&populated, &expected_populated);
    assert!(populated_rendered.contains("setting=plaintext_cas_root"));
    assert!(populated_rendered.contains("scope=machine"));
    assert!(populated_rendered.contains("surface=cli"));
    assert!(populated_rendered.contains("consent_operation=update_setting"));
    assert!(populated_rendered.contains("store_root=plaintext_cas"));
    assert!(populated_rendered.contains("table_id=consent_trace"));
    assert!(populated_rendered.contains(stage_key.scope_kind().name()));
    assert!(populated_rendered.contains(&token.to_string()));
} // failure_context_try_new_admits_coherent_and_empty_metadata_with_secret_free_display
