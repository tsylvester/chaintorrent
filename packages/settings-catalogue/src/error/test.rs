//! Unit tests for closed-set ascending ordering, canonical snake-case identifier spellings and `Display`,
//! `XA-04` refusal-kind capability/recovery-action mappings, and pre-effect no-side-effect guarantees.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::fmt::Display;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use storage_port::declaration::{
    StorageCheckpointForm, StorageRootIdentifier, StorageSchemaVersion,
};

use crate::declaration::{ConsentItemIdentifier, SettingIdentifier, SettingScopeIdentifier};

use super::interface::{
    CacheOnlyConflictKind, CoincidingStoreRootsPair, DistinctStoreRootPair,
    SettingsBackupRefusalKind, SettingsCapabilityKind, SettingsCatalogueFailureScope,
    SettingsCatalogueRefusalKind, SettingsConstraintViolationKind,
    SettingsDocumentParseFailureKind, SettingsMigrationRefusalKind, SettingsRecoveryAction,
    SettingsSingleUseInputKind, SettingsSingleUseRecoveryDescriptor,
};
use super::mock::{DistinctStoreRootPairParamsOverrides, build_distinct_store_root_pair_params};

pub(super) fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let collected: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

fn assert_distinct_snake_case_names_and_display<T: Copy + Display>(
    all: &[T],
    name_of: fn(T) -> &'static str,
) {
    let mut seen = BTreeSet::new();
    for variant in all {
        let spelling = name_of(*variant);
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
        assert!(seen.insert(spelling));
        assert_eq!(variant.to_string(), spelling);
    }
}

/// Covers: ST-03, ST-08, XA-04@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed diagnostic identifier ranks strictly ascending across ALL and BTreeSet iteration, and parameterized closed descriptors and scopes order deterministically by variant then fields.
/// Arrange: ALL slices for all ten unit closed diagnostic identifiers, parameterized SettingsSingleUseRecoveryDescriptor values, SettingsCatalogueFailureScope values, and all fifteen CoincidingStoreRootsPair values.
/// Act: compare adjacent pairs, collect into BTreeSet, and compare parameterized closed values across variants and fields.
/// Assert: every ALL slice matches BTreeSet iteration strictly ascending and parameterized closed values rank deterministically by variant then fields.
#[test]
fn closed_diagnostic_identifiers_and_parameterized_descriptors_order_strictly_ascending() {
    // Arrange
    let all_pairs_params: Vec<_> = DistinctStoreRootPair::ALL
        .iter()
        .copied()
        .map(|pair| {
            build_distinct_store_root_pair_params(DistinctStoreRootPairParamsOverrides {
                pair: Some(pair),
            })
        })
        .collect();
    let nonce_desc_16 = SettingsSingleUseRecoveryDescriptor::PresenceConfirmationNonce {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 16,
        },
    };
    let nonce_desc_32 = SettingsSingleUseRecoveryDescriptor::PresenceConfirmationNonce {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 32,
        },
    };
    let ticket_desc = SettingsSingleUseRecoveryDescriptor::StoreRootMigrationTicket {
        checkpoint_form: StorageCheckpointForm::PrepareMigration {
            store_root: StorageRootIdentifier::JobStore,
            source_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        },
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 109,
        },
    };
    let scope_unscoped_empty = SettingsCatalogueFailureScope::Unscoped {
        scope: None,
        consent_item: None,
        store_root: None,
    };
    let scope_unscoped_machine = SettingsCatalogueFailureScope::Unscoped {
        scope: Some(SettingScopeIdentifier::Machine),
        consent_item: Some(ConsentItemIdentifier::CacheOnlyMode),
        store_root: Some(StorageRootIdentifier::Configuration),
    };
    let scope_setting_first =
        SettingsCatalogueFailureScope::Setting(SettingIdentifier::ConfigDirectoryRoot);
    let scope_setting_second =
        SettingsCatalogueFailureScope::Setting(SettingIdentifier::PlaintextCasRoot);

    // Act
    let all_pairs: Vec<CoincidingStoreRootsPair> = all_pairs_params
        .into_iter()
        .map(CoincidingStoreRootsPair::from_distinct_pair)
        .collect();
    let ordered_descriptors = [nonce_desc_16, nonce_desc_32, ticket_desc];
    let ordered_scopes = [
        scope_unscoped_empty,
        scope_unscoped_machine,
        scope_setting_first,
        scope_setting_second,
    ];

    // Assert
    assert_strictly_ascending_all(&SettingsCapabilityKind::ALL);
    assert_strictly_ascending_all(&SettingsRecoveryAction::ALL);
    assert_strictly_ascending_all(&SettingsCatalogueRefusalKind::ALL);
    assert_strictly_ascending_all(&SettingsConstraintViolationKind::ALL);
    assert_strictly_ascending_all(&CacheOnlyConflictKind::ALL);
    assert_strictly_ascending_all(&SettingsDocumentParseFailureKind::ALL);
    assert_strictly_ascending_all(&SettingsBackupRefusalKind::ALL);
    assert_strictly_ascending_all(&SettingsMigrationRefusalKind::ALL);
    assert_strictly_ascending_all(&SettingsSingleUseInputKind::ALL);
    assert_strictly_ascending_all(&DistinctStoreRootPair::ALL);
    assert_strictly_ascending_all(&all_pairs);
    assert_eq!(SettingsCapabilityKind::ALL.len(), 6);
    assert_eq!(SettingsRecoveryAction::ALL.len(), 12);
    assert_eq!(SettingsCatalogueRefusalKind::ALL.len(), 16);
    assert_eq!(SettingsConstraintViolationKind::ALL.len(), 12);
    assert_eq!(CacheOnlyConflictKind::ALL.len(), 4);
    assert_eq!(SettingsDocumentParseFailureKind::ALL.len(), 9);
    assert_eq!(SettingsBackupRefusalKind::ALL.len(), 3);
    assert_eq!(SettingsMigrationRefusalKind::ALL.len(), 4);
    assert_eq!(SettingsSingleUseInputKind::ALL.len(), 2);
    assert_eq!(DistinctStoreRootPair::ALL.len(), 15);
    assert_strictly_ascending_all(&ordered_descriptors);
    assert_strictly_ascending_all(&ordered_scopes);
} // closed_diagnostic_identifiers_and_parameterized_descriptors_order_strictly_ascending

/// Covers: ST-03, ST-08, XA-04@v2, BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY
/// Contract: every closed variant of all ten diagnostic identifier enums returns a distinct canonical lowercase snake-case spelling via name() and formats identically via Display.
/// Arrange: ALL slices of all ten closed diagnostic identifier enums plus explicit spot-check mappings.
/// Act: evaluate name() and Display::fmt across every member of every closed identifier enum.
/// Assert: every member renders a unique lowercase snake-case string equal to Display and spot-checked spellings match module documentation verbatim.
#[test]
fn closed_diagnostic_identifiers_render_distinct_canonical_names_and_display() {
    // Arrange
    let capability_expected = [
        (
            SettingsCapabilityKind::CatalogueDeclaration,
            "catalogue_declaration",
        ),
        (
            SettingsCapabilityKind::SettingsAdmission,
            "settings_admission",
        ),
        (
            SettingsCapabilityKind::AuthorizationAndPresence,
            "authorization_and_presence",
        ),
        (SettingsCapabilityKind::DocumentCodec, "document_codec"),
        (
            SettingsCapabilityKind::StoreRootMigration,
            "store_root_migration",
        ),
        (
            SettingsCapabilityKind::CatalogueStorage,
            "catalogue_storage",
        ),
    ];
    let recovery_expected = [
        (
            SettingsRecoveryAction::UseDeclaredSettingValue,
            "use_declared_setting_value",
        ),
        (
            SettingsRecoveryAction::KeepProtocolFixedValue,
            "keep_protocol_fixed_value",
        ),
        (
            SettingsRecoveryAction::ChooseDistinctStoreRootPaths,
            "choose_distinct_store_root_paths",
        ),
        (
            SettingsRecoveryAction::RemoveForbiddenSetting,
            "remove_forbidden_setting",
        ),
        (
            SettingsRecoveryAction::AuthenticateAsControlPrincipal,
            "authenticate_as_control_principal",
        ),
        (
            SettingsRecoveryAction::ConfirmLocalPresence,
            "confirm_local_presence",
        ),
        (
            SettingsRecoveryAction::DisableCacheOnlyModeFirst,
            "disable_cache_only_mode_first",
        ),
        (
            SettingsRecoveryAction::AcknowledgeReservedUnavailableItem,
            "acknowledge_reserved_unavailable_item",
        ),
        (
            SettingsRecoveryAction::ProvideValidVersionedDocument,
            "provide_valid_versioned_document",
        ),
        (
            SettingsRecoveryAction::CreateOrSelectValidBackup,
            "create_or_select_valid_backup",
        ),
        (
            SettingsRecoveryAction::ProvideValidMigrationPlan,
            "provide_valid_migration_plan",
        ),
        (
            SettingsRecoveryAction::InspectStorageAndRetry,
            "inspect_storage_and_retry",
        ),
    ];

    // Act
    let capability_actual: Vec<_> = SettingsCapabilityKind::ALL
        .iter()
        .copied()
        .map(|variant| (variant, variant.name(), variant.to_string()))
        .collect();
    let recovery_actual: Vec<_> = SettingsRecoveryAction::ALL
        .iter()
        .copied()
        .map(|variant| (variant, variant.name(), variant.to_string()))
        .collect();

    // Assert
    assert_distinct_snake_case_names_and_display(
        &SettingsCapabilityKind::ALL,
        SettingsCapabilityKind::name,
    );
    assert_distinct_snake_case_names_and_display(
        &SettingsRecoveryAction::ALL,
        SettingsRecoveryAction::name,
    );
    assert_distinct_snake_case_names_and_display(
        &SettingsCatalogueRefusalKind::ALL,
        SettingsCatalogueRefusalKind::name,
    );
    assert_distinct_snake_case_names_and_display(
        &SettingsConstraintViolationKind::ALL,
        SettingsConstraintViolationKind::name,
    );
    assert_distinct_snake_case_names_and_display(
        &CacheOnlyConflictKind::ALL,
        CacheOnlyConflictKind::name,
    );
    assert_distinct_snake_case_names_and_display(
        &SettingsDocumentParseFailureKind::ALL,
        SettingsDocumentParseFailureKind::name,
    );
    assert_distinct_snake_case_names_and_display(
        &SettingsBackupRefusalKind::ALL,
        SettingsBackupRefusalKind::name,
    );
    assert_distinct_snake_case_names_and_display(
        &SettingsMigrationRefusalKind::ALL,
        SettingsMigrationRefusalKind::name,
    );
    assert_distinct_snake_case_names_and_display(
        &SettingsSingleUseInputKind::ALL,
        SettingsSingleUseInputKind::name,
    );
    assert_distinct_snake_case_names_and_display(
        &DistinctStoreRootPair::ALL,
        DistinctStoreRootPair::name,
    );
    for ((variant, actual_name, actual_display), (expected_variant, expected_name)) in
        capability_actual.into_iter().zip(capability_expected)
    {
        assert_eq!(variant, expected_variant);
        assert_eq!(actual_name, expected_name);
        assert_eq!(actual_display, expected_name);
    }
    for ((variant, actual_name, actual_display), (expected_variant, expected_name)) in
        recovery_actual.into_iter().zip(recovery_expected)
    {
        assert_eq!(variant, expected_variant);
        assert_eq!(actual_name, expected_name);
        assert_eq!(actual_display, expected_name);
    }
    assert_eq!(
        SettingsCatalogueRefusalKind::ReservedUnavailableConsentItem.name(),
        "reserved_unavailable_consent_item"
    );
    assert_eq!(
        SettingsConstraintViolationKind::ObligatedHoldingProtectionViolation.name(),
        "obligated_holding_protection_violation"
    );
    assert_eq!(
        CacheOnlyConflictKind::AutomaticGrantRequestsEnabled.name(),
        "automatic_grant_requests_enabled"
    );
    assert_eq!(
        SettingsDocumentParseFailureKind::InvalidIdentifierSpelling.name(),
        "invalid_identifier_spelling"
    );
    assert_eq!(
        SettingsBackupRefusalKind::UnsupportedBackupSchemaVersion.name(),
        "unsupported_backup_schema_version"
    );
    assert_eq!(
        SettingsMigrationRefusalKind::MigrationTicketFormMismatch.name(),
        "migration_ticket_form_mismatch"
    );
    assert_eq!(
        SettingsSingleUseInputKind::StoreRootMigrationTicket.name(),
        "store_root_migration_ticket"
    );
    assert_eq!(
        DistinctStoreRootPair::LogsAndMetricsAndTemporary.name(),
        "logs_and_metrics_and_temporary"
    );
} // closed_diagnostic_identifiers_render_distinct_canonical_names_and_display

/// Covers: XA-04@v2, BRANCH-REFUSAL-KIND-CAPABILITY-AND-RECOVERY
/// Contract: every one of the sixteen SettingsCatalogueRefusalKind variants maps to its exact declared SettingsCapabilityKind and safe non-bypass SettingsRecoveryAction.
/// Arrange: full sixteen-entry expected mapping table over SettingsCatalogueRefusalKind::ALL.
/// Act: evaluate (variant.capability(), variant.recovery_action()) for every variant in SettingsCatalogueRefusalKind::ALL.
/// Assert: every variant returns its exact expected (SettingsCapabilityKind, SettingsRecoveryAction) pair.
#[test]
fn refusal_kind_maps_all_sixteen_variants_to_xa04_capability_and_non_bypass_recovery() {
    // Arrange
    let expected = [
        (
            SettingsCatalogueRefusalKind::ProtocolFixedOverride,
            SettingsCapabilityKind::CatalogueDeclaration,
            SettingsRecoveryAction::KeepProtocolFixedValue,
        ),
        (
            SettingsCatalogueRefusalKind::DeclarationValidation,
            SettingsCapabilityKind::CatalogueDeclaration,
            SettingsRecoveryAction::UseDeclaredSettingValue,
        ),
        (
            SettingsCatalogueRefusalKind::ConstraintViolation,
            SettingsCapabilityKind::SettingsAdmission,
            SettingsRecoveryAction::UseDeclaredSettingValue,
        ),
        (
            SettingsCatalogueRefusalKind::CoincidingStoreRoots,
            SettingsCapabilityKind::SettingsAdmission,
            SettingsRecoveryAction::ChooseDistinctStoreRootPaths,
        ),
        (
            SettingsCatalogueRefusalKind::ForbiddenSetting,
            SettingsCapabilityKind::SettingsAdmission,
            SettingsRecoveryAction::RemoveForbiddenSetting,
        ),
        (
            SettingsCatalogueRefusalKind::ControlPrincipalRequired,
            SettingsCapabilityKind::AuthorizationAndPresence,
            SettingsRecoveryAction::AuthenticateAsControlPrincipal,
        ),
        (
            SettingsCatalogueRefusalKind::LocalPresenceRequired,
            SettingsCapabilityKind::AuthorizationAndPresence,
            SettingsRecoveryAction::ConfirmLocalPresence,
        ),
        (
            SettingsCatalogueRefusalKind::CacheOnlyModeConflict,
            SettingsCapabilityKind::SettingsAdmission,
            SettingsRecoveryAction::DisableCacheOnlyModeFirst,
        ),
        (
            SettingsCatalogueRefusalKind::ReservedUnavailableConsentItem,
            SettingsCapabilityKind::SettingsAdmission,
            SettingsRecoveryAction::AcknowledgeReservedUnavailableItem,
        ),
        (
            SettingsCatalogueRefusalKind::SecretMaterialRefused,
            SettingsCapabilityKind::SettingsAdmission,
            SettingsRecoveryAction::RemoveForbiddenSetting,
        ),
        (
            SettingsCatalogueRefusalKind::DocumentCeilingExceeded,
            SettingsCapabilityKind::DocumentCodec,
            SettingsRecoveryAction::ProvideValidVersionedDocument,
        ),
        (
            SettingsCatalogueRefusalKind::UnsupportedDocumentVersion,
            SettingsCapabilityKind::DocumentCodec,
            SettingsRecoveryAction::ProvideValidVersionedDocument,
        ),
        (
            SettingsCatalogueRefusalKind::DocumentParseFailure,
            SettingsCapabilityKind::DocumentCodec,
            SettingsRecoveryAction::ProvideValidVersionedDocument,
        ),
        (
            SettingsCatalogueRefusalKind::BackupRestoreRefused,
            SettingsCapabilityKind::CatalogueStorage,
            SettingsRecoveryAction::CreateOrSelectValidBackup,
        ),
        (
            SettingsCatalogueRefusalKind::MigrationPlanRefused,
            SettingsCapabilityKind::StoreRootMigration,
            SettingsRecoveryAction::ProvideValidMigrationPlan,
        ),
        (
            SettingsCatalogueRefusalKind::StorageFailure,
            SettingsCapabilityKind::CatalogueStorage,
            SettingsRecoveryAction::InspectStorageAndRetry,
        ),
    ];

    // Act
    let actual: Vec<_> = SettingsCatalogueRefusalKind::ALL
        .iter()
        .copied()
        .map(|kind| (kind, kind.capability(), kind.recovery_action()))
        .collect();

    // Assert
    assert_eq!(actual.as_slice(), expected.as_slice());
} // refusal_kind_maps_all_sixteen_variants_to_xa04_capability_and_non_bypass_recovery

/// Covers: ST-03, ST-08, BRANCH-REFUSAL-KIND-NO-SIDE-EFFECT-GUARANTEE
/// Contract: SettingsCatalogueRefusalKind::preserves_no_side_effect_guarantee returns true on all fifteen pre-effect refusal kinds and false on StorageFailure.
/// Arrange: all sixteen variants from SettingsCatalogueRefusalKind::ALL.
/// Act: evaluate preserves_no_side_effect_guarantee() on each variant.
/// Assert: the fifteen non-StorageFailure variants return true and StorageFailure returns false.
#[test]
fn refusal_kind_preserves_no_side_effect_guarantee_except_storage_failure() {
    // Arrange
    let all_kinds = SettingsCatalogueRefusalKind::ALL;

    // Act
    let results: Vec<(SettingsCatalogueRefusalKind, bool)> = all_kinds
        .iter()
        .copied()
        .map(|kind| (kind, kind.preserves_no_side_effect_guarantee()))
        .collect();

    // Assert
    for (kind, guaranteed) in results {
        let expected = match kind {
            SettingsCatalogueRefusalKind::StorageFailure => false,
            SettingsCatalogueRefusalKind::ProtocolFixedOverride
            | SettingsCatalogueRefusalKind::DeclarationValidation
            | SettingsCatalogueRefusalKind::ConstraintViolation
            | SettingsCatalogueRefusalKind::CoincidingStoreRoots
            | SettingsCatalogueRefusalKind::ForbiddenSetting
            | SettingsCatalogueRefusalKind::ControlPrincipalRequired
            | SettingsCatalogueRefusalKind::LocalPresenceRequired
            | SettingsCatalogueRefusalKind::CacheOnlyModeConflict
            | SettingsCatalogueRefusalKind::ReservedUnavailableConsentItem
            | SettingsCatalogueRefusalKind::SecretMaterialRefused
            | SettingsCatalogueRefusalKind::DocumentCeilingExceeded
            | SettingsCatalogueRefusalKind::UnsupportedDocumentVersion
            | SettingsCatalogueRefusalKind::DocumentParseFailure
            | SettingsCatalogueRefusalKind::BackupRestoreRefused
            | SettingsCatalogueRefusalKind::MigrationPlanRefused => true,
        };
        assert_eq!(guaranteed, expected);
    }
} // refusal_kind_preserves_no_side_effect_guarantee_except_storage_failure
