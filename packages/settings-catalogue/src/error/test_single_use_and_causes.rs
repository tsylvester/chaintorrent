//! Unit tests for `SettingsSingleUseRecoveryInput` descriptor projections, descriptor-only `Debug`/`Display`,
//! equality semantics, and `SettingsCatalogueErrorCause` / `SettingsLocalRefusalCause` projections, narrowing,
//! widening, equality, and secret-free `Display`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use storage_port::declaration::{
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, STORAGE_PRESENCE_NONCE_BYTES,
    SingleUseCheckpointTicketViewOverrides,
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageCheckpointForm,
    StorageRootIdentifier, StorageSchemaVersion, StorageTableId,
    build_single_use_checkpoint_ticket_view,
};
use storage_port::error::{StorageErrorOverrides, build_storage_error};

use crate::declaration::{
    ConsentItemIdentifier, ForbiddenSettingKind, ProtocolFixedFieldKind, SettingIdentifier,
    SettingScopeIdentifier, SettingValueDomainKind, SettingsBoundFieldKind,
    SettingsDeclarationError, SettingsDocumentVersion, SettingsSurfaceIdentifier,
};

use super::interface::{
    CacheOnlyConflictKind, DistinctStoreRootPair, SettingsBackupRefusalKind,
    SettingsCatalogueErrorCause, SettingsCatalogueRefusalKind, SettingsClassifiedErrorCause,
    SettingsConstraintViolationKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsMigrationRefusalKind, SettingsSingleUseInputKind, SettingsSingleUseRecoveryDescriptor,
    SettingsSingleUseRecoveryInput,
};
use super::mock::{
    CoincidingStoreRootsPairConstructorParamsOverrides, build_coinciding_store_roots_pair,
    build_migration_ticket_recovery_input, build_presence_nonce_recovery_input,
};
use super::test::assert_send_sync_static;

/// Covers: XA-04@v2, BRANCH-SINGLE-USE-RECOVERY-DESCRIPTOR-PROJECTIONS
/// Contract: SettingsSingleUseRecoveryInput projects kind, descriptor, single_use_form_descriptor, secret_form, and custody_class without consuming self or reading raw payload bytes.
/// Arrange: one public PresenceConfirmationNonce input, one secret-backed PresenceConfirmationNonce input, and one StoreRootMigrationTicket input.
/// Act: inspect kind(), descriptor(), single_use_form_descriptor(), secret_form(), and custody_class() on each input.
/// Assert: public inputs report None for secret_form and custody_class, secret-backed wrapper reports its SecretFormDescriptor and SecretCustodyClass, and descriptors match exact variants.
#[test]
fn single_use_recovery_input_projects_kind_descriptor_and_secret_metadata() {
    // Arrange
    assert_send_sync_static::<SettingsSingleUseRecoveryInput>();
    let public_nonce =
        build_presence_nonce_recovery_input(SingleUseWrapperConstructorParamsOverrides::default());
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0xAA_u8; 16]),
    });
    let secret_single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret_nonce = SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_single_use_form),
            material: Some(SingleUseMaterial::Secret(secret)),
        }),
    );
    let checkpoint_form = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let migration_ticket = build_migration_ticket_recovery_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(checkpoint_form),
            view: None,
        },
    );

    // Act
    let public_tuple = (
        public_nonce.kind(),
        public_nonce.descriptor(),
        public_nonce.single_use_form_descriptor(),
        public_nonce.secret_form(),
        public_nonce.custody_class(),
    );
    let secret_tuple = (
        secret_nonce.kind(),
        secret_nonce.descriptor(),
        secret_nonce.secret_form(),
        secret_nonce.custody_class(),
    );
    let ticket_tuple = (
        migration_ticket.kind(),
        migration_ticket.descriptor(),
        migration_ticket.single_use_form_descriptor(),
        migration_ticket.secret_form(),
        migration_ticket.custody_class(),
    );

    // Assert
    let expected_ticket_single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
    assert_eq!(
        public_tuple,
        (
            SettingsSingleUseInputKind::PresenceConfirmationNonce,
            SettingsSingleUseRecoveryDescriptor::PresenceConfirmationNonce {
                single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 32,
                },
            },
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            },
            None,
            None,
        )
    );
    assert_eq!(
        secret_tuple,
        (
            SettingsSingleUseInputKind::PresenceConfirmationNonce,
            SettingsSingleUseRecoveryDescriptor::PresenceConfirmationNonce {
                single_use_form: secret_single_use_form,
            },
            Some(secret_form),
            Some(SecretCustodyClass::MemoryOnly),
        )
    );
    assert_eq!(
        ticket_tuple,
        (
            SettingsSingleUseInputKind::StoreRootMigrationTicket,
            SettingsSingleUseRecoveryDescriptor::StoreRootMigrationTicket {
                checkpoint_form,
                single_use_form: expected_ticket_single_use_form,
            },
            expected_ticket_single_use_form,
            None,
            None,
        )
    );
} // single_use_recovery_input_projects_kind_descriptor_and_secret_metadata

/// Covers: XA-04@v2, BRANCH-SINGLE-USE-RECOVERY-DESCRIPTOR-ONLY-DEBUG-AND-DISPLAY
/// Contract: SettingsSingleUseRecoveryInput Debug and Display delegate strictly to descriptor-only formatting without reading or emitting wrapped payload bytes.
/// Arrange: a PresenceConfirmationNonce input carrying ASCII marker "NONCE_CANARY_BYTES" and a StoreRootMigrationTicket input carrying ASCII nonce bytes "TICKET_CANARY_BYTES_32_BYTES_001".
/// Act: format both inputs via Debug and Display.
/// Assert: neither Debug nor Display contains the raw payload marker bytes while emitting descriptor names.
#[test]
fn single_use_recovery_input_debug_and_display_emit_descriptors_without_payload_bytes() {
    // Arrange
    let nonce_marker = b"NONCE_CANARY_BYTES";
    let nonce = build_presence_nonce_recovery_input(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: None,
        material: Some(SingleUseMaterial::Public(nonce_marker.to_vec())),
    });
    let ticket_marker: [u8; STORAGE_PRESENCE_NONCE_BYTES] = *b"TICKET_CANARY_BYTES_32_BYTES_001";
    let ticket = build_migration_ticket_recovery_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: None,
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    presence_nonce: Some(ticket_marker),
                    ..Default::default()
                },
            )),
        },
    );

    // Act
    let nonce_debug = format!("{nonce:?}");
    let nonce_display = format!("{nonce}");
    let ticket_debug = format!("{ticket:?}");
    let ticket_display = format!("{ticket}");

    // Assert
    assert!(!nonce_debug.contains("NONCE_CANARY_BYTES"));
    assert!(!nonce_display.contains("NONCE_CANARY_BYTES"));
    assert!(nonce_debug.contains("PresenceConfirmationNonce"));
    assert!(nonce_display.contains("presence_confirmation_nonce"));
    assert!(!ticket_debug.contains("TICKET_CANARY_BYTES"));
    assert!(!ticket_display.contains("TICKET_CANARY_BYTES"));
    assert!(ticket_debug.contains("StoreRootMigrationTicket"));
    assert!(ticket_display.contains("SingleUseStorageCheckpointTicket"));
} // single_use_recovery_input_debug_and_display_emit_descriptors_without_payload_bytes

/// Covers: XA-04@v2, BRANCH-SINGLE-USE-RECOVERY-EQUALITY
/// Contract: SettingsSingleUseRecoveryInput PartialEq/Eq compares wrapped payloads in constant time under test/test-support and returns false across distinct variants.
/// Arrange: two identical PresenceConfirmationNonce inputs, one nonce with different payload bytes, two identical StoreRootMigrationTicket inputs, and one ticket with different nonce bytes.
/// Act: compare matching, byte-divergent, and cross-variant pairs with PartialEq.
/// Assert: identical payloads compare equal, byte-divergent payloads of the same descriptor compare unequal, and cross-variant pairs compare unequal.
#[test]
fn single_use_recovery_input_equality_compares_bytes_in_test_and_rejects_cross_variant() {
    // Arrange
    let nonce_a = build_presence_nonce_recovery_input(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: None,
        material: Some(SingleUseMaterial::Public(vec![0x11_u8; 32])),
    });
    let nonce_b = build_presence_nonce_recovery_input(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: None,
        material: Some(SingleUseMaterial::Public(vec![0x11_u8; 32])),
    });
    let nonce_diff =
        build_presence_nonce_recovery_input(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: None,
            material: Some(SingleUseMaterial::Public(vec![0x22_u8; 32])),
        });
    let ticket_a = build_migration_ticket_recovery_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
    );
    let ticket_b = build_migration_ticket_recovery_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
    );
    let ticket_diff = build_migration_ticket_recovery_input(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: None,
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    presence_nonce: Some([0x99_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
        },
    );

    // Act
    let same_nonce_eq = nonce_a == nonce_b;
    let diff_nonce_eq = nonce_a == nonce_diff;
    let same_ticket_eq = ticket_a == ticket_b;
    let diff_ticket_eq = ticket_a == ticket_diff;
    let cross_left_eq = nonce_a == ticket_a;
    let cross_right_eq = ticket_a == nonce_a;

    // Assert
    assert!(same_nonce_eq);
    assert!(!diff_nonce_eq);
    assert!(same_ticket_eq);
    assert!(!diff_ticket_eq);
    assert!(!cross_left_eq);
    assert!(!cross_right_eq);
} // single_use_recovery_input_equality_compares_bytes_in_test_and_rejects_cross_variant

/// Covers: ST-03, ST-08, XA-04@v2, BRANCH-CAUSE-PROJECTIONS-CLASSIFY-AND-SECRET-FREE-DISPLAY
/// Contract: every one of the fifteen SettingsLocalRefusalCause variants and sixteen SettingsCatalogueErrorCause variants projects kind, capability, recovery_action, declaration_error, storage_error, partitions cleanly via classify_cause / into_cause, compares accurately, and formats secret-free Display text.
/// Arrange: all fifteen SettingsLocalRefusalCause variants plus a Storage cause carrying boxed StorageError.
/// Act: widen each local cause via into_cause, inspect kind/capability/recovery_action/declaration_error/storage_error/Display, narrow back via classify_cause, and verify Storage cause classification and equality.
/// Assert: every local cause round-trips through into_cause -> classify_cause with matching projections and non-empty secret-free Display, DeclarationValidation exposes declaration_error, and Storage exposes storage_error and classifies as SettingsClassifiedErrorCause::Storage.
#[test]
fn error_cause_projects_classification_partitions_local_vs_storage_and_renders_secret_free_display()
{
    // Arrange
    assert_send_sync_static::<SettingsLocalRefusalCause>();
    assert_send_sync_static::<SettingsCatalogueErrorCause>();
    assert_send_sync_static::<SettingsClassifiedErrorCause>();
    let decl_err = SettingsDeclarationError::BoundBelowMinimum {
        field: SettingsBoundFieldKind::IdleCpuPercent,
        actual: 0,
        min_allowed: 1,
    };
    let pair =
        build_coinciding_store_roots_pair(CoincidingStoreRootsPairConstructorParamsOverrides {
            first_root: Some(StorageRootIdentifier::Configuration),
            second_root: Some(StorageRootIdentifier::JobStore),
        });
    let local_cases: [(SettingsLocalRefusalCause, SettingsCatalogueRefusalKind); 15] = [
        (
            SettingsLocalRefusalCause::ProtocolFixedOverride {
                field: ProtocolFixedFieldKind::PieceGroupSize,
            },
            SettingsCatalogueRefusalKind::ProtocolFixedOverride,
        ),
        (
            SettingsLocalRefusalCause::DeclarationValidation { source: decl_err },
            SettingsCatalogueRefusalKind::DeclarationValidation,
        ),
        (
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::SeedingIdleCpuLimit,
                violation: SettingsConstraintViolationKind::OutOfBounds,
                expected_domain: Some(SettingValueDomainKind::IdleCpuLimit),
                bound_field: Some(SettingsBoundFieldKind::IdleCpuPercent),
            },
            SettingsCatalogueRefusalKind::ConstraintViolation,
        ),
        (
            SettingsLocalRefusalCause::CoincidingStoreRoots { pair },
            SettingsCatalogueRefusalKind::CoincidingStoreRoots,
        ),
        (
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::EnableZeroRttReplay,
            },
            SettingsCatalogueRefusalKind::ForbiddenSetting,
        ),
        (
            SettingsLocalRefusalCause::ControlPrincipalRequired {
                surface: SettingsSurfaceIdentifier::Ipc,
                setting: Some(SettingIdentifier::PlaintextCasRoot),
            },
            SettingsCatalogueRefusalKind::ControlPrincipalRequired,
        ),
        (
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: Some(SettingIdentifier::CacheOnlyMode),
                scope: Some(SettingScopeIdentifier::Machine),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            SettingsCatalogueRefusalKind::LocalPresenceRequired,
        ),
        (
            SettingsLocalRefusalCause::CacheOnlyModeConflict {
                conflicting_setting: SettingIdentifier::AutomaticGrantRequests,
                conflict: CacheOnlyConflictKind::AutomaticGrantRequestsEnabled,
            },
            SettingsCatalogueRefusalKind::CacheOnlyModeConflict,
        ),
        (
            SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                setting: SettingIdentifier::ConsentWebsiteAccountLink,
                consent_item: ConsentItemIdentifier::AccountLink,
            },
            SettingsCatalogueRefusalKind::ReservedUnavailableConsentItem,
        ),
        (
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::DecryptedCredential),
                custody_class: Some(SecretCustodyClass::MemoryOnly),
            },
            SettingsCatalogueRefusalKind::SecretMaterialRefused,
        ),
        (
            SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes: 2_000_000,
                max_bytes: 1_048_576,
            },
            SettingsCatalogueRefusalKind::DocumentCeilingExceeded,
        ),
        (
            SettingsLocalRefusalCause::UnsupportedDocumentVersion {
                highest_supported: SettingsDocumentVersion::V1,
            },
            SettingsCatalogueRefusalKind::UnsupportedDocumentVersion,
        ),
        (
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::DuplicateSettingKey,
                setting: Some(SettingIdentifier::DiagnosticsLogLevel),
            },
            SettingsCatalogueRefusalKind::DocumentParseFailure,
        ),
        (
            SettingsLocalRefusalCause::BackupRestoreRefused {
                kind: SettingsBackupRefusalKind::BackupRecordMalformed,
                schema_version: Some(StorageSchemaVersion::V1),
            },
            SettingsCatalogueRefusalKind::BackupRestoreRefused,
        ),
        (
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::MissingMigrationTicket,
                setting: Some(SettingIdentifier::JobStoreRoot),
                store_root: Some(StorageRootIdentifier::JobStore),
            },
            SettingsCatalogueRefusalKind::MigrationPlanRefused,
        ),
    ];

    let storage_cause = SettingsCatalogueErrorCause::Storage {
        table_id: Some(StorageTableId::Settings),
        source: Box::new(build_storage_error(StorageErrorOverrides::default())),
    };
    let expected_storage_cause = SettingsCatalogueErrorCause::Storage {
        table_id: Some(StorageTableId::Settings),
        source: Box::new(build_storage_error(StorageErrorOverrides::default())),
    };

    // Act
    let evaluated_local: Vec<_> = local_cases
        .into_iter()
        .map(|(local, expected_kind)| {
            let local_projections = (local.kind(), local.capability(), local.recovery_action());
            let local_display = local.to_string();
            let widened = local.into_cause();
            let widened_projections = (
                widened.kind(),
                widened.capability(),
                widened.recovery_action(),
            );
            let widened_display = widened.to_string();
            let has_storage_err = widened.storage_error().is_some();
            let decl_copy = widened.declaration_error().copied();
            let classified = widened.classify_cause();
            (
                local,
                expected_kind,
                local_projections,
                local_display,
                widened_projections,
                widened_display,
                has_storage_err,
                decl_copy,
                classified,
            )
        })
        .collect();
    let storage_eq = storage_cause == expected_storage_cause;
    let storage_projections = (
        storage_cause.kind(),
        storage_cause.capability(),
        storage_cause.recovery_action(),
    );
    let storage_has_decl = storage_cause.declaration_error().is_some();
    let storage_has_source = storage_cause.storage_error().is_some();
    let storage_display = storage_cause.to_string();
    let storage_classified = storage_cause.classify_cause();

    // Assert
    for (
        local,
        expected_kind,
        local_projections,
        local_display,
        widened_projections,
        widened_display,
        has_storage_err,
        decl_copy,
        classified,
    ) in evaluated_local
    {
        let expected_projections = (
            expected_kind,
            expected_kind.capability(),
            expected_kind.recovery_action(),
        );
        assert_eq!(local_projections, expected_projections);
        assert!(!local_display.is_empty());
        assert_eq!(widened_projections, expected_projections);
        assert_eq!(widened_display, local_display);
        assert!(!has_storage_err);
        let expected_decl = match expected_kind {
            SettingsCatalogueRefusalKind::DeclarationValidation => Some(decl_err),
            SettingsCatalogueRefusalKind::ProtocolFixedOverride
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
            | SettingsCatalogueRefusalKind::MigrationPlanRefused
            | SettingsCatalogueRefusalKind::StorageFailure => None,
        };
        assert_eq!(decl_copy, expected_decl);
        assert_eq!(classified, SettingsClassifiedErrorCause::Local(local));
    }

    assert_eq!(
        pair.distinct_pair(),
        DistinctStoreRootPair::ConfigurationAndJobStore
    );
    assert!(storage_eq);
    assert_eq!(
        storage_projections,
        (
            SettingsCatalogueRefusalKind::StorageFailure,
            SettingsCatalogueRefusalKind::StorageFailure.capability(),
            SettingsCatalogueRefusalKind::StorageFailure.recovery_action(),
        )
    );
    assert!(!storage_has_decl);
    assert!(storage_has_source);
    assert!(storage_display.contains("settings"));
    assert_eq!(
        storage_classified,
        SettingsClassifiedErrorCause::Storage {
            table_id: Some(StorageTableId::Settings),
            source: Box::new(build_storage_error(StorageErrorOverrides::default())),
        }
    );
} // error_cause_projects_classification_partitions_local_vs_storage_and_renders_secret_free_display
