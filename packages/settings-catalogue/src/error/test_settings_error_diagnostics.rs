//! Unit tests for `SettingsCatalogueError` inspection, opaque `StorageError` member downcasting,
//! `std::error::Error` source chains, secret-free `XA-04` diagnostics, consuming by-value extractors,
//! and `SettingsErrorConstructionReason` / `SettingsErrorConstructionError` diagnostics and recovery.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
};
use storage_port::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageIdentifier,
    StorageRootIdentifier, StorageTableId,
};
use storage_port::error::{
    PreCustodyMemberStorageErrorParamsOverrides, StorageDisposition, StorageError,
    StorageErrorCause, StorageErrorOverrides, StorageRefusalKind, StorageUnconsumedInputsOverrides,
    SyntheticStorageMemberError, SyntheticStorageMemberErrorOverrides,
    build_boxed_storage_member_error, build_checkpoint_ticket_single_use_input,
    build_pre_custody_member_storage_error_params, build_storage_error,
    build_storage_unconsumed_inputs, build_synthetic_storage_member_error,
};

use crate::declaration::{
    ConsentItemIdentifier, ProtocolFixedFieldKind, SettingIdentifier, SettingScopeIdentifier,
    SettingsBoundFieldKind, SettingsDeclarationDomain, SettingsDeclarationError,
};

use super::interface::{
    PreCustodyRecoverableStorageSource, SettingsCapabilityKind, SettingsCatalogueError,
    SettingsCatalogueRefusalKind, SettingsErrorConstructionError, SettingsErrorConstructionReason,
    SettingsLocalRefusalCause, SettingsRecoveryAction, SettingsSingleUseInputKind,
    SettingsSingleUseRecoveryInput,
};
use super::mock::{
    LocalRefusalSettingsErrorParamsOverrides, PreCustodyStorageSettingsErrorParamsOverrides,
    SettingsCatalogueErrorConstructorParamsOverrides, SettingsCatalogueErrorPartsOverrides,
    SettingsErrorConstructionErrorOverrides, StorageSettingsErrorParamsOverrides,
    build_local_refusal_settings_error_params, build_migration_ticket_recovery_input,
    build_pre_custody_storage_settings_error_params, build_presence_nonce_recovery_input,
    build_settings_catalogue_error, build_settings_catalogue_error_parts,
    build_settings_error_construction_error, build_storage_settings_catalogue_error,
};
use super::test::assert_send_sync_static;

/// Covers: ST-03, XA-04@v2, BRANCH-ERROR-INSPECTION-NO-SIDE-EFFECT-AND-STORAGE-DOWNCAST@v2
/// Contract: SettingsCatalogueError maintains pointer-sized Box<SettingsCatalogueErrorState> footprint (<= 64 bytes) while inspection methods borrow &*self.state, delegate classifications, compute preserves_no_side_effect_guarantee from StorageDisposition on Storage causes, downcast opaque StorageError member sources by reference, and report has_unconsumed_single_use_inputs across both direct and inner storage recovery slots.
/// Arrange: one pre-effect local error, one pre-effect Storage error carrying a SyntheticStorageMemberError and inner StorageUnconsumedInputs, and one SettledPostEffectFailure Storage error.
/// Act: measure size_of::<SettingsCatalogueError>() and inspect kind, capability, recovery_action, preserves_no_side_effect_guarantee, context, declaration_error, storage_error, storage_disposition, downcast_storage_member_source, unconsumed_single_use_input, and has_unconsumed_single_use_inputs.
/// Assert: size_of::<SettingsCatalogueError>() equals size_of::<Box<()>>() and size_of::<usize>() (<= 64), local error reports true with None storage_disposition, pre-effect storage error reports true, downcasts to the exact SyntheticStorageMemberError, and detects inner storage single-use inputs, and post-effect storage error reports false for preserves_no_side_effect_guarantee.
#[test]
fn settings_error_inspection_delegates_no_side_effect_and_opaque_storage_member_downcast() {
    // Arrange
    let decl_err = SettingsDeclarationError::UnknownWireCode {
        domain: SettingsDeclarationDomain::Scope,
        wire_code: 99,
    };
    let local_err = SettingsCatalogueError::from_local_refusal(
        build_local_refusal_settings_error_params(LocalRefusalSettingsErrorParamsOverrides {
            cause: Some(SettingsLocalRefusalCause::DeclarationValidation { source: decl_err }),
            ..Default::default()
        }),
    );
    let expected_member =
        build_synthetic_storage_member_error(SyntheticStorageMemberErrorOverrides {
            member_id: Some(StorageIdentifier::Redb),
            table_id: Some(StorageTableId::Settings),
            detail: Some(String::from("settings transaction aborted before commit")),
        });
    let pre_effect_storage_err = SettingsCatalogueError::from_pre_custody_storage(
        build_pre_custody_storage_settings_error_params(
            PreCustodyStorageSettingsErrorParamsOverrides {
                pre_custody_storage: Some(PreCustodyRecoverableStorageSource::Member(
                    build_pre_custody_member_storage_error_params(
                        PreCustodyMemberStorageErrorParamsOverrides {
                            source: Some(build_boxed_storage_member_error(
                                SyntheticStorageMemberErrorOverrides {
                                    member_id: Some(StorageIdentifier::Redb),
                                    table_id: Some(StorageTableId::Settings),
                                    detail: Some(String::from(
                                        "settings transaction aborted before commit",
                                    )),
                                },
                            )),
                            unconsumed_single_use_inputs: Some(build_storage_unconsumed_inputs(
                                StorageUnconsumedInputsOverrides {
                                    inputs: Some(vec![build_checkpoint_ticket_single_use_input(
                                        SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
                                    )]),
                                },
                            )),
                            ..Default::default()
                        },
                    ),
                )),
                unconsumed_single_use_input: Some(None),
                ..Default::default()
            },
        ),
    );
    let post_effect_storage_err =
        build_storage_settings_catalogue_error(StorageSettingsErrorParamsOverrides {
            source: Some(build_storage_error(StorageErrorOverrides {
                disposition: Some(StorageDisposition::SettledPostEffectFailure),
                cause: Some(StorageErrorCause::MemberSource {
                    member_id: StorageIdentifier::Redb,
                    source: build_boxed_storage_member_error(
                        SyntheticStorageMemberErrorOverrides::default(),
                    ),
                }),
                ..Default::default()
            })),
            ..Default::default()
        });

    // Act
    let error_size = std::mem::size_of::<SettingsCatalogueError>();
    let downcasted = pre_effect_storage_err
        .downcast_storage_member_source::<SyntheticStorageMemberError>()
        .cloned();

    // Assert
    assert_eq!(error_size, std::mem::size_of::<Box<()>>());
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size <= 64);
    assert_eq!(
        local_err.kind(),
        SettingsCatalogueRefusalKind::DeclarationValidation
    );
    assert_eq!(
        local_err.capability(),
        SettingsCapabilityKind::CatalogueDeclaration
    );
    assert_eq!(
        local_err.recovery_action(),
        SettingsRecoveryAction::UseDeclaredSettingValue
    );
    assert!(local_err.preserves_no_side_effect_guarantee());
    assert!(local_err.context().is_some());
    assert_eq!(local_err.declaration_error(), Some(&decl_err));
    assert!(local_err.storage_error().is_none());
    assert_eq!(local_err.storage_disposition(), None);
    assert_eq!(
        local_err.downcast_storage_member_source::<SyntheticStorageMemberError>(),
        None
    );
    assert!(!local_err.has_unconsumed_single_use_inputs());

    assert_eq!(
        pre_effect_storage_err.kind(),
        SettingsCatalogueRefusalKind::StorageFailure
    );
    assert!(pre_effect_storage_err.preserves_no_side_effect_guarantee());
    assert_eq!(
        pre_effect_storage_err.storage_disposition(),
        Some(StorageDisposition::PreEffectFailure)
    );
    assert_eq!(downcasted, Some(expected_member));
    assert!(
        pre_effect_storage_err
            .unconsumed_single_use_input()
            .is_none()
    );
    assert!(pre_effect_storage_err.has_unconsumed_single_use_inputs());

    assert!(!post_effect_storage_err.preserves_no_side_effect_guarantee());
    assert_eq!(
        post_effect_storage_err.storage_disposition(),
        Some(StorageDisposition::SettledPostEffectFailure)
    );
    assert!(!post_effect_storage_err.has_unconsumed_single_use_inputs());
} // settings_error_inspection_delegates_no_side_effect_and_opaque_storage_member_downcast

/// Covers: ST-03, ST-08, XA-04@v2, BRANCH-ERROR-SOURCE-CHAIN-AND-SECRET-FREE-DIAGNOSTICS
/// Contract: Error::source returns Some(StorageError) on Storage, Some(SettingsDeclarationError) on DeclarationValidation, and None on other local causes; Debug and Display render capability, recovery action, cause, context, and descriptor-only single-use summary without exposing secret bytes or suggesting insecure bypasses.
/// Arrange: a Storage error, a DeclarationValidation error, and a ProtocolFixedOverride error carrying a PresenceConfirmationNonce with ASCII marker bytes.
/// Act: inspect Error::source and format Debug and Display across all three errors.
/// Assert: Error::source downcasts to StorageError or SettingsDeclarationError on those causes and returns None on ProtocolFixedOverride; Debug and Display render capability and recovery action while omitting marker bytes.
#[test]
fn settings_error_source_chain_and_diagnostics_preserve_inner_errors_without_secrets_or_bypass() {
    // Arrange
    let storage_err =
        build_storage_settings_catalogue_error(StorageSettingsErrorParamsOverrides::default());
    let expected_storage = build_storage_error(StorageErrorOverrides::default());
    let decl_err = SettingsDeclarationError::BoundExceedsMaximum {
        field: SettingsBoundFieldKind::LoopbackPort,
        actual: 70_000,
        max_allowed: 65_535,
    };
    let declaration_err = SettingsCatalogueError::from_local_refusal(
        build_local_refusal_settings_error_params(LocalRefusalSettingsErrorParamsOverrides {
            cause: Some(SettingsLocalRefusalCause::DeclarationValidation { source: decl_err }),
            ..Default::default()
        }),
    );
    let fixed_err = SettingsCatalogueError::from_local_refusal(
        build_local_refusal_settings_error_params(LocalRefusalSettingsErrorParamsOverrides {
            cause: Some(SettingsLocalRefusalCause::ProtocolFixedOverride {
                field: ProtocolFixedFieldKind::CompatibilitySuite,
            }),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: None,
                    material: Some(SingleUseMaterial::Public(b"DO_NOT_LEAK_PAYLOAD".to_vec())),
                },
            ))),
            ..Default::default()
        }),
    );

    // Act
    let storage_source = storage_err
        .source()
        .and_then(|src| src.downcast_ref::<StorageError>());
    let decl_source = declaration_err
        .source()
        .and_then(|src| src.downcast_ref::<SettingsDeclarationError>());
    let fixed_source = fixed_err.source();
    let fixed_debug = format!("{fixed_err:?}");
    let fixed_display = format!("{fixed_err}");
    let storage_display = format!("{storage_err}");

    // Assert
    assert_eq!(storage_source, Some(&expected_storage));
    assert_eq!(decl_source, Some(&decl_err));
    assert!(fixed_source.is_none());
    assert!(fixed_debug.contains("protocol_fixed_override"));
    assert!(fixed_debug.contains("catalogue_declaration"));
    assert!(fixed_debug.contains("keep_protocol_fixed_value"));
    assert!(fixed_display.contains("protocol_fixed_override"));
    assert!(fixed_display.contains("catalogue_declaration"));
    assert!(fixed_display.contains("keep_protocol_fixed_value"));
    assert!(fixed_display.contains("compatibility_suite"));
    assert!(!fixed_display.contains("DO_NOT_LEAK_PAYLOAD"));
    assert!(!fixed_debug.contains("DO_NOT_LEAK_PAYLOAD"));
    assert!(storage_display.contains("storage_failure"));
    assert!(storage_display.contains("inspect_storage_and_retry"));
} // settings_error_source_chain_and_diagnostics_preserve_inner_errors_without_secrets_or_bypass

/// Covers: XA-04@v2, BRANCH-ERROR-CONSUMING-RECOVERY-AND-PARTS@v2
/// Contract: into_unconsumed_single_use_input, into_storage_error, and into_parts unbox *self.state from Box<SettingsCatalogueErrorState> to move out owned fields without cloning or losing single-use custody, and dropping an unrecovered SettingsCatalogueError drops Box<SettingsCatalogueErrorState> so carried single-use inputs zeroize in place.
/// Arrange: three SettingsCatalogueError instances for consuming extraction plus two unrecovered SettingsCatalogueError instances carrying PresenceConfirmationNonce and StoreRootMigrationTicket for drop-path verification.
/// Act: consume the three errors with into_unconsumed_single_use_input, into_storage_error (on both local and storage errors), and into_parts, verify needs_drop::<SettingsCatalogueError>(), and drop the unrecovered errors at scope exit.
/// Assert: needs_drop::<SettingsCatalogueError>() holds, into_unconsumed_single_use_input recovers the exact nonce, into_storage_error returns Some(StorageError) on Storage and None on local causes, into_parts equals build_settings_catalogue_error_parts, and unrecovered boxed errors drop cleanly.
#[test]
fn settings_error_consuming_extractors_recover_single_use_storage_and_parts_by_move() {
    // Arrange
    let local_with_nonce = SettingsCatalogueError::from_local_refusal(
        build_local_refusal_settings_error_params(LocalRefusalSettingsErrorParamsOverrides {
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
    );
    let local_without_storage =
        build_settings_catalogue_error(SettingsCatalogueErrorConstructorParamsOverrides::default());
    let storage_err =
        build_storage_settings_catalogue_error(StorageSettingsErrorParamsOverrides::default());
    let expected_storage = build_storage_error(StorageErrorOverrides::default());
    let parts_err =
        build_settings_catalogue_error(SettingsCatalogueErrorConstructorParamsOverrides {
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let expected_parts =
        build_settings_catalogue_error_parts(SettingsCatalogueErrorPartsOverrides {
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let dropped_with_nonce =
        build_settings_catalogue_error(SettingsCatalogueErrorConstructorParamsOverrides {
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let dropped_with_ticket =
        build_settings_catalogue_error(SettingsCatalogueErrorConstructorParamsOverrides {
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });

    // Act
    let needs_drop = std::mem::needs_drop::<SettingsCatalogueError>();
    let recovered_nonce = local_with_nonce.into_unconsumed_single_use_input();
    let none_storage = local_without_storage.into_storage_error();
    let recovered_storage = storage_err.into_storage_error();
    let extracted_parts = parts_err.into_parts();
    drop(dropped_with_nonce);
    drop(dropped_with_ticket);

    // Assert
    assert!(needs_drop);
    assert_eq!(
        recovered_nonce,
        Some(build_presence_nonce_recovery_input(
            SingleUseWrapperConstructorParamsOverrides::default(),
        ))
    );
    assert_eq!(none_storage, None);
    assert_eq!(recovered_storage, Some(expected_storage));
    assert_eq!(extracted_parts, expected_parts);
} // settings_error_consuming_extractors_recover_single_use_storage_and_parts_by_move

/// Covers: ST-03, XA-04@v2, BRANCH-CONSTRUCTION-ERROR-DIAGNOSTICS-SOURCE-AND-RECOVERY
/// Contract: SettingsErrorConstructionReason and SettingsErrorConstructionError format secret-free diagnostics, link Error::source to reason (and None on reason itself), compare by reason and single-use input, and move out preserved recovery inputs intact.
/// Arrange: all seven SettingsErrorConstructionReason variants and a SettingsErrorConstructionError preserving a PresenceConfirmationNonce with ASCII marker bytes.
/// Act: inspect reason(), unconsumed_single_use_input(), Error::source(), Debug, Display, PartialEq, and into_unconsumed_single_use_input().
/// Assert: every reason variant formats non-empty secret-free Display with None source, SettingsErrorConstructionError::source downcasts to its reason, Debug/Display omit raw marker bytes, and into_unconsumed_single_use_input returns the exact preserved nonce.
#[test]
fn construction_error_and_reason_render_diagnostics_link_source_and_recover_input() {
    // Arrange
    assert_send_sync_static::<SettingsErrorConstructionReason>();
    assert_send_sync_static::<SettingsErrorConstructionError>();
    let all_reasons = [
        SettingsErrorConstructionReason::IdenticalStoreRootsInCollisionPair {
            root: StorageRootIdentifier::Temporary,
        },
        SettingsErrorConstructionReason::SettingScopeMismatch {
            setting: SettingIdentifier::PlaintextCasRoot,
            expected_scope: SettingScopeIdentifier::Machine,
            provided_scope: SettingScopeIdentifier::Project,
        },
        SettingsErrorConstructionReason::SettingConsentItemMismatch {
            setting: SettingIdentifier::CacheOnlyMode,
            expected_consent_item: Some(ConsentItemIdentifier::CacheOnlyMode),
            provided_consent_item: ConsentItemIdentifier::AccountLink,
        },
        SettingsErrorConstructionReason::SettingStoreRootMismatch {
            setting: SettingIdentifier::PlaintextCasRoot,
            expected_store_root: Some(StorageRootIdentifier::PlaintextCas),
            provided_store_root: StorageRootIdentifier::JobStore,
        },
        SettingsErrorConstructionReason::StorageTableIdMismatch {
            cause_table_id: StorageTableId::Settings,
            context_table_id: StorageTableId::ConsentTrace,
        },
        SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition {
            disposition: StorageDisposition::AmbiguousInFlightFailure,
        },
        SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageRefusalKind {
            refusal_kind: StorageRefusalKind::ReplayedFailure,
        },
    ];
    let construction_err =
        build_settings_error_construction_error(SettingsErrorConstructionErrorOverrides {
            reason: Some(
                SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition {
                    disposition: StorageDisposition::SettledPostEffectFailure,
                },
            ),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: None,
                    material: Some(SingleUseMaterial::Public(b"CONSTRUCTION_CANARY".to_vec())),
                },
            ))),
        });
    let expected_equal =
        build_settings_error_construction_error(SettingsErrorConstructionErrorOverrides {
            reason: Some(
                SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition {
                    disposition: StorageDisposition::SettledPostEffectFailure,
                },
            ),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: None,
                    material: Some(SingleUseMaterial::Public(b"CONSTRUCTION_CANARY".to_vec())),
                },
            ))),
        });

    // Act
    let reason_ref = *construction_err.reason();
    let source_reason = construction_err
        .source()
        .and_then(|src| src.downcast_ref::<SettingsErrorConstructionReason>())
        .copied();
    let borrowed_kind = construction_err
        .unconsumed_single_use_input()
        .map(SettingsSingleUseRecoveryInput::kind);
    let debug_text = format!("{construction_err:?}");
    let display_text = format!("{construction_err}");
    let equality_ok = construction_err == expected_equal;
    let recovered = construction_err.into_unconsumed_single_use_input();

    // Assert
    for reason in all_reasons {
        assert!(reason.source().is_none());
        assert!(!reason.to_string().is_empty());
    }
    assert!(equality_ok);
    assert_eq!(
        reason_ref,
        SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition {
            disposition: StorageDisposition::SettledPostEffectFailure,
        }
    );
    assert_eq!(source_reason, Some(reason_ref));
    assert_eq!(
        borrowed_kind,
        Some(SettingsSingleUseInputKind::PresenceConfirmationNonce)
    );
    assert!(!debug_text.contains("CONSTRUCTION_CANARY"));
    assert!(!display_text.contains("CONSTRUCTION_CANARY"));
    assert!(display_text.contains("settled_post_effect_failure"));
    assert_eq!(
        recovered,
        Some(build_presence_nonce_recovery_input(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(b"CONSTRUCTION_CANARY".to_vec())),
            },
        ))
    );
} // construction_error_and_reason_render_diagnostics_link_source_and_recover_input
