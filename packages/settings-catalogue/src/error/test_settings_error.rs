//! Unit tests for `SettingsCatalogueError` validation (`try_new`) and infallible constructors (`from_local_refusal`,
//! `from_storage`, `from_pre_custody_storage`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::SingleUseWrapperConstructorParamsOverrides;
use storage_port::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageTableId,
};
use storage_port::error::{
    PreCustodyMemberStorageErrorParamsOverrides, PreCustodyRefusalStorageErrorParamsOverrides,
    StorageDisposition, StorageError, StorageErrorOverrides, StorageRefusalKind,
    StorageZeroRecoveryRefusalDetail, ZeroRecoveryRefusalStorageErrorParamsOverrides,
    build_pre_custody_member_storage_error_params, build_pre_custody_refusal_storage_error_params,
    build_storage_error, build_zero_recovery_refusal_storage_error_params,
};

use crate::declaration::ForbiddenSettingKind;

use super::interface::{
    PreCustodyRecoverableStorageSource, SettingsCatalogueError, SettingsCatalogueErrorCause,
    SettingsErrorConstructionReason, SettingsLocalRefusalCause, SettingsSingleUseInputKind,
    SettingsSingleUseRecoveryInput,
};
use super::mock::{
    LocalRefusalSettingsErrorParamsOverrides, PreCustodyStorageSettingsErrorParamsOverrides,
    SettingsCatalogueErrorConstructorParamsOverrides,
    SettingsCatalogueFailureContextConstructorParamsOverrides,
    SettingsErrorConstructionErrorOverrides, StorageSettingsErrorParamsOverrides,
    build_local_refusal_settings_error_params, build_migration_ticket_recovery_input,
    build_pre_custody_storage_settings_error_params, build_presence_nonce_recovery_input,
    build_settings_catalogue_error, build_settings_catalogue_error_constructor_params,
    build_settings_catalogue_failure_context, build_settings_error_construction_error,
    build_storage_settings_catalogue_error, build_storage_settings_error_params,
};
use super::test::assert_send_sync_static;

/// Covers: ST-03, XA-04@v2, BRANCH-ERROR-TRY-NEW-STORAGE-TABLE-MISMATCH
/// Contract: SettingsCatalogueError::try_new refuses contradictory Storage cause table_id vs context table_id while preserving any supplied single-use input intact by move.
/// Arrange: Storage cause attributed to StorageTableId::Settings, context attributed to StorageTableId::ConsentTrace, and a PresenceConfirmationNonce recovery input.
/// Act: invoke SettingsCatalogueError::try_new on the mismatched parameter bundle.
/// Assert: returns the whole expected SettingsErrorConstructionError carrying StorageTableIdMismatch and the exact intact PresenceConfirmationNonce input.
#[test]
fn settings_error_try_new_refuses_storage_table_id_mismatch_and_preserves_single_use_input() {
    // Arrange
    let params = build_settings_catalogue_error_constructor_params(
        SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::Storage {
                table_id: Some(StorageTableId::Settings),
                source: Box::new(build_storage_error(StorageErrorOverrides::default())),
            }),
            context: Some(Some(build_settings_catalogue_failure_context(
                SettingsCatalogueFailureContextConstructorParamsOverrides {
                    table_id: Some(Some(StorageTableId::ConsentTrace)),
                    ..Default::default()
                },
            ))),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
        },
    );
    let expected =
        build_settings_error_construction_error(SettingsErrorConstructionErrorOverrides {
            reason: Some(SettingsErrorConstructionReason::StorageTableIdMismatch {
                cause_table_id: StorageTableId::Settings,
                context_table_id: StorageTableId::ConsentTrace,
            }),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
        });

    // Act
    let result = SettingsCatalogueError::try_new(params);

    // Assert
    assert_eq!(result, Err(expected));
} // settings_error_try_new_refuses_storage_table_id_mismatch_and_preserves_single_use_input

/// Covers: ST-03, XA-04@v2, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-STORAGE-RECOVERY-FORBIDDEN
/// Contract: SettingsCatalogueError::try_new refuses attaching an unconsumed single-use input to a SettledPostEffectFailure or AmbiguousInFlightFailure StorageError while preserving the input by move.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure StorageError causes paired with coherent context and move-only recovery inputs.
/// Act: call SettingsCatalogueError::try_new on both parameter bundles.
/// Assert: each call returns the whole expected SettingsErrorConstructionError naming the post-custody disposition and preserving the exact single-use input.
#[test]
fn settings_error_try_new_refuses_post_custody_storage_recovery_and_preserves_single_use_input() {
    // Arrange
    let settled_params = build_settings_catalogue_error_constructor_params(
        SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::Storage {
                table_id: Some(StorageTableId::Settings),
                source: Box::new(build_storage_error(StorageErrorOverrides {
                    disposition: Some(StorageDisposition::SettledPostEffectFailure),
                    ..Default::default()
                })),
            }),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let ambiguous_params = build_settings_catalogue_error_constructor_params(
        SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::Storage {
                table_id: Some(StorageTableId::Settings),
                source: Box::new(build_storage_error(StorageErrorOverrides {
                    disposition: Some(StorageDisposition::AmbiguousInFlightFailure),
                    ..Default::default()
                })),
            }),
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let expected_settled =
        build_settings_error_construction_error(SettingsErrorConstructionErrorOverrides {
            reason: Some(
                SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition {
                    disposition: StorageDisposition::SettledPostEffectFailure,
                },
            ),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
        });
    let expected_ambiguous =
        build_settings_error_construction_error(SettingsErrorConstructionErrorOverrides {
            reason: Some(
                SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition {
                    disposition: StorageDisposition::AmbiguousInFlightFailure,
                },
            ),
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
        });

    // Act
    let settled_result = SettingsCatalogueError::try_new(settled_params);
    let ambiguous_result = SettingsCatalogueError::try_new(ambiguous_params);

    // Assert
    assert_eq!(settled_result, Err(expected_settled));
    assert_eq!(ambiguous_result, Err(expected_ambiguous));
} // settings_error_try_new_refuses_post_custody_storage_recovery_and_preserves_single_use_input

/// Covers: ST-03, XA-04@v2, BRANCH-ERROR-TRY-NEW-ZERO-RECOVERY-STORAGE-REFUSAL-FORBIDDEN
/// Contract: SettingsCatalogueError::try_new refuses attaching a single-use input to a pre-custody StorageError whose StorageRefusalKind is ReplayedFailure or AlreadyClaimedSingleUseOutput while preserving the input intact by move.
/// Arrange: ReplayedFailure and AlreadyClaimedSingleUseOutput StorageError values paired with ValueRefusal disposition, coherent context, and move-only recovery inputs.
/// Act: invoke SettingsCatalogueError::try_new on both parameter bundles.
/// Assert: each returns the whole expected SettingsErrorConstructionError naming the zero-recovery StorageRefusalKind and preserving the single-use input.
#[test]
fn settings_error_try_new_refuses_zero_recovery_storage_refusal_and_preserves_single_use_input() {
    // Arrange
    let replayed_storage =
        StorageError::from_zero_recovery_refusal(build_zero_recovery_refusal_storage_error_params(
            ZeroRecoveryRefusalStorageErrorParamsOverrides::default(),
        ));
    let claimed_storage =
        StorageError::from_zero_recovery_refusal(build_zero_recovery_refusal_storage_error_params(
            ZeroRecoveryRefusalStorageErrorParamsOverrides {
                detail: Some(StorageZeroRecoveryRefusalDetail::AlreadyClaimedSingleUseOutput),
                ..Default::default()
            },
        ));
    let replayed_params = build_settings_catalogue_error_constructor_params(
        SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::Storage {
                table_id: Some(StorageTableId::Settings),
                source: Box::new(replayed_storage),
            }),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let claimed_params = build_settings_catalogue_error_constructor_params(
        SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::Storage {
                table_id: Some(StorageTableId::Settings),
                source: Box::new(claimed_storage),
            }),
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let expected_replayed =
        build_settings_error_construction_error(SettingsErrorConstructionErrorOverrides {
            reason: Some(
                SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageRefusalKind {
                    refusal_kind: StorageRefusalKind::ReplayedFailure,
                },
            ),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
        });
    let expected_claimed =
        build_settings_error_construction_error(SettingsErrorConstructionErrorOverrides {
            reason: Some(
                SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageRefusalKind {
                    refusal_kind: StorageRefusalKind::AlreadyClaimedSingleUseOutput,
                },
            ),
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
        });

    // Act
    let replayed_result = SettingsCatalogueError::try_new(replayed_params);
    let claimed_result = SettingsCatalogueError::try_new(claimed_params);

    // Assert
    assert_eq!(replayed_result, Err(expected_replayed));
    assert_eq!(claimed_result, Err(expected_claimed));
} // settings_error_try_new_refuses_zero_recovery_storage_refusal_and_preserves_single_use_input

/// Covers: ST-03, ST-08, XA-04@v2, BRANCH-ERROR-TRY-NEW-VALID-AND-INFALLIBLE-CONSTRUCTORS@v2
/// Contract: try_new, from_local_refusal, from_storage, and from_pre_custody_storage construct uniquely owned, pointer-sized (Box<SettingsCatalogueErrorState>, size_of == size_of::<Box<()>>() <= 64) thread-safe SettingsCatalogueError instances with exact table attribution and single-use recovery preservation.
/// Arrange: valid parameter bundles for try_new, from_local_refusal, from_storage, and both Member and Refusal arms of from_pre_custody_storage.
/// Act: measure size_of::<SettingsCatalogueError>() and Result<(), SettingsCatalogueError>, construct SettingsCatalogueError via all four constructors, and compare against expected whole errors.
/// Assert: SettingsCatalogueError is pointer-sized (== size_of::<Box<()>>() == size_of::<usize>() <= 64) and Result<(), SettingsCatalogueError> is <= 64 bytes, every constructor produces the exact expected SettingsCatalogueError, from_storage derives table_id from context with None single-use input, and from_pre_custody_storage preserves recovery inputs on both Member and Refusal arms.
#[test]
fn settings_error_try_new_and_infallible_constructors_preserve_all_valid_variants() {
    // Arrange
    assert_send_sync_static::<SettingsCatalogueError>();
    let try_new_params = build_settings_catalogue_error_constructor_params(
        SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::SkipPerAttemptQuorumView,
            }),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let local_params =
        build_local_refusal_settings_error_params(LocalRefusalSettingsErrorParamsOverrides {
            cause: Some(SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::SkipPerAttemptQuorumView,
            }),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let storage_explicit_params =
        build_storage_settings_error_params(StorageSettingsErrorParamsOverrides {
            context: Some(Some(build_settings_catalogue_failure_context(
                SettingsCatalogueFailureContextConstructorParamsOverrides {
                    table_id: Some(Some(StorageTableId::ConsentTrace)),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let pre_custody_member_params = build_pre_custody_storage_settings_error_params(
        PreCustodyStorageSettingsErrorParamsOverrides {
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let pre_custody_refusal_params = build_pre_custody_storage_settings_error_params(
        PreCustodyStorageSettingsErrorParamsOverrides {
            pre_custody_storage: Some(PreCustodyRecoverableStorageSource::Refusal(
                build_pre_custody_refusal_storage_error_params(
                    PreCustodyRefusalStorageErrorParamsOverrides::default(),
                ),
            )),
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let expected_storage_explicit =
        build_settings_catalogue_error(SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::Storage {
                table_id: Some(StorageTableId::ConsentTrace),
                source: Box::new(build_storage_error(StorageErrorOverrides::default())),
            }),
            context: Some(Some(build_settings_catalogue_failure_context(
                SettingsCatalogueFailureContextConstructorParamsOverrides {
                    table_id: Some(Some(StorageTableId::ConsentTrace)),
                    ..Default::default()
                },
            ))),
            unconsumed_single_use_input: Some(None),
        });
    let expected_pre_custody_member =
        build_settings_catalogue_error(SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::Storage {
                table_id: Some(StorageTableId::Settings),
                source: Box::new(StorageError::from_pre_custody_member(
                    build_pre_custody_member_storage_error_params(
                        PreCustodyMemberStorageErrorParamsOverrides::default(),
                    ),
                )),
            }),
            unconsumed_single_use_input: Some(Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let expected_pre_custody_refusal =
        build_settings_catalogue_error(SettingsCatalogueErrorConstructorParamsOverrides {
            cause: Some(SettingsCatalogueErrorCause::Storage {
                table_id: Some(StorageTableId::Settings),
                source: Box::new(StorageError::from_pre_custody_refusal(
                    build_pre_custody_refusal_storage_error_params(
                        PreCustodyRefusalStorageErrorParamsOverrides::default(),
                    ),
                )),
            }),
            unconsumed_single_use_input: Some(Some(build_migration_ticket_recovery_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });

    // Act
    let error_size = std::mem::size_of::<SettingsCatalogueError>();
    let result_size = std::mem::size_of::<Result<(), SettingsCatalogueError>>();
    let from_try_new =
        SettingsCatalogueError::try_new(try_new_params).expect("valid local refusal constructs");
    let from_local = SettingsCatalogueError::from_local_refusal(local_params);
    let from_storage_default =
        build_storage_settings_catalogue_error(StorageSettingsErrorParamsOverrides::default());
    let from_storage_explicit = SettingsCatalogueError::from_storage(storage_explicit_params);
    let pre_custody_member =
        SettingsCatalogueError::from_pre_custody_storage(pre_custody_member_params);
    let pre_custody_refusal =
        SettingsCatalogueError::from_pre_custody_storage(pre_custody_refusal_params);
    let storage_table_from_context = match from_storage_explicit.cause() {
        SettingsCatalogueErrorCause::Storage { table_id, .. } => *table_id,
        SettingsCatalogueErrorCause::ProtocolFixedOverride { .. }
        | SettingsCatalogueErrorCause::DeclarationValidation { .. }
        | SettingsCatalogueErrorCause::ConstraintViolation { .. }
        | SettingsCatalogueErrorCause::CoincidingStoreRoots { .. }
        | SettingsCatalogueErrorCause::ForbiddenSetting { .. }
        | SettingsCatalogueErrorCause::ControlPrincipalRequired { .. }
        | SettingsCatalogueErrorCause::LocalPresenceRequired { .. }
        | SettingsCatalogueErrorCause::CacheOnlyModeConflict { .. }
        | SettingsCatalogueErrorCause::ReservedUnavailableConsentItem { .. }
        | SettingsCatalogueErrorCause::SecretMaterialRefused { .. }
        | SettingsCatalogueErrorCause::DocumentCeilingExceeded { .. }
        | SettingsCatalogueErrorCause::UnsupportedDocumentVersion { .. }
        | SettingsCatalogueErrorCause::DocumentParseFailure { .. }
        | SettingsCatalogueErrorCause::BackupRestoreRefused { .. }
        | SettingsCatalogueErrorCause::MigrationPlanRefused { .. } => None,
    };

    // Assert
    assert_eq!(error_size, std::mem::size_of::<Box<()>>());
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size <= 64);
    assert!(result_size <= 64);
    assert_eq!(from_try_new, from_local);
    assert_eq!(from_storage_default.unconsumed_single_use_input(), None);
    assert_eq!(from_storage_explicit, expected_storage_explicit);
    assert_eq!(
        storage_table_from_context,
        Some(StorageTableId::ConsentTrace)
    );
    assert_eq!(pre_custody_member, expected_pre_custody_member);
    assert_eq!(
        pre_custody_member.storage_disposition(),
        Some(StorageDisposition::PreEffectFailure)
    );
    assert_eq!(
        pre_custody_member
            .unconsumed_single_use_input()
            .map(SettingsSingleUseRecoveryInput::kind),
        Some(SettingsSingleUseInputKind::PresenceConfirmationNonce)
    );
    assert_eq!(pre_custody_refusal, expected_pre_custody_refusal);
    assert_eq!(
        pre_custody_refusal.storage_disposition(),
        Some(StorageDisposition::ValueRefusal)
    );
    assert_eq!(
        pre_custody_refusal
            .unconsumed_single_use_input()
            .map(SettingsSingleUseRecoveryInput::kind),
        Some(SettingsSingleUseInputKind::StoreRootMigrationTicket)
    );
} // settings_error_try_new_and_infallible_constructors_preserve_all_valid_variants
