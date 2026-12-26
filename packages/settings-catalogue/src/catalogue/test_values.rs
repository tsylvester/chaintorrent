//! Unit tests for `SettingsBackupId`, `ConsentTraceEventId`, and `ConsentTraceInput` in [`super`].

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use storage_port::declaration::{StorageSchemaVersion, StorageTableKeyView};

use crate::admission::SettingValue;
use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
};
use crate::document_codec::{
    SettingsDocumentTimestampConstructorParamsOverrides, build_settings_document_timestamp,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsConstraintViolationKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::{
    ConsentDisclosureFlags, ConsentTraceEventId, ConsentTraceEventIdConstructorParams,
    ConsentTraceInput, ConsentTraceInputConstructorParams, SettingsBackupId,
    SettingsBackupIdConstructorParams, SettingsStorageKeyNamespace,
    ValidatedConsentTraceEventIdParams, ValidatedSettingsBackupIdParams,
};

// Covers: ST-03@v2, ST-04, ST-05, SI-19, SI-20, IC-04, BRANCH-BACKUP-ID-ZERO-REFUSED, BRANCH-BACKUP-ID-VALID-NEXT-AND-KEYS, BRANCH-CONSENT-EVENT-ID-ZERO-SEQUENCE-REFUSED, BRANCH-CONSENT-EVENT-ID-VALID-AND-STORAGE-KEY
// Contract: SettingsBackupId and ConsentTraceEventId refuse zero values, admit non-zero values, handle u64::MAX checked_next overflow as None, and encode disjoint chronological Bytes64Key storage keys.
// Arrange: 0, 1, u64::MAX backup ids and 0, 1, 2 consent event sequences with two distinct timestamps.
// Act: construct via try_new and infallible constructors, call checked_next(), encode storage keys, and format Display.
// Assert: zero fails with UnexpectedFieldType, u64::MAX checked_next is None, manifest/chunk/consent keys carry namespaces 2/3/4 and preserve big-endian sort order.
#[test]
fn backup_and_consent_event_ids_validate_and_encode_sorted_storage_keys() {
    // Arrange
    let expected_unexpected = || {
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            context: None,
            unconsumed_single_use_input: None,
        })
    };
    let ts_early =
        build_settings_document_timestamp(SettingsDocumentTimestampConstructorParamsOverrides {
            unix_millis: Some(1_700_000_000_000),
        });
    let ts_late =
        build_settings_document_timestamp(SettingsDocumentTimestampConstructorParamsOverrides {
            unix_millis: Some(1_700_000_000_005),
        });

    // Act
    let zero_backup_err = SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: 0 })
        .expect_err("0 backup id must fail");
    let max_id = SettingsBackupId::from_nonzero(ValidatedSettingsBackupIdParams {
        id: NonZeroU64::MAX,
    });
    let id_one = SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: 1 }).expect("1");
    let id_two = id_one.checked_next().expect("2");
    let bm1_key = id_one.to_manifest_key(StorageSchemaVersion::V1);
    let bm2_key = id_two.to_manifest_key(StorageSchemaVersion::V1);
    let bc0_key = id_one.to_chunk_key(StorageSchemaVersion::V1, 0);
    let bc1_key = id_one.to_chunk_key(StorageSchemaVersion::V1, 1);
    let zero_seq_err = ConsentTraceEventId::try_new(ConsentTraceEventIdConstructorParams {
        recorded_at_unix_millis: ts_early,
        sequence: 0,
    })
    .expect_err("0 sequence must fail");
    let ev1 = ConsentTraceEventId::from_validated(ValidatedConsentTraceEventIdParams {
        recorded_at_unix_millis: ts_early,
        sequence: NonZeroU64::new(1).expect("1"),
    });
    let ev2 = ConsentTraceEventId::try_new(ConsentTraceEventIdConstructorParams {
        recorded_at_unix_millis: ts_late,
        sequence: 1,
    })
    .expect("ev2");
    let k1_key = ev1.to_storage_key(StorageSchemaVersion::V1);
    let k2_key = ev2.to_storage_key(StorageSchemaVersion::V1);

    // Assert
    assert_eq!(zero_backup_err, expected_unexpected());
    assert_eq!(max_id.get(), u64::MAX);
    assert_eq!(max_id.checked_next(), None);
    assert_eq!(id_two.get(), 2);
    assert_eq!(id_two.to_string(), "2");
    let StorageTableKeyView::Bytes64Key(bm1) = bm1_key else {
        panic!("expected Bytes64Key");
    };
    let StorageTableKeyView::Bytes64Key(bm2) = bm2_key else {
        panic!("expected Bytes64Key");
    };
    let StorageTableKeyView::Bytes64Key(bc0) = bc0_key else {
        panic!("expected Bytes64Key");
    };
    let StorageTableKeyView::Bytes64Key(bc1) = bc1_key else {
        panic!("expected Bytes64Key");
    };
    assert_eq!(
        bm1[0],
        SettingsStorageKeyNamespace::BackupManifest.wire_code()
    );
    assert_eq!(bc0[0], SettingsStorageKeyNamespace::BackupChunk.wire_code());
    assert!(bm1 < bm2);
    assert!(bc0 < bc1);
    assert_eq!(zero_seq_err, expected_unexpected());
    assert_eq!(ev1.to_string(), "1700000000000:1");
    let StorageTableKeyView::Bytes64Key(k1) = k1_key else {
        panic!("expected Bytes64Key");
    };
    let StorageTableKeyView::Bytes64Key(k2) = k2_key else {
        panic!("expected Bytes64Key");
    };
    assert_eq!(
        k1[0],
        SettingsStorageKeyNamespace::ConsentTraceEntry.wire_code()
    );
    assert!(k1 < k2);
} // backup_and_consent_event_ids_validate_and_encode_sorted_storage_keys

// Covers: ST-03@v2, ST-05, SI-19, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-CONSENT-TRACE-INPUT-RESERVED-ACCOUNT-LINK-ACTED-REFUSED, BRANCH-CONSENT-TRACE-INPUT-COHERENCE-REFUSED, BRANCH-CONSENT-TRACE-INPUT-VALID
// Contract: ConsentTraceInput::try_new refuses acted AccountLink, refuses setting/scope/value-domain mismatches and values on unlinked consent items, and admits valid linked and unlinked consent inputs.
// Arrange: acted AccountLink, shown-not-acted AccountLink, unlinked CustodyUserPresence with and without value, mismatched linked setting, mismatched scope, mismatched value domain, and valid CacheOnlyMode consent.
// Act: invoke ConsentTraceInput::try_new across all cases.
// Assert: every invalid case returns its exact whole SettingsCatalogueError; valid cases return Ok exposing matching accessors.
#[test]
fn consent_trace_input_enforces_reserved_account_link_and_coherence() {
    // Arrange
    let expected_domain_mismatch = |setting: SettingIdentifier| {
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::ConstraintViolation {
                setting,
                violation: SettingsConstraintViolationKind::ValueDomainMismatch,
                expected_domain: Some(setting.catalogue_entry().value_domain),
                bound_field: None,
            },
            context: Some(SettingsCatalogueFailureContext::from_scope(
                ScopedSettingsCatalogueFailureContextParams {
                    scope: SettingsCatalogueFailureScope::Setting(setting),
                    surface: None,
                    consent_operation: None,
                    table_id: None,
                    stage_idempotency_key: None,
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_input: None,
        })
    };

    // Act
    let acted_err = ConsentTraceInput::try_new(ConsentTraceInputConstructorParams {
        operation: ConsentTraceOperationKind::InstallConsent,
        setting: Some(SettingIdentifier::ConsentWebsiteAccountLink),
        scope: SettingScopeIdentifier::Identity,
        consent_item: ConsentItemIdentifier::AccountLink,
        old_value: None,
        new_value: None,
        flags: ConsentDisclosureFlags {
            shown: true,
            acted: true,
        },
    })
    .expect_err("acted AccountLink must fail");
    let shown_account_link = ConsentTraceInput::try_new(ConsentTraceInputConstructorParams {
        operation: ConsentTraceOperationKind::InstallConsent,
        setting: Some(SettingIdentifier::ConsentWebsiteAccountLink),
        scope: SettingScopeIdentifier::Identity,
        consent_item: ConsentItemIdentifier::AccountLink,
        old_value: None,
        new_value: None,
        flags: ConsentDisclosureFlags {
            shown: true,
            acted: false,
        },
    })
    .expect("shown-not-acted AccountLink must succeed");
    let unlinked_with_val = ConsentTraceInput::try_new(ConsentTraceInputConstructorParams {
        operation: ConsentTraceOperationKind::InstallConsent,
        setting: None,
        scope: SettingScopeIdentifier::Identity,
        consent_item: ConsentItemIdentifier::CustodyUserPresence,
        old_value: None,
        new_value: Some(SettingValue::BooleanToggle(true)),
        flags: ConsentDisclosureFlags {
            shown: true,
            acted: true,
        },
    })
    .expect_err("unlinked consent with value must fail");
    let mismatched_linked = ConsentTraceInput::try_new(ConsentTraceInputConstructorParams {
        operation: ConsentTraceOperationKind::InstallConsent,
        setting: Some(SettingIdentifier::CacheOnlyMode),
        scope: SettingScopeIdentifier::Machine,
        consent_item: ConsentItemIdentifier::AutomaticGrantRequests,
        old_value: None,
        new_value: Some(SettingValue::BooleanToggle(true)),
        flags: ConsentDisclosureFlags {
            shown: true,
            acted: true,
        },
    })
    .expect_err("mismatched linked_setting must fail");
    let wrong_scope = ConsentTraceInput::try_new(ConsentTraceInputConstructorParams {
        operation: ConsentTraceOperationKind::InstallConsent,
        setting: Some(SettingIdentifier::CacheOnlyMode),
        scope: SettingScopeIdentifier::Project,
        consent_item: ConsentItemIdentifier::CacheOnlyMode,
        old_value: None,
        new_value: Some(SettingValue::BooleanToggle(true)),
        flags: ConsentDisclosureFlags {
            shown: true,
            acted: true,
        },
    })
    .expect_err("scope mismatch must fail");
    let wrong_domain = ConsentTraceInput::try_new(ConsentTraceInputConstructorParams {
        operation: ConsentTraceOperationKind::InstallConsent,
        setting: Some(SettingIdentifier::CacheOnlyMode),
        scope: SettingScopeIdentifier::Machine,
        consent_item: ConsentItemIdentifier::CacheOnlyMode,
        old_value: Some(SettingValue::DisclosureReplayAction),
        new_value: None,
        flags: ConsentDisclosureFlags {
            shown: true,
            acted: true,
        },
    })
    .expect_err("value domain mismatch must fail");
    let valid_cache_only = ConsentTraceInput::try_new(ConsentTraceInputConstructorParams {
        operation: ConsentTraceOperationKind::InstallConsent,
        setting: Some(SettingIdentifier::CacheOnlyMode),
        scope: SettingScopeIdentifier::Machine,
        consent_item: ConsentItemIdentifier::CacheOnlyMode,
        old_value: Some(SettingValue::BooleanToggle(false)),
        new_value: Some(SettingValue::BooleanToggle(true)),
        flags: ConsentDisclosureFlags {
            shown: true,
            acted: true,
        },
    })
    .expect("valid CacheOnlyMode consent");
    let valid_unlinked = ConsentTraceInput::try_new(ConsentTraceInputConstructorParams {
        operation: ConsentTraceOperationKind::InstallConsent,
        setting: None,
        scope: SettingScopeIdentifier::Identity,
        consent_item: ConsentItemIdentifier::CustodyUserPresence,
        old_value: None,
        new_value: None,
        flags: ConsentDisclosureFlags {
            shown: true,
            acted: true,
        },
    })
    .expect("valid unlinked consent");

    // Assert
    assert_eq!(
        acted_err,
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                setting: SettingIdentifier::ConsentWebsiteAccountLink,
                consent_item: ConsentItemIdentifier::AccountLink,
            },
            context: Some(SettingsCatalogueFailureContext::from_scope(
                ScopedSettingsCatalogueFailureContextParams {
                    scope: SettingsCatalogueFailureScope::Setting(
                        SettingIdentifier::ConsentWebsiteAccountLink
                    ),
                    surface: None,
                    consent_operation: Some(ConsentTraceOperationKind::InstallConsent),
                    table_id: None,
                    stage_idempotency_key: None,
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_input: None,
        })
    );
    assert_eq!(
        shown_account_link.consent_item(),
        ConsentItemIdentifier::AccountLink
    );
    assert_eq!(
        shown_account_link.flags(),
        ConsentDisclosureFlags {
            shown: true,
            acted: false,
        }
    );
    assert_eq!(
        unlinked_with_val,
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            context: None,
            unconsumed_single_use_input: None,
        })
    );
    assert_eq!(
        mismatched_linked,
        expected_domain_mismatch(SettingIdentifier::CacheOnlyMode)
    );
    assert_eq!(
        wrong_scope,
        expected_domain_mismatch(SettingIdentifier::CacheOnlyMode)
    );
    assert_eq!(
        wrong_domain,
        expected_domain_mismatch(SettingIdentifier::CacheOnlyMode)
    );
    assert_eq!(
        valid_cache_only.operation(),
        ConsentTraceOperationKind::InstallConsent
    );
    assert_eq!(
        valid_cache_only.setting(),
        Some(SettingIdentifier::CacheOnlyMode)
    );
    assert_eq!(valid_cache_only.scope(), SettingScopeIdentifier::Machine);
    assert_eq!(
        valid_cache_only.consent_item(),
        ConsentItemIdentifier::CacheOnlyMode
    );
    assert_eq!(
        valid_cache_only.old_value(),
        Some(&SettingValue::BooleanToggle(false))
    );
    assert_eq!(
        valid_cache_only.new_value(),
        Some(&SettingValue::BooleanToggle(true))
    );
    assert_eq!(
        valid_cache_only.flags(),
        ConsentDisclosureFlags {
            shown: true,
            acted: true,
        }
    );
    assert_eq!(valid_unlinked.setting(), None);
} // consent_trace_input_enforces_reserved_account_link_and_coherence
