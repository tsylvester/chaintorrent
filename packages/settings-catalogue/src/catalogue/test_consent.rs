//! Unit tests for `RecordConsentTrace` and `ReadConsentTrace` (`ST-03`, `ST-05`, `ST-08`, `SI-19`, `SI-20`, `RO-05`, `PCN-CACHE-ONLY-MODE`).

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use ipc_port::declaration::{IpcCallerAuthorityTier, IpcPresenceConfirmationSurface};
use storage_port::declaration::{StorageRootIdentifier, StorageSchemaVersion, StorageTableId};

use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier,
    SettingsSurfaceIdentifier,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::test::{
    assert_default_nonce_recovered, assert_migration_ticket_recovered, default_migration_ticket,
    default_presence_nonce_wrapper, expected_catalogue_local_error, params_with_presence,
    poll_ready, step_idempotency_key,
};
use super::{
    ConsentDisclosureFlags, ConsentTraceInputConstructorParamsOverrides,
    MAX_CONSENT_TRACE_BATCH_SIZE, MAX_CONSENT_TRACE_QUERY_LIMIT, ReadConsentTraceRequest,
    RecordConsentTraceRequest, SettingsCatalogueOutcome, SettingsCatalogueParams,
    SettingsCatalogueParamsOverrides, SettingsCataloguePayload, build_consent_trace_input,
    build_read_consent_trace_request, build_settings_catalogue_deps,
    build_settings_catalogue_params, execute_settings_catalogue,
};

fn params_with_ticket(
    step: u8,
    store_root: StorageRootIdentifier,
    surface: SettingsSurfaceIdentifier,
) -> SettingsCatalogueParams {
    let key = step_idempotency_key(step, 1_700_000_000_000 + u64::from(step));
    build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        idempotency_key: Some(key),
        surface: Some(surface),
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        confirmation_surface: Some(Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)),
        presence_proof: Some(Some(
            SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(default_migration_ticket(
                store_root,
                StorageSchemaVersion::V1,
                StorageSchemaVersion::V1,
            )),
        )),
        ..Default::default()
    })
}

// Covers: ST-03@v2, ST-05, ST-08, SI-19, SI-20, BRANCH-CATALOGUE-RECORD-CONSENT-TRACE-REFUSED@v2
// Contract: RecordConsentTrace refuses StoreRootMigrationTicket proofs, empty or oversized batches, presence-required acted consents lacking XA-02 presence, and invalid presence nonces ahead of storage writes while preserving single-use proofs by move.
// Arrange: StoreRootMigrationTicket proof, empty batch, 17-entry batch, acted CacheOnlyMode consent lacking presence, and all-zero presence nonce.
// Act: invoke execute_settings_catalogue for each invalid case.
// Assert: each fails with its exact whole SettingsCatalogueError and recovers any single-use proof intact.
#[test]
fn record_consent_trace_refuses_ticket_empty_oversize_and_missing_presence() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let params_ticket = params_with_ticket(
        1,
        StorageRootIdentifier::PlaintextCas,
        SettingsSurfaceIdentifier::Cli,
    );
    let key_ticket = params_ticket.idempotency_key;
    let params_empty = build_settings_catalogue_params(Default::default());
    let key_empty = params_empty.idempotency_key;
    let params_over = params_with_presence(2, SettingsSurfaceIdentifier::Cli);
    let key_over = params_over.idempotency_key;
    let cache_only_acted = build_consent_trace_input(ConsentTraceInputConstructorParamsOverrides {
        consent_item: Some(ConsentItemIdentifier::CacheOnlyMode),
        flags: Some(ConsentDisclosureFlags {
            shown: true,
            acted: true,
        }),
        ..Default::default()
    });
    let params_presence = build_settings_catalogue_params(Default::default());
    let key_presence = params_presence.idempotency_key;
    let zero_nonce = || {
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            }),
            material: Some(SingleUseMaterial::Public(vec![0_u8; 32])),
        })
    };
    let bad_nonce_params = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        confirmation_surface: Some(Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)),
        presence_proof: Some(Some(
            SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(zero_nonce()),
        )),
        ..Default::default()
    });

    // Act
    let err_ticket = poll_ready(execute_settings_catalogue(
        &deps,
        params_ticket,
        SettingsCataloguePayload::RecordConsentTrace(RecordConsentTraceRequest {
            entries: vec![build_consent_trace_input(Default::default())],
        }),
    ))
    .expect_err("migration ticket on RecordConsentTrace must fail");
    let err_empty = poll_ready(execute_settings_catalogue(
        &deps,
        params_empty,
        SettingsCataloguePayload::RecordConsentTrace(RecordConsentTraceRequest {
            entries: Vec::new(),
        }),
    ))
    .expect_err("empty consent batch must fail");
    let err_over = poll_ready(execute_settings_catalogue(
        &deps,
        params_over,
        SettingsCataloguePayload::RecordConsentTrace(RecordConsentTraceRequest {
            entries: vec![
                build_consent_trace_input(Default::default());
                MAX_CONSENT_TRACE_BATCH_SIZE + 1
            ],
        }),
    ))
    .expect_err("oversized consent batch must fail");
    let err_presence = poll_ready(execute_settings_catalogue(
        &deps,
        params_presence,
        SettingsCataloguePayload::RecordConsentTrace(RecordConsentTraceRequest {
            entries: vec![cache_only_acted],
        }),
    ))
    .expect_err("presence-required acted consent without presence must fail");
    let err_zero_nonce = poll_ready(execute_settings_catalogue(
        &deps,
        bad_nonce_params,
        SettingsCataloguePayload::RecordConsentTrace(RecordConsentTraceRequest {
            entries: vec![build_consent_trace_input(
                ConsentTraceInputConstructorParamsOverrides {
                    consent_item: Some(ConsentItemIdentifier::CacheOnlyMode),
                    ..Default::default()
                },
            )],
        }),
    ))
    .expect_err("all-zero presence nonce must fail");

    // Assert
    assert_eq!(
        err_ticket,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key_ticket,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
                default_migration_ticket(
                    StorageRootIdentifier::PlaintextCas,
                    StorageSchemaVersion::V1,
                    StorageSchemaVersion::V1,
                ),
            )),
        )
    );
    assert_migration_ticket_recovered(err_ticket, StorageRootIdentifier::PlaintextCas);
    assert_eq!(
        err_empty,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key_empty,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::EmptyDocument,
                setting: None,
            },
            None,
        )
    );
    assert_eq!(
        err_over,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key_over,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err_over);
    assert_eq!(
        err_presence,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::CacheOnlyMode),
            None,
            key_presence,
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: Some(SettingIdentifier::CacheOnlyMode),
                scope: Some(SettingScopeIdentifier::Machine),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            None,
        )
    );
    assert_eq!(
        err_zero_nonce,
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: Some(SettingIdentifier::CacheOnlyMode),
                scope: Some(SettingScopeIdentifier::Machine),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            context: Some(SettingsCatalogueFailureContext::from_scope(
                ScopedSettingsCatalogueFailureContextParams {
                    scope: SettingsCatalogueFailureScope::Setting(SettingIdentifier::CacheOnlyMode),
                    surface: Some(SettingsSurfaceIdentifier::Cli),
                    consent_operation: None,
                    table_id: None,
                    stage_idempotency_key: None,
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_input: Some(
                SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(zero_nonce()),
            ),
        })
    );
    assert_eq!(
        err_zero_nonce.into_unconsumed_single_use_input(),
        Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
            zero_nonce()
        ))
    );
} // record_consent_trace_refuses_ticket_empty_oversize_and_missing_presence

// Covers: ST-03@v2, ST-05, SI-19, SI-20, RO-05@v2, PCN-CACHE-ONLY-MODE, BRANCH-CATALOGUE-RECORD-CONSENT-TRACE-SUCCESS@v2, BRANCH-CATALOGUE-READ-CONSENT-TRACE-LIMIT-REFUSED@v2, BRANCH-CATALOGUE-READ-CONSENT-TRACE-SUCCESS@v2
// Contract: RecordConsentTrace atomically persists PCN-CACHE-ONLY-MODE, FirstRunClosureDoublingDisclosure, and shown-not-acted AccountLink rows; ReadConsentTrace refuses out-of-bounds max_records and returns identical chronologically sorted, filtered, and truncated views across all four surfaces.
// Arrange: 3 consent inputs recorded in one atomic batch, then ReadConsentTrace with max_records 0, 257, unfiltered across all four surfaces, filtered by AccountLink, and paginated with max_records = 2.
// Act: invoke RecordConsentTrace and ReadConsentTrace calls.
// Assert: 0 and 257 fail with whole UnexpectedFieldType SettingsCatalogueError; unfiltered reads match identically across all 4 surfaces in strictly ascending event_id order; AccountLink filter returns 1 shown-not-acted row; max_records = 2 sets truncated == true.
#[test]
fn record_and_read_consent_trace_supports_filtering_pagination_and_surface_parity() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let entries = vec![
        build_consent_trace_input(ConsentTraceInputConstructorParamsOverrides {
            operation: Some(ConsentTraceOperationKind::InstallConsent),
            consent_item: Some(ConsentItemIdentifier::CacheOnlyMode),
            flags: Some(ConsentDisclosureFlags {
                shown: true,
                acted: true,
            }),
            ..Default::default()
        }),
        build_consent_trace_input(ConsentTraceInputConstructorParamsOverrides {
            operation: Some(ConsentTraceOperationKind::InstallConsent),
            consent_item: Some(ConsentItemIdentifier::FirstRunClosureDoublingDisclosure),
            flags: Some(ConsentDisclosureFlags {
                shown: true,
                acted: true,
            }),
            ..Default::default()
        }),
        build_consent_trace_input(ConsentTraceInputConstructorParamsOverrides {
            operation: Some(ConsentTraceOperationKind::RefusedReservedAccountLinkEdit),
            consent_item: Some(ConsentItemIdentifier::AccountLink),
            flags: Some(ConsentDisclosureFlags {
                shown: true,
                acted: false,
            }),
            ..Default::default()
        }),
    ];

    // Act
    let recorded = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(1, SettingsSurfaceIdentifier::Desktop),
        SettingsCataloguePayload::RecordConsentTrace(RecordConsentTraceRequest { entries }),
    ))
    .expect("RecordConsentTrace must succeed");

    let mut limit_errors = Vec::new();
    for bad_limit in [0_u16, MAX_CONSENT_TRACE_QUERY_LIMIT + 1] {
        let params = build_settings_catalogue_params(Default::default());
        let key = params.idempotency_key;
        let err = poll_ready(execute_settings_catalogue(
            &deps,
            params,
            SettingsCataloguePayload::ReadConsentTrace(ReadConsentTraceRequest {
                consent_item_filter: None,
                setting_filter: None,
                surface_filter: None,
                max_records: bad_limit,
            }),
        ))
        .expect_err("out-of-bounds max_records must fail");
        limit_errors.push((key, err));
    }

    let mut views = Vec::new();
    for surface in SettingsSurfaceIdentifier::ALL {
        let out = poll_ready(execute_settings_catalogue(
            &deps,
            build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
                surface: Some(surface),
                ..Default::default()
            }),
            SettingsCataloguePayload::ReadConsentTrace(build_read_consent_trace_request(
                Default::default(),
            )),
        ))
        .expect("ReadConsentTrace must succeed");
        let SettingsCatalogueOutcome::ConsentTrace(view) = out else {
            panic!("expected ConsentTrace");
        };
        views.push(view);
    }

    let filtered_out = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadConsentTrace(ReadConsentTraceRequest {
            consent_item_filter: Some(ConsentItemIdentifier::AccountLink),
            setting_filter: Some(SettingIdentifier::ConsentWebsiteAccountLink),
            surface_filter: Some(SettingsSurfaceIdentifier::Desktop),
            max_records: 10,
        }),
    ))
    .expect("filtered ReadConsentTrace");

    let paged_out = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadConsentTrace(ReadConsentTraceRequest {
            consent_item_filter: None,
            setting_filter: None,
            surface_filter: None,
            max_records: 2,
        }),
    ))
    .expect("paginated ReadConsentTrace");

    // Assert
    let SettingsCatalogueOutcome::ConsentTraceRecorded(batch) = recorded else {
        panic!("expected ConsentTraceRecorded");
    };
    assert_eq!(batch.recorded_events.len(), 3);
    assert!(batch.recorded_events[0].event_id < batch.recorded_events[1].event_id);
    assert!(batch.recorded_events[1].event_id < batch.recorded_events[2].event_id);

    for (key, err) in limit_errors {
        assert_eq!(
            err,
            expected_catalogue_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                Some(StorageTableId::ConsentTrace),
                key,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: None,
                },
                None,
            )
        );
    }

    for view in &views[1..] {
        assert_eq!(&views[0], view);
    }
    assert_eq!(views[0].events.len(), 3);
    assert!(!views[0].truncated);

    let SettingsCatalogueOutcome::ConsentTrace(filtered) = filtered_out else {
        panic!("expected ConsentTrace");
    };
    assert_eq!(filtered.events.len(), 1);
    assert!(!filtered.truncated);
    assert_eq!(
        filtered.events[0].flags,
        ConsentDisclosureFlags {
            shown: true,
            acted: false,
        }
    );

    let SettingsCatalogueOutcome::ConsentTrace(paged) = paged_out else {
        panic!("expected ConsentTrace");
    };
    assert_eq!(paged.events.len(), 2);
    assert!(paged.truncated);
} // record_and_read_consent_trace_supports_filtering_pagination_and_surface_parity
