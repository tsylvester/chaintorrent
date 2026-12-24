//! Unit tests for `UpdateSetting` and `ResetSetting` (`ST-01`–`ST-08`, `SI-19`, `SI-20`, `IC-04`, `RO-07`, `PCN-CACHE-ONLY-MODE`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use storage_port::declaration::{StorageRootIdentifier, StorageSchemaVersion};

use crate::admission::{
    AdmittedSettingsMutationOutcome, AdmittedSettingsMutationPartsOverrides, ProposedSettingTarget,
    ProposedSettingUpdate, ProposedSettingsSnapshot, SettingValue, SettingsAdmissionDeps,
    SettingsAdmissionParams, SettingsAdmissionPayload, SettingsAdmissionReturn,
    build_admitted_settings_mutation, build_admitted_settings_snapshot,
};
use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, ForbiddenSettingKind, SettingIdentifier,
    SettingValueDomainKind, SettingsSurfaceIdentifier,
};
use crate::document_codec::{
    DocumentCeilingPresetParams, SettingsDocumentByteCeiling, SettingsDocumentCeilingPreset,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsConstraintViolationKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput,
};

use super::test::{
    arm_catalogue_telemetry, assert_default_nonce_recovered, assert_migration_ticket_recovered,
    default_migration_ticket, default_presence_nonce_wrapper, expected_catalogue_local_error,
    params_with_presence, poll_ready,
};
use super::{
    InitializeOrReinstallRequest, ResetSettingRequestOverrides, SETTINGS_CATALOGUE_SPAN_NAME,
    SettingsCatalogueDepsOverrides, SettingsCatalogueOutcome, SettingsCatalogueParamsOverrides,
    SettingsCataloguePayload, UpdateSettingRequestOverrides, build_export_settings_request,
    build_read_consent_trace_request, build_read_effective_settings_request,
    build_reset_setting_request, build_settings_catalogue_deps, build_settings_catalogue_params,
    build_update_setting_request, execute_settings_catalogue,
};

fn mock_admit_returning_full_snapshot(
    _deps: &SettingsAdmissionDeps,
    params: SettingsAdmissionParams,
    _payload: SettingsAdmissionPayload,
) -> SettingsAdmissionReturn {
    let nonce = params.caller.into_presence_nonce();
    Ok(build_admitted_settings_mutation(
        AdmittedSettingsMutationPartsOverrides {
            outcome: Some(AdmittedSettingsMutationOutcome::FullSnapshot(
                build_admitted_settings_snapshot(Default::default()),
            )),
            presence_nonce: Some(nonce),
            ..Default::default()
        },
    ))
}

// Covers: ST-01, ST-02, ST-03, ST-05, ST-06, ST-08, SI-19, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-CATALOGUE-UPDATE-OR-RESET-ADMISSION-OR-IMMUTABILITY-REFUSED
// Contract: UpdateSetting and ResetSetting refuse StoreRootMigrationTicket proofs, forbidden settings, reserved AccountLink edits, InformationalOnly resets, and unexpected FullSnapshot admission outcomes with zero side effects and intact single-use proof recovery.
// Arrange: StoreRootMigrationTicket on UpdateSetting, ForbiddenSetting target on UpdateSetting, ResetSetting targeting InformationalOnly and ReservedUnavailable, and injected admit_settings_mutation returning FullSnapshot.
// Act: invoke execute_settings_catalogue on each case.
// Assert: every refusal matches whole SettingsCatalogueError, preserves preserves_no_side_effect_guarantee() == true, and returns handed single-use inputs intact by move.
#[test]
fn update_and_reset_refuse_ticket_immutability_forbidden_and_unexpected_arm() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let ticket_on_update = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        presence_proof: Some(Some(
            SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(default_migration_ticket(
                StorageRootIdentifier::PlaintextCas,
                StorageSchemaVersion::V1,
                StorageSchemaVersion::V1,
            )),
        )),
        ..Default::default()
    });
    let key_ticket = ticket_on_update.idempotency_key;
    let params_forbid = params_with_presence(4, SettingsSurfaceIdentifier::Cli);
    let key_forbid = params_forbid.idempotency_key;
    let params_info = params_with_presence(1, SettingsSurfaceIdentifier::Cli);
    let key_info = params_info.idempotency_key;
    let params_reserved = params_with_presence(2, SettingsSurfaceIdentifier::Cli);
    let key_reserved = params_reserved.idempotency_key;
    let deps_bad = build_settings_catalogue_deps(SettingsCatalogueDepsOverrides {
        admit_settings_mutation: Some(mock_admit_returning_full_snapshot),
        ..Default::default()
    });
    let params_arm = params_with_presence(3, SettingsSurfaceIdentifier::Cli);
    let key_arm = params_arm.idempotency_key;

    // Act
    let err_ticket = poll_ready(execute_settings_catalogue(
        &deps,
        ticket_on_update,
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::UpstreamFallbackAllowed,
                    ),
                    value: SettingValue::BooleanToggle(false),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect_err("migration ticket on UpdateSetting must fail");
    let err_forbid = poll_ready(execute_settings_catalogue(
        &deps,
        params_forbid,
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Forbidden(
                        ForbiddenSettingKind::DisableHardZeroization,
                    ),
                    value: SettingValue::BooleanToggle(true),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect_err("forbidden setting on UpdateSetting must fail");
    let err_info = poll_ready(execute_settings_catalogue(
        &deps,
        params_info,
        SettingsCataloguePayload::ResetSetting(build_reset_setting_request(
            ResetSettingRequestOverrides {
                setting: Some(SettingIdentifier::PrivacyFirstRunDisclosureReplay),
                reset_value: Some(SettingValue::DisclosureReplayAction),
                ..Default::default()
            },
        )),
    ))
    .expect_err("InformationalOnly reset must fail");
    let err_reserved = poll_ready(execute_settings_catalogue(
        &deps,
        params_reserved,
        SettingsCataloguePayload::ResetSetting(build_reset_setting_request(
            ResetSettingRequestOverrides {
                setting: Some(SettingIdentifier::ConsentWebsiteAccountLink),
                reset_value: Some(SettingValue::ReservedUnavailableConsent),
                ..Default::default()
            },
        )),
    ))
    .expect_err("ReservedUnavailable reset must fail");
    let err_arm = poll_ready(execute_settings_catalogue(
        &deps_bad,
        params_arm,
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(Default::default())),
    ))
    .expect_err("FullSnapshot arm on UpdateSetting must fail");

    // Assert
    assert!(err_ticket.preserves_no_side_effect_guarantee());
    assert_eq!(
        err_ticket,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::UpstreamFallbackAllowed),
            None,
            key_ticket,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(SettingIdentifier::UpstreamFallbackAllowed),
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

    assert!(err_forbid.preserves_no_side_effect_guarantee());
    assert_eq!(
        err_forbid,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key_forbid,
            None,
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::DisableHardZeroization,
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err_forbid);

    assert!(err_info.preserves_no_side_effect_guarantee());
    assert_eq!(
        err_info,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PrivacyFirstRunDisclosureReplay),
            None,
            key_info,
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PrivacyFirstRunDisclosureReplay,
                violation: SettingsConstraintViolationKind::ImmutableInformationalSetting,
                expected_domain: Some(SettingValueDomainKind::DisclosureReplayAction),
                bound_field: None,
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err_info);

    assert!(err_reserved.preserves_no_side_effect_guarantee());
    assert_eq!(
        err_reserved,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::ConsentWebsiteAccountLink),
            None,
            key_reserved,
            None,
            SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                setting: SettingIdentifier::ConsentWebsiteAccountLink,
                consent_item: ConsentItemIdentifier::AccountLink,
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err_reserved);

    assert!(err_arm.preserves_no_side_effect_guarantee());
    assert_eq!(
        err_arm,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PinLiveProjectArtifacts),
            None,
            key_arm,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(SettingIdentifier::PinLiveProjectArtifacts),
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err_arm);
} // update_and_reset_refuse_ticket_immutability_forbidden_and_unexpected_arm

// Covers: ST-03, ST-04, ST-08, BRANCH-CATALOGUE-UPDATE-OR-RESET-BACKUP-ENCODE-OR-ROW-CEILING-REFUSED
// Contract: UpdateSetting refuses ahead of applying the mutation when encoding the pre-apply backup exceeds max_backup_bytes, keeping prior persisted values unchanged and recovering the presence nonce intact.
// Arrange: store seeded with several settings so pre-apply backup exceeds Minimum256B (256 bytes), then UpdateSetting with max_backup_bytes = Minimum256B.
// Act: invoke execute_settings_catalogue with max_backup_bytes = Minimum256B.
// Assert: returns whole DocumentCeilingExceeded SettingsCatalogueError preserving the presence nonce and leaving the targeted setting untouched.
#[test]
fn update_setting_refuses_when_pre_apply_backup_exceeds_ceiling_without_mutating() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let seed_settings = [
        (
            SettingIdentifier::PinLiveProjectArtifacts,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::WarnBeforeNonReauthorizableEviction,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::UpstreamFallbackAllowed,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::SeedingPauseOnBattery,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::SeedingPauseOnMeteredConnection,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::NetworkPeerEncryptionRequired,
            SettingValue::BooleanToggle(true),
        ),
    ];
    poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(1, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::InitializeOrReinstall(InitializeOrReinstallRequest {
            default_values: seed_settings.into_iter().collect(),
            onboarding_overrides: ProposedSettingsSnapshot {
                entries: BTreeMap::new(),
                extra_targets: Vec::new(),
            },
            initial_consents: Vec::new(),
            target_schema_version: StorageSchemaVersion::V1,
        }),
    ))
    .expect("seed must succeed");
    let SettingsCatalogueOutcome::Exported(full_doc) = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ExportSettings(build_export_settings_request(Default::default())),
    ))
    .expect("seeded snapshot fits default ceiling") else {
        panic!("expected Exported");
    };
    let expected_actual_bytes = full_doc.as_bytes().len();
    let tight_ceiling = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
        preset: SettingsDocumentCeilingPreset::Minimum256B,
    });

    // Act
    let err = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(2, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::UpstreamFallbackAllowed,
                    ),
                    value: SettingValue::BooleanToggle(false),
                }),
                max_backup_bytes: Some(tight_ceiling),
                ..Default::default()
            },
        )),
    ))
    .expect_err("oversized pre-apply backup must fail");
    let effective = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect("read effective");

    // Assert
    assert_eq!(
        err,
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes: expected_actual_bytes,
                max_bytes: tight_ceiling.max_bytes(),
            },
            context: Some(SettingsCatalogueFailureContext::from_scope(
                ScopedSettingsCatalogueFailureContextParams {
                    scope: SettingsCatalogueFailureScope::Unscoped {
                        scope: None,
                        consent_item: None,
                        store_root: None,
                    },
                    surface: Some(SettingsSurfaceIdentifier::Cli),
                    consent_operation: None,
                    table_id: None,
                    stage_idempotency_key: None,
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_input: Some(
                SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                    default_presence_nonce_wrapper(),
                ),
            ),
        })
    );
    assert_default_nonce_recovered(err);
    let SettingsCatalogueOutcome::EffectiveSettings(view) = effective else {
        panic!("expected EffectiveSettings");
    };
    assert_eq!(
        view.entries[&SettingIdentifier::UpstreamFallbackAllowed].effective_value,
        Some(SettingValue::BooleanToggle(true))
    );
} // update_setting_refuses_when_pre_apply_backup_exceeds_ceiling_without_mutating

// Covers: ST-01, ST-02, ST-03, ST-04, ST-05, ST-06, ST-07, SI-19, SI-20, IC-04, RO-07, PCN-CACHE-ONLY-MODE, BRANCH-CATALOGUE-UPDATE-OR-RESET-BACKUP-APPLY-AND-TRACE-SUCCESS
// Contract: UpdateSetting and ResetSetting persist pre-apply backups (when prior rows exist), apply the mutation with is_user_override true/false respectively, append durable consent_trace rows, and emit secret-free telemetry recording setting, scope, apply_mode, surface, and backup_id.
// Arrange: empty store -> UpdateSetting (no prior backup) -> UpdateSetting (backup #1 created) -> ResetSetting (backup #2 created, is_user_override == false) under armed telemetry capture.
// Act: execute the three sequential operations and read effective settings and consent trace.
// Assert: first update has pre_apply_backup_id None, second has Some(1) and old_value Some(false), reset has Some(2) and sets is_user_override == false, consent_trace holds all three events in chronological order, and tracing success events record setting, scope, apply_mode, surface, and backup_id.
#[test]
fn update_and_reset_persist_backup_before_apply_and_append_consent_trace() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let guard = arm_catalogue_telemetry();

    // Act
    let out1 = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(1, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::UpstreamFallbackAllowed,
                    ),
                    value: SettingValue::BooleanToggle(false),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect("first update must succeed");
    let out2 = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(2, SettingsSurfaceIdentifier::Desktop),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::UpstreamFallbackAllowed,
                    ),
                    value: SettingValue::BooleanToggle(true),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect("second update must succeed");
    let out3 = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(3, SettingsSurfaceIdentifier::VscodeExtension),
        SettingsCataloguePayload::ResetSetting(build_reset_setting_request(
            ResetSettingRequestOverrides {
                setting: Some(SettingIdentifier::UpstreamFallbackAllowed),
                reset_value: Some(SettingValue::BooleanToggle(true)),
                ..Default::default()
            },
        )),
    ))
    .expect("reset must succeed");
    let captured = guard.finish();

    let effective = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect("read effective");
    let trace = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadConsentTrace(build_read_consent_trace_request(
            Default::default(),
        )),
    ))
    .expect("read consent trace");

    // Assert
    let SettingsCatalogueOutcome::Updated(r1) = out1 else {
        panic!("expected Updated");
    };
    assert_eq!(r1.pre_apply_backup_id, None);
    assert_eq!(r1.old_value, None);
    assert_eq!(r1.new_value, SettingValue::BooleanToggle(false));

    let SettingsCatalogueOutcome::Updated(r2) = out2 else {
        panic!("expected Updated");
    };
    assert_eq!(r2.pre_apply_backup_id.map(|b| b.get()), Some(1));
    assert_eq!(r2.old_value, Some(SettingValue::BooleanToggle(false)));
    assert_eq!(r2.new_value, SettingValue::BooleanToggle(true));

    let SettingsCatalogueOutcome::Reset(r3) = out3 else {
        panic!("expected Reset");
    };
    assert_eq!(r3.pre_apply_backup_id.map(|b| b.get()), Some(2));
    assert_eq!(r3.old_value, Some(SettingValue::BooleanToggle(true)));

    assert_eq!(
        captured
            .spans
            .iter()
            .filter(|s| s.name == SETTINGS_CATALOGUE_SPAN_NAME)
            .count(),
        3
    );
    assert!(captured.events.iter().any(|e| {
        e.field("outcome") == Some("ok")
            && e.field("operation") == Some("update_setting")
            && e.field("surface") == Some("desktop")
            && e.field("setting") == Some("upstream_fallback_allowed")
            && e.field("scope") == Some(r2.scope.name())
            && e.field("apply_mode") == Some(r2.apply_mode.name())
            && e.field("backup_id") == Some("1")
    }));
    assert!(captured.events.iter().any(|e| {
        e.field("outcome") == Some("ok")
            && e.field("operation") == Some("reset_setting")
            && e.field("surface") == Some("vscode_extension")
            && e.field("setting") == Some("upstream_fallback_allowed")
            && e.field("scope") == Some(r3.scope.name())
            && e.field("apply_mode") == Some(r3.apply_mode.name())
            && e.field("backup_id") == Some("2")
    }));

    let SettingsCatalogueOutcome::EffectiveSettings(view) = effective else {
        panic!("expected EffectiveSettings");
    };
    assert!(!view.entries[&SettingIdentifier::UpstreamFallbackAllowed].is_user_override);

    let SettingsCatalogueOutcome::ConsentTrace(trace_view) = trace else {
        panic!("expected ConsentTrace");
    };
    assert_eq!(trace_view.events.len(), 3);
    assert_eq!(
        trace_view.events[0].operation,
        ConsentTraceOperationKind::UpdateSetting
    );
    assert_eq!(
        trace_view.events[2].operation,
        ConsentTraceOperationKind::ResetSetting
    );
} // update_and_reset_persist_backup_before_apply_and_append_consent_trace
