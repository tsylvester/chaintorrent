//! Unit tests for `InitializeOrReinstall` (`ST-01`, `ST-02`, `ST-03`, `ST-05`, `ST-07`, `ST-08`, `SI-17`,
//! `SI-19`, `SI-20`, `IC-04`, `PCN-CACHE-ONLY-MODE`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use ipc_port::declaration::IpcCallerAuthorityTier;
use storage_port::declaration::{StorageRootIdentifier, StorageSchemaVersion};

use crate::admission::{
    AdmittedSettingUpdateOverrides, AdmittedSettingsMutationOutcome,
    AdmittedSettingsMutationPartsOverrides, ProposedSettingTarget, ProposedSettingUpdate,
    ProposedSettingsSnapshot, SettingValue, SettingsAdmissionDeps, SettingsAdmissionParams,
    SettingsAdmissionPayload, SettingsAdmissionReturn, build_admitted_setting_update,
    build_admitted_settings_mutation,
};
use crate::declaration::{
    ConsentItemIdentifier, ConsentTraceOperationKind, ForbiddenSettingKind, SettingIdentifier,
    SettingScopeIdentifier, SettingValueDomainKind, SettingsSurfaceIdentifier,
};
use crate::error::{
    SettingsConstraintViolationKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput,
};

use super::test::{
    arm_catalogue_telemetry, assert_default_nonce_recovered, assert_migration_ticket_recovered,
    default_migration_ticket, default_presence_nonce_wrapper, expected_catalogue_local_error,
    params_with_presence, poll_ready,
};
use super::{
    ConsentDisclosureFlags, ConsentTraceInputConstructorParamsOverrides,
    InitializeOrReinstallRequest, MAX_CONSENT_TRACE_BATCH_SIZE, ReadConsentTraceRequestOverrides,
    ReadEffectiveSettingsRequestOverrides, SETTINGS_CATALOGUE_SPAN_NAME,
    SettingsCatalogueDepsOverrides, SettingsCatalogueOutcome, SettingsCatalogueParamsOverrides,
    SettingsCataloguePayload, UpdateSettingRequestOverrides, build_consent_trace_input,
    build_initialize_or_reinstall_request, build_read_consent_trace_request,
    build_read_effective_settings_request, build_settings_catalogue_deps,
    build_settings_catalogue_params, build_update_setting_request, execute_settings_catalogue,
};

fn mock_admit_returning_single_update(
    _deps: &SettingsAdmissionDeps,
    params: SettingsAdmissionParams,
    _payload: SettingsAdmissionPayload,
) -> SettingsAdmissionReturn {
    let nonce = params.caller.into_presence_nonce();
    Ok(build_admitted_settings_mutation(
        AdmittedSettingsMutationPartsOverrides {
            outcome: Some(AdmittedSettingsMutationOutcome::SingleUpdate(
                build_admitted_setting_update(AdmittedSettingUpdateOverrides::default()),
            )),
            presence_nonce: Some(nonce),
            ..Default::default()
        },
    ))
}

// Covers: ST-03, ST-05, ST-07, ST-08, SI-19, BRANCH-CATALOGUE-INIT-PRESENCE-OR-BATCH-REFUSED
// Contract: InitializeOrReinstall refuses missing XA-02 presence, wrong single-use ticket proof, oversized initial_consents batch, non-mutable default rows, and mismatched default value domains ahead of any storage call while preserving single-use inputs by move.
// Arrange: InitializeOrReinstall calls with (a) ControlPrincipal lacking presence, (b) StoreRootMigrationTicket proof, (c) 17 consent items, (d) ReservedUnavailable default setting, and (e) mismatched default value domain.
// Act: invoke execute_settings_catalogue for each invalid case.
// Assert: every call returns its exact whole SettingsCatalogueError with zero side effects (empty storage) and intact single-use proof recovery.
#[test]
fn initialize_or_reinstall_refuses_presence_batch_and_default_violations() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let no_presence = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        ..Default::default()
    });
    let key1 = no_presence.idempotency_key;
    let wrong_ticket = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        confirmation_surface: Some(Some(
            ipc_port::declaration::IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        )),
        presence_proof: Some(Some(
            SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(default_migration_ticket(
                StorageRootIdentifier::PlaintextCas,
                StorageSchemaVersion::V1,
                StorageSchemaVersion::V1,
            )),
        )),
        ..Default::default()
    });
    let key2 = wrong_ticket.idempotency_key;
    let oversized_consents =
        vec![
            build_consent_trace_input(ConsentTraceInputConstructorParamsOverrides::default());
            MAX_CONSENT_TRACE_BATCH_SIZE + 1
        ];
    let params3 = params_with_presence(1, SettingsSurfaceIdentifier::Cli);
    let key3 = params3.idempotency_key;
    let params4 = params_with_presence(2, SettingsSurfaceIdentifier::Cli);
    let key4 = params4.idempotency_key;
    let params5 = params_with_presence(3, SettingsSurfaceIdentifier::Cli);
    let key5 = params5.idempotency_key;

    // Act
    let err1 = poll_ready(execute_settings_catalogue(
        &deps,
        no_presence,
        SettingsCataloguePayload::InitializeOrReinstall(build_initialize_or_reinstall_request(
            Default::default(),
        )),
    ))
    .expect_err("missing presence must fail");
    let err2 = poll_ready(execute_settings_catalogue(
        &deps,
        wrong_ticket,
        SettingsCataloguePayload::InitializeOrReinstall(build_initialize_or_reinstall_request(
            Default::default(),
        )),
    ))
    .expect_err("migration ticket on init must fail");
    let err3 = poll_ready(execute_settings_catalogue(
        &deps,
        params3,
        SettingsCataloguePayload::InitializeOrReinstall(InitializeOrReinstallRequest {
            default_values: BTreeMap::new(),
            onboarding_overrides: ProposedSettingsSnapshot {
                entries: BTreeMap::new(),
                extra_targets: Vec::new(),
            },
            initial_consents: oversized_consents,
            target_schema_version: StorageSchemaVersion::V1,
        }),
    ))
    .expect_err("oversized consent batch must fail");
    let err4 = poll_ready(execute_settings_catalogue(
        &deps,
        params4,
        SettingsCataloguePayload::InitializeOrReinstall(InitializeOrReinstallRequest {
            default_values: BTreeMap::from([(
                SettingIdentifier::ConsentWebsiteAccountLink,
                SettingValue::ReservedUnavailableConsent,
            )]),
            onboarding_overrides: ProposedSettingsSnapshot {
                entries: BTreeMap::new(),
                extra_targets: Vec::new(),
            },
            initial_consents: Vec::new(),
            target_schema_version: StorageSchemaVersion::V1,
        }),
    ))
    .expect_err("reserved default setting must fail");
    let err5 = poll_ready(execute_settings_catalogue(
        &deps,
        params5,
        SettingsCataloguePayload::InitializeOrReinstall(InitializeOrReinstallRequest {
            default_values: BTreeMap::from([(
                SettingIdentifier::PinLiveProjectArtifacts,
                SettingValue::DisclosureReplayAction,
            )]),
            onboarding_overrides: ProposedSettingsSnapshot {
                entries: BTreeMap::new(),
                extra_targets: Vec::new(),
            },
            initial_consents: Vec::new(),
            target_schema_version: StorageSchemaVersion::V1,
        }),
    ))
    .expect_err("mismatched default value domain must fail");
    let after = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect("read effective settings");

    // Assert
    assert_eq!(
        err1,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key1,
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: None,
                scope: Some(SettingScopeIdentifier::Machine),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            None,
        )
    );
    assert_eq!(
        err2,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key2,
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: None,
                scope: Some(SettingScopeIdentifier::Machine),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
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
    assert_migration_ticket_recovered(err2, StorageRootIdentifier::PlaintextCas);
    assert_eq!(
        err3,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key3,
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
    assert_default_nonce_recovered(err3);
    assert_eq!(
        err4,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::ConsentWebsiteAccountLink),
            None,
            key4,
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
    assert_default_nonce_recovered(err4);
    assert_eq!(
        err5,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PinLiveProjectArtifacts),
            None,
            key5,
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PinLiveProjectArtifacts,
                violation: SettingsConstraintViolationKind::ValueDomainMismatch,
                expected_domain: Some(SettingValueDomainKind::BooleanToggle),
                bound_field: None,
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err5);
    let SettingsCatalogueOutcome::EffectiveSettings(view) = after else {
        panic!("expected EffectiveSettings");
    };
    assert!(view.entries.is_empty());
} // initialize_or_reinstall_refuses_presence_batch_and_default_violations

// Covers: ST-01, ST-02, ST-03, ST-07, ST-08, SI-19, SI-20, PCN-CACHE-ONLY-MODE, BRANCH-CATALOGUE-INIT-ONBOARDING-ADMISSION-REFUSED
// Contract: InitializeOrReinstall propagates onboarding admission refusals (such as forbidden settings) and refuses unexpected SingleUpdate outcomes from admit_settings_mutation with zero writes and intact single-use recovery.
// Arrange: (a) onboarding_overrides carrying ForbiddenSettingKind::DisableHardZeroization and (b) injected admit_settings_mutation returning SingleUpdate instead of FullSnapshot.
// Act: invoke execute_settings_catalogue on both configurations.
// Assert: (a) returns whole ForbiddenSetting and (b) returns whole DocumentParseFailure(UnexpectedFieldType); both recover the presence nonce and leave storage empty.
#[test]
fn initialize_or_reinstall_refuses_forbidden_onboarding_and_unexpected_admission_arm() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let params1 = params_with_presence(1, SettingsSurfaceIdentifier::Cli);
    let key1 = params1.idempotency_key;
    let deps_bad_admit = build_settings_catalogue_deps(SettingsCatalogueDepsOverrides {
        admit_settings_mutation: Some(mock_admit_returning_single_update),
        ..Default::default()
    });
    let params2 = params_with_presence(2, SettingsSurfaceIdentifier::Cli);
    let key2 = params2.idempotency_key;

    // Act
    let err1 = poll_ready(execute_settings_catalogue(
        &deps,
        params1,
        SettingsCataloguePayload::InitializeOrReinstall(InitializeOrReinstallRequest {
            default_values: BTreeMap::new(),
            onboarding_overrides: ProposedSettingsSnapshot {
                entries: BTreeMap::new(),
                extra_targets: vec![ProposedSettingTarget::Forbidden(
                    ForbiddenSettingKind::DisableHardZeroization,
                )],
            },
            initial_consents: Vec::new(),
            target_schema_version: StorageSchemaVersion::V1,
        }),
    ))
    .expect_err("forbidden onboarding target must fail");
    let err2 = poll_ready(execute_settings_catalogue(
        &deps_bad_admit,
        params2,
        SettingsCataloguePayload::InitializeOrReinstall(build_initialize_or_reinstall_request(
            Default::default(),
        )),
    ))
    .expect_err("SingleUpdate arm from FullSnapshot admission must fail");
    let after1 = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect("read effective settings 1");
    let after2 = poll_ready(execute_settings_catalogue(
        &deps_bad_admit,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect("read effective settings 2");

    // Assert
    assert_eq!(
        err1,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key1,
            None,
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::DisableHardZeroization,
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err1);
    assert_eq!(
        err2,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key2,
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
    assert_default_nonce_recovered(err2);
    let SettingsCatalogueOutcome::EffectiveSettings(view1) = after1 else {
        panic!("expected EffectiveSettings");
    };
    let SettingsCatalogueOutcome::EffectiveSettings(view2) = after2 else {
        panic!("expected EffectiveSettings");
    };
    assert!(view1.entries.is_empty());
    assert!(view2.entries.is_empty());
} // initialize_or_reinstall_refuses_forbidden_onboarding_and_unexpected_admission_arm

// Covers: ST-01, ST-02, ST-07, SI-17, SI-19, SI-20, IC-04, PCN-CACHE-ONLY-MODE, BRANCH-CATALOGUE-INIT-OR-REINSTALL-PRESERVING-OVERRIDES-SUCCESS
// Contract: InitializeOrReinstall initializes absent defaults and onboarding overrides, records initial consents (including shown-not-acted AccountLink and FirstRunClosureDoublingDisclosure), and on reinstall preserves every existing is_user_override == true row untouched.
// Arrange: initial install, user override on UpstreamFallbackAllowed = false, followed by reinstall proposing default UpstreamFallbackAllowed = true and onboarding override UpstreamFallbackAllowed = true plus new default PinLiveProjectArtifacts = true.
// Act: execute initial install, update UpstreamFallbackAllowed, then execute reinstall and read effective settings and consent trace.
// Assert: reinstall reports preserved_override_settings containing UpstreamFallbackAllowed, keeps UpstreamFallbackAllowed == false, writes PinLiveProjectArtifacts == true, and durably records initial consents.
#[test]
fn initialize_and_reinstall_preserves_existing_user_overrides_and_records_consents() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let shown_account_link =
        build_consent_trace_input(ConsentTraceInputConstructorParamsOverrides {
            operation: Some(ConsentTraceOperationKind::InstallConsent),
            consent_item: Some(ConsentItemIdentifier::AccountLink),
            flags: Some(ConsentDisclosureFlags {
                shown: true,
                acted: false,
            }),
            ..Default::default()
        });
    let disclosure =
        build_consent_trace_input(ConsentTraceInputConstructorParamsOverrides::default());
    let guard = arm_catalogue_telemetry();

    // Act
    let init_out = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(1, SettingsSurfaceIdentifier::Desktop),
        SettingsCataloguePayload::InitializeOrReinstall(InitializeOrReinstallRequest {
            default_values: BTreeMap::from([(
                SettingIdentifier::UpstreamFallbackAllowed,
                SettingValue::BooleanToggle(true),
            )]),
            onboarding_overrides: ProposedSettingsSnapshot {
                entries: BTreeMap::new(),
                extra_targets: Vec::new(),
            },
            initial_consents: vec![disclosure, shown_account_link],
            target_schema_version: StorageSchemaVersion::V1,
        }),
    ))
    .expect("initial install must succeed");
    let captured = guard.finish();

    poll_ready(execute_settings_catalogue(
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
                ..Default::default()
            },
        )),
    ))
    .expect("user override must succeed");

    let reinstall_out = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(3, SettingsSurfaceIdentifier::Desktop),
        SettingsCataloguePayload::InitializeOrReinstall(InitializeOrReinstallRequest {
            default_values: BTreeMap::from([
                (
                    SettingIdentifier::UpstreamFallbackAllowed,
                    SettingValue::BooleanToggle(true),
                ),
                (
                    SettingIdentifier::PinLiveProjectArtifacts,
                    SettingValue::BooleanToggle(true),
                ),
            ]),
            onboarding_overrides: ProposedSettingsSnapshot {
                entries: BTreeMap::from([(
                    SettingIdentifier::UpstreamFallbackAllowed,
                    SettingValue::BooleanToggle(true),
                )]),
                extra_targets: Vec::new(),
            },
            initial_consents: Vec::new(),
            target_schema_version: StorageSchemaVersion::V1,
        }),
    ))
    .expect("reinstall must succeed");

    let effective_out = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            ReadEffectiveSettingsRequestOverrides::default(),
        )),
    ))
    .expect("read effective settings");

    let consents_out = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadConsentTrace(build_read_consent_trace_request(
            ReadConsentTraceRequestOverrides::default(),
        )),
    ))
    .expect("read consent trace");

    // Assert
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == SETTINGS_CATALOGUE_SPAN_NAME)
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("outcome") == Some("ok")
                && e.field("operation") == Some("initialize_or_reinstall"))
    );
    let SettingsCatalogueOutcome::Initialized(init_receipt) = init_out else {
        panic!("expected Initialized");
    };
    assert_eq!(init_receipt.initialized_default_count, 1);
    assert_eq!(init_receipt.recorded_consent_trace_count, 2);
    assert!(init_receipt.preserved_override_settings.is_empty());

    let SettingsCatalogueOutcome::Initialized(reinstall_receipt) = reinstall_out else {
        panic!("expected Initialized");
    };
    assert_eq!(
        reinstall_receipt.preserved_override_settings,
        BTreeSet::from([SettingIdentifier::UpstreamFallbackAllowed])
    );
    assert_eq!(reinstall_receipt.initialized_default_count, 1);
    assert_eq!(reinstall_receipt.applied_onboarding_override_count, 0);

    let SettingsCatalogueOutcome::EffectiveSettings(view) = effective_out else {
        panic!("expected EffectiveSettings");
    };
    let preserved = view
        .entries
        .get(&SettingIdentifier::UpstreamFallbackAllowed)
        .expect("preserved row present");
    assert!(preserved.is_user_override);
    assert_eq!(
        preserved.effective_value,
        Some(SettingValue::BooleanToggle(false))
    );
    let new_default = view
        .entries
        .get(&SettingIdentifier::PinLiveProjectArtifacts)
        .expect("new default row present");
    assert!(!new_default.is_user_override);
    assert_eq!(
        new_default.effective_value,
        Some(SettingValue::BooleanToggle(true))
    );

    let SettingsCatalogueOutcome::ConsentTrace(trace) = consents_out else {
        panic!("expected ConsentTrace");
    };
    assert!(trace.events.len() >= 3);
} // initialize_and_reinstall_preserves_existing_user_overrides_and_records_consents
