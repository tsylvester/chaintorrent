//! Unit tests for `admit_settings_mutation` envelope/ceiling refusals and target classification refusals in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use ipc_port::declaration::IpcCallerAuthorityTier;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    ConsentItemIdentifier, ForbiddenSettingKind, ProtocolFixedFieldKind, SettingIdentifier,
    SettingValueDomainKind, SettingsSurfaceIdentifier,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsConstraintViolationKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput,
};

use super::test::{assert_default_nonce_recovered_intact, expected_admit_local_error};
use super::{
    MAX_RAW_ADMISSION_INPUT_BYTES, MAX_RAW_ADMISSION_INPUT_BYTES_U32, MAX_SETTING_KEY_BYTES,
    MAX_SETTING_KEY_BYTES_U32, ProposedSettingTarget, ProposedSettingUpdate,
    ProposedSettingsSnapshot, RawSettingsAdmissionCallerParamsOverrides, SettingValue,
    SettingsAdmissionCaller, SettingsAdmissionDepsOverrides, SettingsAdmissionParamsOverrides,
    SettingsAdmissionPayload, admit_settings_mutation, build_proposed_setting_update,
    build_raw_settings_admission_caller_params, build_settings_admission_deps,
    build_settings_admission_params,
};

/// Covers: ST-03, XA-01, BRANCH-ADMIT-RAW-BYTES-CEILING-OR-PARSE-REFUSED
/// Contract: admit_settings_mutation enforces MAX_RAW_ADMISSION_INPUT_BYTES before parsing, refuses malformed/empty/unknown/duplicate JSON envelopes and empty snapshots, emits a secret-free tracing refusal event, and recovers any handed presence nonce unconsumed.
/// Arrange: empty bytes, over-ceiling bytes, invalid JSON with secret marker, non-object JSON, duplicate keys, unknown raw key, empty FullSnapshot, and invalid SettingValue JSON paired with a presence-nonce-bearing caller and armed telemetry capture.
/// Act: invoke admit_settings_mutation across every malformed payload.
/// Assert: each returns the whole expected SettingsCatalogueError, recovers the exact unconsumed presence nonce, and emits tracing span/event carrying structured refusal fields with zero raw untrusted payload text.
#[test]
fn admit_refuses_raw_bytes_ceiling_and_malformed_envelopes_with_telemetry_and_nonce_recovery() {
    // Arrange
    let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());
    let over_ceiling = vec![b'a'; MAX_RAW_ADMISSION_INPUT_BYTES.saturating_add(1)];
    let oversized_key = "z".repeat(MAX_SETTING_KEY_BYTES.saturating_add(1));

    // Act & Assert: over-ceiling refused before parsing with telemetry capture
    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::admission".to_owned()],
        max_records: 32,
    });
    let ceiling_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::UntrustedBoundaryBytes(over_ceiling),
    )
    .expect_err("over-ceiling bytes must be refused");
    let captured = guard.finish();
    assert_eq!(
        ceiling_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes: MAX_RAW_ADMISSION_INPUT_BYTES.saturating_add(1),
                max_bytes: MAX_RAW_ADMISSION_INPUT_BYTES_U32,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(ceiling_err);
    assert_eq!(captured.spans.len(), 1);
    assert_eq!(captured.spans[0].name, "admit_settings_mutation");
    assert_eq!(captured.spans[0].field("stage"), Some("settings_admission"));
    assert_eq!(captured.spans[0].field("surface"), Some("cli"));
    assert_eq!(captured.events.len(), 1);
    assert_eq!(captured.events[0].level, tracing::Level::WARN);
    assert_eq!(
        captured.events[0].field("message"),
        Some("settings_admission_refused")
    );
    assert_eq!(
        captured.events[0].field("refusal_kind"),
        Some("document_ceiling_exceeded")
    );
    assert_eq!(
        captured.events[0].parent_span_id,
        Some(captured.spans[0].id)
    );

    // Act & Assert: malformed envelopes, duplicate keys, empty snapshot, invalid value JSON, and unknown raw keys
    let payloads = [
        (
            SettingsAdmissionPayload::UntrustedBoundaryBytes(Vec::new()),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::EmptyDocument,
                    setting: None,
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::UntrustedBoundaryBytes(b"{bad_json_SECRET_TOKEN".to_vec()),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::MalformedJsonSyntax,
                    setting: None,
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::UntrustedBoundaryJson(serde_json::json!([1, 2, 3])),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::NonObjectRoot,
                    setting: None,
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::UntrustedBoundaryJson(serde_json::json!({
                "mode": "single_update",
                "key": "pin_live_project_artifacts"
            })),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::MissingRequiredField,
                    setting: None,
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::UntrustedBoundaryJson(serde_json::json!({
                "mode": "full_snapshot",
                "entries": []
            })),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::EmptyDocument,
                    setting: None,
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::UntrustedBoundaryJson(serde_json::json!({
                "mode": "full_snapshot",
                "entries": [
                    {"key": "pin_live_project_artifacts", "value": true},
                    {"key": "pin_live_project_artifacts", "value": false}
                ]
            })),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                Some(SettingIdentifier::PinLiveProjectArtifacts),
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::DuplicateSettingKey,
                    setting: Some(SettingIdentifier::PinLiveProjectArtifacts),
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::UntrustedBoundaryJson(serde_json::json!({
                "mode": "single_update",
                "key": "pin_live_project_artifacts",
                "value": "SECRET_TOKEN_WRONG_TYPE"
            })),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                Some(SettingIdentifier::PinLiveProjectArtifacts),
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    setting: Some(SettingIdentifier::PinLiveProjectArtifacts),
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
                target: ProposedSettingTarget::RawKey(oversized_key),
                value: SettingValue::BooleanToggle(true),
            }),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                SettingsLocalRefusalCause::DocumentCeilingExceeded {
                    actual_bytes: MAX_SETTING_KEY_BYTES.saturating_add(1),
                    max_bytes: MAX_SETTING_KEY_BYTES_U32,
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
                target: ProposedSettingTarget::RawKey("unknown_key_name".to_owned()),
                value: SettingValue::BooleanToggle(true),
            }),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::UnknownSettingKey,
                    setting: None,
                },
                true,
            ),
        ),
        (
            SettingsAdmissionPayload::FullSnapshot(ProposedSettingsSnapshot {
                entries: BTreeMap::new(),
                extra_targets: Vec::new(),
            }),
            expected_admit_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::EmptyDocument,
                    setting: None,
                },
                true,
            ),
        ),
    ];

    for (payload, expected_err) in payloads {
        let guard = arm(ArmCaptureParams {
            targets: vec!["settings_catalogue::admission".to_owned()],
            max_records: 32,
        });
        let err = admit_settings_mutation(
            &deps,
            build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
            payload,
        )
        .expect_err("malformed payload must be refused");
        let rec = guard.finish();
        assert_eq!(err, expected_err);
        assert!(!err.to_string().contains("SECRET_TOKEN"));
        assert_eq!(rec.events.len(), 1);
        assert_eq!(
            rec.events[0].field("message"),
            Some("settings_admission_refused")
        );
        for value in rec.events[0].fields.values() {
            assert!(!value.contains("SECRET_TOKEN"));
        }
        assert_default_nonce_recovered_intact(err);
    }
} // admit_refuses_raw_bytes_ceiling_and_malformed_envelopes_with_telemetry_and_nonce_recovery

/// Covers: ST-01, ST-03, ST-08, SI-19, SI-20, FF-04, LC-03, LC-11, S40, X31, X33, XA-11, BRANCH-ADMIT-PROTOCOL-FIXED-OVERRIDE-REFUSED, BRANCH-ADMIT-FORBIDDEN-SETTING-REFUSED, BRANCH-ADMIT-SECRET-MATERIAL-REFUSED, BRANCH-ADMIT-RESERVED-ACCOUNT-LINK-REFUSED, BRANCH-ADMIT-IMMUTABLE-INFORMATIONAL-REFUSED
/// Contract: admit_settings_mutation unconditionally refuses protocol-fixed fields, forbidden settings, secret key patterns, secret-backed presence nonces even on ControlPrincipal-only settings, reserved unavailable account-link edits, and informational-only disclosure replay edits, returning any caller presence nonce unconsumed.
/// Arrange: single-update, untrusted-JSON, and secret-nonce payloads targeting each refused class.
/// Act: invoke admit_settings_mutation on each payload.
/// Assert: exact whole SettingsCatalogueError equality holds and every refusal recovers the handed wrapper intact by move.
#[test]
fn admit_refuses_protocol_fixed_forbidden_secret_reserved_and_informational_targets() {
    // Arrange
    let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());

    // Act & Assert: protocol-fixed
    let fixed_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::ProtocolFixed(ProtocolFixedFieldKind::PieceGroupSize),
            value: SettingValue::BooleanToggle(false),
        }),
    )
    .expect_err("protocol-fixed override must be refused");
    assert_eq!(
        fixed_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            SettingsLocalRefusalCause::ProtocolFixedOverride {
                field: ProtocolFixedFieldKind::PieceGroupSize,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(fixed_err);

    // Act & Assert: forbidden setting (typed + raw JSON)
    let forbidden_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Forbidden(
                ForbiddenSettingKind::SkipPerAttemptQuorumView,
            ),
            value: SettingValue::BooleanToggle(true),
        }),
    )
    .expect_err("forbidden setting must be refused");
    assert_eq!(
        forbidden_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::SkipPerAttemptQuorumView,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(forbidden_err);

    let forbidden_json_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::UntrustedBoundaryJson(serde_json::json!({
            "mode": "single_update",
            "key": "enable_zero_rtt_replay",
            "value": true
        })),
    )
    .expect_err("forbidden JSON key must be refused");
    assert_eq!(
        forbidden_json_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::EnableZeroRttReplay,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(forbidden_json_err);

    // Act & Assert: secret material (raw key, secret key on JSON envelope root, and secret-backed SingleUseWrapper on ControlPrincipal-only setting)
    let secret_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::RawKey("holder_seed".to_owned()),
            value: SettingValue::BooleanToggle(false),
        }),
    )
    .expect_err("secret key must be refused");
    assert_eq!(
        secret_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::HolderSeed),
                custody_class: Some(SecretCustodyClass::CustodyProtected),
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(secret_err);

    let secret_envelope_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::UntrustedBoundaryJson(serde_json::json!({
            "mode": "single_update",
            "key": "pin_live_project_artifacts",
            "value": true,
            "private_key": "deadbeef"
        })),
    )
    .expect_err("secret key on envelope root must be refused");
    assert_eq!(
        secret_envelope_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: None,
                custody_class: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(secret_envelope_err);

    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let secret_nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: vec![0xCC_u8; 32],
            })
            .expect("valid secret wrapper"),
        ),
    })
    .expect("valid single-use secret wrapper");
    let expected_secret_nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: vec![0xCC_u8; 32],
            })
            .expect("valid secret wrapper copy"),
        ),
    })
    .expect("valid single-use secret wrapper copy");
    let secret_slot_caller = SettingsAdmissionCaller::from_raw(
        build_raw_settings_admission_caller_params(RawSettingsAdmissionCallerParamsOverrides {
            surface: Some(SettingsSurfaceIdentifier::Cli),
            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            confirmation_surface: Some(None),
            presence_nonce: Some(Some(secret_nonce)),
            ..Default::default()
        }),
    );
    let secret_slot_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides {
            caller: Some(secret_slot_caller),
            ..Default::default()
        }),
        SettingsAdmissionPayload::SingleUpdate(build_proposed_setting_update(Default::default())),
    )
    .expect_err("secret-backed SingleUseWrapper in presence slot must be refused on any setting");
    assert_eq!(
        secret_slot_err,
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::WrappingKey),
                custody_class: Some(SecretCustodyClass::CustodyProtected),
            },
            context: Some(SettingsCatalogueFailureContext::from_scope(
                ScopedSettingsCatalogueFailureContextParams {
                    scope: SettingsCatalogueFailureScope::Setting(
                        SettingIdentifier::PinLiveProjectArtifacts
                    ),
                    surface: Some(SettingsSurfaceIdentifier::Cli),
                    consent_operation: None,
                    table_id: None,
                    stage_idempotency_key: None,
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_input: Some(
                SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(expected_secret_nonce),
            ),
        })
    );

    // Act & Assert: reserved unavailable account-link
    let reserved_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(SettingIdentifier::ConsentWebsiteAccountLink),
            value: SettingValue::ReservedUnavailableConsent,
        }),
    )
    .expect_err("account-link edit must be refused");
    assert_eq!(
        reserved_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::ConsentWebsiteAccountLink),
            None,
            SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                setting: SettingIdentifier::ConsentWebsiteAccountLink,
                consent_item: ConsentItemIdentifier::AccountLink,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(reserved_err);

    // Act & Assert: informational-only disclosure replay
    let info_err = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::SingleUpdate(ProposedSettingUpdate {
            target: ProposedSettingTarget::Declared(
                SettingIdentifier::PrivacyFirstRunDisclosureReplay,
            ),
            value: SettingValue::DisclosureReplayAction,
        }),
    )
    .expect_err("informational-only setting mutation must be refused");
    assert_eq!(
        info_err,
        expected_admit_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PrivacyFirstRunDisclosureReplay),
            None,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PrivacyFirstRunDisclosureReplay,
                violation: SettingsConstraintViolationKind::ImmutableInformationalSetting,
                expected_domain: Some(SettingValueDomainKind::DisclosureReplayAction),
                bound_field: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(info_err);
} // admit_refuses_protocol_fixed_forbidden_secret_reserved_and_informational_targets
