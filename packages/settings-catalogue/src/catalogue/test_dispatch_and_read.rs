//! Unit tests for common pre-dispatch timestamp, single-use proof, and control-principal checks
//! (`ST-03`, `ST-05`).

#![allow(clippy::expect_used)]

use clock_port::declaration::{
    ClockTimestampForm, ClockTimestampProduct, ClockTimestampView, EncodeClockTimestampParams,
};
use ipc_port::declaration::IpcCallerAuthorityTier;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::declaration::{SettingIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::test::{
    arm_catalogue_telemetry, assert_default_nonce_recovered, default_presence_nonce_wrapper,
    expected_catalogue_local_error, poll_ready,
};
use super::{
    SETTINGS_CATALOGUE_SPAN_NAME, SettingsCatalogueParamsOverrides, SettingsCataloguePayload,
    build_query_schema_request, build_read_effective_settings_request,
    build_settings_catalogue_deps, build_settings_catalogue_params, build_update_setting_request,
    execute_settings_catalogue,
};

// Covers: ST-03, BRANCH-CATALOGUE-INVALID-CLOCK-TIMESTAMP-REFUSED
// Contract: execute_settings_catalogue refuses Monotonic clock products and regressed WallClock timestamps ahead of any storage call, emits a secret-free tracing refusal event inside SETTINGS_CATALOGUE_SPAN_NAME, and recovers any handed presence_proof by move.
// Arrange: a Monotonic ClockTimestampProduct and a WallClock timestamp preceding idempotency_key.issued_at_unix_millis(), both carrying a PresenceConfirmationNonce.
// Act: invoke execute_settings_catalogue under armed telemetry capture.
// Assert: both return whole DocumentParseFailure(UnexpectedFieldType) SettingsCatalogueError, preserve the presence nonce intact, and record the span and refusal event.
#[test]
fn invalid_or_regressed_clock_timestamp_refused_preserving_single_use_proof() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let bad_timestamps = [
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::Monotonic,
            view: ClockTimestampView::Monotonic {
                monotonic_millis: 5_000,
            },
        })
        .expect("monotonic product"),
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::WallClock,
            view: ClockTimestampView::WallClock {
                unix_millis: 1_699_999_999_999,
            },
        })
        .expect("regressed wall clock"),
    ];
    let guard = arm_catalogue_telemetry();

    // Act & Assert
    for ts in bad_timestamps {
        let params = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
            timestamp_product: Some(ts),
            presence_proof: Some(Some(
                SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                    default_presence_nonce_wrapper(),
                ),
            )),
            ..Default::default()
        });
        let expected_key = params.idempotency_key;
        let err = poll_ready(execute_settings_catalogue(
            &deps,
            params,
            SettingsCataloguePayload::QuerySchema(build_query_schema_request(Default::default())),
        ))
        .expect_err("invalid or regressed timestamp must fail");
        assert_eq!(
            err,
            expected_catalogue_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                expected_key,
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
        assert_default_nonce_recovered(err);
    }
    let captured = guard.finish();
    assert_eq!(
        captured
            .spans
            .iter()
            .filter(|s| s.name == SETTINGS_CATALOGUE_SPAN_NAME)
            .count(),
        2
    );
    assert_eq!(
        captured
            .events
            .iter()
            .filter(|e| e.field("outcome") == Some("err")
                && e.field("refusal_kind") == Some("document_parse_failure"))
            .count(),
        2
    );
} // invalid_or_regressed_clock_timestamp_refused_preserving_single_use_proof

// Covers: ST-03, BRANCH-CATALOGUE-READ-ONLY-UNEXPECTED-SINGLE-USE-PROOF-REFUSED
// Contract: read-only operations refuse carrying any move-only single-use proof fail-closed and return it intact by move.
// Arrange: QuerySchema, ReadEffectiveSettings, ExportSettings, and ReadConsentTrace payloads with a PresenceConfirmationNonce.
// Act: invoke execute_settings_catalogue for each read-only payload.
// Assert: every call returns whole DocumentParseFailure(UnexpectedFieldType) SettingsCatalogueError with the nonce recovered intact.
#[test]
fn read_only_operations_refuse_unexpected_single_use_proof_without_dropping_it() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let payloads = [
        SettingsCataloguePayload::QuerySchema(build_query_schema_request(Default::default())),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
        SettingsCataloguePayload::ExportSettings(super::build_export_settings_request(
            Default::default(),
        )),
        SettingsCataloguePayload::ReadConsentTrace(super::build_read_consent_trace_request(
            Default::default(),
        )),
    ];

    // Act & Assert
    for payload in payloads {
        let params = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
            presence_proof: Some(Some(
                SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                    default_presence_nonce_wrapper(),
                ),
            )),
            ..Default::default()
        });
        let key = params.idempotency_key;
        let err = poll_ready(execute_settings_catalogue(&deps, params, payload))
            .expect_err("read-only call with single-use proof must fail");
        assert_eq!(
            err,
            expected_catalogue_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                key,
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
        assert_default_nonce_recovered(err);
    }
} // read_only_operations_refuse_unexpected_single_use_proof_without_dropping_it

// Covers: ST-03, ST-05, BRANCH-CATALOGUE-CONTROL-PRINCIPAL-REQUIRED-REFUSED
// Contract: execute_settings_catalogue refuses AnyLocalCaller, missing principal, and PrincipalIdFormDescriptor mismatch ahead of storage calls while recovering any single-use proof by move.
// Arrange: AnyLocalCaller, ControlPrincipal with None principal, and EvmBytes20 principal_id_form with a ProtocolBytes64 PrincipalId.
// Act: invoke execute_settings_catalogue for each unauthenticated caller configuration.
// Assert: all three fail with whole ControlPrincipalRequired SettingsCatalogueError attributed to surface and preserve any handed presence nonce.
#[test]
fn unauthenticated_or_mismatched_principal_is_refused_fail_closed() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let wrong_form_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let cases = [
        (
            build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
                surface: Some(SettingsSurfaceIdentifier::Ipc),
                authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                presence_proof: Some(Some(
                    SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                        default_presence_nonce_wrapper(),
                    ),
                )),
                ..Default::default()
            }),
            SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
                Default::default(),
            )),
            SettingsSurfaceIdentifier::Ipc,
            Some(SettingIdentifier::PinLiveProjectArtifacts),
            true,
        ),
        (
            build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
                surface: Some(SettingsSurfaceIdentifier::Desktop),
                principal: Some(None),
                ..Default::default()
            }),
            SettingsCataloguePayload::QuerySchema(build_query_schema_request(Default::default())),
            SettingsSurfaceIdentifier::Desktop,
            None,
            false,
        ),
        (
            build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
                surface: Some(SettingsSurfaceIdentifier::VscodeExtension),
                principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                principal: Some(Some(wrong_form_principal)),
                ..Default::default()
            }),
            SettingsCataloguePayload::QuerySchema(build_query_schema_request(Default::default())),
            SettingsSurfaceIdentifier::VscodeExtension,
            None,
            false,
        ),
    ];

    // Act & Assert
    for (params, payload, surface, setting, has_nonce) in cases {
        let key = params.idempotency_key;
        let err = poll_ready(execute_settings_catalogue(&deps, params, payload))
            .expect_err("unauthenticated or mismatched principal must fail");
        let expected_nonce = has_nonce.then(|| {
            SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )
        });
        assert_eq!(
            err,
            expected_catalogue_local_error(
                surface,
                setting,
                None,
                key,
                None,
                SettingsLocalRefusalCause::ControlPrincipalRequired { surface, setting },
                expected_nonce,
            )
        );
        if has_nonce {
            assert_default_nonce_recovered(err);
        }
    }
} // unauthenticated_or_mismatched_principal_is_refused_fail_closed
