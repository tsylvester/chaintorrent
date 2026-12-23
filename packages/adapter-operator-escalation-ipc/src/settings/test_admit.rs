//! Unit tests covering four-slot `admit_ipc_operator_escalation_settings` JSON intake branches, deterministic error precedence, default vs explicit admission, and function mock signature conformance (`XA-04`, `RO-05`).

use std::collections::{BTreeMap, BTreeSet};

use operator_escalation_port::declaration::OperatorEscalationIdentifier;

use super::{
    AdmitIpcOperatorEscalationSettingsDepsOverrides, AdmitIpcOperatorEscalationSettingsFn,
    AdmitIpcOperatorEscalationSettingsParamsOverrides, DEFAULT_ESCALATION_ALERT_FRAME_BYTES,
    DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS, DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES,
    EscalationSinkTransportKind, IpcOperatorEscalationSettingsDomain,
    IpcOperatorEscalationSettingsError, IpcOperatorEscalationSettingsField,
    IpcOperatorEscalationSettingsJsonCorruptions, IpcOperatorEscalationSettingsJsonOverrides,
    IpcOperatorEscalationSettingsSchemaVersion, MAX_ESCALATION_ALERT_FRAME_BYTES,
    MAX_ESCALATION_CALL_DEADLINE_MILLIS, MAX_ESCALATION_RECEIPT_FRAME_BYTES,
    MIN_ESCALATION_ALERT_FRAME_BYTES, MIN_ESCALATION_CALL_DEADLINE_MILLIS,
    MIN_ESCALATION_RECEIPT_FRAME_BYTES, SettingsJsonValueKind,
    admit_ipc_operator_escalation_settings, build_admit_ipc_operator_escalation_settings_deps,
    build_admit_ipc_operator_escalation_settings_params,
    build_ipc_operator_escalation_settings_json, build_unix_socket_escalation_sink_endpoint,
    invalidate_ipc_operator_escalation_settings_json, mock_admit_ipc_operator_escalation_settings,
};

/// Covers: XA-04, RO-05, BRANCH-ADMIT-SETTINGS-NOT-JSON-OBJECT, BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD, BRANCH-ADMIT-SETTINGS-MISSING-REQUIRED-FIELD, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE
/// Contract: admit_ipc_operator_escalation_settings refuses non-object JSON roots, refuses unknown keys in deterministic sorted order, refuses missing required fields in canonical field order, and refuses wrong JSON types (including explicit null, negative integers, floats, strings, booleans, arrays, and objects) in canonical field order without coercion or defaulting.
/// Arrange: table of corrupted JSON documents produced via invalidate_ipc_operator_escalation_settings_json paired with exact expected IpcOperatorEscalationSettingsError outcomes.
/// Act: call admit_ipc_operator_escalation_settings for each corrupted document.
/// Assert: every case returns the exact expected Err(IpcOperatorEscalationSettingsError).
#[test]
fn admit_settings_refuses_non_object_unknown_missing_and_invalid_type_documents() {
    // Arrange
    let deps = build_admit_ipc_operator_escalation_settings_deps(
        AdmitIpcOperatorEscalationSettingsDepsOverrides::default(),
    );
    let params = build_admit_ipc_operator_escalation_settings_params(
        AdmitIpcOperatorEscalationSettingsParamsOverrides::default(),
    );
    let mut multi_unknown = BTreeMap::new();
    multi_unknown.insert("zeta_bypass".to_owned(), serde_json::Value::Bool(true));
    multi_unknown.insert("alpha_bypass".to_owned(), serde_json::Value::Bool(true));

    let cases = [
        (
            "BRANCH-ADMIT-SETTINGS-NOT-JSON-OBJECT null",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    replacement_document: Some(serde_json::Value::Null),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::DocumentNotJsonObject,
        ),
        (
            "BRANCH-ADMIT-SETTINGS-NOT-JSON-OBJECT array",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    replacement_document: Some(serde_json::json!(["v1"])),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::DocumentNotJsonObject,
        ),
        (
            "BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD sorted first unrecognized key",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    extra_fields: multi_unknown,
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::UnknownSettingsField {
                field_name: "alpha_bypass".to_owned(),
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-MISSING-REQUIRED-FIELD schema_version first",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    omit_fields: BTreeSet::from([
                        IpcOperatorEscalationSettingsField::SinkEndpoint,
                        IpcOperatorEscalationSettingsField::SchemaVersion,
                    ]),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::MissingRequiredField {
                field: IpcOperatorEscalationSettingsField::SchemaVersion,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-MISSING-REQUIRED-FIELD sink_transport",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    omit_fields: BTreeSet::from([
                        IpcOperatorEscalationSettingsField::SinkTransport,
                    ]),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::MissingRequiredField {
                field: IpcOperatorEscalationSettingsField::SinkTransport,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-MISSING-REQUIRED-FIELD sink_endpoint",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    omit_fields: BTreeSet::from([IpcOperatorEscalationSettingsField::SinkEndpoint]),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::MissingRequiredField {
                field: IpcOperatorEscalationSettingsField::SinkEndpoint,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE schema_version non-string",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    schema_version: Some(serde_json::json!(1)),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::SchemaVersion,
                expected_kind: SettingsJsonValueKind::Text,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE sink_transport null",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_transport: Some(serde_json::Value::Null),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::SinkTransport,
                expected_kind: SettingsJsonValueKind::Text,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE sink_endpoint bool",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_endpoint: Some(serde_json::Value::Bool(false)),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::SinkEndpoint,
                expected_kind: SettingsJsonValueKind::Text,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE max_alert_frame_bytes explicit null",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_alert_frame_bytes: Some(serde_json::Value::Null),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                expected_kind: SettingsJsonValueKind::UnsignedInteger,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE max_receipt_frame_bytes negative",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_receipt_frame_bytes: Some(serde_json::json!(-5)),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes,
                expected_kind: SettingsJsonValueKind::UnsignedInteger,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE call_deadline_millis float",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    call_deadline_millis: Some(serde_json::json!(250.5)),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::CallDeadlineMillis,
                expected_kind: SettingsJsonValueKind::UnsignedInteger,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE canonical order string array object",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_alert_frame_bytes: Some(serde_json::json!("8196")),
                    max_receipt_frame_bytes: Some(serde_json::json!([])),
                    call_deadline_millis: Some(serde_json::json!({})),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                expected_kind: SettingsJsonValueKind::UnsignedInteger,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE canonical order receipt array before deadline object",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_receipt_frame_bytes: Some(serde_json::json!([])),
                    call_deadline_millis: Some(serde_json::json!({})),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes,
                expected_kind: SettingsJsonValueKind::UnsignedInteger,
            },
        ),
    ];

    // Act & Assert
    for (case_name, document, expected_error) in cases {
        let outcome = admit_ipc_operator_escalation_settings(&deps, params, document);
        assert_eq!(outcome, Err(expected_error), "case failed: {case_name}");
    }
} // admit_settings_refuses_non_object_unknown_missing_and_invalid_type_documents

/// Covers: XA-04, RO-05, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-OR-TRANSPORT, BRANCH-ADMIT-SETTINGS-INVALID-SINK-ENDPOINT, BRANCH-ADMIT-SETTINGS-BOUND-OUT-OF-RANGE
/// Contract: admit_ipc_operator_escalation_settings propagates unsupported schema/transport spellings, propagates EscalationSinkEndpoint::try_new refusals unchanged, and refuses out-of-range or usize-overflowing frame/deadline integers as SettingOutOfBounds.
/// Arrange: table of corrupted JSON documents targeting schema_version, sink_transport, sink_endpoint, and optional numeric fields (including u64::MAX).
/// Act: call admit_ipc_operator_escalation_settings for each document.
/// Assert: each document returns the exact expected Err(IpcOperatorEscalationSettingsError).
#[test]
fn admit_settings_propagates_schema_transport_endpoint_and_bounds_refusals() {
    // Arrange
    let deps = build_admit_ipc_operator_escalation_settings_deps(
        AdmitIpcOperatorEscalationSettingsDepsOverrides::default(),
    );
    let params = build_admit_ipc_operator_escalation_settings_params(
        AdmitIpcOperatorEscalationSettingsParamsOverrides::default(),
    );
    let min_alert_u64 = u64::try_from(MIN_ESCALATION_ALERT_FRAME_BYTES).unwrap_or(0);
    let max_alert_u64 = u64::try_from(MAX_ESCALATION_ALERT_FRAME_BYTES).unwrap_or(0);
    let min_receipt_u64 = u64::try_from(MIN_ESCALATION_RECEIPT_FRAME_BYTES).unwrap_or(0);
    let max_receipt_u64 = u64::try_from(MAX_ESCALATION_RECEIPT_FRAME_BYTES).unwrap_or(0);

    let cases = [
        (
            "BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-OR-TRANSPORT schema",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    schema_version: Some(serde_json::json!("v2")),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::UnknownIdentifierName {
                domain: IpcOperatorEscalationSettingsDomain::Schema,
                unrecognized_name: "v2".to_owned(),
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-OR-TRANSPORT transport",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_transport: Some(serde_json::json!("http_webhook")),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::UnknownIdentifierName {
                domain: IpcOperatorEscalationSettingsDomain::Transport,
                unrecognized_name: "http_webhook".to_owned(),
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-SINK-ENDPOINT empty",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_endpoint: Some(serde_json::json!("")),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::EmptySinkEndpoint {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-INVALID-SINK-ENDPOINT remote UNC",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_transport: Some(serde_json::json!("windows_named_pipe")),
                    sink_endpoint: Some(serde_json::json!(r"\\remote-host\pipe\escalation")),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-BOUND-OUT-OF-RANGE alert u64 max",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_alert_frame_bytes: Some(serde_json::Value::Number(u64::MAX.into())),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                actual_value: u64::MAX,
                min_value: min_alert_u64,
                max_value: max_alert_u64,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-BOUND-OUT-OF-RANGE receipt below min",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_receipt_frame_bytes: Some(serde_json::json!(196)),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes,
                actual_value: 196,
                min_value: min_receipt_u64,
                max_value: max_receipt_u64,
            },
        ),
        (
            "BRANCH-ADMIT-SETTINGS-BOUND-OUT-OF-RANGE deadline above max",
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    call_deadline_millis: Some(serde_json::json!(60_001)),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::CallDeadlineMillis,
                actual_value: 60_001,
                min_value: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
                max_value: MAX_ESCALATION_CALL_DEADLINE_MILLIS,
            },
        ),
    ];

    // Act & Assert
    for (case_name, document, expected_error) in cases {
        let outcome = admit_ipc_operator_escalation_settings(&deps, params, document);
        assert_eq!(outcome, Err(expected_error), "case failed: {case_name}");
    }
} // admit_settings_propagates_schema_transport_endpoint_and_bounds_refusals

/// Covers: XA-04, RO-05, BRANCH-ADMIT-SETTINGS-VALID-WITH-DEFAULTS, BRANCH-ADMIT-SETTINGS-VALID-EXPLICIT
/// Contract: admit_ipc_operator_escalation_settings admits required-only documents using shipped defaults, admits partial-default documents filling only omitted fields, admits fully explicit documents without substituting defaults, and matches AdmitIpcOperatorEscalationSettingsFn alongside its function mock.
/// Arrange: required-only JSON document, partial-override JSON document, fully explicit Windows named-pipe JSON document, and function pointer bindings.
/// Act: invoke admit_ipc_operator_escalation_settings on all three documents and invoke mock_admit_ipc_operator_escalation_settings via AdmitIpcOperatorEscalationSettingsFn.
/// Assert: each admitted settings record matches its exact expected schema version, transport, endpoint, frame ceilings, deadline, and OperatorEscalationIdentifier::Ipc.
#[test]
fn admit_settings_succeeds_for_defaults_partial_overrides_and_explicit_documents() {
    // Arrange
    let deps = build_admit_ipc_operator_escalation_settings_deps(
        AdmitIpcOperatorEscalationSettingsDepsOverrides::default(),
    );
    let params = build_admit_ipc_operator_escalation_settings_params(
        AdmitIpcOperatorEscalationSettingsParamsOverrides::default(),
    );
    let default_unix_endpoint = build_unix_socket_escalation_sink_endpoint();
    let real_fn: AdmitIpcOperatorEscalationSettingsFn = admit_ipc_operator_escalation_settings;
    let mock_fn: AdmitIpcOperatorEscalationSettingsFn = mock_admit_ipc_operator_escalation_settings;

    let defaults_only_doc = build_ipc_operator_escalation_settings_json(
        IpcOperatorEscalationSettingsJsonOverrides::default(),
    );
    let partial_doc =
        build_ipc_operator_escalation_settings_json(IpcOperatorEscalationSettingsJsonOverrides {
            max_alert_frame_bytes: Some(12_000),
            ..IpcOperatorEscalationSettingsJsonOverrides::default()
        });
    let explicit_pipe_doc =
        build_ipc_operator_escalation_settings_json(IpcOperatorEscalationSettingsJsonOverrides {
            sink_transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
            sink_endpoint: Some(r"\\.\pipe\chaintorrent-explicit".to_owned()),
            max_alert_frame_bytes: Some(MAX_ESCALATION_ALERT_FRAME_BYTES),
            max_receipt_frame_bytes: Some(MAX_ESCALATION_RECEIPT_FRAME_BYTES),
            call_deadline_millis: Some(MAX_ESCALATION_CALL_DEADLINE_MILLIS),
            ..IpcOperatorEscalationSettingsJsonOverrides::default()
        });

    // Act
    let defaults_result = real_fn(&deps, params, defaults_only_doc)
        .unwrap_or_else(|err| panic!("defaults-only document must admit: {err}"));
    let partial_result = real_fn(&deps, params, partial_doc)
        .unwrap_or_else(|err| panic!("partial-default document must admit: {err}"));
    let explicit_result = real_fn(&deps, params, explicit_pipe_doc)
        .unwrap_or_else(|err| panic!("explicit pipe document must admit: {err}"));
    let mock_result = mock_fn(&deps, params, serde_json::Value::Null)
        .unwrap_or_else(|err| panic!("function mock must return Ok: {err}"));

    // Assert
    assert_eq!(
        defaults_result.settings.member_identifier(),
        OperatorEscalationIdentifier::Ipc
    );
    assert_eq!(
        defaults_result.settings.schema_version(),
        IpcOperatorEscalationSettingsSchemaVersion::V1
    );
    assert_eq!(
        defaults_result.settings.sink_endpoint().transport(),
        default_unix_endpoint.transport()
    );
    assert_eq!(
        defaults_result.settings.sink_endpoint().address(),
        default_unix_endpoint.address()
    );
    assert_eq!(
        defaults_result.settings.max_alert_frame_bytes(),
        DEFAULT_ESCALATION_ALERT_FRAME_BYTES
    );
    assert_eq!(
        defaults_result.settings.max_receipt_frame_bytes(),
        DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES
    );
    assert_eq!(
        defaults_result.settings.call_deadline_millis(),
        DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS
    );

    assert_eq!(
        partial_result.settings.member_identifier(),
        OperatorEscalationIdentifier::Ipc
    );
    assert_eq!(
        partial_result.settings.schema_version(),
        IpcOperatorEscalationSettingsSchemaVersion::V1
    );
    assert_eq!(
        partial_result.settings.sink_endpoint().transport(),
        default_unix_endpoint.transport()
    );
    assert_eq!(
        partial_result.settings.sink_endpoint().address(),
        default_unix_endpoint.address()
    );
    assert_eq!(partial_result.settings.max_alert_frame_bytes(), 12_000);
    assert_eq!(
        partial_result.settings.max_receipt_frame_bytes(),
        DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES
    );
    assert_eq!(
        partial_result.settings.call_deadline_millis(),
        DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS
    );

    assert_eq!(
        explicit_result.settings.member_identifier(),
        OperatorEscalationIdentifier::Ipc
    );
    assert_eq!(
        explicit_result.settings.schema_version(),
        IpcOperatorEscalationSettingsSchemaVersion::V1
    );
    assert_eq!(
        explicit_result.settings.sink_endpoint().transport(),
        EscalationSinkTransportKind::WindowsNamedPipe
    );
    assert_eq!(
        explicit_result.settings.sink_endpoint().address(),
        r"\\.\pipe\chaintorrent-explicit"
    );
    assert_eq!(
        explicit_result.settings.max_alert_frame_bytes(),
        MAX_ESCALATION_ALERT_FRAME_BYTES
    );
    assert_eq!(
        explicit_result.settings.max_receipt_frame_bytes(),
        MAX_ESCALATION_RECEIPT_FRAME_BYTES
    );
    assert_eq!(
        explicit_result.settings.call_deadline_millis(),
        MAX_ESCALATION_CALL_DEADLINE_MILLIS
    );

    assert_eq!(
        mock_result.settings.member_identifier(),
        OperatorEscalationIdentifier::Ipc
    );
    assert_eq!(
        mock_result.settings.schema_version(),
        IpcOperatorEscalationSettingsSchemaVersion::V1
    );
    assert_eq!(
        mock_result.settings.sink_endpoint().transport(),
        default_unix_endpoint.transport()
    );
    assert_eq!(
        mock_result.settings.sink_endpoint().address(),
        default_unix_endpoint.address()
    );
    assert_eq!(
        mock_result.settings.max_alert_frame_bytes(),
        DEFAULT_ESCALATION_ALERT_FRAME_BYTES
    );
    assert_eq!(
        mock_result.settings.max_receipt_frame_bytes(),
        DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES
    );
    assert_eq!(
        mock_result.settings.call_deadline_millis(),
        DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS
    );
} // admit_settings_succeeds_for_defaults_partial_overrides_and_explicit_documents
