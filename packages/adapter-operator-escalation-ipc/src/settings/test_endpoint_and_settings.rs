//! Unit tests covering `EscalationSinkEndpoint` and `IpcOperatorEscalationSettings` constructors and inspection accessors (`XA-04`, `RO-05`).

use std::time::Duration;

use operator_escalation_port::declaration::OperatorEscalationIdentifier;

use super::{
    DEFAULT_ESCALATION_ALERT_FRAME_BYTES, DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS,
    DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES, EscalationSinkEndpoint,
    EscalationSinkEndpointParamsOverrides, EscalationSinkTransportKind,
    IpcOperatorEscalationDefaultSettingsParamsOverrides, IpcOperatorEscalationSettings,
    IpcOperatorEscalationSettingsError, IpcOperatorEscalationSettingsField,
    IpcOperatorEscalationSettingsParamsOverrides, IpcOperatorEscalationSettingsSchemaVersion,
    MAX_ESCALATION_ALERT_FRAME_BYTES, MAX_ESCALATION_CALL_DEADLINE_MILLIS,
    MAX_ESCALATION_RECEIPT_FRAME_BYTES, MAX_UNIX_SOCKET_ENDPOINT_BYTES,
    MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES, MIN_ESCALATION_ALERT_FRAME_BYTES,
    MIN_ESCALATION_CALL_DEADLINE_MILLIS, MIN_ESCALATION_RECEIPT_FRAME_BYTES,
    MIN_UNIX_SOCKET_ENDPOINT_BYTES, MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
    WINDOWS_NAMED_PIPE_LOCAL_PREFIX, build_escalation_sink_endpoint_params,
    build_ipc_operator_escalation_default_settings_params,
    build_ipc_operator_escalation_settings_params, build_unix_socket_escalation_sink_endpoint,
    build_windows_named_pipe_escalation_sink_endpoint,
};

/// Covers: XA-04, RO-05, BRANCH-SINK-ENDPOINT-EMPTY, BRANCH-SINK-ENDPOINT-WHITESPACE-OR-CONTROL, BRANCH-SINK-ENDPOINT-LENGTH-OUT-OF-BOUNDS, BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX
/// Contract: EscalationSinkEndpoint::try_new refuses empty strings, leading/trailing whitespace or ASCII control bytes, out-of-bounds lengths, network/credential delimiters, Unix non-absolute/trailing-slash/backslash/empty-or-dot segments, and Windows non-local UNC prefixes or forbidden pipe suffix characters in strict check order.
/// Arrange: table of built EscalationSinkEndpointParams across both transports with targeted invalid addresses and their exact expected IpcOperatorEscalationSettingsError outcomes.
/// Act: call EscalationSinkEndpoint::try_new for every case.
/// Assert: each case returns the exact expected Err(IpcOperatorEscalationSettingsError).
#[test]
fn escalation_sink_endpoint_refuses_every_invalid_syntax_and_bound_case() {
    // Arrange
    let overlong_unix = format!("/{}", "u".repeat(MAX_UNIX_SOCKET_ENDPOINT_BYTES));
    let overlong_pipe = format!(
        "{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}{}",
        "p".repeat(
            MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES
                .saturating_sub(WINDOWS_NAMED_PIPE_LOCAL_PREFIX.len())
                .saturating_add(1),
        )
    );
    let cases = [
        (
            "BRANCH-SINK-ENDPOINT-EMPTY unix",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some(String::new()),
            }),
            IpcOperatorEscalationSettingsError::EmptySinkEndpoint {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-EMPTY windows",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
                address: Some(String::new()),
            }),
            IpcOperatorEscalationSettingsError::EmptySinkEndpoint {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-WHITESPACE-OR-CONTROL leading space",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some(" /run/esc.sock".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointWhitespaceOrControl {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-WHITESPACE-OR-CONTROL trailing space",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
                address: Some(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}esc ")),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointWhitespaceOrControl {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-WHITESPACE-OR-CONTROL nul byte",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run/esc\0.sock".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointWhitespaceOrControl {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-WHITESPACE-OR-CONTROL control newline",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
                address: Some(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}esc\npipe")),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointWhitespaceOrControl {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-LENGTH-OUT-OF-BOUNDS unix too short",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointLengthOutOfBounds {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
                actual_bytes: 1,
                min_bytes: MIN_UNIX_SOCKET_ENDPOINT_BYTES,
                max_bytes: MAX_UNIX_SOCKET_ENDPOINT_BYTES,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-LENGTH-OUT-OF-BOUNDS unix too long",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some(overlong_unix.clone()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointLengthOutOfBounds {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
                actual_bytes: overlong_unix.len(),
                min_bytes: MIN_UNIX_SOCKET_ENDPOINT_BYTES,
                max_bytes: MAX_UNIX_SOCKET_ENDPOINT_BYTES,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-LENGTH-OUT-OF-BOUNDS windows too short",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
                address: Some(WINDOWS_NAMED_PIPE_LOCAL_PREFIX.to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointLengthOutOfBounds {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
                actual_bytes: WINDOWS_NAMED_PIPE_LOCAL_PREFIX.len(),
                min_bytes: MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
                max_bytes: MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-LENGTH-OUT-OF-BOUNDS windows too long",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
                address: Some(overlong_pipe.clone()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointLengthOutOfBounds {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
                actual_bytes: overlong_pipe.len(),
                min_bytes: MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
                max_bytes: MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX url scheme",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("https://evil.example/esc".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX query delimiter",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run/esc?a=1".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX fragment delimiter",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run/esc#frag".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX credential delimiter",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run/user@host.sock".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX unix relative path",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("run/esc.sock".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX unix trailing slash",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run/esc.sock/".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX unix backslash",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run/a\\b.sock".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX unix empty segment",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run//esc.sock".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX unix dot segment",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run/./esc.sock".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX unix parent traversal segment",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
                address: Some("/run/../esc.sock".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX windows remote UNC",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
                address: Some(r"\\remote-host\pipe\escalation".to_owned()),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX windows nested backslash",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
                address: Some(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}sub\\pipe")),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
        ),
        (
            "BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX windows forbidden suffix char",
            build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
                transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
                address: Some(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}bad|pipe")),
            }),
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected_error) in cases {
        let outcome = EscalationSinkEndpoint::try_new(params);
        assert_eq!(outcome, Err(expected_error), "case failed: {case_name}");
    }
} // escalation_sink_endpoint_refuses_every_invalid_syntax_and_bound_case

/// Covers: XA-04, RO-05, BRANCH-SINK-ENDPOINT-VALID, BRANCH-SINK-ENDPOINT-INSPECT
/// Contract: EscalationSinkEndpoint::try_new admits valid minimum and maximum boundary endpoints for both UnixDomainSocket and WindowsNamedPipe and exposes exact transport() and address() without mutation.
/// Arrange: min-length and max-length canonical addresses for UnixDomainSocket and WindowsNamedPipe via EscalationSinkEndpointParamsOverrides.
/// Act: construct each endpoint via EscalationSinkEndpoint::try_new and inspect transport() and address().
/// Assert: all four boundary endpoints succeed with exact transport and address matches.
#[test]
fn escalation_sink_endpoint_admits_valid_boundary_paths_and_inspects() {
    // Arrange
    let unix_min = "/a".to_owned();
    let unix_max = format!(
        "/{}",
        "u".repeat(MAX_UNIX_SOCKET_ENDPOINT_BYTES.saturating_sub(1))
    );
    let pipe_min = format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}a");
    let pipe_max = format!(
        "{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}{}",
        "p".repeat(
            MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES
                .saturating_sub(WINDOWS_NAMED_PIPE_LOCAL_PREFIX.len()),
        )
    );
    let cases = [
        (
            "unix min",
            EscalationSinkTransportKind::UnixDomainSocket,
            unix_min,
        ),
        (
            "unix max",
            EscalationSinkTransportKind::UnixDomainSocket,
            unix_max,
        ),
        (
            "windows min",
            EscalationSinkTransportKind::WindowsNamedPipe,
            pipe_min,
        ),
        (
            "windows max",
            EscalationSinkTransportKind::WindowsNamedPipe,
            pipe_max,
        ),
    ];

    // Act & Assert
    for (case_name, transport, address) in cases {
        let params = build_escalation_sink_endpoint_params(EscalationSinkEndpointParamsOverrides {
            transport: Some(transport),
            address: Some(address.clone()),
        });
        let endpoint = EscalationSinkEndpoint::try_new(params)
            .unwrap_or_else(|err| panic!("case '{case_name}' should admit: {err}"));
        assert_eq!(endpoint.transport(), transport, "case '{case_name}'");
        assert_eq!(endpoint.address(), address, "case '{case_name}'");
    }
} // escalation_sink_endpoint_admits_valid_boundary_paths_and_inspects

/// Covers: XA-04, RO-05, BRANCH-SETTINGS-TRY-NEW-ALERT-FRAME-OUT-OF-BOUNDS, BRANCH-SETTINGS-TRY-NEW-RECEIPT-FRAME-OUT-OF-BOUNDS, BRANCH-SETTINGS-TRY-NEW-DEADLINE-OUT-OF-BOUNDS
/// Contract: IpcOperatorEscalationSettings::try_new rejects alert frame bounds, receipt frame bounds, and call deadlines outside their declared inclusive ranges in field order.
/// Arrange: seven out-of-bounds parameter cases (below-min and above-max for each numeric field, plus zero deadline) and a combined multi-field out-of-bounds case checking precedence.
/// Act: invoke IpcOperatorEscalationSettings::try_new for each case.
/// Assert: every case returns exact Err(IpcOperatorEscalationSettingsError::SettingOutOfBounds) with exact field, actual_value, min_value, and max_value.
#[test]
fn settings_try_new_refuses_out_of_bounds_frames_and_deadline_in_order() {
    // Arrange
    let min_alert_u64 = u64::try_from(MIN_ESCALATION_ALERT_FRAME_BYTES).unwrap_or(0);
    let max_alert_u64 = u64::try_from(MAX_ESCALATION_ALERT_FRAME_BYTES).unwrap_or(0);
    let min_receipt_u64 = u64::try_from(MIN_ESCALATION_RECEIPT_FRAME_BYTES).unwrap_or(0);
    let max_receipt_u64 = u64::try_from(MAX_ESCALATION_RECEIPT_FRAME_BYTES).unwrap_or(0);

    let cases = [
        (
            "BRANCH-SETTINGS-TRY-NEW-ALERT-FRAME-OUT-OF-BOUNDS below min",
            build_ipc_operator_escalation_settings_params(
                IpcOperatorEscalationSettingsParamsOverrides {
                    max_alert_frame_bytes: Some(MIN_ESCALATION_ALERT_FRAME_BYTES.saturating_sub(1)),
                    ..IpcOperatorEscalationSettingsParamsOverrides::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                actual_value: min_alert_u64.saturating_sub(1),
                min_value: min_alert_u64,
                max_value: max_alert_u64,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-ALERT-FRAME-OUT-OF-BOUNDS above max",
            build_ipc_operator_escalation_settings_params(
                IpcOperatorEscalationSettingsParamsOverrides {
                    max_alert_frame_bytes: Some(MAX_ESCALATION_ALERT_FRAME_BYTES.saturating_add(1)),
                    ..IpcOperatorEscalationSettingsParamsOverrides::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                actual_value: max_alert_u64.saturating_add(1),
                min_value: min_alert_u64,
                max_value: max_alert_u64,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-RECEIPT-FRAME-OUT-OF-BOUNDS below min",
            build_ipc_operator_escalation_settings_params(
                IpcOperatorEscalationSettingsParamsOverrides {
                    max_receipt_frame_bytes: Some(
                        MIN_ESCALATION_RECEIPT_FRAME_BYTES.saturating_sub(1),
                    ),
                    ..IpcOperatorEscalationSettingsParamsOverrides::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes,
                actual_value: min_receipt_u64.saturating_sub(1),
                min_value: min_receipt_u64,
                max_value: max_receipt_u64,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-RECEIPT-FRAME-OUT-OF-BOUNDS above max",
            build_ipc_operator_escalation_settings_params(
                IpcOperatorEscalationSettingsParamsOverrides {
                    max_receipt_frame_bytes: Some(
                        MAX_ESCALATION_RECEIPT_FRAME_BYTES.saturating_add(1),
                    ),
                    ..IpcOperatorEscalationSettingsParamsOverrides::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes,
                actual_value: max_receipt_u64.saturating_add(1),
                min_value: min_receipt_u64,
                max_value: max_receipt_u64,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-DEADLINE-OUT-OF-BOUNDS zero",
            build_ipc_operator_escalation_settings_params(
                IpcOperatorEscalationSettingsParamsOverrides {
                    call_deadline_millis: Some(0),
                    ..IpcOperatorEscalationSettingsParamsOverrides::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::CallDeadlineMillis,
                actual_value: 0,
                min_value: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
                max_value: MAX_ESCALATION_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-DEADLINE-OUT-OF-BOUNDS sub-floor",
            build_ipc_operator_escalation_settings_params(
                IpcOperatorEscalationSettingsParamsOverrides {
                    call_deadline_millis: Some(
                        MIN_ESCALATION_CALL_DEADLINE_MILLIS.saturating_sub(1),
                    ),
                    ..IpcOperatorEscalationSettingsParamsOverrides::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::CallDeadlineMillis,
                actual_value: MIN_ESCALATION_CALL_DEADLINE_MILLIS.saturating_sub(1),
                min_value: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
                max_value: MAX_ESCALATION_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-DEADLINE-OUT-OF-BOUNDS above max",
            build_ipc_operator_escalation_settings_params(
                IpcOperatorEscalationSettingsParamsOverrides {
                    call_deadline_millis: Some(
                        MAX_ESCALATION_CALL_DEADLINE_MILLIS.saturating_add(1),
                    ),
                    ..IpcOperatorEscalationSettingsParamsOverrides::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::CallDeadlineMillis,
                actual_value: MAX_ESCALATION_CALL_DEADLINE_MILLIS.saturating_add(1),
                min_value: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
                max_value: MAX_ESCALATION_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-ALERT-FRAME-OUT-OF-BOUNDS precedence over receipt and deadline",
            build_ipc_operator_escalation_settings_params(
                IpcOperatorEscalationSettingsParamsOverrides {
                    max_alert_frame_bytes: Some(0),
                    max_receipt_frame_bytes: Some(0),
                    call_deadline_millis: Some(0),
                    ..IpcOperatorEscalationSettingsParamsOverrides::default()
                },
            ),
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                actual_value: 0,
                min_value: min_alert_u64,
                max_value: max_alert_u64,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected_error) in cases {
        let outcome = IpcOperatorEscalationSettings::try_new(params);
        assert_eq!(outcome, Err(expected_error), "case failed: {case_name}");
    }
} // settings_try_new_refuses_out_of_bounds_frames_and_deadline_in_order

/// Covers: XA-04, RO-05, BRANCH-SETTINGS-TRY-NEW-VALID, BRANCH-SETTINGS-NEW-WITH-DEFAULTS, BRANCH-SETTINGS-INSPECT-PROPERTIES
/// Contract: IpcOperatorEscalationSettings::try_new admits inclusive min/max bounds, new_with_defaults seals shipped defaults infallibly, and all inspection accessors return exact admitted properties including OperatorEscalationIdentifier::Ipc and Duration.
/// Arrange: valid Unix socket and Windows named pipe endpoints with default and min/max parameter structs.
/// Act: construct via new_with_defaults and try_new and query every accessor.
/// Assert: member_identifier is Ipc, schema_version is V1, sink_endpoint matches, and frame/deadline accessors match shipped defaults or explicit bounds.
#[test]
fn settings_constructors_admit_defaults_and_bounds_and_inspect_properties() {
    // Arrange
    let unix_endpoint = build_unix_socket_escalation_sink_endpoint();
    let pipe_endpoint = build_windows_named_pipe_escalation_sink_endpoint();
    let default_params = build_ipc_operator_escalation_default_settings_params(
        IpcOperatorEscalationDefaultSettingsParamsOverrides {
            sink_endpoint: Some(pipe_endpoint.clone()),
            ..IpcOperatorEscalationDefaultSettingsParamsOverrides::default()
        },
    );
    let min_params = build_ipc_operator_escalation_settings_params(
        IpcOperatorEscalationSettingsParamsOverrides {
            sink_endpoint: Some(unix_endpoint.clone()),
            max_alert_frame_bytes: Some(MIN_ESCALATION_ALERT_FRAME_BYTES),
            max_receipt_frame_bytes: Some(MIN_ESCALATION_RECEIPT_FRAME_BYTES),
            call_deadline_millis: Some(MIN_ESCALATION_CALL_DEADLINE_MILLIS),
            ..IpcOperatorEscalationSettingsParamsOverrides::default()
        },
    );
    let max_params = build_ipc_operator_escalation_settings_params(
        IpcOperatorEscalationSettingsParamsOverrides {
            sink_endpoint: Some(pipe_endpoint.clone()),
            max_alert_frame_bytes: Some(MAX_ESCALATION_ALERT_FRAME_BYTES),
            max_receipt_frame_bytes: Some(MAX_ESCALATION_RECEIPT_FRAME_BYTES),
            call_deadline_millis: Some(MAX_ESCALATION_CALL_DEADLINE_MILLIS),
            ..IpcOperatorEscalationSettingsParamsOverrides::default()
        },
    );

    // Act
    let defaults = IpcOperatorEscalationSettings::new_with_defaults(default_params);
    let at_min = IpcOperatorEscalationSettings::try_new(min_params)
        .unwrap_or_else(|err| panic!("min bounds must admit: {err}"));
    let at_max = IpcOperatorEscalationSettings::try_new(max_params)
        .unwrap_or_else(|err| panic!("max bounds must admit: {err}"));

    // Assert
    for (case_name, settings, endpoint, alert, receipt, deadline) in [
        (
            "BRANCH-SETTINGS-NEW-WITH-DEFAULTS defaults",
            defaults,
            &pipe_endpoint,
            DEFAULT_ESCALATION_ALERT_FRAME_BYTES,
            DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES,
            DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-VALID at_min",
            at_min,
            &unix_endpoint,
            MIN_ESCALATION_ALERT_FRAME_BYTES,
            MIN_ESCALATION_RECEIPT_FRAME_BYTES,
            MIN_ESCALATION_CALL_DEADLINE_MILLIS,
        ),
        (
            "BRANCH-SETTINGS-TRY-NEW-VALID at_max",
            at_max,
            &pipe_endpoint,
            MAX_ESCALATION_ALERT_FRAME_BYTES,
            MAX_ESCALATION_RECEIPT_FRAME_BYTES,
            MAX_ESCALATION_CALL_DEADLINE_MILLIS,
        ),
    ] {
        assert_eq!(
            settings.member_identifier(),
            OperatorEscalationIdentifier::Ipc,
            "{case_name}"
        );
        assert_eq!(
            settings.schema_version(),
            IpcOperatorEscalationSettingsSchemaVersion::V1,
            "{case_name}"
        );
        assert_eq!(settings.sink_endpoint(), endpoint, "{case_name}");
        assert_eq!(settings.max_alert_frame_bytes(), alert, "{case_name}");
        assert_eq!(settings.max_receipt_frame_bytes(), receipt, "{case_name}");
        assert_eq!(settings.call_deadline_millis(), deadline, "{case_name}");
        assert_eq!(
            settings.call_deadline(),
            Duration::from_millis(deadline),
            "{case_name}"
        );
    }
} // settings_constructors_admit_defaults_and_bounds_and_inspect_properties
