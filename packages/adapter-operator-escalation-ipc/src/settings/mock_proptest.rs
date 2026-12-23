//! Deterministic `proptest` valid-settings and shrinking malformed-settings strategies alongside persisted regression fixtures for [`super`] (`XA-04`, `RO-05`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    EscalationSinkTransportKind, IpcOperatorEscalationSettingsField,
    IpcOperatorEscalationSettingsJsonStrategy, IpcOperatorEscalationSettingsRegressionCase,
    IpcOperatorEscalationSettingsSchemaVersion, MAX_ESCALATION_ALERT_FRAME_BYTES,
    MAX_ESCALATION_CALL_DEADLINE_MILLIS, MAX_ESCALATION_RECEIPT_FRAME_BYTES,
    MAX_UNIX_SOCKET_ENDPOINT_BYTES, MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
    MIN_ESCALATION_ALERT_FRAME_BYTES, MIN_ESCALATION_CALL_DEADLINE_MILLIS,
    MIN_ESCALATION_RECEIPT_FRAME_BYTES, WINDOWS_NAMED_PIPE_LOCAL_PREFIX,
};
use super::mock::{
    IpcOperatorEscalationSettingsJsonCorruptions, IpcOperatorEscalationSettingsJsonOverrides,
    IpcOperatorEscalationSettingsRegressionCaseOverrides,
    build_ipc_operator_escalation_settings_json,
    build_ipc_operator_escalation_settings_regression_case,
    invalidate_ipc_operator_escalation_settings_json,
};

fn arb_valid_unix_socket_endpoint() -> proptest::strategy::BoxedStrategy<String> {
    let segment = "[a-z0-9][a-z0-9_-]{0,10}";
    let max_suffix_len = MAX_UNIX_SOCKET_ENDPOINT_BYTES
        .checked_sub(1)
        .expect("unix socket max length exceeds leading slash");
    prop_oneof![
        Just("/a".to_owned()),
        Just(format!("/{}", "s".repeat(max_suffix_len))),
        proptest::collection::vec(segment, 1..=4).prop_map(|segments| {
            let candidate = format!("/{}", segments.join("/"));
            match candidate.get(..MAX_UNIX_SOCKET_ENDPOINT_BYTES) {
                Some(truncated) => truncated.to_owned(),
                None => candidate,
            }
        }),
    ]
    .boxed()
}

fn arb_valid_windows_named_pipe_endpoint() -> proptest::strategy::BoxedStrategy<String> {
    let suffix_max = MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES
        .checked_sub(WINDOWS_NAMED_PIPE_LOCAL_PREFIX.len())
        .expect("windows named pipe max length exceeds prefix");
    prop_oneof![
        Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}a")),
        Just(format!(
            "{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}{}",
            "p".repeat(suffix_max)
        )),
        "[a-zA-Z0-9._-]{1,32}".prop_map(|name| format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}{name}")),
    ]
    .boxed()
}

fn arb_optional_alert_frame_bytes() -> proptest::strategy::BoxedStrategy<Option<usize>> {
    prop_oneof![
        Just(None),
        Just(Some(MIN_ESCALATION_ALERT_FRAME_BYTES)),
        Just(Some(MAX_ESCALATION_ALERT_FRAME_BYTES)),
        (MIN_ESCALATION_ALERT_FRAME_BYTES..=MAX_ESCALATION_ALERT_FRAME_BYTES).prop_map(Some),
    ]
    .boxed()
}

fn arb_optional_receipt_frame_bytes() -> proptest::strategy::BoxedStrategy<Option<usize>> {
    prop_oneof![
        Just(None),
        Just(Some(MIN_ESCALATION_RECEIPT_FRAME_BYTES)),
        Just(Some(MAX_ESCALATION_RECEIPT_FRAME_BYTES)),
        (MIN_ESCALATION_RECEIPT_FRAME_BYTES..=MAX_ESCALATION_RECEIPT_FRAME_BYTES).prop_map(Some),
    ]
    .boxed()
}

fn arb_optional_call_deadline_millis() -> proptest::strategy::BoxedStrategy<Option<u64>> {
    prop_oneof![
        Just(None),
        Just(Some(MIN_ESCALATION_CALL_DEADLINE_MILLIS)),
        Just(Some(MAX_ESCALATION_CALL_DEADLINE_MILLIS)),
        (MIN_ESCALATION_CALL_DEADLINE_MILLIS..=MAX_ESCALATION_CALL_DEADLINE_MILLIS).prop_map(Some),
    ]
    .boxed()
}

/// Deterministic `proptest` strategy producing valid settings JSON documents across both local IPC transports, boundary endpoints, omitted defaults, and explicit interior/extreme bounds (`XA-04`, `RO-05`).
pub fn arb_ipc_operator_escalation_settings_json() -> IpcOperatorEscalationSettingsJsonStrategy {
    let transport_and_endpoint = prop_oneof![
        arb_valid_unix_socket_endpoint()
            .prop_map(|address| (EscalationSinkTransportKind::UnixDomainSocket, address)),
        arb_valid_windows_named_pipe_endpoint()
            .prop_map(|address| (EscalationSinkTransportKind::WindowsNamedPipe, address)),
    ];

    (
        transport_and_endpoint,
        arb_optional_alert_frame_bytes(),
        arb_optional_receipt_frame_bytes(),
        arb_optional_call_deadline_millis(),
    )
        .prop_map(
            |(
                (sink_transport, sink_endpoint),
                max_alert_frame_bytes,
                max_receipt_frame_bytes,
                call_deadline_millis,
            )| {
                build_ipc_operator_escalation_settings_json(
                    IpcOperatorEscalationSettingsJsonOverrides {
                        schema_version: Some(IpcOperatorEscalationSettingsSchemaVersion::V1),
                        sink_transport: Some(sink_transport),
                        sink_endpoint: Some(sink_endpoint),
                        max_alert_frame_bytes,
                        max_receipt_frame_bytes,
                        call_deadline_millis,
                    },
                )
            },
        )
        .boxed()
}

fn arb_non_object_json_root() -> IpcOperatorEscalationSettingsJsonStrategy {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|number| serde_json::Value::Number(number.into())),
        "[a-z0-9_]{0,16}".prop_map(serde_json::Value::String),
        proptest::collection::vec(Just(serde_json::Value::Null), 0..=3)
            .prop_map(serde_json::Value::Array),
    ]
    .boxed()
}

fn arb_malformed_unknown_key_json() -> IpcOperatorEscalationSettingsJsonStrategy {
    "x_[a-z0-9_]{1,16}"
        .prop_map(|extra_key| {
            let mut extra_fields = BTreeMap::new();
            extra_fields.insert(extra_key, serde_json::Value::Bool(true));
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    extra_fields,
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        })
        .boxed()
}

fn arb_malformed_missing_required_json() -> IpcOperatorEscalationSettingsJsonStrategy {
    prop_oneof![
        Just(IpcOperatorEscalationSettingsField::SchemaVersion),
        Just(IpcOperatorEscalationSettingsField::SinkTransport),
        Just(IpcOperatorEscalationSettingsField::SinkEndpoint),
    ]
    .prop_map(|missing_field| {
        invalidate_ipc_operator_escalation_settings_json(
            IpcOperatorEscalationSettingsJsonCorruptions {
                omit_fields: BTreeSet::from([missing_field]),
                ..IpcOperatorEscalationSettingsJsonCorruptions::default()
            },
        )
    })
    .boxed()
}

fn arb_wrong_type_for_string_field() -> IpcOperatorEscalationSettingsJsonStrategy {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        Just(serde_json::Value::Number(1_u64.into())),
        Just(serde_json::Value::Array(Vec::new())),
        Just(serde_json::Value::Object(serde_json::Map::new())),
    ]
    .boxed()
}

fn arb_wrong_type_for_u64_field() -> IpcOperatorEscalationSettingsJsonStrategy {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        Just(serde_json::Value::String("5000".to_owned())),
        Just(serde_json::Value::Number((-1_i64).into())),
        Just(serde_json::json!(1.5)),
        Just(serde_json::Value::Array(Vec::new())),
        Just(serde_json::Value::Object(serde_json::Map::new())),
    ]
    .boxed()
}

fn arb_malformed_wrong_field_type_json() -> IpcOperatorEscalationSettingsJsonStrategy {
    prop_oneof![
        arb_wrong_type_for_string_field().prop_map(|bad_value| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    schema_version: Some(bad_value),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
        arb_wrong_type_for_string_field().prop_map(|bad_value| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_transport: Some(bad_value),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
        arb_wrong_type_for_string_field().prop_map(|bad_value| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_endpoint: Some(bad_value),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
        arb_wrong_type_for_u64_field().prop_map(|bad_value| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_alert_frame_bytes: Some(bad_value),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
        arb_wrong_type_for_u64_field().prop_map(|bad_value| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_receipt_frame_bytes: Some(bad_value),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
        arb_wrong_type_for_u64_field().prop_map(|bad_value| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    call_deadline_millis: Some(bad_value),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
    ]
    .boxed()
}

fn arb_malformed_identifier_or_endpoint_json() -> IpcOperatorEscalationSettingsJsonStrategy {
    prop_oneof![
        Just(invalidate_ipc_operator_escalation_settings_json(
            IpcOperatorEscalationSettingsJsonCorruptions {
                schema_version: Some(serde_json::Value::String("v2".to_owned())),
                ..IpcOperatorEscalationSettingsJsonCorruptions::default()
            }
        )),
        Just(invalidate_ipc_operator_escalation_settings_json(
            IpcOperatorEscalationSettingsJsonCorruptions {
                sink_transport: Some(serde_json::Value::String("tcp_socket".to_owned())),
                ..IpcOperatorEscalationSettingsJsonCorruptions::default()
            }
        )),
        prop_oneof![
            Just(String::new()),
            Just(" /run/esc.sock".to_owned()),
            Just("/run/esc\0.sock".to_owned()),
            Just("/".to_owned()),
            Just(format!("/{}", "a".repeat(MAX_UNIX_SOCKET_ENDPOINT_BYTES))),
            Just("relative/esc.sock".to_owned()),
            Just("/run/esc.sock/".to_owned()),
            Just("/run/../etc/esc.sock".to_owned()),
            Just("/run/./esc.sock".to_owned()),
            Just("/run//esc.sock".to_owned()),
            Just("/run/a\\b.sock".to_owned()),
            Just("https://evil.example/esc".to_owned()),
            Just("/run/esc?token=1".to_owned()),
            Just("/run/esc#frag".to_owned()),
            Just("/run/user@host.sock".to_owned()),
        ]
        .prop_map(|bad_unix| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_transport: Some(serde_json::Value::String(
                        EscalationSinkTransportKind::UnixDomainSocket
                            .name()
                            .to_owned(),
                    )),
                    sink_endpoint: Some(serde_json::Value::String(bad_unix)),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
        prop_oneof![
            Just(String::new()),
            Just(format!(" {WINDOWS_NAMED_PIPE_LOCAL_PREFIX}esc")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}esc\n")),
            Just(WINDOWS_NAMED_PIPE_LOCAL_PREFIX.to_owned()),
            Just(format!(
                "{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}{}",
                "p".repeat(
                    MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES
                        .checked_sub(WINDOWS_NAMED_PIPE_LOCAL_PREFIX.len())
                        .and_then(|value| value.checked_add(1))
                        .expect("windows named pipe overlong suffix fits usize"),
                )
            )),
            Just(r"\\remote-host\pipe\escalation".to_owned()),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}sub\\pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}sub/pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}bad:pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}bad*pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}bad?pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}bad\"pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}bad<pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}bad>pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}bad|pipe")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}user@host")),
            Just(format!("{WINDOWS_NAMED_PIPE_LOCAL_PREFIX}pipe#frag")),
        ]
        .prop_map(|bad_pipe| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    sink_transport: Some(serde_json::Value::String(
                        EscalationSinkTransportKind::WindowsNamedPipe
                            .name()
                            .to_owned(),
                    )),
                    sink_endpoint: Some(serde_json::Value::String(bad_pipe)),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
    ]
    .boxed()
}

fn arb_malformed_bounds_json() -> IpcOperatorEscalationSettingsJsonStrategy {
    let min_alert = u64::try_from(MIN_ESCALATION_ALERT_FRAME_BYTES)
        .expect("MIN_ESCALATION_ALERT_FRAME_BYTES fits u64");
    let max_alert = u64::try_from(MAX_ESCALATION_ALERT_FRAME_BYTES)
        .expect("MAX_ESCALATION_ALERT_FRAME_BYTES fits u64");
    let above_alert_start = max_alert.saturating_add(1);
    let above_alert_end = max_alert.saturating_add(4_096);

    let min_receipt = u64::try_from(MIN_ESCALATION_RECEIPT_FRAME_BYTES)
        .expect("MIN_ESCALATION_RECEIPT_FRAME_BYTES fits u64");
    let max_receipt = u64::try_from(MAX_ESCALATION_RECEIPT_FRAME_BYTES)
        .expect("MAX_ESCALATION_RECEIPT_FRAME_BYTES fits u64");
    let above_receipt_start = max_receipt.saturating_add(1);
    let above_receipt_end = max_receipt.saturating_add(4_096);

    let above_deadline_start = MAX_ESCALATION_CALL_DEADLINE_MILLIS.saturating_add(1);
    let above_deadline_end = MAX_ESCALATION_CALL_DEADLINE_MILLIS.saturating_add(60_000);

    prop_oneof![
        prop_oneof![
            0_u64..min_alert,
            above_alert_start..=above_alert_end,
            Just(u64::MAX),
        ]
        .prop_map(|bad_alert| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_alert_frame_bytes: Some(serde_json::Value::Number(bad_alert.into())),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
        prop_oneof![
            0_u64..min_receipt,
            above_receipt_start..=above_receipt_end,
            Just(u64::MAX),
        ]
        .prop_map(|bad_receipt| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    max_receipt_frame_bytes: Some(serde_json::Value::Number(bad_receipt.into())),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
        prop_oneof![
            0_u64..MIN_ESCALATION_CALL_DEADLINE_MILLIS,
            above_deadline_start..=above_deadline_end,
            Just(u64::MAX),
        ]
        .prop_map(|bad_deadline| {
            invalidate_ipc_operator_escalation_settings_json(
                IpcOperatorEscalationSettingsJsonCorruptions {
                    call_deadline_millis: Some(serde_json::Value::Number(bad_deadline.into())),
                    ..IpcOperatorEscalationSettingsJsonCorruptions::default()
                },
            )
        }),
    ]
    .boxed()
}

/// Shrinking `proptest` strategy producing malformed settings JSON documents covering every configuration-refusal class (`XA-04`, `RO-05`).
pub fn arb_malformed_ipc_operator_escalation_settings_json()
-> IpcOperatorEscalationSettingsJsonStrategy {
    prop_oneof![
        arb_non_object_json_root(),
        arb_malformed_unknown_key_json(),
        arb_malformed_missing_required_json(),
        arb_malformed_wrong_field_type_json(),
        arb_malformed_identifier_or_endpoint_json(),
        arb_malformed_bounds_json(),
    ]
    .boxed()
}

/// Persisted reduced regression fixtures replayed by unit tests and fuzz targets ahead of seeded `proptest` samples (`XA-04`, `RO-05`).
#[must_use]
pub fn ipc_operator_escalation_settings_regression_cases()
-> Vec<IpcOperatorEscalationSettingsRegressionCase> {
    vec![
        build_ipc_operator_escalation_settings_regression_case(
            IpcOperatorEscalationSettingsRegressionCaseOverrides::default(),
        ),
        build_ipc_operator_escalation_settings_regression_case(
            IpcOperatorEscalationSettingsRegressionCaseOverrides {
                case_name: Some("explicit_null_optional_deadline_refused".to_owned()),
                raw_json_bytes: Some(
                    br#"{"schema_version":"v1","sink_transport":"unix_domain_socket","sink_endpoint":"/run/esc.sock","call_deadline_millis":null}"#
                        .to_vec(),
                ),
            },
        ),
        build_ipc_operator_escalation_settings_regression_case(
            IpcOperatorEscalationSettingsRegressionCaseOverrides {
                case_name: Some("unix_parent_traversal_refused".to_owned()),
                raw_json_bytes: Some(
                    br#"{"schema_version":"v1","sink_transport":"unix_domain_socket","sink_endpoint":"/run/../esc.sock"}"#
                        .to_vec(),
                ),
            },
        ),
        build_ipc_operator_escalation_settings_regression_case(
            IpcOperatorEscalationSettingsRegressionCaseOverrides {
                case_name: Some("unknown_bypass_key_refused_before_other_checks".to_owned()),
                raw_json_bytes: Some(
                    br#"{"skip_quorum":true,"schema_version":"v1","sink_transport":"unix_domain_socket","sink_endpoint":"/run/esc.sock"}"#
                        .to_vec(),
                ),
            },
        ),
        build_ipc_operator_escalation_settings_regression_case(
            IpcOperatorEscalationSettingsRegressionCaseOverrides {
                case_name: Some("u64_max_alert_frame_overflow_refused".to_owned()),
                raw_json_bytes: Some(
                    br#"{"schema_version":"v1","sink_transport":"unix_domain_socket","sink_endpoint":"/run/esc.sock","max_alert_frame_bytes":18446744073709551615}"#
                        .to_vec(),
                ),
            },
        ),
    ]
}
