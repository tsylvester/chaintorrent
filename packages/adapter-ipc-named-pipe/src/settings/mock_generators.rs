//! Deterministic valid settings document generators across all authority tiers and auth mechanisms, shrinking `proptest` malformed-settings generators, and persisted minimal regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcOperationIdentifier, IpcPrincipalAuthMechanism,
    MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_INBOUND_QUEUE_DEPTH, MAX_IPC_DEADLINE_MILLIS,
    MAX_PRE_PARSE_FRAME_BYTES, MAX_PRESENCE_CONFIRMATION_TTL_MILLIS, MAX_PRESENCE_NONCE_BYTES,
    MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_INBOUND_QUEUE_DEPTH, MIN_IPC_DEADLINE_MILLIS,
    MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_PRESENCE_NONCE_BYTES,
};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS, MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES,
    MAX_NAMED_PIPE_SETTINGS_JSON_BYTES, MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS,
    MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES, NamedPipeSettingsField,
};
use super::mock::{
    NamedPipeIpcSettingsConstructorParamsOverrides, NamedPipeIpcSettingsJsonCorruptions,
    build_named_pipe_ipc_settings_json, invalidate_named_pipe_ipc_settings_json,
};

/// Valid named-pipe JSON settings document sample paired with its expected authority tier and auth mechanism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidNamedPipeSettingsSample {
    /// Authority tier represented by this valid document.
    pub tier: IpcCallerAuthorityTier,
    /// Control-principal authentication mechanism represented by this valid document.
    pub mechanism: IpcPrincipalAuthMechanism,
    /// Valid JSON settings document.
    pub document: serde_json::Value,
}

/// Malformed raw-byte settings case emitted by [`arb_malformed_named_pipe_settings_bytes`] or persisted regression fixtures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedBytesSettingsCase {
    /// Short diagnostic label describing the malformed byte class.
    pub label: &'static str,
    /// Corrupt raw byte buffer guaranteed to be refused by `admit_named_pipe_ipc_settings_bytes`.
    pub raw_bytes: Vec<u8>,
}

/// Malformed JSON settings case emitted by [`arb_malformed_named_pipe_settings_json`] or persisted regression fixtures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedJsonSettingsCase {
    /// Short diagnostic label describing the malformed JSON class.
    pub label: &'static str,
    /// Corrupt JSON value guaranteed to be refused by `admit_named_pipe_ipc_settings`.
    pub document: serde_json::Value,
}

/// Returns valid JSON settings documents covering every valid `(IpcCallerAuthorityTier, IpcPrincipalAuthMechanism)` pair plus boundary bounds.
#[must_use]
pub fn generate_valid_named_pipe_settings_documents() -> Vec<ValidNamedPipeSettingsSample> {
    let mut samples = Vec::new();
    for tier in IpcCallerAuthorityTier::ALL {
        for mechanism in IpcPrincipalAuthMechanism::ALL {
            if !mechanism.admits_authority_tier(tier) {
                continue;
            }
            let doc = build_named_pipe_ipc_settings_json(
                NamedPipeIpcSettingsConstructorParamsOverrides {
                    max_caller_authority_tier: Some(tier),
                    control_auth_mechanism: Some(mechanism),
                    ..NamedPipeIpcSettingsConstructorParamsOverrides::default()
                },
            );
            samples.push(ValidNamedPipeSettingsSample {
                tier,
                mechanism,
                document: doc,
            });
        }
    }
    // Lower-edge boundary valid sample with UserOnlyTokenFile and ControlPrincipalWithLocalPresence.
    samples.push(ValidNamedPipeSettingsSample {
        tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
        document: build_named_pipe_ipc_settings_json(
            NamedPipeIpcSettingsConstructorParamsOverrides {
                endpoint_label: Some(String::from("a")),
                max_inbound_frame_bytes: Some(MIN_PRE_PARSE_FRAME_BYTES),
                max_outbound_frame_bytes: Some(MIN_PRE_PARSE_FRAME_BYTES),
                max_inbound_queue_depth: Some(MIN_INBOUND_QUEUE_DEPTH),
                max_caller_authority_tier: Some(
                    IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                ),
                control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                control_auth_token_bytes: Some(Some(MIN_CONTROL_AUTH_TOKEN_BYTES)),
                presence_nonce_bytes: Some(Some(MIN_PRESENCE_NONCE_BYTES)),
                presence_ttl_millis: Some(Some(MIN_PRESENCE_CONFIRMATION_TTL_MILLIS)),
                max_pending_presence_nonces: Some(Some(MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES)),
                request_deadline_millis: Some(MIN_IPC_DEADLINE_MILLIS),
                max_concurrent_connections: Some(MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS),
                ..NamedPipeIpcSettingsConstructorParamsOverrides::default()
            },
        ),
    });
    // Upper-edge boundary valid sample.
    samples.push(ValidNamedPipeSettingsSample {
        tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
        document: build_named_pipe_ipc_settings_json(
            NamedPipeIpcSettingsConstructorParamsOverrides {
                endpoint_label: Some("x".repeat(128)),
                max_inbound_frame_bytes: Some(MAX_PRE_PARSE_FRAME_BYTES),
                max_outbound_frame_bytes: Some(MAX_PRE_PARSE_FRAME_BYTES),
                max_inbound_queue_depth: Some(MAX_INBOUND_QUEUE_DEPTH),
                max_caller_authority_tier: Some(
                    IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                ),
                control_auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                control_auth_token_bytes: Some(Some(MAX_CONTROL_AUTH_TOKEN_BYTES)),
                presence_nonce_bytes: Some(Some(MAX_PRESENCE_NONCE_BYTES)),
                presence_ttl_millis: Some(Some(MAX_PRESENCE_CONFIRMATION_TTL_MILLIS)),
                max_pending_presence_nonces: Some(Some(MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES)),
                request_deadline_millis: Some(MAX_IPC_DEADLINE_MILLIS),
                max_concurrent_connections: Some(MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS),
                ..NamedPipeIpcSettingsConstructorParamsOverrides::default()
            },
        ),
    });
    samples
}

/// Returns persisted minimal malformed raw-byte regression fixtures replayed ahead of seeded generation.
#[must_use]
pub fn persisted_malformed_settings_bytes_fixtures() -> Vec<MalformedBytesSettingsCase> {
    let mut oversized = vec![b' '; MAX_NAMED_PIPE_SETTINGS_JSON_BYTES.saturating_add(1)];
    if let Some(first) = oversized.first_mut() {
        *first = b'{';
    }
    if let Some(last) = oversized.last_mut() {
        *last = b'}';
    }
    vec![
        MalformedBytesSettingsCase {
            label: "empty_bytes",
            raw_bytes: Vec::new(),
        },
        MalformedBytesSettingsCase {
            label: "oversized_16kib_plus_1",
            raw_bytes: oversized,
        },
        MalformedBytesSettingsCase {
            label: "invalid_utf8",
            raw_bytes: vec![0xFF, 0xFE, 0xFD],
        },
        MalformedBytesSettingsCase {
            label: "truncated_json_object",
            raw_bytes: br#"{"schema_version":"v1""#.to_vec(),
        },
        MalformedBytesSettingsCase {
            label: "non_object_json_array",
            raw_bytes: b"[]".to_vec(),
        },
    ]
}

fn replace_field_case(
    label: &'static str,
    field: NamedPipeSettingsField,
    value: serde_json::Value,
) -> MalformedJsonSettingsCase {
    MalformedJsonSettingsCase {
        label,
        document: invalidate_named_pipe_ipc_settings_json(NamedPipeIpcSettingsJsonCorruptions {
            replace_fields: BTreeMap::from([(field, value)]),
            ..NamedPipeIpcSettingsJsonCorruptions::default()
        }),
    }
}

/// Returns persisted minimal malformed JSON regression fixtures covering every refusal category.
#[must_use]
pub fn persisted_malformed_settings_json_fixtures() -> Vec<MalformedJsonSettingsCase> {
    vec![
        MalformedJsonSettingsCase {
            label: "root_null",
            document: serde_json::Value::Null,
        },
        MalformedJsonSettingsCase {
            label: "unknown_field",
            document: invalidate_named_pipe_ipc_settings_json(
                NamedPipeIpcSettingsJsonCorruptions::default(),
            ),
        },
        MalformedJsonSettingsCase {
            label: "missing_schema_version",
            document: invalidate_named_pipe_ipc_settings_json(
                NamedPipeIpcSettingsJsonCorruptions {
                    remove_fields: BTreeSet::from([NamedPipeSettingsField::SchemaVersion]),
                    ..NamedPipeIpcSettingsJsonCorruptions::default()
                },
            ),
        },
        replace_field_case(
            "unsupported_schema_version",
            NamedPipeSettingsField::SchemaVersion,
            serde_json::Value::String(String::from("v2")),
        ),
        replace_field_case(
            "invalid_field_type_endpoint",
            NamedPipeSettingsField::EndpointLabel,
            serde_json::Value::Bool(true),
        ),
        replace_field_case(
            "negative_integer_frame_bound",
            NamedPipeSettingsField::MaxInboundFrameBytes,
            serde_json::json!(-1),
        ),
        replace_field_case(
            "duplicate_allowed_operation",
            NamedPipeSettingsField::AllowedOperations,
            serde_json::json!(["package.resolve", "package.resolve"]),
        ),
        replace_field_case(
            "endpoint_traversal",
            NamedPipeSettingsField::EndpointLabel,
            serde_json::Value::String(String::from("daemon..pipe")),
        ),
        replace_field_case(
            "unauthenticated_control_tier",
            NamedPipeSettingsField::ControlAuthMechanism,
            serde_json::Value::String(String::from(
                IpcPrincipalAuthMechanism::UnauthenticatedLocal.name(),
            )),
        ),
        MalformedJsonSettingsCase {
            label: "token_length_out_of_range",
            document: invalidate_named_pipe_ipc_settings_json(
                NamedPipeIpcSettingsJsonCorruptions {
                    replace_fields: BTreeMap::from([
                        (
                            NamedPipeSettingsField::ControlAuthMechanism,
                            serde_json::Value::String(String::from(
                                IpcPrincipalAuthMechanism::UserOnlyTokenFile.name(),
                            )),
                        ),
                        (
                            NamedPipeSettingsField::ControlAuthTokenBytes,
                            serde_json::json!(16),
                        ),
                    ]),
                    ..NamedPipeIpcSettingsJsonCorruptions::default()
                },
            ),
        },
        replace_field_case(
            "presence_nonce_out_of_range",
            NamedPipeSettingsField::PresenceNonceBytes,
            serde_json::json!(16),
        ),
        replace_field_case(
            "pending_presence_nonces_zero",
            NamedPipeSettingsField::MaxPendingPresenceNonces,
            serde_json::json!(0),
        ),
        replace_field_case(
            "presence_ttl_out_of_range",
            NamedPipeSettingsField::PresenceTtlMillis,
            serde_json::json!(100),
        ),
        replace_field_case(
            "deadline_out_of_range",
            NamedPipeSettingsField::RequestDeadlineMillis,
            serde_json::json!(50),
        ),
        replace_field_case(
            "concurrent_connections_zero",
            NamedPipeSettingsField::MaxConcurrentConnections,
            serde_json::json!(0),
        ),
    ]
}

/// Shrinking `proptest` strategy producing malformed raw byte slices across empty, oversized, invalid UTF-8, and corrupt JSON syntax classes.
pub fn arb_malformed_named_pipe_settings_bytes() -> BoxedStrategy<MalformedBytesSettingsCase> {
    prop_oneof![
        Just(MalformedBytesSettingsCase {
            label: "empty_bytes",
            raw_bytes: Vec::new(),
        }),
        (1_usize..=128_usize).prop_map(|extra| MalformedBytesSettingsCase {
            label: "oversized_bytes",
            raw_bytes: vec![b'a'; MAX_NAMED_PIPE_SETTINGS_JSON_BYTES.saturating_add(extra)],
        }),
        prop::collection::vec(0x80_u8..=0xFF_u8, 1..=32).prop_map(|raw_bytes| {
            MalformedBytesSettingsCase {
                label: "invalid_utf8_bytes",
                raw_bytes,
            }
        }),
        prop_oneof![
            Just(b"{".to_vec()),
            Just(br#"{"schema_version":}"#.to_vec()),
            Just(br#"{"schema_version":"v1","trailing":"#.to_vec()),
        ]
        .prop_map(|raw_bytes| MalformedBytesSettingsCase {
            label: "malformed_json_syntax",
            raw_bytes,
        }),
        arb_malformed_named_pipe_settings_json().prop_map(|case| {
            let raw_bytes =
                serde_json::to_vec(&case.document).expect("serde_json::Value serializes to bytes");
            MalformedBytesSettingsCase {
                label: case.label,
                raw_bytes,
            }
        }),
    ]
    .boxed()
}

/// Shrinking `proptest` strategy producing malformed JSON settings documents covering every semantic and schema refusal category.
pub fn arb_malformed_named_pipe_settings_json() -> BoxedStrategy<MalformedJsonSettingsCase> {
    let non_object = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|v| serde_json::json!(v)),
        "[a-z0-9_]{0,16}".prop_map(serde_json::Value::String),
        Just(serde_json::json!([])),
    ]
    .prop_map(|document| MalformedJsonSettingsCase {
        label: "non_object_root",
        document,
    });

    let unknown_key = "extra_[a-z]{1,12}".prop_map(|key| MalformedJsonSettingsCase {
        label: "unknown_field",
        document: invalidate_named_pipe_ipc_settings_json(NamedPipeIpcSettingsJsonCorruptions {
            extra_entries: BTreeMap::from([(key, serde_json::Value::Bool(true))]),
            ..NamedPipeIpcSettingsJsonCorruptions::default()
        }),
    });

    let bad_schema = prop_oneof![
        Just(String::new()),
        Just(String::from("V1")),
        Just(String::from("v2")),
        "v[2-9][0-9]?".prop_map(|s| s),
    ]
    .prop_map(|ver| MalformedJsonSettingsCase {
        label: "unsupported_schema_version",
        document: invalidate_named_pipe_ipc_settings_json(NamedPipeIpcSettingsJsonCorruptions {
            replace_fields: BTreeMap::from([(
                NamedPipeSettingsField::SchemaVersion,
                serde_json::Value::String(ver),
            )]),
            ..NamedPipeIpcSettingsJsonCorruptions::default()
        }),
    });

    let bad_frame_or_queue = prop_oneof![
        (0_u32..MIN_PRE_PARSE_FRAME_BYTES).prop_map(|n| (
            "inbound_frame_too_small",
            NamedPipeSettingsField::MaxInboundFrameBytes,
            serde_json::json!(n),
        )),
        (MAX_PRE_PARSE_FRAME_BYTES.saturating_add(1)
            ..=MAX_PRE_PARSE_FRAME_BYTES.saturating_add(1024))
            .prop_map(|n| (
                "outbound_frame_too_large",
                NamedPipeSettingsField::MaxOutboundFrameBytes,
                serde_json::json!(n),
            )),
        prop_oneof![
            Just(0_u32),
            (u32::from(MAX_INBOUND_QUEUE_DEPTH).saturating_add(1)
                ..=u32::from(MAX_INBOUND_QUEUE_DEPTH).saturating_add(64)),
        ]
        .prop_map(|n| (
            "queue_depth_out_of_range",
            NamedPipeSettingsField::MaxInboundQueueDepth,
            serde_json::json!(n),
        )),
        prop_oneof![
            Just(0_u32),
            (u32::from(MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS).saturating_add(1)
                ..=u32::from(MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS).saturating_add(64)),
        ]
        .prop_map(|n| (
            "concurrent_connections_out_of_range",
            NamedPipeSettingsField::MaxConcurrentConnections,
            serde_json::json!(n),
        )),
    ]
    .prop_map(|(label, field, value)| MalformedJsonSettingsCase {
        label,
        document: invalidate_named_pipe_ipc_settings_json(NamedPipeIpcSettingsJsonCorruptions {
            replace_fields: BTreeMap::from([(field, value)]),
            ..NamedPipeIpcSettingsJsonCorruptions::default()
        }),
    });

    let bad_presence_or_deadline = prop_oneof![
        (0_usize..MIN_PRESENCE_NONCE_BYTES).prop_map(|n| (
            "presence_nonce_too_small",
            NamedPipeSettingsField::PresenceNonceBytes,
            serde_json::json!(n),
        )),
        (MAX_PRESENCE_NONCE_BYTES.saturating_add(1)..=MAX_PRESENCE_NONCE_BYTES.saturating_add(32))
            .prop_map(|n| (
                "presence_nonce_too_large",
                NamedPipeSettingsField::PresenceNonceBytes,
                serde_json::json!(n),
            )),
        prop_oneof![
            Just(0_u32),
            (u32::from(MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES).saturating_add(1)
                ..=u32::from(MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES).saturating_add(32)),
        ]
        .prop_map(|n| (
            "pending_nonces_out_of_range",
            NamedPipeSettingsField::MaxPendingPresenceNonces,
            serde_json::json!(n),
        )),
        (0_u64..MIN_PRESENCE_CONFIRMATION_TTL_MILLIS).prop_map(|n| (
            "presence_ttl_too_small",
            NamedPipeSettingsField::PresenceTtlMillis,
            serde_json::json!(n),
        )),
        (0_u64..MIN_IPC_DEADLINE_MILLIS).prop_map(|n| (
            "deadline_too_small",
            NamedPipeSettingsField::RequestDeadlineMillis,
            serde_json::json!(n),
        )),
    ]
    .prop_map(|(label, field, value)| MalformedJsonSettingsCase {
        label,
        document: invalidate_named_pipe_ipc_settings_json(NamedPipeIpcSettingsJsonCorruptions {
            replace_fields: BTreeMap::from([(field, value)]),
            ..NamedPipeIpcSettingsJsonCorruptions::default()
        }),
    });

    let bad_ops_or_label = prop_oneof![
        Just(MalformedJsonSettingsCase {
            label: "empty_allowed_operations",
            document: invalidate_named_pipe_ipc_settings_json(
                NamedPipeIpcSettingsJsonCorruptions {
                    replace_fields: BTreeMap::from([(
                        NamedPipeSettingsField::AllowedOperations,
                        serde_json::json!([]),
                    )]),
                    ..NamedPipeIpcSettingsJsonCorruptions::default()
                },
            ),
        }),
        (0_usize..IpcOperationIdentifier::ALL.len()).prop_map(|idx| {
            let op_name = IpcOperationIdentifier::ALL
                .get(idx)
                .copied()
                .unwrap_or(IpcOperationIdentifier::PackageResolve)
                .name();
            MalformedJsonSettingsCase {
                label: "duplicate_operation",
                document: invalidate_named_pipe_ipc_settings_json(
                    NamedPipeIpcSettingsJsonCorruptions {
                        replace_fields: BTreeMap::from([(
                            NamedPipeSettingsField::AllowedOperations,
                            serde_json::json!([op_name, op_name]),
                        )]),
                        ..NamedPipeIpcSettingsJsonCorruptions::default()
                    },
                ),
            }
        }),
        prop_oneof![
            Just(String::new()),
            Just(String::from("../escape")),
            Just(String::from(r"\\.\pipe\injected")),
            Just(String::from(".leading")),
        ]
        .prop_map(|label| MalformedJsonSettingsCase {
            label: "invalid_endpoint_label",
            document: invalidate_named_pipe_ipc_settings_json(
                NamedPipeIpcSettingsJsonCorruptions {
                    replace_fields: BTreeMap::from([(
                        NamedPipeSettingsField::EndpointLabel,
                        serde_json::Value::String(label),
                    )]),
                    ..NamedPipeIpcSettingsJsonCorruptions::default()
                },
            ),
        }),
    ];

    prop_oneof![
        non_object,
        unknown_key,
        bad_schema,
        bad_frame_or_queue,
        bad_presence_or_deadline,
        bad_ops_or_label,
    ]
    .boxed()
}

/// Deterministically generates `count` malformed raw-byte settings samples from `seed`.
#[must_use]
pub fn generate_malformed_named_pipe_settings_bytes(
    seed: u64,
    count: usize,
) -> Vec<MalformedBytesSettingsCase> {
    let mut seed_bytes = [0_u8; 32];
    seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let strategy = arb_malformed_named_pipe_settings_bytes();
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("malformed byte strategy produces a value");
        out.push(tree.current());
    }
    out
}

/// Deterministically generates `count` malformed JSON settings samples from `seed`.
#[must_use]
pub fn generate_malformed_named_pipe_settings_json(
    seed: u64,
    count: usize,
) -> Vec<MalformedJsonSettingsCase> {
    let mut seed_bytes = [0_u8; 32];
    seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let strategy = arb_malformed_named_pipe_settings_json();
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("malformed json strategy produces a value");
        out.push(tree.current());
    }
    out
}
