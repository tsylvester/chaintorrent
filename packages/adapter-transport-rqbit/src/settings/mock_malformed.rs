//! Shrinking malformed and out-of-bound `proptest` settings generators and persisted minimal
//! regression fixtures for [`super`].

use proptest::prelude::{BoxedStrategy, Strategy, prop_oneof};
use protocol_products::swarm_locators::CandidatePeerPolicy;
use serde_json::{Map, Value, json};

use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODE_COUNT,
    MAX_SETTINGS_JSON_STRING_BYTES, MAX_SETTINGS_RAW_JSON_BYTES, MAX_TOTAL_PEER_CONNECTIONS,
    MIN_FIXED_LISTEN_PORT,
};

/// Persisted minimal malformed settings regression fixture replayed by unit tests ahead of seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedRqbitSettingsRegressionFixture {
    /// Human-readable stable label identifying the malformed case.
    pub label: &'static str,
    /// Raw untrusted UTF-8 or non-UTF-8 byte payload expected to be refused fail-closed.
    pub raw_bytes: Vec<u8>,
}

fn build_deeply_nested_json(depth: usize) -> Value {
    let mut current = Value::Null;
    for _ in 0..depth {
        let mut map = Map::new();
        map.insert(String::from("n"), current);
        current = Value::Object(map);
    }
    current
}

fn build_oversized_node_count_json(node_count: usize) -> Value {
    let mut map = Map::new();
    for index in 0..node_count {
        map.insert(format!("k{index}"), Value::Null);
    }
    Value::Object(map)
}

/// Shrinking malformed and out-of-bound `proptest` generator over `serde_json::Value`.
pub fn arb_malformed_rqbit_settings_json() -> BoxedStrategy<Value> {
    let over_depth = MAX_SETTINGS_JSON_DEPTH.saturating_add(1);
    let over_nodes = MAX_SETTINGS_JSON_NODE_COUNT.saturating_add(1);
    let over_string = "a".repeat(MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1));
    let over_array =
        vec![Value::String(String::from("x")); MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1)];

    prop_oneof![
        proptest::strategy::Just(Value::Null),
        proptest::strategy::Just(Value::Bool(true)),
        proptest::strategy::Just(json!(42)),
        proptest::strategy::Just(Value::String(String::from("v1"))),
        proptest::strategy::Just(json!([])),
        proptest::strategy::Just(build_deeply_nested_json(over_depth)),
        proptest::strategy::Just(build_oversized_node_count_json(over_nodes)),
        proptest::strategy::Just(json!({ "schema_version": over_string.clone() })),
        proptest::strategy::Just({
            let mut map = Map::new();
            map.insert(over_string, Value::Null);
            Value::Object(map)
        }),
        proptest::strategy::Just(json!({
            "holder_scope": { "allowed_operations": over_array }
        })),
        proptest::strategy::Just(json!({ "unknown_root_key": true })),
        proptest::strategy::Just(json!({ "holder_scope": { "unknown_scope_key": [] } })),
        proptest::strategy::Just(json!({ "holder_scope": "not_an_object" })),
        proptest::strategy::Just(json!({ "schema_version": 1 })),
        proptest::strategy::Just(json!({ "schema_version": "v2" })),
        proptest::strategy::Just(json!({ "listen_interface": "wan_only" })),
        proptest::strategy::Just(json!({ "listen_interface": 1 })),
        proptest::strategy::Just(json!({ "listen_port": "6881" })),
        proptest::strategy::Just(json!({ "listen_port": -1 })),
        (0_u16..MIN_FIXED_LISTEN_PORT).prop_map(|port| json!({ "listen_port": port })),
        (65_536_u64..=100_000_u64).prop_map(|port| json!({ "listen_port": port })),
        proptest::strategy::Just(json!({
            "listen_interface": "loopback_only",
            "enable_upnp_port_mapping": true,
        })),
        proptest::strategy::Just(json!({ "enable_upnp_port_mapping": "yes" })),
        proptest::strategy::Just(json!({ "max_peer_connections_per_object": 0 })),
        proptest::strategy::Just(json!({
            "max_peer_connections_per_object": MAX_PEER_CONNECTIONS_PER_OBJECT.saturating_add(1),
        })),
        proptest::strategy::Just(json!({ "max_total_peer_connections": 0 })),
        proptest::strategy::Just(json!({
            "max_total_peer_connections": MAX_TOTAL_PEER_CONNECTIONS.saturating_add(1),
        })),
        proptest::strategy::Just(json!({
            "max_peer_connections_per_object": 64,
            "max_total_peer_connections": 32,
        })),
        proptest::strategy::Just(json!({ "peer_encryption_policy": "disabled" })),
        proptest::strategy::Just(json!({ "call_deadline_millis": 999 })),
        proptest::strategy::Just(json!({
            "call_deadline_millis": MAX_CALL_DEADLINE_MILLIS.saturating_add(1),
        })),
        proptest::strategy::Just(json!({ "retry_initial_backoff_millis": 49 })),
        proptest::strategy::Just(json!({
            "retry_initial_backoff_millis": MAX_RETRY_INITIAL_BACKOFF_MILLIS.saturating_add(1),
        })),
        proptest::strategy::Just(json!({ "retry_backoff_ceiling_millis": 99 })),
        proptest::strategy::Just(json!({
            "retry_backoff_ceiling_millis": MAX_RETRY_BACKOFF_CEILING_MILLIS.saturating_add(1),
        })),
        proptest::strategy::Just(json!({
            "retry_initial_backoff_millis": 500,
            "retry_backoff_ceiling_millis": 250,
        })),
        proptest::strategy::Just(json!({
            "call_deadline_millis": 1_000,
            "retry_backoff_ceiling_millis": 2_000,
        })),
        proptest::strategy::Just(json!({
            "max_retry_attempts": u16::from(MAX_RETRY_ATTEMPTS).saturating_add(1),
        })),
        proptest::strategy::Just(json!({
            "holder_scope": {
                "allowed_operations": ["acquire_verified_pieces"],
                "allowed_object_kinds": ["deployment_ciphertext"],
                "allowed_locator_kinds": ["merkle_stream_native"],
                "allowed_peer_dial_policies": ["global_unicast_admitted"],
            }
        })),
        proptest::strategy::Just(json!({
            "holder_scope": {
                "allowed_operations": ["acquire_verified_pieces", "acquire_verified_pieces"],
                "allowed_object_kinds": ["deployment_ciphertext"],
                "allowed_locator_kinds": ["bittorrent_v1"],
                "allowed_peer_dial_policies": ["global_unicast_admitted"],
            }
        })),
        proptest::strategy::Just(json!({
            "holder_scope": {
                "allowed_operations": ["acquire_verified_pieces"],
                "allowed_object_kinds": ["deployment_ciphertext"],
                "allowed_locator_kinds": ["bittorrent_v1"],
                "allowed_peer_dial_policies": [CandidatePeerPolicy::ObservedUnfiltered.name()],
            }
        })),
        proptest::strategy::Just(json!({
            "holder_scope": {
                "allowed_operations": ["translate_root_to_locator"],
                "allowed_object_kinds": ["deployment_ciphertext"],
                "allowed_locator_kinds": ["bittorrent_v1"],
                "allowed_peer_dial_policies": ["global_unicast_admitted"],
            }
        })),
        proptest::strategy::Just(json!({
            "holder_scope": {
                "allowed_operations": ["acquire_verified_pieces"],
                "allowed_object_kinds": ["deployment_ciphertext"],
                "allowed_locator_kinds": ["bittorrent_v1"],
                "allowed_peer_dial_policies": [],
            }
        })),
        proptest::strategy::Just(json!({
            "holder_scope": {
                "allowed_operations": [],
                "allowed_object_kinds": ["deployment_ciphertext"],
                "allowed_locator_kinds": ["bittorrent_v1"],
                "allowed_peer_dial_policies": [],
            }
        })),
    ]
    .boxed()
}

/// Shrinking malformed and out-of-bound `proptest` generator over raw JSON byte buffers.
pub fn arb_malformed_rqbit_settings_json_bytes() -> BoxedStrategy<Vec<u8>> {
    let oversized_bytes = vec![b' '; MAX_SETTINGS_RAW_JSON_BYTES.saturating_add(1)];
    prop_oneof![
        proptest::strategy::Just(oversized_bytes),
        proptest::strategy::Just(Vec::new()),
        proptest::strategy::Just(b"{".to_vec()),
        proptest::strategy::Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]),
        proptest::strategy::Just(b"{\"schema_version\":\"v1\" trailing}".to_vec()),
        arb_malformed_rqbit_settings_json()
            .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{".to_vec())),
    ]
    .boxed()
}

/// Persisted minimal regression fixtures replayed by unit tests ahead of seeded `proptest` generation.
pub fn malformed_rqbit_settings_regression_fixtures() -> Vec<MalformedRqbitSettingsRegressionFixture>
{
    let mut oversized_raw = vec![b' '; MAX_SETTINGS_RAW_JSON_BYTES.saturating_add(1)];
    if let Some(first) = oversized_raw.first_mut() {
        *first = b'{';
    }
    if let Some(last) = oversized_raw.last_mut() {
        *last = b'}';
    }
    let deep_json = build_deeply_nested_json(MAX_SETTINGS_JSON_DEPTH.saturating_add(1));
    let wide_nodes =
        build_oversized_node_count_json(MAX_SETTINGS_JSON_NODE_COUNT.saturating_add(1));
    let long_string = "s".repeat(MAX_SETTINGS_JSON_STRING_BYTES.saturating_add(1));
    let long_array =
        vec![Value::String(String::from("x")); MAX_SETTINGS_JSON_ARRAY_LEN.saturating_add(1)];

    vec![
        MalformedRqbitSettingsRegressionFixture {
            label: "oversized_raw_json_bytes",
            raw_bytes: oversized_raw,
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "invalid_utf8_syntax",
            raw_bytes: vec![0xFF_u8, 0xFE_u8],
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "truncated_json_syntax",
            raw_bytes: b"{\"schema_version\":".to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "depth_exceeds_maximum",
            raw_bytes: serde_json::to_vec(&deep_json).unwrap_or_default(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "node_count_exceeds_maximum",
            raw_bytes: serde_json::to_vec(&wide_nodes).unwrap_or_default(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "string_bytes_exceeds_maximum",
            raw_bytes: serde_json::to_vec(&json!({ "schema_version": long_string }))
                .unwrap_or_default(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "array_len_exceeds_maximum",
            raw_bytes: serde_json::to_vec(&json!({
                "holder_scope": { "allowed_operations": long_array }
            }))
            .unwrap_or_default(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "non_object_root_array",
            raw_bytes: b"[]".to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "unknown_root_key",
            raw_bytes: b"{\"extra\":1}".to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "unsupported_schema_version_v2",
            raw_bytes: b"{\"schema_version\":\"v2\"}".to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "unsupported_locator_merkle_stream_native",
            raw_bytes: br#"{"holder_scope":{"allowed_operations":["acquire_verified_pieces"],"allowed_object_kinds":["deployment_ciphertext"],"allowed_locator_kinds":["merkle_stream_native"],"allowed_peer_dial_policies":["global_unicast_admitted"]}}"#.to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "duplicate_capability_entry",
            raw_bytes: br#"{"holder_scope":{"allowed_operations":["acquire_verified_pieces","acquire_verified_pieces"],"allowed_object_kinds":["deployment_ciphertext"],"allowed_locator_kinds":["bittorrent_v1"],"allowed_peer_dial_policies":["global_unicast_admitted"]}}"#.to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "privileged_listen_port_80",
            raw_bytes: b"{\"listen_port\":80}".to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "upnp_forbidden_on_loopback",
            raw_bytes: b"{\"listen_interface\":\"loopback_only\",\"enable_upnp_port_mapping\":true}"
                .to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "total_peers_below_per_object",
            raw_bytes: b"{\"max_peer_connections_per_object\":64,\"max_total_peer_connections\":32}"
                .to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "backoff_ceiling_below_initial",
            raw_bytes: b"{\"retry_initial_backoff_millis\":500,\"retry_backoff_ceiling_millis\":250}"
                .to_vec(),
        },
        MalformedRqbitSettingsRegressionFixture {
            label: "backoff_ceiling_exceeds_deadline",
            raw_bytes: b"{\"call_deadline_millis\":1000,\"retry_backoff_ceiling_millis\":2000}"
                .to_vec(),
        },
    ]
}
