//! Multi-sample seeded `proptest` JSON-RPC response generators and persisted fuzz regression fixtures for [`super`].

use proptest::prelude::{Strategy, any, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    BaseRpcResponseBytesStrategy, BaseRpcTransportFuzzRegressionCase, JSON_RPC_VERSION_LITERAL,
    MAX_RPC_RESPONSE_BYTES, MAX_RPC_RESPONSE_JSON_DEPTH, MAX_RPC_RESPONSE_OBJECT_KEYS,
};

/// Generates valid JSON-RPC `2.0` response byte payloads matching `expected_request_id`.
pub fn arb_valid_json_rpc_response_bytes(expected_request_id: u64) -> BaseRpcResponseBytesStrategy {
    prop_oneof![
        any::<u64>().prop_map(move |block_num| {
            format!(
                r#"{{"jsonrpc":"{JSON_RPC_VERSION_LITERAL}","id":{expected_request_id},"result":"0x{block_num:x}"}}"#
            )
            .into_bytes()
        }),
        any::<bool>().prop_map(move |flag| {
            format!(
                r#"{{"jsonrpc":"{JSON_RPC_VERSION_LITERAL}","id":{expected_request_id},"result":{flag}}}"#
            )
            .into_bytes()
        }),
        proptest::collection::vec(any::<u32>(), 0..=8).prop_map(move |items| {
            let payload = json!({
                "jsonrpc": JSON_RPC_VERSION_LITERAL,
                "id": expected_request_id,
                "result": items,
            });
            serde_json::to_vec(&payload).unwrap_or_default()
        }),
        proptest::collection::vec(("[a-z]{1,8}", any::<u64>()), 0..=6).prop_map(move |entries| {
            let mut obj = Map::new();
            for (k, v) in entries {
                obj.insert(k, Value::from(v));
            }
            let payload = json!({
                "jsonrpc": JSON_RPC_VERSION_LITERAL,
                "id": expected_request_id,
                "result": Value::Object(obj),
            });
            serde_json::to_vec(&payload).unwrap_or_default()
        }),
    ]
    .boxed()
}

/// Generates malformed, mismatched, oversized, deeply nested, key-flooded, or protocol-error JSON-RPC response bytes that must fail closed under [`super::decode_json_rpc_response_bytes`].
pub fn arb_malformed_json_rpc_response_bytes(
    expected_request_id: u64,
) -> BaseRpcResponseBytesStrategy {
    let wrong_id = expected_request_id.checked_add(1).unwrap_or(0);
    prop_oneof![
        // Malformed syntax
        proptest::collection::vec(any::<u8>(), 0..=64).prop_map(|mut raw| {
            raw.insert(0, b'{');
            raw.push(b':');
            raw
        }),
        // Non-object root
        proptest::collection::vec(any::<u8>(), 0..=8)
            .prop_map(|items| serde_json::to_vec(&items).unwrap_or_else(|_| b"[]".to_vec())),
        // Wrong jsonrpc version
        "[0-9]{1,3}".prop_map(move |bad_ver| {
            format!(r#"{{"jsonrpc":"1.{bad_ver}","id":{expected_request_id},"result":"0x1"}}"#)
                .into_bytes()
        }),
        // Mismatched correlation id
        any::<u64>().prop_map(move |offset| {
            let candidate = wrong_id.wrapping_add(offset);
            let bad_id = if candidate == expected_request_id {
                expected_request_id.wrapping_add(1)
            } else {
                candidate
            };
            format!(r#"{{"jsonrpc":"2.0","id":{bad_id},"result":"0x1"}}"#).into_bytes()
        }),
        // Both result and error present
        any::<i32>().prop_map(move |code| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{expected_request_id},"result":"0x1","error":{{"code":{code},"message":"ambiguous"}}}}"#
            )
            .into_bytes()
        }),
        // Neither result nor error present
        proptest::strategy::Just(
            format!(r#"{{"jsonrpc":"2.0","id":{expected_request_id}}}"#).into_bytes()
        ),
        // JSON-RPC error object
        any::<i32>().prop_map(move |code| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{expected_request_id},"error":{{"code":{code},"message":"execution reverted"}}}}"#
            )
            .into_bytes()
        }),
        // Exceeding MAX_RPC_RESPONSE_JSON_DEPTH
        (1_usize..=4_usize).prop_map(move |extra_depth| {
            let depth = MAX_RPC_RESPONSE_JSON_DEPTH.saturating_add(extra_depth);
            let mut s = format!(r#"{{"jsonrpc":"2.0","id":{expected_request_id},"result":"#);
            for _ in 0..depth {
                s.push('[');
            }
            s.push('1');
            for _ in 0..depth {
                s.push(']');
            }
            s.push('}');
            s.into_bytes()
        }),
        // Exceeding MAX_RPC_RESPONSE_OBJECT_KEYS
        (1_usize..=4_usize).prop_map(move |extra_keys| {
            let total_keys = MAX_RPC_RESPONSE_OBJECT_KEYS.saturating_add(extra_keys);
            let mut obj = Map::new();
            for index in 0..total_keys {
                obj.insert(format!("k{index}"), Value::from(index));
            }
            let payload = json!({
                "jsonrpc": JSON_RPC_VERSION_LITERAL,
                "id": expected_request_id,
                "result": Value::Object(obj),
            });
            serde_json::to_vec(&payload).unwrap_or_default()
        }),
    ]
    .boxed()
}

/// Persisted minimal-failing fuzz regression fixtures replayed by unit tests and `fuzz/fuzz_targets/rpc_transport.rs` (`XA-01@v2`).
#[must_use]
pub fn base_rpc_transport_fuzz_regression_cases() -> Vec<BaseRpcTransportFuzzRegressionCase> {
    let mut deep_nested = String::from(r#"{"jsonrpc":"2.0","id":1,"result":"#);
    for _ in 0..=MAX_RPC_RESPONSE_JSON_DEPTH {
        deep_nested.push('[');
    }
    deep_nested.push('0');
    for _ in 0..=MAX_RPC_RESPONSE_JSON_DEPTH {
        deep_nested.push(']');
    }
    deep_nested.push('}');

    let mut oversized = vec![b' '; MAX_RPC_RESPONSE_BYTES.saturating_add(1)];
    if let Some(first) = oversized.first_mut() {
        *first = b'{';
    }
    if let Some(last) = oversized.last_mut() {
        *last = b'}';
    }

    vec![
        BaseRpcTransportFuzzRegressionCase {
            raw_input: Vec::new(),
        },
        BaseRpcTransportFuzzRegressionCase {
            raw_input: b"[]".to_vec(),
        },
        BaseRpcTransportFuzzRegressionCase {
            raw_input: br#"{"jsonrpc":"1.0","id":1,"result":"0x1"}"#.to_vec(),
        },
        BaseRpcTransportFuzzRegressionCase {
            raw_input: br#"{"jsonrpc":"2.0","id":"1","result":"0x1"}"#.to_vec(),
        },
        BaseRpcTransportFuzzRegressionCase {
            raw_input: br#"{"jsonrpc":"2.0","id":1}"#.to_vec(),
        },
        BaseRpcTransportFuzzRegressionCase {
            raw_input: br#"{"jsonrpc":"2.0","id":1,"result":"0x1","error":{"code":-32000}}"#
                .to_vec(),
        },
        BaseRpcTransportFuzzRegressionCase {
            raw_input: br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"internal"}}"#
                .to_vec(),
        },
        BaseRpcTransportFuzzRegressionCase {
            raw_input: deep_nested.into_bytes(),
        },
        BaseRpcTransportFuzzRegressionCase {
            raw_input: oversized,
        },
    ]
}
