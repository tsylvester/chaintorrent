//! Unit and property tests for [`super::decode_json_rpc_response_bytes`] and persisted fuzz regression replay.

#![allow(clippy::expect_used)]

use proptest::prelude::*;
use serde_json::{Map, Value, json};

use crate::error::{BaseChainErrorDetail, BaseRpcTransportReason};
use crate::settings::BaseEndpointRole;

use super::{
    DEFAULT_TEST_RPC_REQUEST_ID, DecodeJsonRpcResponseParamsOverrides, MAX_RPC_RESPONSE_BYTES,
    MAX_RPC_RESPONSE_JSON_DEPTH, MAX_RPC_RESPONSE_OBJECT_KEYS, MAX_RPC_RESPONSE_STRING_BYTES,
    arb_malformed_json_rpc_response_bytes, arb_valid_json_rpc_response_bytes,
    base_rpc_transport_fuzz_regression_cases, build_decode_json_rpc_response_params,
    decode_json_rpc_response_bytes,
};

// Covers: XA-01@v2, BRANCH-DECODE-RESPONSE-INVALID-CEILING-OR-OVERSIZED
// Contract: decode_json_rpc_response_bytes refuses zero ceiling, over-MAX ceiling, and raw_bytes exceeding max_response_bytes ahead of JSON parsing.
// Arrange: zero max_response_bytes, MAX_RPC_RESPONSE_BYTES + 1, and a valid JSON payload exceeding a tight 16-byte ceiling.
// Act: invoke decode_json_rpc_response_bytes for all three cases.
// Assert: every case returns Err(BaseChainErrorDetail::RpcTransport { reason: ResponsePayloadOversized, .. }).
#[test]
fn decode_response_refuses_invalid_ceiling_or_oversized_payload() {
    // Arrange
    let valid_bytes = br#"{"jsonrpc":"2.0","id":1,"result":"0x2105"}"#;
    let zero_ceiling =
        build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides {
            max_response_bytes: Some(0_usize),
            ..Default::default()
        });
    let over_max = build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides {
        max_response_bytes: Some(MAX_RPC_RESPONSE_BYTES.saturating_add(1)),
        ..Default::default()
    });
    let tight = build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides {
        max_response_bytes: Some(16_usize),
        ..Default::default()
    });

    // Act
    let zero_res = decode_json_rpc_response_bytes(zero_ceiling, valid_bytes);
    let over_res = decode_json_rpc_response_bytes(over_max, valid_bytes);
    let tight_res = decode_json_rpc_response_bytes(tight, valid_bytes);

    // Assert
    assert_eq!(
        zero_res,
        Err(Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role: BaseEndpointRole::QuorumRpc,
            reason: BaseRpcTransportReason::ResponsePayloadOversized,
            attempts_made: 1_u8,
            http_status_code: zero_ceiling.http_status_code,
            json_rpc_code: None,
        }))
    );
    assert_eq!(
        over_res,
        Err(Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role: BaseEndpointRole::QuorumRpc,
            reason: BaseRpcTransportReason::ResponsePayloadOversized,
            attempts_made: 1_u8,
            http_status_code: over_max.http_status_code,
            json_rpc_code: None,
        }))
    );
    assert_eq!(
        tight_res,
        Err(Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role: BaseEndpointRole::QuorumRpc,
            reason: BaseRpcTransportReason::ResponsePayloadOversized,
            attempts_made: 1_u8,
            http_status_code: tight.http_status_code,
            json_rpc_code: None,
        }))
    );
}

// Covers: XA-01@v2, BRANCH-DECODE-RESPONSE-MALFORMED-JSON-OR-LIMITS
// Contract: decode_json_rpc_response_bytes refuses invalid JSON syntax, non-object roots, depth > MAX_RPC_RESPONSE_JSON_DEPTH, object keys > MAX_RPC_RESPONSE_OBJECT_KEYS, and strings > MAX_RPC_RESPONSE_STRING_BYTES.
// Arrange: malformed JSON, array root, over-depth nested array, over-key object, and over-length string response payloads.
// Act: invoke decode_json_rpc_response_bytes on each fixture.
// Assert: every case returns Err(BaseChainErrorDetail::RpcTransport { reason: JsonRpcProtocolError, json_rpc_code: None, .. }).
#[test]
fn decode_response_refuses_malformed_json_and_structural_limits() {
    // Arrange
    let params =
        build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides::default());
    let expected_err = Err(Box::new(BaseChainErrorDetail::RpcTransport {
        endpoint_role: BaseEndpointRole::QuorumRpc,
        reason: BaseRpcTransportReason::JsonRpcProtocolError,
        attempts_made: 1_u8,
        http_status_code: params.http_status_code,
        json_rpc_code: None,
    }));

    // Depth > MAX_RPC_RESPONSE_JSON_DEPTH
    let mut deep = String::from(r#"{"jsonrpc":"2.0","id":1,"result":"#);
    for _ in 0..=MAX_RPC_RESPONSE_JSON_DEPTH {
        deep.push('[');
    }
    deep.push('1');
    for _ in 0..=MAX_RPC_RESPONSE_JSON_DEPTH {
        deep.push(']');
    }
    deep.push('}');

    // Keys > MAX_RPC_RESPONSE_OBJECT_KEYS
    let mut wide_map = Map::new();
    for idx in 0..=MAX_RPC_RESPONSE_OBJECT_KEYS {
        wide_map.insert(format!("k{idx}"), Value::from(idx));
    }
    let wide_bytes = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": Value::Object(wide_map),
    }))
    .expect("wide JSON serializes");

    // String > MAX_RPC_RESPONSE_STRING_BYTES
    let huge_str = "x".repeat(MAX_RPC_RESPONSE_STRING_BYTES.saturating_add(1));
    let huge_str_bytes = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": huge_str,
    }))
    .expect("huge string JSON serializes");

    // Act & Assert
    assert_eq!(
        decode_json_rpc_response_bytes(params, b"{bad json"),
        expected_err
    );
    assert_eq!(
        decode_json_rpc_response_bytes(params, b"[1,2,3]"),
        expected_err
    );
    assert_eq!(
        decode_json_rpc_response_bytes(params, deep.as_bytes()),
        expected_err
    );
    assert_eq!(
        decode_json_rpc_response_bytes(params, &wide_bytes),
        expected_err
    );
    assert_eq!(
        decode_json_rpc_response_bytes(params, &huge_str_bytes),
        expected_err
    );
}

// Covers: XA-01@v2, BRANCH-DECODE-RESPONSE-VERSION-OR-ID-MISMATCH, BRANCH-DECODE-RESPONSE-ERROR-OBJECT-OR-AMBIGUOUS, BRANCH-DECODE-RESPONSE-VALID-RESULT
// Contract: decode_json_rpc_response_bytes refuses version/id mismatches, ambiguous result+error or empty envelopes, extracts error.code on JSON-RPC errors, and returns Ok(result) on valid responses.
// Arrange: wrong jsonrpc version, mismatched id, string id, neither result nor error, both result and error, JSON-RPC error object with code -32000, and valid JSON-RPC 2.0 response.
// Act: invoke decode_json_rpc_response_bytes on each fixture.
// Assert: mismatches/ambiguity return JsonRpcProtocolError with json_rpc_code None; error object returns json_rpc_code Some(-32000); valid response returns Ok(json!("0x2105")).
#[test]
fn decode_response_version_id_error_and_valid_result() {
    // Arrange
    let params = build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides {
        expected_request_id: Some(7_u64),
        ..Default::default()
    });
    let proto_err_none = Err(Box::new(BaseChainErrorDetail::RpcTransport {
        endpoint_role: BaseEndpointRole::QuorumRpc,
        reason: BaseRpcTransportReason::JsonRpcProtocolError,
        attempts_made: 1_u8,
        http_status_code: params.http_status_code,
        json_rpc_code: None,
    }));

    // Act & Assert
    assert_eq!(
        decode_json_rpc_response_bytes(params, br#"{"jsonrpc":"1.0","id":7,"result":"0x1"}"#),
        proto_err_none
    );
    assert_eq!(
        decode_json_rpc_response_bytes(params, br#"{"jsonrpc":"2.0","id":8,"result":"0x1"}"#),
        proto_err_none
    );
    assert_eq!(
        decode_json_rpc_response_bytes(params, br#"{"jsonrpc":"2.0","id":"7","result":"0x1"}"#),
        proto_err_none
    );
    assert_eq!(
        decode_json_rpc_response_bytes(params, br#"{"jsonrpc":"2.0","id":7}"#),
        proto_err_none
    );
    assert_eq!(
        decode_json_rpc_response_bytes(
            params,
            br#"{"jsonrpc":"2.0","id":7,"result":"0x1","error":{"code":-32000}}"#
        ),
        Err(Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role: BaseEndpointRole::QuorumRpc,
            reason: BaseRpcTransportReason::JsonRpcProtocolError,
            attempts_made: 1_u8,
            http_status_code: params.http_status_code,
            json_rpc_code: Some(-32000_i64),
        }))
    );
    assert_eq!(
        decode_json_rpc_response_bytes(
            params,
            br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"internal error"}}"#
        ),
        Err(Box::new(BaseChainErrorDetail::RpcTransport {
            endpoint_role: BaseEndpointRole::QuorumRpc,
            reason: BaseRpcTransportReason::JsonRpcProtocolError,
            attempts_made: 1_u8,
            http_status_code: params.http_status_code,
            json_rpc_code: Some(-32603_i64),
        }))
    );
    assert_eq!(
        decode_json_rpc_response_bytes(params, br#"{"jsonrpc":"2.0","id":7,"result":"0x2105"}"#),
        Ok(json!("0x2105"))
    );
}

// Covers: XA-01@v2, BRANCH-DECODE-RESPONSE-INVALID-CEILING-OR-OVERSIZED, BRANCH-DECODE-RESPONSE-MALFORMED-JSON-OR-LIMITS, BRANCH-DECODE-RESPONSE-VERSION-OR-ID-MISMATCH, BRANCH-DECODE-RESPONSE-ERROR-OBJECT-OR-AMBIGUOUS
// Contract: every persisted fuzz regression fixture is safely refused by decode_json_rpc_response_bytes without panicking.
// Arrange: base_rpc_transport_fuzz_regression_cases() and default DecodeJsonRpcResponseParams for id 1.
// Act: invoke decode_json_rpc_response_bytes on every regression case.
// Assert: every case returns Err(BaseChainErrorDetail::RpcTransport { .. }).
#[test]
fn fuzz_regression_cases_are_all_refused_safely() {
    // Arrange
    let params =
        build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides::default());
    let cases = base_rpc_transport_fuzz_regression_cases();

    // Act & Assert
    assert!(!cases.is_empty());
    for case in cases {
        let outcome = decode_json_rpc_response_bytes(params, &case.raw_input);
        assert!(matches!(
            outcome.err().as_deref(),
            Some(BaseChainErrorDetail::RpcTransport { .. })
        ));
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]

    // Covers: XA-01@v2, BRANCH-DECODE-RESPONSE-VALID-RESULT
    // Contract: every valid generated JSON-RPC 2.0 response payload decodes cleanly under decode_json_rpc_response_bytes.
    // Arrange: arb_valid_json_rpc_response_bytes(DEFAULT_TEST_RPC_REQUEST_ID).
    // Act: decode the generated response bytes.
    // Assert: decode_json_rpc_response_bytes returns Ok(_).
    #[test]
    fn proptest_valid_json_rpc_responses_decode(raw in arb_valid_json_rpc_response_bytes(DEFAULT_TEST_RPC_REQUEST_ID)) {
        // Arrange
        let params = build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides::default());

        // Act
        let outcome = decode_json_rpc_response_bytes(params, &raw);

        // Assert
        prop_assert!(outcome.is_ok());
    }

    // Covers: XA-01@v2, BRANCH-DECODE-RESPONSE-MALFORMED-JSON-OR-LIMITS, BRANCH-DECODE-RESPONSE-VERSION-OR-ID-MISMATCH, BRANCH-DECODE-RESPONSE-ERROR-OBJECT-OR-AMBIGUOUS
    // Contract: every malformed generated JSON-RPC response payload fails closed under decode_json_rpc_response_bytes.
    // Arrange: arb_malformed_json_rpc_response_bytes(DEFAULT_TEST_RPC_REQUEST_ID).
    // Act: decode the generated malformed response bytes.
    // Assert: decode_json_rpc_response_bytes returns Err(BaseChainErrorDetail::RpcTransport { .. }).
    #[test]
    fn proptest_malformed_json_rpc_responses_refuse(raw in arb_malformed_json_rpc_response_bytes(DEFAULT_TEST_RPC_REQUEST_ID)) {
        // Arrange
        let params = build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides::default());

        // Act
        let outcome = decode_json_rpc_response_bytes(params, &raw);

        // Assert
        let is_refused = matches!(
            outcome.err().as_deref(),
            Some(BaseChainErrorDetail::RpcTransport { .. })
        );
        prop_assert!(is_refused);
    }
}
