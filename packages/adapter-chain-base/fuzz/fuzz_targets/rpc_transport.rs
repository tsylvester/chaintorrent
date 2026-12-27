//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_chain_base::rpc_transport` untrusted JSON-RPC response decoding, HTTP/TLS classification, and closed-set `try_from_name`/`try_from_wire_code` admissions (`XA-01@v2`, `XA-10@v3`, `XA-11@v2`).
//!
//! Configuration: `-max_len=2097216 -runs=65536 -max_total_time=60` (bounded per-input length `MAX_FUZZ_INPUT_BYTES` strictly exceeding `MAX_RPC_RESPONSE_BYTES`, seeded from `arb_malformed_json_rpc_response_bytes`, with reduced failing inputs persisted as `BaseRpcTransportFuzzRegressionCase` fixtures replayed by unit tests).

#![no_main]

use std::sync::Once;

use adapter_chain_base::rpc_transport::{
    BaseHttpRetryDisposition, BaseJsonRpcMethod, BaseRpcBlockTag, BaseRpcTransportDomain,
    BaseTlsNegotiationVerdict, DEFAULT_TEST_RPC_REQUEST_ID, DecodeJsonRpcResponseParamsOverrides,
    MAX_FUZZ_INPUT_BYTES, arb_malformed_json_rpc_response_bytes, arb_valid_json_rpc_response_bytes,
    base_rpc_transport_fuzz_regression_cases, build_decode_json_rpc_response_params,
    classify_http_status, classify_tls_negotiation, decode_json_rpc_response_bytes,
};
use adapter_chain_base::settings::BaseEndpointRole;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5A_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let params =
            build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides::default());
        for case in base_rpc_transport_fuzz_regression_cases() {
            assert!(decode_json_rpc_response_bytes(params, &case.raw_input).is_err());
        }
    });
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let params =
        build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides::default());

    if let Ok(tree) =
        arb_malformed_json_rpc_response_bytes(DEFAULT_TEST_RPC_REQUEST_ID).new_tree(&mut runner)
    {
        let raw = tree.current();
        assert!(decode_json_rpc_response_bytes(params, &raw).is_err());
    }
    if let Ok(tree) =
        arb_valid_json_rpc_response_bytes(DEFAULT_TEST_RPC_REQUEST_ID).new_tree(&mut runner)
    {
        let raw = tree.current();
        assert!(decode_json_rpc_response_bytes(params, &raw).is_ok());
    }
}

fn exercise_closed_identifiers(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            BaseRpcTransportDomain::try_from_name(text),
            BaseRpcTransportDomain::try_from(text),
        );
        assert_eq!(
            BaseJsonRpcMethod::try_from_name(text),
            BaseJsonRpcMethod::try_from(text),
        );
        assert_eq!(
            BaseRpcBlockTag::try_from_name(text),
            BaseRpcBlockTag::try_from(text),
        );
        assert_eq!(
            BaseHttpRetryDisposition::try_from_name(text),
            BaseHttpRetryDisposition::try_from(text),
        );
        assert_eq!(
            BaseTlsNegotiationVerdict::try_from_name(text),
            BaseTlsNegotiationVerdict::try_from(text),
        );
    }
    if let Some(&first_byte) = raw.first() {
        assert_eq!(
            BaseRpcTransportDomain::try_from_wire_code(first_byte),
            BaseRpcTransportDomain::try_from(first_byte),
        );
        assert_eq!(
            BaseJsonRpcMethod::try_from_wire_code(first_byte),
            BaseJsonRpcMethod::try_from(first_byte),
        );
        assert_eq!(
            BaseRpcBlockTag::try_from_wire_code(first_byte),
            BaseRpcBlockTag::try_from(first_byte),
        );
        assert_eq!(
            BaseHttpRetryDisposition::try_from_wire_code(first_byte),
            BaseHttpRetryDisposition::try_from(first_byte),
        );
        assert_eq!(
            BaseTlsNegotiationVerdict::try_from_wire_code(first_byte),
            BaseTlsNegotiationVerdict::try_from(first_byte),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
    exercise_closed_identifiers(bounded);

    let params =
        build_decode_json_rpc_response_params(DecodeJsonRpcResponseParamsOverrides::default());
    let _ = decode_json_rpc_response_bytes(params, bounded);

    if let Some((&first, rest)) = bounded.split_first() {
        let role = if first & 1 == 0 {
            BaseEndpointRole::QuorumRpc
        } else {
            BaseEndpointRole::ArchiveHistory
        };
        let status_code = rest
            .first()
            .copied()
            .map_or(u16::from(first), |second| u16::from_le_bytes([first, second]));
        let _ = classify_http_status(role, status_code, 1_u8);

        let verdict_idx = usize::from(first)
            .checked_rem(BaseTlsNegotiationVerdict::ALL.len())
            .unwrap_or(0);
        if let Some(&verdict) = BaseTlsNegotiationVerdict::ALL.get(verdict_idx) {
            let outcome = classify_tls_negotiation(role, verdict);
            if verdict == BaseTlsNegotiationVerdict::AdmittedPqHybrid {
                assert!(outcome.is_ok());
            } else {
                assert!(outcome.is_err());
            }
        }
    }
});
