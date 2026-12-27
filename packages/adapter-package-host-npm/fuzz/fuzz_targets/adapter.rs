//! Coverage-guided `libfuzzer-sys` fuzz target for `adapter_package_host_npm::adapter` loopback HTTP/1.1 wire parsing, `LoopbackRegistryProduct` raw-request admission, `LoopbackRegistryRoute` parsing, and `Resolutions` `V1` index decoding (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60` (bounded per-input length and run duration).

#![no_main]

use adapter_package_host_npm::adapter::{
    ParseLoopbackHttpRequestParams, arb_malformed_loopback_http_request_bytes,
    decode_resolution_index_entry, encode_resolution_index_entry, parse_loopback_http_request,
};
use libfuzzer_sys::fuzz_target;
use package_host_port::declaration::{
    DecodeLoopbackRegistryParams, LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    LoopbackRegistryRoute, PackageHostAuthorityScope, PackageNamespaceIdentifier,
    PreParseRequestCeiling, PreParseRequestCeilingConstructorParams, RawLoopbackRequestParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;
const FUZZ_CEILING_BYTES: u32 = 1_024;

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn exercise_http_and_routes(data: &[u8], seed: &[u8; 32]) {
    let Ok(ceiling) = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
        max_bytes: FUZZ_CEILING_BYTES,
    }) else {
        return;
    };
    let parse_params = ParseLoopbackHttpRequestParams {
        pre_parse_ceiling: ceiling,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        namespace: PackageNamespaceIdentifier::Npm,
    };

    if let Ok(product) = parse_loopback_http_request(parse_params, data) {
        let decoded = product.decode_receipt(DecodeLoopbackRegistryParams {
            accepted_form: product.form_descriptor(),
        });
        assert!(decoded.is_ok());
    }

    let form_descriptor = LoopbackRegistryFormDescriptor::InboundRequest {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        pre_parse_ceiling: ceiling,
    };
    if let Ok(product) = LoopbackRegistryProduct::try_from_raw_request(RawLoopbackRequestParams {
        form_descriptor,
        raw_bytes: data,
    }) {
        let decoded = product.decode_receipt(DecodeLoopbackRegistryParams {
            accepted_form: form_descriptor,
        });
        assert!(decoded.is_ok());
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = LoopbackRegistryRoute::try_from_request_target(text);
    }

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_malformed_loopback_http_request_bytes(FUZZ_CEILING_BYTES)
        .new_tree(&mut runner)
    {
        assert!(parse_loopback_http_request(parse_params, &tree.current()).is_err());
    }
}

fn exercise_resolution_index_codec(data: &[u8]) {
    if let Ok(entry) = decode_resolution_index_entry(data) {
        let reencoded = encode_resolution_index_entry(&entry);
        assert!(reencoded.is_ok());
        if let Ok(canonical_bytes) = reencoded {
            assert_eq!(canonical_bytes.as_slice(), data);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_http_and_routes(bounded, &seed);
    exercise_resolution_index_codec(bounded);
});
