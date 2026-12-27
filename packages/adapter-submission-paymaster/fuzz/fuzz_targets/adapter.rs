//! Coverage-guided `libfuzzer-sys` fuzz target for `adapter_submission_paymaster::adapter::decode_paymaster_wire_response` (`RO-01@v3`, `LC-13@v3`, `LC07@v3`, `CR-09@v4`, `XA-04`).

#![no_main]

use adapter_submission_paymaster::adapter::{
    DecodePaymasterWireResponseDeps, PaymasterWireResponseParams,
    arb_malformed_paymaster_wire_response_bytes, decode_paymaster_wire_response,
};
use adapter_submission_paymaster::settings::DEFAULT_MAX_WIRE_RESPONSE_BYTES;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use submission_port::declaration::SubmissionOperationKind;

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5A_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(cell) = seed.get_mut(slot) {
            *cell ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn exercise_seeded_malformed_generator(data: &[u8]) {
    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let deps = DecodePaymasterWireResponseDeps {};
    let params = PaymasterWireResponseParams {
        operation: SubmissionOperationKind::SubmitIntent,
        expected_chain_namespace: Caip2ChainNamespace::Eip155,
        max_wire_response_bytes: DEFAULT_MAX_WIRE_RESPONSE_BYTES,
    };
    if let Ok(tree) = arb_malformed_paymaster_wire_response_bytes().new_tree(&mut runner) {
        let bad_bytes = tree.current();
        assert!(decode_paymaster_wire_response(&deps, params, &bad_bytes).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    let deps = DecodePaymasterWireResponseDeps {};
    for op in SubmissionOperationKind::ALL {
        for ns in [Caip2ChainNamespace::Eip155, Caip2ChainNamespace::ChainPq] {
            let params = PaymasterWireResponseParams {
                operation: op,
                expected_chain_namespace: ns,
                max_wire_response_bytes: DEFAULT_MAX_WIRE_RESPONSE_BYTES,
            };
            let _ = decode_paymaster_wire_response(&deps, params, data);
        }
    }
    exercise_seeded_malformed_generator(data);
});
