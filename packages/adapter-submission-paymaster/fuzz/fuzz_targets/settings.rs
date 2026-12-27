//! Coverage-guided `libfuzzer-sys` fuzz target for `adapter_submission_paymaster::settings` untrusted boundary intakes (`XA-01`, `XA-11`, `RO-01`, `RO-02`, `X33`, `LC-10`, `LC-13`, `LC07`).

#![no_main]

use adapter_submission_paymaster::settings::{
    PaymasterEndpointUrl, PaymasterEndpointUrlConstructorParams, PaymasterSettingKey,
    PaymasterSettingsDomain, PaymasterSettingsSchemaVersion, admit_paymaster_settings_from_bytes,
    arb_malformed_paymaster_settings_bytes, arb_paymaster_submission_settings_json,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(cell) = seed.get_mut(slot) {
            *cell ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn exercise_identifiers_and_url(data: &[u8]) {
    for &byte in data.iter().take(16) {
        if let Ok(domain) = PaymasterSettingsDomain::try_from_wire_code(byte) {
            assert_eq!(domain.wire_code(), byte);
        }
        if let Ok(version) = PaymasterSettingsSchemaVersion::try_from_wire_code(byte) {
            assert_eq!(version.wire_code(), byte);
        }
        if let Ok(key) = PaymasterSettingKey::try_from_wire_code(byte) {
            assert_eq!(key.wire_code(), byte);
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(domain) = PaymasterSettingsDomain::try_from_name(text) {
            assert_eq!(domain.name(), text);
        }
        if let Ok(version) = PaymasterSettingsSchemaVersion::try_from_name(text) {
            assert_eq!(version.name(), text);
        }
        if let Ok(key) = PaymasterSettingKey::try_from_name(text) {
            assert_eq!(key.name(), text);
        }
        if let Ok(url) = PaymasterEndpointUrl::try_new(PaymasterEndpointUrlConstructorParams {
            raw_url: text.to_owned(),
        }) {
            assert!(url.as_str().starts_with("https://"));
            assert!(url.port() >= 1);
        }
    }
}

fn exercise_seeded_generators(data: &[u8]) {
    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    if let Ok(tree) = arb_paymaster_submission_settings_json().new_tree(&mut runner) {
        let valid_bytes = tree.current();
        assert!(admit_paymaster_settings_from_bytes(&valid_bytes).is_ok());
    }
    if let Ok(tree) = arb_malformed_paymaster_settings_bytes().new_tree(&mut runner) {
        let bad_bytes = tree.current();
        assert!(admit_paymaster_settings_from_bytes(&bad_bytes).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = admit_paymaster_settings_from_bytes(data);
    exercise_identifiers_and_url(data);
    exercise_seeded_generators(data);
});
