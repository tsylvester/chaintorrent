//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_transport_rqbit::settings`
//! public untrusted entry points (`admit_rqbit_transport_settings_json_bytes`,
//! `admit_rqbit_transport_settings`, and all five closed-identifier `try_from_name` and
//! `try_from_wire_code` admissions), seeded from `malformed_rqbit_settings_regression_fixtures`,
//! `arb_malformed_rqbit_settings_json`, and `arb_malformed_rqbit_settings_json_bytes`.
//!
//! Configuration: `-max_len=16384 -max_total_time=60 -runs=100000`, cadence: per settings-admission
//! change and milestone verification (`16_384 = 2 * MAX_SETTINGS_RAW_JSON_BYTES`, exercising both
//! pre-parse ceiling rejection and in-budget structured fuzzing; reduced failing inputs are
//! persisted in `malformed_rqbit_settings_regression_fixtures` and replayed by unit tests).

#![no_main]

use std::sync::Once;

use adapter_transport_rqbit::settings::{
    ListenInterfaceScope, ListenPortPolicy, MAX_CALL_DEADLINE_MILLIS, MAX_FIXED_LISTEN_PORT,
    MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_SETTINGS_RAW_JSON_BYTES, MAX_TOTAL_PEER_CONNECTIONS,
    MIN_CALL_DEADLINE_MILLIS, MIN_FIXED_LISTEN_PORT, MIN_PEER_CONNECTIONS_PER_OBJECT,
    MIN_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_TOTAL_PEER_CONNECTIONS, PeerEncryptionPolicy, RqbitSettingField, RqbitSettingsDomain,
    RqbitSettingsSchemaVersion, RqbitTransportSettings, RqbitTransportSettingsError,
    admit_rqbit_transport_settings, admit_rqbit_transport_settings_json_bytes,
    arb_malformed_rqbit_settings_json, arb_malformed_rqbit_settings_json_bytes,
    malformed_rqbit_settings_regression_fixtures,
};
use libfuzzer_sys::fuzz_target;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = MAX_SETTINGS_RAW_JSON_BYTES.saturating_mul(2);

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_refusal_invariants(error: &RqbitTransportSettingsError) {
    assert!(!error.to_string().is_empty());
}

fn assert_admitted_invariants(admitted: &RqbitTransportSettings) {
    assert!(
        (MIN_PEER_CONNECTIONS_PER_OBJECT..=MAX_PEER_CONNECTIONS_PER_OBJECT)
            .contains(&admitted.max_peer_connections_per_object())
    );
    assert!(
        (MIN_TOTAL_PEER_CONNECTIONS..=MAX_TOTAL_PEER_CONNECTIONS)
            .contains(&admitted.max_total_peer_connections())
    );
    assert!(admitted.max_total_peer_connections() >= admitted.max_peer_connections_per_object());
    assert!(
        (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&admitted.call_deadline_millis())
    );
    assert!(
        (MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
            .contains(&admitted.retry_initial_backoff_millis())
    );
    assert!(
        (MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
            .contains(&admitted.retry_backoff_ceiling_millis())
    );
    assert!(admitted.retry_backoff_ceiling_millis() >= admitted.retry_initial_backoff_millis());
    assert!(admitted.retry_backoff_ceiling_millis() <= admitted.call_deadline_millis());
    assert!((MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS).contains(&admitted.max_retry_attempts()));
    if let ListenPortPolicy::FixedPort { port } = admitted.listen_port() {
        assert!((MIN_FIXED_LISTEN_PORT..=MAX_FIXED_LISTEN_PORT).contains(&port));
    }
    if admitted.listen_interface() == ListenInterfaceScope::LoopbackOnly {
        assert!(!admitted.enable_upnp_port_mapping());
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        for fixture in malformed_rqbit_settings_regression_fixtures() {
            let result = admit_rqbit_transport_settings_json_bytes(&fixture.raw_bytes);
            assert!(
                result.is_err(),
                "regression fixture admitted: {}",
                fixture.label
            );
            if let Err(error) = result {
                assert_refusal_invariants(&error);
            }
        }
        let mut runner = TestRunner::new_with_rng(
            ProptestConfig {
                cases: 32,
                failure_persistence: None,
                ..ProptestConfig::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5A_u8; 32]),
        );
        let json_run = runner.run(&arb_malformed_rqbit_settings_json(), |doc| {
            let result = admit_rqbit_transport_settings(&doc);
            proptest::prop_assert!(result.is_err());
            Ok(())
        });
        assert!(
            json_run.is_ok(),
            "seeded malformed JSON admitted: {json_run:?}"
        );
        let bytes_run = runner.run(&arb_malformed_rqbit_settings_json_bytes(), |raw| {
            let result = admit_rqbit_transport_settings_json_bytes(&raw);
            proptest::prop_assert!(result.is_err());
            Ok(())
        });
        assert!(
            bytes_run.is_ok(),
            "seeded malformed JSON bytes admitted: {bytes_run:?}"
        );
    });
}

fn exercise_closed_identifiers(raw: &[u8]) {
    if let Some(&wire_code) = raw.first() {
        assert_eq!(
            RqbitSettingsDomain::try_from_wire_code(wire_code),
            RqbitSettingsDomain::try_from(wire_code)
        );
        assert_eq!(
            RqbitSettingsSchemaVersion::try_from_wire_code(wire_code),
            RqbitSettingsSchemaVersion::try_from(wire_code)
        );
        assert_eq!(
            RqbitSettingField::try_from_wire_code(wire_code),
            RqbitSettingField::try_from(wire_code)
        );
        assert_eq!(
            ListenInterfaceScope::try_from_wire_code(wire_code),
            ListenInterfaceScope::try_from(wire_code)
        );
        assert_eq!(
            PeerEncryptionPolicy::try_from_wire_code(wire_code),
            PeerEncryptionPolicy::try_from(wire_code)
        );
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return;
    };
    assert_eq!(
        RqbitSettingsDomain::try_from_name(text),
        RqbitSettingsDomain::try_from(text)
    );
    assert_eq!(
        RqbitSettingsSchemaVersion::try_from_name(text),
        RqbitSettingsSchemaVersion::try_from(text)
    );
    assert_eq!(
        RqbitSettingField::try_from_name(text),
        RqbitSettingField::try_from(text)
    );
    assert_eq!(
        ListenInterfaceScope::try_from_name(text),
        ListenInterfaceScope::try_from(text)
    );
    assert_eq!(
        PeerEncryptionPolicy::try_from_name(text),
        PeerEncryptionPolicy::try_from(text)
    );
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_identifiers(bounded);

    match admit_rqbit_transport_settings_json_bytes(bounded) {
        Ok(admitted) => assert_admitted_invariants(&admitted),
        Err(error) => assert_refusal_invariants(&error),
    }
    if let Ok(document) = serde_json::from_slice::<serde_json::Value>(bounded) {
        match admit_rqbit_transport_settings(&document) {
            Ok(admitted) => assert_admitted_invariants(&admitted),
            Err(error) => assert_refusal_invariants(&error),
        }
    }
});
