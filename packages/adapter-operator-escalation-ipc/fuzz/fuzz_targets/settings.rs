//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_operator_escalation_ipc::settings` public and `test-support` untrusted JSON, endpoint, bounds, and closed-set admissions (`XA-04`, `RO-05`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length and run/duration budget; seeded from `arb_malformed_ipc_operator_escalation_settings_json`, with reduced failing inputs persisted as `IpcOperatorEscalationSettingsRegressionCase` fixtures replayed by unit tests).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_operator_escalation_ipc::settings::{
    AdmitIpcOperatorEscalationSettingsDepsOverrides,
    AdmitIpcOperatorEscalationSettingsParamsOverrides, EscalationSinkEndpoint,
    EscalationSinkEndpointParams, EscalationSinkTransportKind, IpcOperatorEscalationSettings,
    IpcOperatorEscalationSettingsDomain, IpcOperatorEscalationSettingsField,
    IpcOperatorEscalationSettingsParams, IpcOperatorEscalationSettingsSchemaVersion,
    MAX_ESCALATION_ALERT_FRAME_BYTES, MAX_ESCALATION_CALL_DEADLINE_MILLIS,
    MAX_ESCALATION_RECEIPT_FRAME_BYTES, MAX_UNIX_SOCKET_ENDPOINT_BYTES,
    MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES, MIN_ESCALATION_ALERT_FRAME_BYTES,
    MIN_ESCALATION_CALL_DEADLINE_MILLIS, MIN_ESCALATION_RECEIPT_FRAME_BYTES,
    MIN_UNIX_SOCKET_ENDPOINT_BYTES, MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES, SettingsJsonValueKind,
    admit_ipc_operator_escalation_settings, arb_ipc_operator_escalation_settings_json,
    arb_malformed_ipc_operator_escalation_settings_json,
    build_admit_ipc_operator_escalation_settings_deps,
    build_admit_ipc_operator_escalation_settings_params,
    build_unix_socket_escalation_sink_endpoint, ipc_operator_escalation_settings_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use operator_escalation_port::declaration::OperatorEscalationIdentifier;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xE5_u8; 32];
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
        let deps = build_admit_ipc_operator_escalation_settings_deps(
            AdmitIpcOperatorEscalationSettingsDepsOverrides::default(),
        );
        let params = build_admit_ipc_operator_escalation_settings_params(
            AdmitIpcOperatorEscalationSettingsParamsOverrides::default(),
        );
        for case in ipc_operator_escalation_settings_regression_cases() {
            if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&case.raw_json_bytes) {
                assert!(admit_ipc_operator_escalation_settings(&deps, params, parsed).is_err());
            }
        }
    });
}

fn exercise_closed_enums(raw: &[u8]) {
    if let Some(&first_byte) = raw.first() {
        assert_eq!(
            IpcOperatorEscalationSettingsDomain::try_from_wire_code(first_byte),
            IpcOperatorEscalationSettingsDomain::try_from(first_byte),
        );
        assert_eq!(
            IpcOperatorEscalationSettingsSchemaVersion::try_from_wire_code(first_byte),
            IpcOperatorEscalationSettingsSchemaVersion::try_from(first_byte),
        );
        assert_eq!(
            EscalationSinkTransportKind::try_from_wire_code(first_byte),
            EscalationSinkTransportKind::try_from(first_byte),
        );
        assert_eq!(
            IpcOperatorEscalationSettingsField::try_from_wire_code(first_byte),
            IpcOperatorEscalationSettingsField::try_from(first_byte),
        );
        assert_eq!(
            SettingsJsonValueKind::try_from_wire_code(first_byte),
            SettingsJsonValueKind::try_from(first_byte),
        );
    }

    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            IpcOperatorEscalationSettingsDomain::try_from_name(text),
            IpcOperatorEscalationSettingsDomain::try_from(text),
        );
        assert_eq!(
            IpcOperatorEscalationSettingsSchemaVersion::try_from_name(text),
            IpcOperatorEscalationSettingsSchemaVersion::try_from(text),
        );
        assert_eq!(
            EscalationSinkTransportKind::try_from_name(text),
            EscalationSinkTransportKind::try_from(text),
        );
        assert_eq!(
            IpcOperatorEscalationSettingsField::try_from_name(text),
            IpcOperatorEscalationSettingsField::try_from(text),
        );
        assert_eq!(
            SettingsJsonValueKind::try_from_name(text),
            SettingsJsonValueKind::try_from(text),
        );
    }
}

fn exercise_endpoint_and_bounds(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        for transport in EscalationSinkTransportKind::ALL {
            let outcome = EscalationSinkEndpoint::try_new(EscalationSinkEndpointParams {
                transport,
                address: text.to_owned(),
            });
            match outcome {
                Ok(endpoint) => {
                    assert_eq!(endpoint.transport(), transport);
                    assert_eq!(endpoint.address(), text);
                }
                Err(error) => {
                    assert!(!error.to_string().is_empty());
                    assert!(error.source().is_none());
                }
            }
        }
    }

    if raw.len() >= 16 {
        let alert = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
        let receipt = usize::from(u16::from_le_bytes([raw[2], raw[3]]));
        let deadline = u64::from_le_bytes([
            raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
        ]);
        let outcome = IpcOperatorEscalationSettings::try_new(IpcOperatorEscalationSettingsParams {
            schema_version: IpcOperatorEscalationSettingsSchemaVersion::V1,
            sink_endpoint: build_unix_socket_escalation_sink_endpoint(),
            max_alert_frame_bytes: alert,
            max_receipt_frame_bytes: receipt,
            call_deadline_millis: deadline,
        });
        let expected_ok = (MIN_ESCALATION_ALERT_FRAME_BYTES..=MAX_ESCALATION_ALERT_FRAME_BYTES)
            .contains(&alert)
            && (MIN_ESCALATION_RECEIPT_FRAME_BYTES..=MAX_ESCALATION_RECEIPT_FRAME_BYTES)
                .contains(&receipt)
            && (MIN_ESCALATION_CALL_DEADLINE_MILLIS..=MAX_ESCALATION_CALL_DEADLINE_MILLIS)
                .contains(&deadline);
        assert_eq!(outcome.is_ok(), expected_ok);
    }
}

fn exercise_json_admission(document: serde_json::Value) {
    let deps = build_admit_ipc_operator_escalation_settings_deps(
        AdmitIpcOperatorEscalationSettingsDepsOverrides::default(),
    );
    let params = build_admit_ipc_operator_escalation_settings_params(
        AdmitIpcOperatorEscalationSettingsParamsOverrides::default(),
    );

    match admit_ipc_operator_escalation_settings(&deps, params, document) {
        Ok(admitted) => {
            let settings = admitted.settings;
            assert_eq!(
                settings.member_identifier(),
                OperatorEscalationIdentifier::Ipc
            );
            assert_eq!(
                settings.schema_version(),
                IpcOperatorEscalationSettingsSchemaVersion::V1
            );
            match settings.sink_endpoint().transport() {
                EscalationSinkTransportKind::UnixDomainSocket => {
                    assert!(
                        (MIN_UNIX_SOCKET_ENDPOINT_BYTES..=MAX_UNIX_SOCKET_ENDPOINT_BYTES)
                            .contains(&settings.sink_endpoint().address().len())
                    );
                }
                EscalationSinkTransportKind::WindowsNamedPipe => {
                    assert!(
                        (MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES
                            ..=MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES)
                            .contains(&settings.sink_endpoint().address().len())
                    );
                }
            }
            assert!(
                (MIN_ESCALATION_ALERT_FRAME_BYTES..=MAX_ESCALATION_ALERT_FRAME_BYTES)
                    .contains(&settings.max_alert_frame_bytes())
            );
            assert!(
                (MIN_ESCALATION_RECEIPT_FRAME_BYTES..=MAX_ESCALATION_RECEIPT_FRAME_BYTES)
                    .contains(&settings.max_receipt_frame_bytes())
            );
            assert!(
                (MIN_ESCALATION_CALL_DEADLINE_MILLIS..=MAX_ESCALATION_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline_millis())
            );
        }
        Err(error) => {
            assert!(!error.to_string().is_empty());
            assert!(error.source().is_none());
        }
    }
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
    if let Ok(tree) = arb_malformed_ipc_operator_escalation_settings_json().new_tree(&mut runner) {
        let deps = build_admit_ipc_operator_escalation_settings_deps(
            AdmitIpcOperatorEscalationSettingsDepsOverrides::default(),
        );
        let params = build_admit_ipc_operator_escalation_settings_params(
            AdmitIpcOperatorEscalationSettingsParamsOverrides::default(),
        );
        let malformed = tree.current();
        assert!(admit_ipc_operator_escalation_settings(&deps, params, malformed).is_err());
    }
    if let Ok(tree) = arb_ipc_operator_escalation_settings_json().new_tree(&mut runner) {
        let deps = build_admit_ipc_operator_escalation_settings_deps(
            AdmitIpcOperatorEscalationSettingsDepsOverrides::default(),
        );
        let params = build_admit_ipc_operator_escalation_settings_params(
            AdmitIpcOperatorEscalationSettingsParamsOverrides::default(),
        );
        let valid = tree.current();
        assert!(admit_ipc_operator_escalation_settings(&deps, params, valid).is_ok());
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
    exercise_closed_enums(bounded);
    exercise_endpoint_and_bounds(bounded);
    if let Ok(document) = serde_json::from_slice::<serde_json::Value>(bounded) {
        exercise_json_admission(document);
    }
});
