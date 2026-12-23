//! Unit tests covering closed settings enums, canonical ordering, secret-free error formatting and `Error::source`, persisted regression replay, and seeded `proptest` valid and malformed JSON suites (`XA-04`, `RO-05`).

use std::collections::BTreeSet;
use std::error::Error;

use operator_escalation_port::declaration::OperatorEscalationIdentifier;
use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    AdmitIpcOperatorEscalationSettingsDepsOverrides,
    AdmitIpcOperatorEscalationSettingsParamsOverrides, DEFAULT_ESCALATION_ALERT_FRAME_BYTES,
    DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS, DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES,
    EscalationSinkEndpointOverrides, EscalationSinkTransportKind,
    IpcOperatorEscalationSettingsDomain, IpcOperatorEscalationSettingsError,
    IpcOperatorEscalationSettingsField, IpcOperatorEscalationSettingsOverrides,
    IpcOperatorEscalationSettingsSchemaVersion, MAX_ESCALATION_ALERT_FRAME_BYTES,
    MAX_ESCALATION_CALL_DEADLINE_MILLIS, MAX_ESCALATION_RECEIPT_FRAME_BYTES,
    MAX_UNIX_SOCKET_ENDPOINT_BYTES, MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
    MIN_ESCALATION_ALERT_FRAME_BYTES, MIN_ESCALATION_CALL_DEADLINE_MILLIS,
    MIN_ESCALATION_RECEIPT_FRAME_BYTES, MIN_UNIX_SOCKET_ENDPOINT_BYTES,
    MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES, SettingsJsonValueKind,
    admit_ipc_operator_escalation_settings, arb_ipc_operator_escalation_settings_json,
    arb_malformed_ipc_operator_escalation_settings_json,
    build_admit_ipc_operator_escalation_settings_deps,
    build_admit_ipc_operator_escalation_settings_params, build_escalation_sink_endpoint,
    build_ipc_operator_escalation_settings, ipc_operator_escalation_settings_regression_cases,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_closed_enum_contract<T>(
    all: &[T],
    domain: IpcOperatorEscalationSettingsDomain,
    expected_spellings: &[&'static str],
    name_fn: fn(T) -> &'static str,
    wire_code_fn: fn(T) -> u8,
    try_name_fn: fn(&str) -> Result<T, IpcOperatorEscalationSettingsError>,
    try_code_fn: fn(u8) -> Result<T, IpcOperatorEscalationSettingsError>,
) where
    T: Copy
        + core::fmt::Debug
        + Eq
        + Ord
        + TryFrom<&'static str, Error = IpcOperatorEscalationSettingsError>
        + TryFrom<u8, Error = IpcOperatorEscalationSettingsError>,
{
    assert_eq!(all.len(), expected_spellings.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    let mut ordered = BTreeSet::new();

    for (index, (&variant, &expected_name)) in all.iter().zip(expected_spellings.iter()).enumerate()
    {
        let expected_code = u8::try_from(index.saturating_add(1)).unwrap_or(u8::MAX);
        assert_eq!(name_fn(variant), expected_name);
        assert_eq!(wire_code_fn(variant), expected_code);
        assert!(seen_names.insert(expected_name));
        assert!(seen_codes.insert(expected_code));
        assert!(ordered.insert(variant));

        assert_eq!(try_name_fn(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(try_code_fn(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }

    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    let collected: Vec<T> = ordered.into_iter().collect();
    assert_eq!(collected.as_slice(), all);

    assert_eq!(
        try_name_fn("unrecognized_boundary_spelling"),
        Err(IpcOperatorEscalationSettingsError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_boundary_spelling".to_owned(),
        }),
    );
    assert_eq!(
        T::try_from("unrecognized_boundary_spelling"),
        Err(IpcOperatorEscalationSettingsError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_boundary_spelling".to_owned(),
        }),
    );
    assert_eq!(
        try_code_fn(0_u8),
        Err(IpcOperatorEscalationSettingsError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        }),
    );
    assert_eq!(
        T::try_from(0_u8),
        Err(IpcOperatorEscalationSettingsError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        }),
    );
    assert_eq!(
        try_code_fn(u8::MAX),
        Err(IpcOperatorEscalationSettingsError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        }),
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(IpcOperatorEscalationSettingsError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        }),
    );
}

/// Covers: XA-04, RO-05, BRANCH-CLOSED-ENUM-NAME-SPELLING, BRANCH-CLOSED-ENUM-WIRE-CODE, BRANCH-CLOSED-ENUM-TRY-FROM-NAME-ADMITTED, BRANCH-CLOSED-ENUM-TRY-FROM-NAME-REFUSED, BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-ADMITTED, BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-REFUSED, BRANCH-CLOSED-SET-ORDER
/// Contract: all five closed settings enums expose strictly ascending ALL arrays, distinct canonical snake-case names and nonzero wire codes 1..=N, exact round-trip text and wire-code admissions (direct and TryFrom), and typed UnknownIdentifierName / UnknownWireCode refusals under each enum's domain tag.
/// Arrange: the ALL slices and expected canonical spellings for all five closed settings enums.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, and Ord across every variant plus unknown name, 0_u8, and u8::MAX.
/// Assert: every variant round-trips identically, ALL matches strictly ascending Ord and 1..=N wire codes, and unknown spellings/codes fail closed with exact domain-tagged refusals.
#[test]
fn closed_settings_enums_round_trip_spellings_wire_codes_and_order() {
    // Arrange & Act & Assert
    assert_closed_enum_contract(
        &IpcOperatorEscalationSettingsDomain::ALL,
        IpcOperatorEscalationSettingsDomain::Domain,
        &["domain", "schema", "transport", "field", "value_kind"],
        IpcOperatorEscalationSettingsDomain::name,
        IpcOperatorEscalationSettingsDomain::wire_code,
        IpcOperatorEscalationSettingsDomain::try_from_name,
        IpcOperatorEscalationSettingsDomain::try_from_wire_code,
    );
    assert_closed_enum_contract(
        &IpcOperatorEscalationSettingsSchemaVersion::ALL,
        IpcOperatorEscalationSettingsDomain::Schema,
        &["v1"],
        IpcOperatorEscalationSettingsSchemaVersion::name,
        IpcOperatorEscalationSettingsSchemaVersion::wire_code,
        IpcOperatorEscalationSettingsSchemaVersion::try_from_name,
        IpcOperatorEscalationSettingsSchemaVersion::try_from_wire_code,
    );
    assert_closed_enum_contract(
        &EscalationSinkTransportKind::ALL,
        IpcOperatorEscalationSettingsDomain::Transport,
        &["unix_domain_socket", "windows_named_pipe"],
        EscalationSinkTransportKind::name,
        EscalationSinkTransportKind::wire_code,
        EscalationSinkTransportKind::try_from_name,
        EscalationSinkTransportKind::try_from_wire_code,
    );
    assert_closed_enum_contract(
        &IpcOperatorEscalationSettingsField::ALL,
        IpcOperatorEscalationSettingsDomain::Field,
        &[
            "schema_version",
            "sink_transport",
            "sink_endpoint",
            "max_alert_frame_bytes",
            "max_receipt_frame_bytes",
            "call_deadline_millis",
        ],
        IpcOperatorEscalationSettingsField::name,
        IpcOperatorEscalationSettingsField::wire_code,
        IpcOperatorEscalationSettingsField::try_from_name,
        IpcOperatorEscalationSettingsField::try_from_wire_code,
    );
    assert_closed_enum_contract(
        &SettingsJsonValueKind::ALL,
        IpcOperatorEscalationSettingsDomain::ValueKind,
        &["text", "unsigned_integer"],
        SettingsJsonValueKind::name,
        SettingsJsonValueKind::wire_code,
        SettingsJsonValueKind::try_from_name,
        SettingsJsonValueKind::try_from_wire_code,
    );
} // closed_settings_enums_round_trip_spellings_wire_codes_and_order

/// Covers: XA-04, RO-05, BRANCH-CLOSED-SET-ORDER
/// Contract: EscalationSinkEndpoint and IpcOperatorEscalationSettings derive canonical lexicographic Ord across their declared fields and store deterministically in BTreeSet.
/// Arrange: built Unix socket and Windows named pipe endpoints plus settings records varying single fields in ascending order.
/// Act: compare records via Ord and insert out of order into BTreeSet.
/// Assert: BTreeSet iteration matches strictly ascending field-order comparison.
#[test]
fn settings_and_endpoint_records_order_canonically_in_btreeset() {
    // Arrange
    let unix_a = build_escalation_sink_endpoint(EscalationSinkEndpointOverrides {
        transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
        address: Some("/a".to_owned()),
    });
    let unix_b = build_escalation_sink_endpoint(EscalationSinkEndpointOverrides {
        transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
        address: Some("/b".to_owned()),
    });
    let pipe_a = build_escalation_sink_endpoint(EscalationSinkEndpointOverrides {
        transport: Some(EscalationSinkTransportKind::WindowsNamedPipe),
        address: Some(r"\\.\pipe\a".to_owned()),
    });

    let settings_low_alert =
        build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
            sink_endpoint: Some(unix_a.clone()),
            max_alert_frame_bytes: Some(MIN_ESCALATION_ALERT_FRAME_BYTES),
            max_receipt_frame_bytes: Some(MIN_ESCALATION_RECEIPT_FRAME_BYTES),
            call_deadline_millis: Some(MIN_ESCALATION_CALL_DEADLINE_MILLIS),
            ..IpcOperatorEscalationSettingsOverrides::default()
        });
    let settings_high_alert =
        build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
            sink_endpoint: Some(unix_a.clone()),
            max_alert_frame_bytes: Some(MAX_ESCALATION_ALERT_FRAME_BYTES),
            max_receipt_frame_bytes: Some(MIN_ESCALATION_RECEIPT_FRAME_BYTES),
            call_deadline_millis: Some(MIN_ESCALATION_CALL_DEADLINE_MILLIS),
            ..IpcOperatorEscalationSettingsOverrides::default()
        });
    let settings_pipe =
        build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
            sink_endpoint: Some(pipe_a.clone()),
            ..IpcOperatorEscalationSettingsOverrides::default()
        });

    // Act
    let endpoint_set: BTreeSet<_> = [pipe_a.clone(), unix_b.clone(), unix_a.clone()]
        .into_iter()
        .collect();
    let settings_set: BTreeSet<_> = [
        settings_pipe.clone(),
        settings_high_alert.clone(),
        settings_low_alert.clone(),
    ]
    .into_iter()
    .collect();

    // Assert
    let endpoint_order: Vec<_> = endpoint_set.into_iter().collect();
    let settings_order: Vec<_> = settings_set.into_iter().collect();
    assert_eq!(endpoint_order, vec![unix_a, unix_b, pipe_a]);
    assert_eq!(
        settings_order,
        vec![settings_low_alert, settings_high_alert, settings_pipe]
    );
} // settings_and_endpoint_records_order_canonically_in_btreeset

/// Covers: XA-04, RO-05, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-NONE
/// Contract: every IpcOperatorEscalationSettingsError variant is Send + Sync + 'static, formats a secret-free diagnostic naming operator_escalation_ipc and canonical closed-set spellings without echoing sensitive raw values, and returns None from std::error::Error::source().
/// Arrange: all eleven variants of IpcOperatorEscalationSettingsError with sentinel sensitive text in unrecognized_name.
/// Act: format each variant through Display and inspect std::error::Error::source().
/// Assert: every formatted message names operator_escalation_ipc, omits the sensitive raw sentinel, includes relevant canonical spellings or bounds, and returns source() == None.
#[test]
fn settings_error_display_is_secret_free_and_source_is_none_for_every_variant() {
    // Arrange
    assert_send_sync_static::<IpcOperatorEscalationSettingsError>();
    let secret_sentinel = "SUPER_SECRET_RAW_JSON_TOKEN_987654321";
    let cases: [(&str, IpcOperatorEscalationSettingsError, &str); 11] = [
        (
            "UnknownIdentifierName",
            IpcOperatorEscalationSettingsError::UnknownIdentifierName {
                domain: IpcOperatorEscalationSettingsDomain::Schema,
                unrecognized_name: secret_sentinel.to_owned(),
            },
            "schema",
        ),
        (
            "UnknownWireCode",
            IpcOperatorEscalationSettingsError::UnknownWireCode {
                domain: IpcOperatorEscalationSettingsDomain::Transport,
                wire_code: 0_u8,
            },
            "transport",
        ),
        (
            "DocumentNotJsonObject",
            IpcOperatorEscalationSettingsError::DocumentNotJsonObject,
            "JSON object",
        ),
        (
            "UnknownSettingsField",
            IpcOperatorEscalationSettingsError::UnknownSettingsField {
                field_name: "skip_signature_check".to_owned(),
            },
            "unknown",
        ),
        (
            "MissingRequiredField",
            IpcOperatorEscalationSettingsError::MissingRequiredField {
                field: IpcOperatorEscalationSettingsField::SinkEndpoint,
            },
            "sink_endpoint",
        ),
        (
            "InvalidFieldType",
            IpcOperatorEscalationSettingsError::InvalidFieldType {
                field: IpcOperatorEscalationSettingsField::CallDeadlineMillis,
                expected_kind: SettingsJsonValueKind::UnsignedInteger,
            },
            "unsigned_integer",
        ),
        (
            "SettingOutOfBounds",
            IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                actual_value: 100,
                min_value: 8_196,
                max_value: 16_384,
            },
            "max_alert_frame_bytes",
        ),
        (
            "EmptySinkEndpoint",
            IpcOperatorEscalationSettingsError::EmptySinkEndpoint {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
            },
            "unix_domain_socket",
        ),
        (
            "SinkEndpointWhitespaceOrControl",
            IpcOperatorEscalationSettingsError::SinkEndpointWhitespaceOrControl {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
            "windows_named_pipe",
        ),
        (
            "SinkEndpointLengthOutOfBounds",
            IpcOperatorEscalationSettingsError::SinkEndpointLengthOutOfBounds {
                transport: EscalationSinkTransportKind::UnixDomainSocket,
                actual_bytes: 1,
                min_bytes: MIN_UNIX_SOCKET_ENDPOINT_BYTES,
                max_bytes: MAX_UNIX_SOCKET_ENDPOINT_BYTES,
            },
            "unix_domain_socket",
        ),
        (
            "SinkEndpointForbiddenSyntax",
            IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
                transport: EscalationSinkTransportKind::WindowsNamedPipe,
            },
            "windows_named_pipe",
        ),
    ];

    // Act & Assert
    for (label, error, expected_token) in cases {
        let rendered = error.to_string();
        assert!(
            rendered.contains(OperatorEscalationIdentifier::Ipc.name()),
            "case {label}: Display missing member name: {rendered}"
        );
        assert!(
            rendered.contains(expected_token),
            "case {label}: Display missing expected token '{expected_token}': {rendered}"
        );
        assert!(
            !rendered.contains(secret_sentinel),
            "case {label}: Display leaked raw value sentinel: {rendered}"
        );
        assert!(
            error.source().is_none(),
            "case {label}: Error::source() must be None"
        );
    }
} // settings_error_display_is_secret_free_and_source_is_none_for_every_variant

/// Covers: XA-04, RO-05, BRANCH-ADMIT-SETTINGS-VALID-WITH-DEFAULTS, BRANCH-ADMIT-SETTINGS-VALID-EXPLICIT, BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE, BRANCH-ADMIT-SETTINGS-INVALID-SINK-ENDPOINT, BRANCH-ADMIT-SETTINGS-BOUND-OUT-OF-RANGE
/// Contract: persisted regression fixtures replay ahead of deterministic seeded proptest runs, every generated valid JSON document admits within declared bounds and defaults, and every generated malformed JSON document is refused with a secret-free IpcOperatorEscalationSettingsError.
/// Arrange: built deps, params, persisted regression cases, and deterministic seeded TestRunner over valid and malformed proptest strategies (64 bounded samples each).
/// Act: replay every persisted regression case first, then evaluate admit_ipc_operator_escalation_settings across 64 seeded valid and 64 seeded malformed documents.
/// Assert: every persisted regression case is refused, every valid sample admits with exact input-to-admitted field equality, bounds, and member_identifier() == Ipc, and every malformed sample returns Err with non-empty secret-free Display naming operator_escalation_ipc and source().is_none().
#[test]
fn persisted_regressions_and_seeded_proptest_generators_conform_to_admission() {
    // Arrange
    let deps = build_admit_ipc_operator_escalation_settings_deps(
        AdmitIpcOperatorEscalationSettingsDepsOverrides::default(),
    );
    let params = build_admit_ipc_operator_escalation_settings_params(
        AdmitIpcOperatorEscalationSettingsParamsOverrides::default(),
    );
    let regressions = ipc_operator_escalation_settings_regression_cases();

    // Act & Assert — persisted regressions first
    assert!(!regressions.is_empty());
    for case in regressions {
        let parsed: serde_json::Value = serde_json::from_slice(&case.raw_json_bytes)
            .unwrap_or_else(|err| {
                panic!("regression '{}' must be valid JSON: {err}", case.case_name)
            });
        let outcome = admit_ipc_operator_escalation_settings(&deps, params, parsed);
        assert!(
            outcome.is_err(),
            "regression '{}' must be refused by settings admission",
            case.case_name
        );
    }

    let valid_strategy = arb_ipc_operator_escalation_settings_json();
    let malformed_strategy = arb_malformed_ipc_operator_escalation_settings_json();
    let mut valid_runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x41_u8; 32]),
    );
    let mut malformed_runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x52_u8; 32]),
    );

    for index in 0..64_usize {
        let tree = valid_strategy
            .new_tree(&mut valid_runner)
            .unwrap_or_else(|err| panic!("valid sample {index} generation failed: {err}"));
        let document = tree.current();
        let expected_transport = document
            .get(IpcOperatorEscalationSettingsField::SinkTransport.name())
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("valid sample {index} missing string sink_transport"))
            .to_owned();
        let expected_endpoint = document
            .get(IpcOperatorEscalationSettingsField::SinkEndpoint.name())
            .and_then(serde_json::Value::as_str)
            .unwrap_or_else(|| panic!("valid sample {index} missing string sink_endpoint"))
            .to_owned();
        let expected_alert = document
            .get(IpcOperatorEscalationSettingsField::MaxAlertFrameBytes.name())
            .and_then(serde_json::Value::as_u64)
            .map_or(DEFAULT_ESCALATION_ALERT_FRAME_BYTES, |raw| {
                usize::try_from(raw).unwrap_or_else(|err| {
                    panic!("valid sample {index} alert bound fits usize: {err}")
                })
            });
        let expected_receipt = document
            .get(IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes.name())
            .and_then(serde_json::Value::as_u64)
            .map_or(DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES, |raw| {
                usize::try_from(raw).unwrap_or_else(|err| {
                    panic!("valid sample {index} receipt bound fits usize: {err}")
                })
            });
        let expected_deadline = document
            .get(IpcOperatorEscalationSettingsField::CallDeadlineMillis.name())
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS);

        let admitted = admit_ipc_operator_escalation_settings(&deps, params, document)
            .unwrap_or_else(|err| panic!("valid sample {index} was refused: {err}"));
        let settings = admitted.settings;
        assert_eq!(
            settings.member_identifier(),
            OperatorEscalationIdentifier::Ipc
        );
        assert_eq!(
            settings.schema_version(),
            IpcOperatorEscalationSettingsSchemaVersion::V1
        );
        assert_eq!(
            settings.sink_endpoint().transport().name(),
            expected_transport
        );
        assert_eq!(settings.sink_endpoint().address(), expected_endpoint);
        match settings.sink_endpoint().transport() {
            EscalationSinkTransportKind::UnixDomainSocket => {
                assert!(
                    (MIN_UNIX_SOCKET_ENDPOINT_BYTES..=MAX_UNIX_SOCKET_ENDPOINT_BYTES)
                        .contains(&settings.sink_endpoint().address().len())
                );
            }
            EscalationSinkTransportKind::WindowsNamedPipe => {
                assert!(
                    (MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES..=MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES)
                        .contains(&settings.sink_endpoint().address().len())
                );
            }
        }
        assert_eq!(settings.max_alert_frame_bytes(), expected_alert);
        assert_eq!(settings.max_receipt_frame_bytes(), expected_receipt);
        assert_eq!(settings.call_deadline_millis(), expected_deadline);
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

    for index in 0..64_usize {
        let tree = malformed_strategy
            .new_tree(&mut malformed_runner)
            .unwrap_or_else(|err| panic!("malformed sample {index} generation failed: {err}"));
        let document = tree.current();
        let raw_endpoint = document
            .get(IpcOperatorEscalationSettingsField::SinkEndpoint.name())
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned);
        let outcome = admit_ipc_operator_escalation_settings(&deps, params, document);
        match outcome {
            Ok(admitted) => {
                panic!(
                    "malformed sample {index} unexpectedly admitted: {:?}",
                    admitted.settings
                );
            }
            Err(error) => {
                let rendered = error.to_string();
                assert!(!rendered.is_empty());
                assert!(rendered.contains(OperatorEscalationIdentifier::Ipc.name()));
                if let Some(raw_endpoint) = raw_endpoint.as_deref() {
                    assert!(
                        !rendered.contains(raw_endpoint),
                        "malformed sample {index} Display leaked raw sink_endpoint: {rendered}"
                    );
                }
                assert!(error.source().is_none());
            }
        }
    }
} // persisted_regressions_and_seeded_proptest_generators_conform_to_admission
