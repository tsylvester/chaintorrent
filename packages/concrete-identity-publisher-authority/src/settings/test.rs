//! Unit, property, and regression tests for [`super`] covering every requirement tag and branch contract (`XA-01`, `IW-01`, `IW-03`, `PC-01`, `S42`).

use std::collections::BTreeSet;
use std::error::Error;

use identity_port::declaration::IdentityIdentifier;
use proptest::test_runner::{Config, TestRunner};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::{
    MAX_SETTINGS_DOCUMENT_BYTES, PublisherAuthorityIdentitySettings,
    PublisherAuthorityIdentitySettingsDepsOverrides, PublisherAuthorityIdentitySettingsError,
    PublisherAuthorityIdentitySettingsParamsOverrides, SettingsJsonValueKind,
    admit_publisher_authority_identity_settings, arb_malformed_settings_json_bytes,
    arb_malformed_settings_json_value, build_publisher_authority_identity_settings_deps,
    build_publisher_authority_identity_settings_params,
    mock_admit_publisher_authority_identity_settings,
    persisted_publisher_authority_identity_settings_regression_cases,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, BRANCH-SETTINGS-JSON-KIND-ORDER
/// Contract: SettingsJsonValueKind::ALL ranks all six closed variants in strictly ascending Ord order matching BTreeSet iteration.
/// Arrange: SettingsJsonValueKind::ALL and a BTreeSet populated in reverse order.
/// Act: compare adjacent pairs in SettingsJsonValueKind::ALL and collect the BTreeSet into a Vec.
/// Assert: every adjacent pair satisfies left < right and BTreeSet iteration equals SettingsJsonValueKind::ALL.
#[test]
fn settings_json_value_kind_all_order_matches_btreeset() {
    // Arrange
    let all = SettingsJsonValueKind::ALL;
    let reversed_set: BTreeSet<SettingsJsonValueKind> = all.iter().copied().rev().collect();

    // Act
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let ordered_from_set: Vec<SettingsJsonValueKind> = reversed_set.into_iter().collect();

    // Assert
    assert_eq!(all.len(), 6);
    assert!(strictly_ascending);
    assert_eq!(ordered_from_set, all);
} // settings_json_value_kind_all_order_matches_btreeset

/// Covers: XA-01, BRANCH-SETTINGS-JSON-KIND-SPELLING
/// Contract: SettingsJsonValueKind::name and from_json_value map every closed variant and serde_json::Value variant to its exact kind and distinct lowercase snake-case spelling.
/// Arrange: one serde_json::Value sample for each of the six JSON root kinds alongside its expected SettingsJsonValueKind and spelling.
/// Act: classify each sample via SettingsJsonValueKind::from_json_value and query name() on each classified kind.
/// Assert: every classified kind matches the expected variant, every spelling matches, and all six spellings are distinct.
#[test]
fn settings_json_value_kind_spelling_and_classification_are_exhaustive() {
    // Arrange
    let samples = [
        (serde_json::Value::Null, SettingsJsonValueKind::Null, "null"),
        (
            serde_json::Value::Bool(true),
            SettingsJsonValueKind::Bool,
            "bool",
        ),
        (
            serde_json::json!(42),
            SettingsJsonValueKind::Number,
            "number",
        ),
        (
            serde_json::Value::String("text".to_owned()),
            SettingsJsonValueKind::String,
            "string",
        ),
        (serde_json::json!([]), SettingsJsonValueKind::Array, "array"),
        (
            serde_json::json!({}),
            SettingsJsonValueKind::Object,
            "object",
        ),
    ];

    // Act
    let classified: Vec<(SettingsJsonValueKind, &'static str)> = samples
        .iter()
        .map(|(value, _, _)| {
            let kind = SettingsJsonValueKind::from_json_value(value);
            (kind, kind.name())
        })
        .collect();
    let unique_names: BTreeSet<&'static str> = classified.iter().map(|(_, name)| *name).collect();

    // Assert
    for ((_, expected_kind, expected_name), (actual_kind, actual_name)) in
        samples.iter().zip(classified.iter())
    {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(actual_name, expected_name);
    }
    assert_eq!(unique_names.len(), SettingsJsonValueKind::ALL.len());
} // settings_json_value_kind_spelling_and_classification_are_exhaustive

/// Covers: XA-01, BRANCH-SETTINGS-JSON-KIND-ADMIT-KNOWN-NAME
/// Contract: SettingsJsonValueKind::try_from_name and TryFrom<&str> admit every canonical spelling in SettingsJsonValueKind::ALL.
/// Arrange: all six variants of SettingsJsonValueKind::ALL.
/// Act: admit each variant's name() via try_from_name and SettingsJsonValueKind::try_from.
/// Assert: both admission paths return Ok(variant) for every variant in ALL.
#[test]
fn settings_json_value_kind_admits_every_known_name() {
    // Arrange
    let all = SettingsJsonValueKind::ALL;

    // Act
    let results: Vec<_> = all
        .iter()
        .map(|&kind| {
            (
                kind,
                SettingsJsonValueKind::try_from_name(kind.name()),
                SettingsJsonValueKind::try_from(kind.name()),
            )
        })
        .collect();

    // Assert
    for (expected_kind, direct_result, try_from_result) in results {
        assert_eq!(direct_result, Ok(expected_kind));
        assert_eq!(try_from_result, Ok(expected_kind));
    }
} // settings_json_value_kind_admits_every_known_name

/// Covers: XA-01, BRANCH-SETTINGS-JSON-KIND-REFUSE-UNKNOWN-NAME
/// Contract: SettingsJsonValueKind::try_from_name and TryFrom<&str> refuse any unrecognized spelling with UnknownSettingsValueKindName.
/// Arrange: invalid spellings including empty string, uppercase variant, and unknown word.
/// Act: pass each invalid spelling to try_from_name and SettingsJsonValueKind::try_from.
/// Assert: every call returns Err(UnknownSettingsValueKindName { unrecognized_name }) with source() == None.
#[test]
fn settings_json_value_kind_refuses_unknown_names() {
    // Arrange
    let invalid_names = ["", "Object", "integer", "null "];

    // Act
    let results: Vec<_> = invalid_names
        .iter()
        .map(|&name| {
            (
                name,
                SettingsJsonValueKind::try_from_name(name),
                SettingsJsonValueKind::try_from(name),
            )
        })
        .collect();

    // Assert
    for (name, direct_result, try_from_result) in results {
        let expected = Err(
            PublisherAuthorityIdentitySettingsError::UnknownSettingsValueKindName {
                unrecognized_name: name.to_owned(),
            },
        );
        assert_eq!(direct_result, expected);
        assert_eq!(try_from_result, expected);
        if let Err(err) = direct_result {
            assert!(err.source().is_none());
        }
    }
} // settings_json_value_kind_refuses_unknown_names

/// Covers: XA-01, PC-01, S42, BRANCH-SETTINGS-REFUSE-WRONG-MEMBER-IDENTIFIER
/// Contract: admit_publisher_authority_identity_settings refuses any member_identifier other than IdentityIdentifier::PublisherAuthority ahead of inspecting payload.
/// Arrange: fieldless deps, params with IdentityIdentifier::Escrow, and an empty JSON object payload.
/// Act: invoke admit_publisher_authority_identity_settings with the mismatched member identifier.
/// Assert: returns Err(UnexpectedMemberIdentifier { expected: PublisherAuthority, actual: Escrow }) with Display naming both identifiers and source() == None.
#[test]
fn admit_settings_refuses_wrong_member_identifier() {
    // Arrange
    let deps = build_publisher_authority_identity_settings_deps(
        PublisherAuthorityIdentitySettingsDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_settings_params(
        PublisherAuthorityIdentitySettingsParamsOverrides {
            member_identifier: Some(IdentityIdentifier::Escrow),
        },
    );

    // Act
    let result = admit_publisher_authority_identity_settings(&deps, params, serde_json::json!({}));

    // Assert
    let expected_error = PublisherAuthorityIdentitySettingsError::UnexpectedMemberIdentifier {
        expected: IdentityIdentifier::PublisherAuthority,
        actual: IdentityIdentifier::Escrow,
    };
    assert_eq!(result, Err(expected_error.clone()));
    assert!(expected_error.source().is_none());
    let rendered = expected_error.to_string();
    assert!(rendered.contains(IdentityIdentifier::PublisherAuthority.name()));
    assert!(rendered.contains(IdentityIdentifier::Escrow.name()));
} // admit_settings_refuses_wrong_member_identifier

/// Covers: XA-01, BRANCH-SETTINGS-REFUSE-VALUE-EXCEEDS-MAX-BYTES
/// Contract: admit_publisher_authority_identity_settings aborts bounded-sink serialization and returns SettingsDocumentExceedsMaxBytes when payload exceeds MAX_SETTINGS_DOCUMENT_BYTES.
/// Arrange: valid PublisherAuthority params and a serde_json::Value string whose serialized form exceeds MAX_SETTINGS_DOCUMENT_BYTES.
/// Act: invoke admit_publisher_authority_identity_settings over the oversized serde_json::Value.
/// Assert: returns Err(SettingsDocumentExceedsMaxBytes { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES }) with actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES.
#[test]
fn admit_settings_refuses_oversized_json_value() {
    // Arrange
    let deps = build_publisher_authority_identity_settings_deps(
        PublisherAuthorityIdentitySettingsDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_settings_params(
        PublisherAuthorityIdentitySettingsParamsOverrides::default(),
    );
    let oversized_payload = serde_json::Value::String("x".repeat(MAX_SETTINGS_DOCUMENT_BYTES));

    // Act
    let result = admit_publisher_authority_identity_settings(&deps, params, oversized_payload);

    // Assert
    assert!(matches!(
        result,
        Err(
            PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
                actual_bytes,
                max_bytes,
            }
        ) if actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES && max_bytes == MAX_SETTINGS_DOCUMENT_BYTES
    ));
} // admit_settings_refuses_oversized_json_value

/// Covers: XA-01, IW-01, IW-03, PC-01, S42, BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT
/// Contract: admit_publisher_authority_identity_settings refuses every non-object serde_json::Value with NonObjectSettingsDocument carrying its exact SettingsJsonValueKind and never echoes raw string values.
/// Arrange: valid PublisherAuthority params and five non-object JSON values (Null, Bool, Number, sensitive String, Array).
/// Act: invoke admit_publisher_authority_identity_settings on each non-object document.
/// Assert: every call returns Err(NonObjectSettingsDocument { actual_kind }) and Display omits the sensitive string value.
#[test]
fn admit_settings_refuses_non_object_documents_without_leaking_values() {
    // Arrange
    let deps = build_publisher_authority_identity_settings_deps(
        PublisherAuthorityIdentitySettingsDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_settings_params(
        PublisherAuthorityIdentitySettingsParamsOverrides::default(),
    );
    let secret_marker = "SENSITIVE_SECRET_VALUE_MUST_NOT_APPEAR";
    let cases = [
        (serde_json::Value::Null, SettingsJsonValueKind::Null),
        (serde_json::Value::Bool(false), SettingsJsonValueKind::Bool),
        (serde_json::json!(7), SettingsJsonValueKind::Number),
        (
            serde_json::Value::String(secret_marker.to_owned()),
            SettingsJsonValueKind::String,
        ),
        (
            serde_json::json!([secret_marker]),
            SettingsJsonValueKind::Array,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(payload, expected_kind)| {
            (
                expected_kind,
                admit_publisher_authority_identity_settings(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (expected_kind, outcome) in outcomes {
        let expected_error = PublisherAuthorityIdentitySettingsError::NonObjectSettingsDocument {
            actual_kind: expected_kind,
        };
        assert_eq!(outcome, Err(expected_error.clone()));
        assert!(!expected_error.to_string().contains(secret_marker));
    }
} // admit_settings_refuses_non_object_documents_without_leaking_values

/// Covers: XA-01, IW-01, IW-03, PC-01, S42, BRANCH-SETTINGS-REFUSE-UNEXPECTED-KEYS
/// Contract: admit_publisher_authority_identity_settings refuses any non-empty JSON object with UnexpectedSettingsKeys in deterministic BTreeSet order without retaining property values.
/// Arrange: valid PublisherAuthority params and a JSON object carrying multiple unexpected keys with a sensitive value.
/// Act: invoke admit_publisher_authority_identity_settings over the non-empty object.
/// Assert: returns Err(UnexpectedSettingsKeys) with the exact sorted key set and Display omits the sensitive value.
#[test]
fn admit_settings_refuses_unexpected_keys_deterministically() {
    // Arrange
    let deps = build_publisher_authority_identity_settings_deps(
        PublisherAuthorityIdentitySettingsDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_settings_params(
        PublisherAuthorityIdentitySettingsParamsOverrides::default(),
    );
    let secret_marker = "SENSITIVE_PRIVATE_JWK_FIELD";
    let payload = serde_json::json!({
        "zeta_key": secret_marker,
        "alpha_key": 20,
        "priv": secret_marker
    });

    // Act
    let result = admit_publisher_authority_identity_settings(&deps, params, payload);

    // Assert
    let expected_error = PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys {
        unexpected_keys: BTreeSet::from([
            "alpha_key".to_owned(),
            "priv".to_owned(),
            "zeta_key".to_owned(),
        ]),
    };
    assert_eq!(result, Err(expected_error.clone()));
    let rendered = expected_error.to_string();
    assert!(!rendered.contains(secret_marker));
    assert!(rendered.contains("alpha_key"));
} // admit_settings_refuses_unexpected_keys_deterministically

/// Covers: XA-01, IW-01, IW-03, PC-01, S42, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT, BRANCH-SETTINGS-ACCESSORS
/// Contract: admit_publisher_authority_identity_settings admits an empty JSON object for PublisherAuthority, exposing IdentityIdentifier::PublisherAuthority and PrincipalIdFormDescriptor::ALL via accessors.
/// Arrange: fieldless deps, valid PublisherAuthority params, and an empty JSON object {}.
/// Act: invoke admit_publisher_authority_identity_settings and query member_identifier() and protocol_principal_forms().
/// Assert: returns Ok(settings) whose member_identifier() is PublisherAuthority and protocol_principal_forms() equals [EvmBytes20, ProtocolBytes64]; error type is Send + Sync + 'static.
#[test]
fn admit_settings_accepts_empty_object_and_exposes_accessors() {
    // Arrange
    assert_send_sync_static::<PublisherAuthorityIdentitySettingsError>();
    assert_send_sync_static::<PublisherAuthorityIdentitySettings>();
    let deps = build_publisher_authority_identity_settings_deps(
        PublisherAuthorityIdentitySettingsDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_settings_params(
        PublisherAuthorityIdentitySettingsParamsOverrides::default(),
    );

    // Act
    let result = admit_publisher_authority_identity_settings(&deps, params, serde_json::json!({}));
    let mocked =
        mock_admit_publisher_authority_identity_settings(&deps, params, serde_json::json!({}));

    // Assert
    assert!(result.is_ok());
    assert_eq!(mocked, result);
    if let Ok(settings) = result {
        assert_eq!(
            settings.member_identifier(),
            IdentityIdentifier::PublisherAuthority
        );
        assert_eq!(
            settings.protocol_principal_forms(),
            PrincipalIdFormDescriptor::ALL
        );
        assert_eq!(
            settings.protocol_principal_forms(),
            [
                PrincipalIdFormDescriptor::EvmBytes20,
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ]
        );
    }
} // admit_settings_accepts_empty_object_and_exposes_accessors

/// Covers: XA-01, BRANCH-SETTINGS-BYTES-PRE-PARSE-EXCEEDS-MAX
/// Contract: PublisherAuthorityIdentitySettings::try_from_json_bytes refuses raw byte slices exceeding MAX_SETTINGS_DOCUMENT_BYTES strictly before JSON parsing.
/// Arrange: an invalid-UTF-8 byte slice of length MAX_SETTINGS_DOCUMENT_BYTES + 1.
/// Act: invoke PublisherAuthorityIdentitySettings::try_from_json_bytes on the oversized raw slice.
/// Assert: returns Err(SettingsDocumentExceedsMaxBytes { actual_bytes: MAX_SETTINGS_DOCUMENT_BYTES + 1, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES }) rather than InvalidSettingsJson.
#[test]
fn try_from_json_bytes_refuses_oversized_input_before_parsing() {
    // Arrange
    let oversized_len = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1);
    let raw_bytes = vec![0xFF_u8; oversized_len];

    // Act
    let result = PublisherAuthorityIdentitySettings::try_from_json_bytes(&raw_bytes);

    // Assert
    assert_eq!(
        result,
        Err(
            PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
                actual_bytes: oversized_len,
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            }
        )
    );
} // try_from_json_bytes_refuses_oversized_input_before_parsing

/// Covers: XA-01, BRANCH-SETTINGS-BYTES-INVALID-JSON-SYNTAX
/// Contract: PublisherAuthorityIdentitySettings::try_from_json_bytes refuses invalid UTF-8 and malformed JSON syntax within MAX_SETTINGS_DOCUMENT_BYTES with InvalidSettingsJson without echoing raw bytes.
/// Arrange: invalid UTF-8 bytes and malformed JSON syntax containing a sensitive token.
/// Act: invoke PublisherAuthorityIdentitySettings::try_from_json_bytes over each invalid byte slice.
/// Assert: every call returns Err(InvalidSettingsJson) and Display never contains the sensitive token.
#[test]
fn try_from_json_bytes_refuses_invalid_utf8_and_syntax() {
    // Arrange
    let invalid_utf8: &[u8] = &[0xFF_u8, 0xFE_u8, b'{', b'}'];
    let malformed_syntax: &[u8] = br#"{"secret":"DO_NOT_ECHO_SYNTAX_TOKEN""#;

    // Act
    let utf8_result = PublisherAuthorityIdentitySettings::try_from_json_bytes(invalid_utf8);
    let syntax_result = PublisherAuthorityIdentitySettings::try_from_json_bytes(malformed_syntax);

    // Assert
    assert_eq!(
        utf8_result,
        Err(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson)
    );
    assert_eq!(
        syntax_result,
        Err(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson)
    );
    assert!(
        !PublisherAuthorityIdentitySettingsError::InvalidSettingsJson
            .to_string()
            .contains("DO_NOT_ECHO_SYNTAX_TOKEN")
    );
} // try_from_json_bytes_refuses_invalid_utf8_and_syntax

/// Covers: XA-01, IW-01, IW-03, PC-01, S42, BRANCH-SETTINGS-BYTES-DELEGATE-ADMISSION
/// Contract: PublisherAuthorityIdentitySettings::try_from_json_bytes admits whitespace-padded {} up to MAX_SETTINGS_DOCUMENT_BYTES and delegates non-object or non-empty JSON objects to admit_publisher_authority_identity_settings.
/// Arrange: a MAX_SETTINGS_DOCUMENT_BYTES whitespace-padded {} slice, a non-object slice b"123", and a non-empty object slice br#"{"extra":true}"#.
/// Act: invoke PublisherAuthorityIdentitySettings::try_from_json_bytes over all three slices.
/// Assert: padded {} returns Ok(settings) bound to PublisherAuthority, b"123" returns NonObjectSettingsDocument(Number), and br#"{"extra":true}"# returns UnexpectedSettingsKeys({"extra"}).
#[test]
fn try_from_json_bytes_delegates_valid_and_refused_documents() {
    // Arrange
    let padding_len = MAX_SETTINGS_DOCUMENT_BYTES.saturating_sub(2);
    let mut exact_max_empty_object = vec![b' '; padding_len];
    exact_max_empty_object.extend_from_slice(b"{}");

    // Act
    let admitted = PublisherAuthorityIdentitySettings::try_from_json_bytes(&exact_max_empty_object);
    let non_object = PublisherAuthorityIdentitySettings::try_from_json_bytes(b"123");
    let unexpected_keys =
        PublisherAuthorityIdentitySettings::try_from_json_bytes(br#"{"extra":true}"#);

    // Assert
    assert_eq!(exact_max_empty_object.len(), MAX_SETTINGS_DOCUMENT_BYTES);
    assert!(admitted.is_ok());
    if let Ok(settings) = admitted {
        assert_eq!(
            settings.member_identifier(),
            IdentityIdentifier::PublisherAuthority
        );
    }
    assert_eq!(
        non_object,
        Err(
            PublisherAuthorityIdentitySettingsError::NonObjectSettingsDocument {
                actual_kind: SettingsJsonValueKind::Number,
            }
        )
    );
    assert_eq!(
        unexpected_keys,
        Err(
            PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys {
                unexpected_keys: BTreeSet::from(["extra".to_owned()]),
            }
        )
    );
} // try_from_json_bytes_delegates_valid_and_refused_documents

/// Covers: XA-01, BRANCH-SETTINGS-BYTES-PRE-PARSE-EXCEEDS-MAX, BRANCH-SETTINGS-BYTES-INVALID-JSON-SYNTAX, BRANCH-SETTINGS-BYTES-DELEGATE-ADMISSION, BRANCH-SETTINGS-REFUSE-VALUE-EXCEEDS-MAX-BYTES, BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-SETTINGS-REFUSE-UNEXPECTED-KEYS
/// Contract: persisted regression fixtures replay identically and every malformed input from arb_malformed_settings_json_bytes and arb_malformed_settings_json_value is refused fail-closed.
/// Arrange: persisted_publisher_authority_identity_settings_regression_cases and deterministic proptest runners over arb_malformed_settings_json_bytes and arb_malformed_settings_json_value.
/// Act: replay every persisted regression case, then run proptest over both malformed generators.
/// Assert: every persisted regression matches its exact expected_error and every generated malformed byte slice and JSON value returns Err(_).
#[test]
fn persisted_regressions_and_malformed_generators_are_always_refused() {
    // Arrange
    let regressions = persisted_publisher_authority_identity_settings_regression_cases();
    let deps = build_publisher_authority_identity_settings_deps(
        PublisherAuthorityIdentitySettingsDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_settings_params(
        PublisherAuthorityIdentitySettingsParamsOverrides::default(),
    );
    let mut bytes_runner = TestRunner::new(Config::with_cases(64));
    let mut value_runner = TestRunner::new(Config::with_cases(64));

    // Act
    let regression_outcomes: Vec<_> = regressions
        .iter()
        .map(|case| {
            (
                case.case_name.as_str(),
                PublisherAuthorityIdentitySettings::try_from_json_bytes(&case.raw_json_bytes),
                &case.expected_error,
            )
        })
        .collect();
    let bytes_prop_result = bytes_runner.run(&arb_malformed_settings_json_bytes(), |raw_bytes| {
        let outcome = PublisherAuthorityIdentitySettings::try_from_json_bytes(&raw_bytes);
        proptest::prop_assert!(outcome.is_err());
        Ok(())
    });
    let value_prop_result = value_runner.run(&arb_malformed_settings_json_value(), |payload| {
        let outcome = admit_publisher_authority_identity_settings(&deps, params, payload);
        proptest::prop_assert!(outcome.is_err());
        Ok(())
    });

    // Assert
    assert!(!regression_outcomes.is_empty());
    for (case_name, actual, expected) in regression_outcomes {
        assert_eq!(
            actual,
            Err(expected.clone()),
            "regression case: {case_name}"
        );
    }
    assert!(bytes_prop_result.is_ok());
    assert!(value_prop_result.is_ok());
} // persisted_regressions_and_malformed_generators_are_always_refused
