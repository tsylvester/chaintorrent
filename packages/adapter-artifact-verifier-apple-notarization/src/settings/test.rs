//! Unit tests covering closed-set ordering/spelling/wire-code admission, error `Display`/`Error::source`/thread-safety, and standalone function mocks for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use super::{
    AppleNotarizationSettingsDomain, AppleNotarizationSettingsField,
    AppleNotarizationSettingsRegressionKind, AppleNotarizationSettingsSchemaVersion,
    AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsAdmissionDeps,
    AppleNotarizationVerifierSettingsAdmissionFn, AppleNotarizationVerifierSettingsAdmissionParams,
    AppleNotarizationVerifierSettingsBytesAdmissionFn,
    AppleNotarizationVerifierSettingsConstructorParamsOverrides,
    AppleNotarizationVerifierSettingsError, HistoricalSignerPolicy, MAX_CALL_DEADLINE_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_TOP_LEVEL_KEYS,
    MAX_TRUSTED_ROOT_ID_BYTES, MIN_CALL_DEADLINE_MILLIS, MIN_SETTINGS_DOCUMENT_BYTES,
    MIN_TRUSTED_ROOT_ID_BYTES, StapledTicketPolicy,
    build_apple_notarization_verifier_settings_json,
    mock_admit_apple_notarization_verifier_settings,
    mock_admit_apple_notarization_verifier_settings_bytes,
};

fn assert_strict_ascending_order<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let set: BTreeSet<T> = all.iter().copied().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

fn assert_wire_codes_sequential<T: Copy>(all: &[T], code_fn: fn(T) -> u8) {
    for (idx, item) in all.iter().copied().enumerate() {
        let expected = u8::try_from(idx.saturating_add(1)).unwrap_or(0);
        assert_eq!(code_fn(item), expected);
    }
}

/// Covers: XA-01, XA-08@v2, S30@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set `ALL` slice is strictly ascending in `Ord` and matches `BTreeSet` iteration and `1..=N` wire codes.
/// Arrange: all five wire-coded production closed sets plus `AppleNotarizationSettingsRegressionKind::ALL`.
/// Act: inspect adjacent `Ord` pairs, `BTreeSet` iteration order, and sequential nonzero wire codes.
/// Assert: every `ALL` slice matches `BTreeSet` order and sequential `1..=N` wire codes with zero duplicates.
#[test]
fn closed_sets_order_and_wire_codes_are_strictly_ascending() {
    // Arrange
    let domains = AppleNotarizationSettingsDomain::ALL;
    let versions = AppleNotarizationSettingsSchemaVersion::ALL;
    let ticket_policies = StapledTicketPolicy::ALL;
    let signer_policies = HistoricalSignerPolicy::ALL;
    let fields = AppleNotarizationSettingsField::ALL;
    let regressions = AppleNotarizationSettingsRegressionKind::ALL;

    // Act
    let regression_names: BTreeSet<&'static str> =
        regressions.iter().map(|item| item.name()).collect();

    // Assert
    assert_strict_ascending_order(&domains);
    assert_wire_codes_sequential(&domains, AppleNotarizationSettingsDomain::wire_code);
    assert_strict_ascending_order(&versions);
    assert_wire_codes_sequential(&versions, AppleNotarizationSettingsSchemaVersion::wire_code);
    assert_strict_ascending_order(&ticket_policies);
    assert_wire_codes_sequential(&ticket_policies, StapledTicketPolicy::wire_code);
    assert_strict_ascending_order(&signer_policies);
    assert_wire_codes_sequential(&signer_policies, HistoricalSignerPolicy::wire_code);
    assert_strict_ascending_order(&fields);
    assert_wire_codes_sequential(&fields, AppleNotarizationSettingsField::wire_code);
    assert_eq!(fields.len(), MAX_SETTINGS_TOP_LEVEL_KEYS);
    assert_strict_ascending_order(&regressions);
    assert_eq!(regression_names.len(), regressions.len());
}

/// Covers: XA-01, XA-08@v2, S30@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: every closed identifier maps to a distinct lowercase snake-case spelling, round-trips via `try_from_name` and `TryFrom<&str>`, and refuses unknown names with typed `UnknownIdentifierName`.
/// Arrange: all variants across the five production closed sets and unrecognized boundary strings.
/// Act: invoke `name`, `try_from_name`, and `TryFrom<&str>` on valid and invalid spellings.
/// Assert: every valid spelling round-trips uniquely and every unknown spelling returns the exact typed error with `Error::source() == None`.
#[test]
fn closed_set_name_round_trips_and_refuses_unknown_names() {
    // Arrange
    let unknown = "not_a_valid_identifier";

    // Act
    let domain_err = AppleNotarizationSettingsDomain::try_from_name(unknown);
    let version_err = AppleNotarizationSettingsSchemaVersion::try_from(unknown);
    let ticket_err = StapledTicketPolicy::try_from_name(unknown);
    let signer_err = HistoricalSignerPolicy::try_from(unknown);
    let field_err = AppleNotarizationSettingsField::try_from_name(unknown);

    // Assert
    for item in AppleNotarizationSettingsDomain::ALL {
        assert_eq!(
            AppleNotarizationSettingsDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            AppleNotarizationSettingsDomain::try_from(item.name()),
            Ok(item)
        );
    }
    for item in AppleNotarizationSettingsSchemaVersion::ALL {
        assert_eq!(
            AppleNotarizationSettingsSchemaVersion::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            AppleNotarizationSettingsSchemaVersion::try_from(item.name()),
            Ok(item)
        );
    }
    for item in StapledTicketPolicy::ALL {
        assert_eq!(StapledTicketPolicy::try_from_name(item.name()), Ok(item));
        assert_eq!(StapledTicketPolicy::try_from(item.name()), Ok(item));
    }
    for item in HistoricalSignerPolicy::ALL {
        assert_eq!(HistoricalSignerPolicy::try_from_name(item.name()), Ok(item));
        assert_eq!(HistoricalSignerPolicy::try_from(item.name()), Ok(item));
    }
    for item in AppleNotarizationSettingsField::ALL {
        assert_eq!(
            AppleNotarizationSettingsField::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            AppleNotarizationSettingsField::try_from(item.name()),
            Ok(item)
        );
    }
    assert_eq!(
        domain_err,
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::Domain,
                unrecognized_name: unknown.to_owned(),
            }
        )
    );
    assert_eq!(
        version_err,
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::SchemaVersion,
                unrecognized_name: unknown.to_owned(),
            }
        )
    );
    assert_eq!(
        ticket_err,
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::TicketPolicy,
                unrecognized_name: unknown.to_owned(),
            }
        )
    );
    assert_eq!(
        signer_err,
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::SignerLifecycle,
                unrecognized_name: unknown.to_owned(),
            }
        )
    );
    assert_eq!(
        field_err,
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::SettingField,
                unrecognized_name: unknown.to_owned(),
            }
        )
    );
    if let Err(err) = field_err {
        assert!(err.source().is_none());
    }
}

/// Covers: XA-01, XA-08@v2, S30@v2, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: every closed identifier maps to a distinct nonzero `u8` wire code, round-trips via `try_from_wire_code` and `TryFrom<u8>`, and refuses `0_u8` and out-of-range codes.
/// Arrange: all variants across the five production closed sets plus reserved code `0_u8` and out-of-range code `255_u8`.
/// Act: invoke `wire_code`, `try_from_wire_code`, and `TryFrom<u8>` on known and unknown wire codes.
/// Assert: all known wire codes round-trip and `0_u8`/`255_u8` return exact `UnknownWireCode` errors.
#[test]
fn closed_set_wire_codes_round_trip_and_refuse_zero_and_unknown() {
    // Arrange
    let reserved: u8 = 0;
    let out_of_range: u8 = 255;

    // Act
    let domain_zero = AppleNotarizationSettingsDomain::try_from_wire_code(reserved);
    let version_oor = AppleNotarizationSettingsSchemaVersion::try_from(out_of_range);
    let ticket_zero = StapledTicketPolicy::try_from_wire_code(reserved);
    let signer_oor = HistoricalSignerPolicy::try_from(out_of_range);
    let field_zero = AppleNotarizationSettingsField::try_from_wire_code(reserved);

    // Assert
    for item in AppleNotarizationSettingsDomain::ALL {
        assert_eq!(
            AppleNotarizationSettingsDomain::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            AppleNotarizationSettingsDomain::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in AppleNotarizationSettingsSchemaVersion::ALL {
        assert_eq!(
            AppleNotarizationSettingsSchemaVersion::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            AppleNotarizationSettingsSchemaVersion::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in StapledTicketPolicy::ALL {
        assert_eq!(
            StapledTicketPolicy::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(StapledTicketPolicy::try_from(item.wire_code()), Ok(item));
    }
    for item in HistoricalSignerPolicy::ALL {
        assert_eq!(
            HistoricalSignerPolicy::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(HistoricalSignerPolicy::try_from(item.wire_code()), Ok(item));
    }
    for item in AppleNotarizationSettingsField::ALL {
        assert_eq!(
            AppleNotarizationSettingsField::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            AppleNotarizationSettingsField::try_from(item.wire_code()),
            Ok(item)
        );
    }
    assert_eq!(
        domain_zero,
        Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
            domain: AppleNotarizationSettingsDomain::Domain,
            wire_code: reserved,
        })
    );
    assert_eq!(
        version_oor,
        Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
            domain: AppleNotarizationSettingsDomain::SchemaVersion,
            wire_code: out_of_range,
        })
    );
    assert_eq!(
        ticket_zero,
        Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
            domain: AppleNotarizationSettingsDomain::TicketPolicy,
            wire_code: reserved,
        })
    );
    assert_eq!(
        signer_oor,
        Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
            domain: AppleNotarizationSettingsDomain::SignerLifecycle,
            wire_code: out_of_range,
        })
    );
    assert_eq!(
        field_zero,
        Err(AppleNotarizationVerifierSettingsError::UnknownWireCode {
            domain: AppleNotarizationSettingsDomain::SettingField,
            wire_code: reserved,
        })
    );
}

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2
/// Contract: every `AppleNotarizationVerifierSettingsError` variant is `Send + Sync + 'static`, renders non-empty `Display` text, returns `None` from `Error::source`, and standalone function mocks conform to their production function pointer types.
/// Arrange: all seventeen `AppleNotarizationVerifierSettingsError` variants and production-typed standalone function mock pointers.
/// Act: format each variant via `Display`, inspect `Error::source`, and invoke both standalone function mocks.
/// Assert: every variant produces non-empty `Display` output and `source() == None`, and both mocks return `Ok(shipped_defaults())`.
#[test]
fn error_display_source_thread_safety_and_mocks_conform() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<AppleNotarizationVerifierSettingsError>();
    assert_send_sync_static::<AppleNotarizationVerifierSettings>();
    let all_errors = [
        AppleNotarizationVerifierSettingsError::DocumentTooSmall {
            min_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
            actual_bytes: 0,
        },
        AppleNotarizationVerifierSettingsError::DocumentExceedsMaximumBytes {
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            actual_bytes: MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1),
        },
        AppleNotarizationVerifierSettingsError::InvalidUtf8Document,
        AppleNotarizationVerifierSettingsError::MalformedJsonDocument,
        AppleNotarizationVerifierSettingsError::DuplicateJsonKey {
            key: "max_retry_attempts".to_owned(),
        },
        AppleNotarizationVerifierSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
            actual_depth: MAX_SETTINGS_JSON_DEPTH.saturating_add(1),
        },
        AppleNotarizationVerifierSettingsError::RootNotJsonObject,
        AppleNotarizationVerifierSettingsError::TopLevelKeyCountExceedsMaximum {
            max_keys: MAX_SETTINGS_TOP_LEVEL_KEYS,
            actual_keys: MAX_SETTINGS_TOP_LEVEL_KEYS.saturating_add(1),
        },
        AppleNotarizationVerifierSettingsError::UnknownSettingKey {
            key: "unknown".to_owned(),
        },
        AppleNotarizationVerifierSettingsError::InvalidFieldType {
            field: AppleNotarizationSettingsField::ArtifactByteCeiling,
        },
        AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
            domain: AppleNotarizationSettingsDomain::TicketPolicy,
            unrecognized_name: "bad".to_owned(),
        },
        AppleNotarizationVerifierSettingsError::UnknownWireCode {
            domain: AppleNotarizationSettingsDomain::Domain,
            wire_code: 0,
        },
        AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdLength {
            min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
            max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
            actual_bytes: 0,
        },
        AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdCharacter { byte_index: 0 },
        AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
            field: AppleNotarizationSettingsField::CallDeadlineMillis,
            min_value: MIN_CALL_DEADLINE_MILLIS,
            max_value: MAX_CALL_DEADLINE_MILLIS,
            actual_value: 1,
        },
        AppleNotarizationVerifierSettingsError::InitialBackoffExceedsMaxBackoff {
            initial_backoff_millis: 500,
            max_backoff_millis: 250,
        },
        AppleNotarizationVerifierSettingsError::MaxBackoffExceedsCallDeadline {
            max_backoff_millis: 2_000,
            call_deadline_millis: 500,
        },
    ];
    let value_mock: AppleNotarizationVerifierSettingsAdmissionFn =
        mock_admit_apple_notarization_verifier_settings;
    let bytes_mock: AppleNotarizationVerifierSettingsBytesAdmissionFn =
        mock_admit_apple_notarization_verifier_settings_bytes;
    let deps = AppleNotarizationVerifierSettingsAdmissionDeps::default();
    let params = AppleNotarizationVerifierSettingsAdmissionParams::default();
    let sample_json = build_apple_notarization_verifier_settings_json(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides::default(),
    );

    // Act
    let value_res = value_mock(&deps, params, &sample_json);
    let bytes_res = bytes_mock(&deps, params, b"{}");

    // Assert
    for err in &all_errors {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    assert_eq!(
        value_res,
        Ok(AppleNotarizationVerifierSettings::shipped_defaults())
    );
    assert_eq!(
        bytes_res,
        Ok(AppleNotarizationVerifierSettings::shipped_defaults())
    );
}
