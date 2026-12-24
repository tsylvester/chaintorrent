//! Instrumentation verification for the secret-free bound-refusal events of `admit_aes_256_gcm_at_rest_settings`, captured exclusively via [`telemetry_capture::capture::arm`] (`CR-07`, `IW-05`).

use std::collections::{BTreeMap, BTreeSet};

use at_rest_cipher_port::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodyPurpose, DeviceCustodyRole,
    MAX_AT_REST_PLAINTEXT_BYTES, MIN_AT_REST_PLAINTEXT_BYTES,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::{
    AdmitAes256GcmAtRestSettingsDepsOverrides, AdmitAes256GcmAtRestSettingsParamsOverrides,
    AdmitAes256GcmAtRestSettingsPayloadCorruptions, AdmitAes256GcmAtRestSettingsPayloadOverrides,
    Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsField,
    MAX_AES_256_GCM_CALL_DEADLINE_MILLIS, MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
    MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES, MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
    MIN_AES_256_GCM_CALL_DEADLINE_MILLIS, MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
    admit_aes_256_gcm_at_rest_settings, build_admit_aes_256_gcm_at_rest_settings_deps,
    build_admit_aes_256_gcm_at_rest_settings_params, build_valid_aes_256_gcm_settings_json,
    invalidate_admit_aes_256_gcm_at_rest_settings_payload,
};

const SETTINGS_TELEMETRY_TARGET: &str = "adapter_at_rest_cipher_aes_gcm::settings";

/// One refused document with the whole error and the whole event field set it must produce.
struct RefusalCase {
    document: serde_json::Value,
    expected_error: Aes256GcmAtRestSettingsError,
    expected_fields: BTreeMap<String, String>,
}

/// Builds the whole expected field set of one bound-refusal event, adding the member and message.
fn expected_event_fields(message: &str, entries: &[(&str, String)]) -> BTreeMap<String, String> {
    let mut fields: BTreeMap<String, String> = entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.clone()))
        .collect();
    fields.insert(
        String::from("member"),
        AtRestCipherIdentifier::Aes256Gcm.name().to_owned(),
    );
    fields.insert(String::from("message"), message.to_owned());
    fields
}

/// Covers: CR-07@v2, BRANCH-ADMIT-REFUSE-TOO-MANY-OR-UNKNOWN-KEYS@v2
/// Contract: a root object over the key ceiling or holding a key over the byte ceiling is refused and emits one secret-free WARN event carrying the observed size and its ceiling.
/// Arrange: an 8-key JSON object and a valid document with one added 65-byte key.
/// Act: arm capture and admit each document.
/// Assert: each returns its exact refusal and records no span and one WARN event whose whole field set holds member, message, and the observed and maximum values.
#[test]
fn admit_key_bound_refusals_emit_one_warn_event_each() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let eight_keys: serde_json::Map<String, serde_json::Value> = (0_usize..8_usize)
        .map(|index| (format!("k{index}"), serde_json::Value::Bool(true)))
        .collect();
    let oversized_len = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(1);
    let mut oversized_key_document =
        build_valid_aes_256_gcm_settings_json(AdmitAes256GcmAtRestSettingsPayloadOverrides {
            allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
            allowed_device_roles: Some(None),
            allowed_operations: Some(None),
            call_deadline_millis: Some(None),
            max_plaintext_bytes: Some(None),
            max_managed_key_slots: Some(None),
            ..Default::default()
        });
    oversized_key_document
        .as_object_mut()
        .expect("valid json is object")
        .insert("k".repeat(oversized_len), serde_json::Value::Null);
    let cases = [
        RefusalCase {
            document: serde_json::Value::Object(eight_keys),
            expected_error: Aes256GcmAtRestSettingsError::TooManySettingKeys {
                actual_keys: 8,
                max_keys: MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
            },
            expected_fields: expected_event_fields(
                "refused AES-256-GCM settings object exceeding top-level key ceiling",
                &[
                    ("actual_keys", 8_usize.to_string()),
                    ("max_keys", MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS.to_string()),
                ],
            ),
        },
        RefusalCase {
            document: oversized_key_document,
            expected_error: Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
                field: None,
                actual_bytes: oversized_len,
                max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
            },
            expected_fields: expected_event_fields(
                "refused AES-256-GCM settings identifier text exceeding byte ceiling",
                &[
                    ("actual_bytes", oversized_len.to_string()),
                    (
                        "max_bytes",
                        MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.to_string(),
                    ),
                ],
            ),
        },
    ];

    for case in cases {
        // Act
        let guard = arm(ArmCaptureParams {
            targets: vec![SETTINGS_TELEMETRY_TARGET.to_owned()],
            max_records: 2,
        });
        let outcome = admit_aes_256_gcm_at_rest_settings(&deps, params, case.document);
        let captured = guard.finish();

        // Assert
        assert_eq!(outcome, Err(case.expected_error));
        assert!(captured.spans.is_empty());
        assert_eq!(captured.events.len(), 1);
        assert_eq!(captured.events[0].level, tracing::Level::WARN);
        assert_eq!(captured.events[0].fields, case.expected_fields);
    }
} // admit_key_bound_refusals_emit_one_warn_event_each

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-REFUSE-INVALID-SCHEMA-OR-IDENTIFIER@v2
/// Contract: a field value over the text ceiling or an array over its closed-set cardinality is refused and emits one secret-free WARN event naming the governing setting.
/// Arrange: a document with a 65-byte schema_version and a document with a 5-element allowed_purposes array.
/// Act: arm capture and admit each document.
/// Assert: each returns its exact refusal and records no span and one WARN event whose whole field set holds member, setting, message, and the observed and maximum values.
#[test]
fn admit_value_bound_refusals_emit_one_setting_named_warn_event_each() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let oversized_len = MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.saturating_add(1);
    let cases = [
        RefusalCase {
            document: invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    schema_version: Some(serde_json::Value::String("a".repeat(oversized_len))),
                    ..Default::default()
                },
            ),
            expected_error: Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
                field: Some(Aes256GcmAtRestSettingsField::SchemaVersion),
                actual_bytes: oversized_len,
                max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
            },
            expected_fields: expected_event_fields(
                "refused AES-256-GCM settings identifier text exceeding byte ceiling",
                &[
                    (
                        "setting",
                        Aes256GcmAtRestSettingsField::SchemaVersion
                            .name()
                            .to_owned(),
                    ),
                    ("actual_bytes", oversized_len.to_string()),
                    (
                        "max_bytes",
                        MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES.to_string(),
                    ),
                ],
            ),
        },
        RefusalCase {
            document: invalidate_admit_aes_256_gcm_at_rest_settings_payload(
                AdmitAes256GcmAtRestSettingsPayloadCorruptions {
                    allowed_purposes: Some(serde_json::json!(["a", "b", "c", "d", "e"])),
                    ..Default::default()
                },
            ),
            expected_error: Aes256GcmAtRestSettingsError::ArrayLengthExceedsMaximum {
                field: Aes256GcmAtRestSettingsField::AllowedPurposes,
                actual_len: 5,
                max_len: AtRestCustodyPurpose::ALL.len(),
            },
            expected_fields: expected_event_fields(
                "refused AES-256-GCM settings array exceeding closed-set cardinality",
                &[
                    (
                        "setting",
                        Aes256GcmAtRestSettingsField::AllowedPurposes
                            .name()
                            .to_owned(),
                    ),
                    ("actual_len", 5_usize.to_string()),
                    ("max_len", AtRestCustodyPurpose::ALL.len().to_string()),
                ],
            ),
        },
    ];

    for case in cases {
        // Act
        let guard = arm(ArmCaptureParams {
            targets: vec![SETTINGS_TELEMETRY_TARGET.to_owned()],
            max_records: 2,
        });
        let outcome = admit_aes_256_gcm_at_rest_settings(&deps, params, case.document);
        let captured = guard.finish();

        // Assert
        assert_eq!(outcome, Err(case.expected_error));
        assert!(captured.spans.is_empty());
        assert_eq!(captured.events.len(), 1);
        assert_eq!(captured.events[0].level, tracing::Level::WARN);
        assert_eq!(captured.events[0].fields, case.expected_fields);
    }
} // admit_value_bound_refusals_emit_one_setting_named_warn_event_each

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-REFUSE-OUT-OF-BOUNDS-OPERATIONAL-SETTING@v2
/// Contract: an out-of-bounds deadline, plaintext ceiling, or key-slot count, or a key-slot count on a pairwise-only scope, is refused and emits one secret-free WARN event naming the governing setting.
/// Arrange: four documents, one for each operational-setting refusal.
/// Act: arm capture and admit each document.
/// Assert: each returns its exact refusal and records no span and one WARN event whose whole field set holds member, setting, message, and the refused and permitted values.
#[test]
fn admit_operational_bound_refusals_emit_one_setting_named_warn_event_each() {
    // Arrange
    let deps = build_admit_aes_256_gcm_at_rest_settings_deps(
        AdmitAes256GcmAtRestSettingsDepsOverrides::default(),
    );
    let params = build_admit_aes_256_gcm_at_rest_settings_params(
        AdmitAes256GcmAtRestSettingsParamsOverrides::default(),
    );
    let deadline_low = MIN_AES_256_GCM_CALL_DEADLINE_MILLIS.saturating_sub(1);
    let cases = [
        RefusalCase {
            document: build_valid_aes_256_gcm_settings_json(
                AdmitAes256GcmAtRestSettingsPayloadOverrides {
                    call_deadline_millis: Some(Some(deadline_low)),
                    ..Default::default()
                },
            ),
            expected_error: Aes256GcmAtRestSettingsError::CallDeadlineOutOfBounds {
                actual_millis: deadline_low,
                min_millis: MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
            },
            expected_fields: expected_event_fields(
                "refused out-of-bounds AES-256-GCM call_deadline_millis setting",
                &[
                    (
                        "setting",
                        Aes256GcmAtRestSettingsField::CallDeadlineMillis
                            .name()
                            .to_owned(),
                    ),
                    ("actual_millis", deadline_low.to_string()),
                    (
                        "min_millis",
                        MIN_AES_256_GCM_CALL_DEADLINE_MILLIS.to_string(),
                    ),
                    (
                        "max_millis",
                        MAX_AES_256_GCM_CALL_DEADLINE_MILLIS.to_string(),
                    ),
                ],
            ),
        },
        RefusalCase {
            document: build_valid_aes_256_gcm_settings_json(
                AdmitAes256GcmAtRestSettingsPayloadOverrides {
                    allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
                    max_plaintext_bytes: Some(Some(0_u64)),
                    ..Default::default()
                },
            ),
            expected_error: Aes256GcmAtRestSettingsError::MaxPlaintextBytesOutOfBounds {
                actual_bytes: 0_u64,
                min_bytes: MIN_AT_REST_PLAINTEXT_BYTES,
                max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
            },
            expected_fields: expected_event_fields(
                "refused out-of-bounds AES-256-GCM max_plaintext_bytes setting",
                &[
                    (
                        "setting",
                        Aes256GcmAtRestSettingsField::MaxPlaintextBytes
                            .name()
                            .to_owned(),
                    ),
                    ("actual_bytes", 0_u64.to_string()),
                    ("min_bytes", MIN_AT_REST_PLAINTEXT_BYTES.to_string()),
                    ("max_bytes", MAX_AT_REST_PLAINTEXT_BYTES.to_string()),
                ],
            ),
        },
        RefusalCase {
            document: build_valid_aes_256_gcm_settings_json(
                AdmitAes256GcmAtRestSettingsPayloadOverrides {
                    allowed_purposes: Some(BTreeSet::from([AtRestCustodyPurpose::InFlightLease])),
                    max_managed_key_slots: Some(Some(0_u64)),
                    ..Default::default()
                },
            ),
            expected_error: Aes256GcmAtRestSettingsError::ManagedKeySlotsOutOfBounds {
                actual_slots: 0_u64,
                min_slots: MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
                max_slots: MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
            },
            expected_fields: expected_event_fields(
                "refused out-of-bounds AES-256-GCM max_managed_key_slots setting",
                &[
                    (
                        "setting",
                        Aes256GcmAtRestSettingsField::MaxManagedKeySlots
                            .name()
                            .to_owned(),
                    ),
                    ("actual_slots", 0_u64.to_string()),
                    ("min_slots", MIN_AES_256_GCM_MANAGED_KEY_SLOTS.to_string()),
                    ("max_slots", MAX_AES_256_GCM_MANAGED_KEY_SLOTS.to_string()),
                ],
            ),
        },
        RefusalCase {
            document: build_valid_aes_256_gcm_settings_json(
                AdmitAes256GcmAtRestSettingsPayloadOverrides {
                    allowed_purposes: Some(BTreeSet::from([
                        AtRestCustodyPurpose::PairwiseReaderSync,
                    ])),
                    allowed_device_roles: Some(Some(BTreeSet::from([DeviceCustodyRole::Reader]))),
                    allowed_operations: Some(Some(BTreeSet::from([AtRestCipherOperation::Seal]))),
                    max_managed_key_slots: Some(Some(1_u64)),
                    ..Default::default()
                },
            ),
            expected_error:
                Aes256GcmAtRestSettingsError::ManagedKeySlotsForbiddenForPairwiseOnlyScope {
                    configured_slots: 1_u64,
                },
            expected_fields: expected_event_fields(
                "refused non-zero AES-256-GCM max_managed_key_slots for pairwise-only scope",
                &[
                    (
                        "setting",
                        Aes256GcmAtRestSettingsField::MaxManagedKeySlots
                            .name()
                            .to_owned(),
                    ),
                    ("configured_slots", 1_u64.to_string()),
                ],
            ),
        },
    ];

    for case in cases {
        // Act
        let guard = arm(ArmCaptureParams {
            targets: vec![SETTINGS_TELEMETRY_TARGET.to_owned()],
            max_records: 2,
        });
        let outcome = admit_aes_256_gcm_at_rest_settings(&deps, params, case.document);
        let captured = guard.finish();

        // Assert
        assert_eq!(outcome, Err(case.expected_error));
        assert!(captured.spans.is_empty());
        assert_eq!(captured.events.len(), 1);
        assert_eq!(captured.events[0].level, tracing::Level::WARN);
        assert_eq!(captured.events[0].fields, case.expected_fields);
    }
} // admit_operational_bound_refusals_emit_one_setting_named_warn_event_each
