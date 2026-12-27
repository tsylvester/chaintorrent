//! Unit tests covering four-slot pre-fold JSON settings admission (`admit_relayer_submission_settings_bytes` and `admit_relayer_submission_settings`).

use std::collections::BTreeSet;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{
    KeyCommitmentDomain, KeyCommitmentError, TlsKeyExchangeGroupIdentifier,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
    TlsProfileDescriptorView,
};
use serde_json::json;
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFundingMode,
    SubmissionPaymentClassForm,
};

use super::{
    DEFAULT_BACKOFF_MULTIPLIER, DEFAULT_INITIAL_BACKOFF_MILLIS, DEFAULT_MAX_BACKOFF_MILLIS,
    DEFAULT_MAX_GLOBAL_WINDOW_UNITS, DEFAULT_MAX_INTENTS_PER_IDENTITY_WINDOW,
    DEFAULT_MAX_PER_IDENTITY_WINDOW_UNITS, DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS,
    DEFAULT_QUOTA_WINDOW_DURATION_SECONDS, DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS,
    DEFAULT_RELAYER_RESPONSE_BODY_BYTES, DEFAULT_RELAYER_RETRY_ATTEMPTS,
    MAX_RELAYER_SETTINGS_JSON_BYTES, RelayerSettingsAdmissionDepsOverrides,
    RelayerSettingsAdmissionParamsOverrides, RelayerSettingsAdmissionPayloadOverrides,
    RelayerSettingsField, RelayerSettingsJsonValueType, RelayerSettingsRawBytesPayloadOverrides,
    RelayerSettingsSchemaVersion, RelayerSubmissionSettingsError,
    admit_relayer_submission_settings, admit_relayer_submission_settings_bytes,
    build_relayer_settings_admission_deps, build_relayer_settings_admission_params,
    build_relayer_settings_admission_payload, build_relayer_settings_raw_bytes_payload,
};

const VALID_HEX_COMMITMENT: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

/// Covers: XA-01, BRANCH-ADMIT-BYTES-BOUNDS-OR-SYNTAX-REFUSAL
/// Contract: admit_relayer_submission_settings_bytes refuses invalid max_document_bytes, empty input, oversized input, and invalid JSON syntax before settings construction.
/// Arrange: invalid max_document_bytes (0 and MAX+1), empty slice, oversized slice, and malformed JSON bytes.
/// Act: invoke admit_relayer_submission_settings_bytes on each case.
/// Assert: each returns InvalidMaxDocumentBytes, EmptySettingsDocument, SettingsDocumentExceedsMaximum, or InvalidSettingsJsonSyntax.
#[test]
fn admit_bytes_refuses_bounds_and_syntax_violations() {
    // Arrange
    let deps = build_relayer_settings_admission_deps(RelayerSettingsAdmissionDepsOverrides {});
    let default_params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides::default());
    let zero_params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides {
            max_document_bytes: Some(0),
        });
    let over_max_params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides {
            max_document_bytes: Some(MAX_RELAYER_SETTINGS_JSON_BYTES.saturating_add(1)),
        });
    let small_params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides {
            max_document_bytes: Some(16),
        });
    let oversized_bytes = vec![b' '; 17];

    // Act
    let r_zero_max = admit_relayer_submission_settings_bytes(
        &deps,
        zero_params,
        build_relayer_settings_raw_bytes_payload(
            b"{}",
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    );
    let r_over_max = admit_relayer_submission_settings_bytes(
        &deps,
        over_max_params,
        build_relayer_settings_raw_bytes_payload(
            b"{}",
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    );
    let r_empty = admit_relayer_submission_settings_bytes(
        &deps,
        default_params,
        build_relayer_settings_raw_bytes_payload(
            b"",
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    );
    let r_oversized = admit_relayer_submission_settings_bytes(
        &deps,
        small_params,
        build_relayer_settings_raw_bytes_payload(
            &oversized_bytes,
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    );
    let r_syntax = admit_relayer_submission_settings_bytes(
        &deps,
        default_params,
        build_relayer_settings_raw_bytes_payload(
            b"{invalid-json",
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        r_zero_max,
        Err(RelayerSubmissionSettingsError::InvalidMaxDocumentBytes {
            actual_bytes: 0,
            max_bytes: MAX_RELAYER_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(
        r_over_max,
        Err(RelayerSubmissionSettingsError::InvalidMaxDocumentBytes {
            actual_bytes: MAX_RELAYER_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_RELAYER_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(
        r_empty,
        Err(RelayerSubmissionSettingsError::EmptySettingsDocument)
    );
    assert_eq!(
        r_oversized,
        Err(
            RelayerSubmissionSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: 17,
                max_bytes: 16,
            }
        )
    );
    assert_eq!(
        r_syntax,
        Err(RelayerSubmissionSettingsError::InvalidSettingsJsonSyntax)
    );
} // admit_bytes_refuses_bounds_and_syntax_violations

/// Covers: XA-01, RO-01, RO-02, XA-11, BRANCH-ADMIT-JSON-STRUCTURE-OR-UNKNOWN-FIELD-REFUSAL
/// Contract: admit_relayer_submission_settings refuses non-object JSON, missing required fields, unknown/forbidden keys, wrong field value types, and duplicate array entries.
/// Arrange: JSON documents exercising non-object, missing endpoint_url, unknown key "zero_rtt_early_data_enabled", wrong type for max_retry_attempts, wrong type for accepted_actions, and duplicate namespace entry.
/// Act: invoke admit_relayer_submission_settings on each document.
/// Assert: each returns its exact structural, unknown-field, missing-field, wrong-type, or duplicate-entry error.
#[test]
fn admit_json_refuses_structure_unknown_fields_wrong_types_and_duplicates() {
    // Arrange
    let deps = build_relayer_settings_admission_deps(RelayerSettingsAdmissionDepsOverrides {});
    let params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides::default());
    let non_object = json!(["v1"]);
    let missing_url = json!({
        "schema_version": "v1",
        "pinned_mldsa87_key_commitment_hex": VALID_HEX_COMMITMENT
    });
    let unknown_key = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": VALID_HEX_COMMITMENT,
        "zero_rtt_early_data_enabled": true
    });
    let wrong_int_type = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": VALID_HEX_COMMITMENT,
        "max_retry_attempts": "3"
    });
    let wrong_array_elem_type = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": VALID_HEX_COMMITMENT,
        "accepted_actions": ["grant", 42]
    });
    let duplicate_entry = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": VALID_HEX_COMMITMENT,
        "accepted_chain_namespaces": ["eip155", "eip155"]
    });

    // Act
    let r_non_obj = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &non_object,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_missing = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &missing_url,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_unknown = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &unknown_key,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_wrong_int = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &wrong_int_type,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_wrong_arr = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &wrong_array_elem_type,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_dup = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &duplicate_entry,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        r_non_obj,
        Err(RelayerSubmissionSettingsError::SettingsDocumentNotObject)
    );
    assert_eq!(
        r_missing,
        Err(
            RelayerSubmissionSettingsError::MissingRequiredSettingsField {
                field: RelayerSettingsField::EndpointUrl,
            }
        )
    );
    assert_eq!(
        r_unknown,
        Err(RelayerSubmissionSettingsError::UnknownSettingsField {
            field_name: "zero_rtt_early_data_enabled".to_owned(),
        })
    );
    assert_eq!(
        r_wrong_int,
        Err(RelayerSubmissionSettingsError::InvalidSettingsFieldType {
            field: RelayerSettingsField::MaxRetryAttempts,
            expected_type: RelayerSettingsJsonValueType::UnsignedInteger,
        })
    );
    assert_eq!(
        r_wrong_arr,
        Err(RelayerSubmissionSettingsError::InvalidSettingsFieldType {
            field: RelayerSettingsField::AcceptedActions,
            expected_type: RelayerSettingsJsonValueType::StringArray,
        })
    );
    assert_eq!(
        r_dup,
        Err(RelayerSubmissionSettingsError::DuplicateArrayEntry {
            field: RelayerSettingsField::AcceptedChainNamespaces,
            entry_name: "eip155".to_owned(),
        })
    );
} // admit_json_refuses_structure_unknown_fields_wrong_types_and_duplicates

/// Covers: XA-01, LC-10, LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-ADMIT-JSON-FIELD-SEMANTICS-REFUSAL
/// Contract: admit_relayer_submission_settings propagates exact semantic refusals for bad hex, all-zero commitment, uppercase hex, unknown TLS group, Lock action, and out-of-range u8/u32 integers.
/// Arrange: JSON documents with structurally valid keys violating hex length, uppercase hex, all-zero commitment, unknown TLS fallback group, Lock action, and oversized u8 retry attempts.
/// Act: invoke admit_relayer_submission_settings on each document.
/// Assert: each returns its exact typed semantic refusal error.
#[test]
fn admit_json_refuses_semantic_field_violations() {
    // Arrange
    let deps = build_relayer_settings_admission_deps(RelayerSettingsAdmissionDepsOverrides {});
    let params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides::default());
    let short_hex = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": "abcd"
    });
    let upper_hex = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": "A".repeat(128)
    });
    let zero_hex = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": "0".repeat(128)
    });
    let bad_tls_group = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": VALID_HEX_COMMITMENT,
        "tls_fallback_floor_group": "x25519"
    });
    let lock_action = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": VALID_HEX_COMMITMENT,
        "accepted_actions": ["grant", "lock"]
    });
    let huge_retries = json!({
        "schema_version": "v1",
        "endpoint_url": "https://relayer.example/v1",
        "pinned_mldsa87_key_commitment_hex": VALID_HEX_COMMITMENT,
        "max_retry_attempts": 500
    });

    // Act
    let r_short_hex = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &short_hex,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_upper_hex = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &upper_hex,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_zero_hex = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &zero_hex,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_bad_group = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &bad_tls_group,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_lock = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &lock_action,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );
    let r_retries = admit_relayer_submission_settings(
        &deps,
        params,
        build_relayer_settings_admission_payload(
            &huge_retries,
            RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        r_short_hex,
        Err(RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex { byte_length: 4 })
    );
    assert_eq!(
        r_upper_hex,
        Err(RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex { byte_length: 128 })
    );
    assert_eq!(
        r_zero_hex,
        Err(RelayerSubmissionSettingsError::KeyCommitment(
            KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment
        ))
    );
    assert_eq!(
        r_bad_group,
        Err(RelayerSubmissionSettingsError::KeyCommitment(
            KeyCommitmentError::UnknownIdentifierName {
                domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
                unrecognized_name: "x25519".to_owned(),
            }
        ))
    );
    assert_eq!(
        r_lock,
        Err(RelayerSubmissionSettingsError::UnsponsorableActionRefused {
            action_kind: IntentActionKind::Lock,
        })
    );
    assert_eq!(
        r_retries,
        Err(
            RelayerSubmissionSettingsError::RetryAttemptsExceedsMaximum {
                actual_attempts: u8::MAX,
                max_attempts: 8,
            }
        )
    );
} // admit_json_refuses_semantic_field_violations

/// Covers: XA-01, LC-10, LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-ADMIT-JSON-VALID
/// Contract: admit_relayer_submission_settings_bytes admits a minimal required-only JSON document with explicit defaults and a Base-only explicit document with empty quota forms.
/// Arrange: minimal JSON bytes with only schema_version, endpoint_url, and pinned_mldsa87_key_commitment_hex; plus an explicit Base-only JSON document.
/// Act: admit both via admit_relayer_submission_settings_bytes and decode the resulting TLS profile receipt.
/// Assert: minimal document applies every declared explicit default and decodes PinnedMlDsa87Channel with 0-RTT disabled; Base-only document admits Eip155 and empty quota forms.
#[test]
fn admit_bytes_applies_explicit_defaults_and_admits_explicit_base_only_document() {
    // Arrange
    let deps = build_relayer_settings_admission_deps(RelayerSettingsAdmissionDepsOverrides {});
    let params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides::default());
    let minimal_json = format!(
        r#"{{"schema_version":"v1","endpoint_url":"https://Relayer.Example/v1","pinned_mldsa87_key_commitment_hex":"{VALID_HEX_COMMITMENT}"}}"#
    );
    let base_only_json = format!(
        r#"{{"schema_version":"v1","endpoint_url":"https://relayer.example:8443/base","pinned_mldsa87_key_commitment_hex":"{VALID_HEX_COMMITMENT}","tls_fallback_floor_group":"secp384r1_mlkem1024","accepted_chain_namespaces":["eip155"],"accepted_actions":["grant","mint"],"supported_confirmation_tiers":["soft","settled"],"max_per_intent_sponsor_units":500,"max_per_identity_window_units":5000,"max_global_window_units":50000,"quota_window_duration_seconds":3600,"max_intents_per_identity_per_window":10,"request_deadline_millis":5000,"max_retry_attempts":2,"initial_backoff_millis":100,"max_backoff_millis":1000,"backoff_multiplier":3,"max_call_payload_bytes":4096,"max_response_body_bytes":8192}}"#
    );

    // Act
    let min_res = admit_relayer_submission_settings_bytes(
        &deps,
        params,
        build_relayer_settings_raw_bytes_payload(
            minimal_json.as_bytes(),
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    );
    let base_res = admit_relayer_submission_settings_bytes(
        &deps,
        params,
        build_relayer_settings_raw_bytes_payload(
            base_only_json.as_bytes(),
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    );

    // Assert
    let Ok(min_settings) = min_res else {
        assert!(min_res.is_ok());
        return;
    };
    let Ok(base_settings) = base_res else {
        assert!(base_res.is_ok());
        return;
    };
    assert_eq!(
        min_settings.schema_version(),
        RelayerSettingsSchemaVersion::V1
    );
    assert_eq!(
        min_settings.endpoint_url().as_str(),
        "https://relayer.example/v1"
    );
    assert_eq!(
        min_settings.funding_mode(),
        SubmissionFundingMode::Sponsored
    );
    assert_eq!(
        min_settings.payment_class(),
        SubmissionPaymentClassForm::ZeroPricedFreePath
    );
    assert_eq!(
        min_settings.accepted_chain_namespaces(),
        &BTreeSet::from([Caip2ChainNamespace::Eip155, Caip2ChainNamespace::ChainPq])
    );
    assert_eq!(
        min_settings.accepted_sponsorship_envelope_forms(),
        &BTreeSet::from(SponsorshipEnvelopeFormDescriptor::ALL)
    );
    assert_eq!(
        min_settings.accepted_quota_allowance_forms(),
        &BTreeSet::from(QuotaAllowanceFormDescriptor::ALL)
    );
    assert_eq!(min_settings.accepted_actions().len(), 25);
    assert_eq!(
        min_settings.supported_confirmation_tiers(),
        &BTreeSet::from(SettlementTierIdentifier::ALL)
    );
    assert_eq!(
        min_settings
            .liability_ceilings()
            .max_per_intent_sponsor_units(),
        DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS
    );
    assert_eq!(
        min_settings
            .liability_ceilings()
            .max_per_identity_window_units(),
        DEFAULT_MAX_PER_IDENTITY_WINDOW_UNITS
    );
    assert_eq!(
        min_settings.liability_ceilings().max_global_window_units(),
        DEFAULT_MAX_GLOBAL_WINDOW_UNITS
    );
    assert_eq!(
        min_settings
            .liability_ceilings()
            .quota_window_duration_seconds(),
        DEFAULT_QUOTA_WINDOW_DURATION_SECONDS
    );
    assert_eq!(
        min_settings
            .liability_ceilings()
            .max_intents_per_identity_per_window(),
        DEFAULT_MAX_INTENTS_PER_IDENTITY_WINDOW
    );
    assert_eq!(
        min_settings.retry_backoff().request_deadline_millis(),
        DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS
    );
    assert_eq!(
        min_settings.retry_backoff().max_retry_attempts(),
        DEFAULT_RELAYER_RETRY_ATTEMPTS
    );
    assert_eq!(
        min_settings.retry_backoff().initial_backoff_millis(),
        DEFAULT_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        min_settings.retry_backoff().max_backoff_millis(),
        DEFAULT_MAX_BACKOFF_MILLIS
    );
    assert_eq!(
        min_settings.retry_backoff().backoff_multiplier(),
        DEFAULT_BACKOFF_MULTIPLIER
    );
    assert_eq!(
        min_settings.max_call_payload_bytes(),
        MAX_INTENT_CALL_PAYLOAD_BYTES
    );
    assert_eq!(
        min_settings.max_response_body_bytes(),
        DEFAULT_RELAYER_RESPONSE_BODY_BYTES
    );

    let decoded_tls =
        min_settings
            .tls_profile()
            .decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            });
    let Ok(TlsProfileDescriptorView::PinnedMlDsa87Channel(pinned_view)) = decoded_tls else {
        assert!(decoded_tls.is_ok());
        return;
    };
    assert!(!pinned_view.zero_rtt_early_data_enabled);
    assert_eq!(
        pinned_view.fallback_floor_group,
        TlsKeyExchangeGroupIdentifier::X25519MlKem768
    );
    assert_eq!(pinned_view.pinned_mldsa87_key_commitment, [0xB2_u8; 64]);

    assert_eq!(
        base_settings.accepted_chain_namespaces(),
        &BTreeSet::from([Caip2ChainNamespace::Eip155])
    );
    assert_eq!(
        base_settings.accepted_sponsorship_envelope_forms(),
        &BTreeSet::from([SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster])
    );
    assert!(base_settings.accepted_quota_allowance_forms().is_empty());
    assert_eq!(
        base_settings.accepted_actions(),
        &BTreeSet::from([IntentActionKind::Grant, IntentActionKind::Mint])
    );
    assert_eq!(
        base_settings.supported_confirmation_tiers(),
        &BTreeSet::from([
            SettlementTierIdentifier::Soft,
            SettlementTierIdentifier::Settled,
        ])
    );
    assert_eq!(base_settings.max_call_payload_bytes(), 4_096);
    assert_eq!(base_settings.max_response_body_bytes(), 8_192);
} // admit_bytes_applies_explicit_defaults_and_admits_explicit_base_only_document
