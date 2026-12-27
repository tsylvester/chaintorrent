//! Unit tests for `admit_paymaster_settings_from_bytes` and `admit_paymaster_settings_from_value`.

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{
    KeyCommitmentDomain, KeyCommitmentError, ReplayKeyingModeIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorReceiptParams, TlsProfileDescriptorView,
};
use serde_json::json;
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SubmissionDeclarationDomain, SubmissionDeclarationError,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_INITIAL_BACKOFF_MILLIS, DEFAULT_LIABILITY_WINDOW_SECONDS,
    DEFAULT_MAX_BACKOFF_MILLIS, DEFAULT_MAX_CALL_PAYLOAD_BYTES,
    DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW, DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT,
    DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW, DEFAULT_MAX_WIRE_RESPONSE_BYTES,
    MAX_SETTINGS_DOCUMENT_BYTES, PaymasterSettingKey, PaymasterSettingsConfigurationRefusal,
    PaymasterSettingsSchemaVersion,
};
use super::{admit_paymaster_settings_from_bytes, admit_paymaster_settings_from_value};

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY-OR-OVER-LIMIT, BRANCH-ADMIT-BYTES-INVALID-JSON, BRANCH-ADMIT-BYTES-DELEGATE
/// Contract: admit_paymaster_settings_from_bytes refuses empty, over-16-KiB, and syntactically invalid JSON buffers before delegating valid JSON bytes to admit_paymaster_settings_from_value.
/// Arrange: empty slice, 16_385-byte buffer, malformed JSON bytes, and minimal valid Eip155 JSON bytes.
/// Act: invoke admit_paymaster_settings_from_bytes on each buffer.
/// Assert: empty/oversized/syntax inputs return exact refusals and valid bytes produce identical output to admit_paymaster_settings_from_value.
#[test]
fn admit_from_bytes_enforces_pre_parse_bounds_and_delegates() {
    // Arrange
    let oversized = vec![b' '; MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1)];
    let malformed = b"{\"schema_version\":";
    let valid_val = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid/v1",
        "admitted_chain_ids": ["eip155:8453"]
    });
    let valid_bytes = serde_json::to_vec(&valid_val).unwrap_or_default();

    // Act
    let empty_res = admit_paymaster_settings_from_bytes(&[]);
    let over_res = admit_paymaster_settings_from_bytes(&oversized);
    let syntax_res = admit_paymaster_settings_from_bytes(malformed);
    let ok_from_bytes = admit_paymaster_settings_from_bytes(&valid_bytes);
    let ok_from_value = admit_paymaster_settings_from_value(&valid_val);

    // Assert
    assert_eq!(
        empty_res,
        Err(PaymasterSettingsConfigurationRefusal::EmptyDocument)
    );
    assert_eq!(
        over_res,
        Err(
            PaymasterSettingsConfigurationRefusal::DocumentExceedsMaxBytes {
                actual_bytes: MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1),
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            }
        )
    );
    assert_eq!(
        syntax_res,
        Err(PaymasterSettingsConfigurationRefusal::InvalidJsonSyntax {
            byte_length: malformed.len(),
        })
    );
    assert!(ok_from_bytes.is_ok());
    assert_eq!(ok_from_bytes, ok_from_value);
} // admit_from_bytes_enforces_pre_parse_bounds_and_delegates

/// Covers: XA-01, BRANCH-ADMIT-VALUE-NON-OBJECT-OR-UNKNOWN-KEY, BRANCH-ADMIT-VALUE-SCHEMA-VERSION-REFUSAL
/// Contract: admit_paymaster_settings_from_value refuses non-object roots, unknown top-level keys, and missing, mistyped, or unsupported schema_version values.
/// Arrange: JSON array root, unknown-key object, missing schema_version, integer schema_version, and "v2" schema_version.
/// Act: invoke admit_paymaster_settings_from_value on each document.
/// Assert: each returns its exact typed refusal.
#[test]
fn admit_from_value_refuses_non_object_unknown_key_and_bad_schema_version() {
    // Arrange
    let array_root = json!([]);
    let unknown_key = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "unexpected_field": 1
    });
    let missing_version = json!({
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"]
    });
    let int_version = json!({
        "schema_version": 1,
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"]
    });
    let unsupported_version = json!({
        "schema_version": "v2",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"]
    });

    // Act
    let array_root_res = admit_paymaster_settings_from_value(&array_root);
    let unknown_key_res = admit_paymaster_settings_from_value(&unknown_key);
    let missing_version_res = admit_paymaster_settings_from_value(&missing_version);
    let int_version_res = admit_paymaster_settings_from_value(&int_version);
    let unsupported_version_res = admit_paymaster_settings_from_value(&unsupported_version);

    // Assert
    assert_eq!(
        array_root_res,
        Err(PaymasterSettingsConfigurationRefusal::RootNotJsonObject)
    );
    assert_eq!(
        unknown_key_res,
        Err(PaymasterSettingsConfigurationRefusal::UnknownSettingKey {
            unrecognized_key: "unexpected_field".to_owned(),
        })
    );
    assert_eq!(
        missing_version_res,
        Err(
            PaymasterSettingsConfigurationRefusal::MissingRequiredField {
                field: PaymasterSettingKey::SchemaVersion,
            }
        )
    );
    assert_eq!(
        int_version_res,
        Err(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
            field: PaymasterSettingKey::SchemaVersion,
        })
    );
    assert_eq!(
        unsupported_version_res,
        Err(
            PaymasterSettingsConfigurationRefusal::UnsupportedSchemaVersion {
                unrecognized_version: "v2".to_owned(),
            }
        )
    );
} // admit_from_value_refuses_non_object_unknown_key_and_bad_schema_version

/// Covers: XA-11, RO-02, X33, XA-01, BRANCH-ADMIT-VALUE-POLICY-GUARD-REFUSAL, BRANCH-ADMIT-VALUE-FIELD-TYPE-OR-REQUIRED-REFUSAL
/// Contract: admit_paymaster_settings_from_value enforces 0-RTT refusal, nonzero-paid refusal, IntentCounter replay-keying enforcement, required fields, and strict field-type checks.
/// Arrange: documents violating zero_rtt_early_data_enabled, allow_nonzero_paid, replay_keying_mode, missing required fields, and mistyped/out-of-range integer fields.
/// Act: call admit_paymaster_settings_from_value on each document.
/// Assert: every case returns its exact policy-guard, missing-field, or invalid-field-type refusal.
#[test]
fn admit_from_value_enforces_policy_guards_required_fields_and_field_types() {
    // Arrange
    let zero_rtt_true = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "zero_rtt_early_data_enabled": true
    });
    let zero_rtt_str = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "zero_rtt_early_data_enabled": "false"
    });
    let paid_true = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "allow_nonzero_paid": true
    });
    let wrong_replay = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "replay_keying_mode": "voucher_identifier"
    });
    let unknown_replay = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "replay_keying_mode": "signature_bytes"
    });
    let missing_endpoint = json!({
        "schema_version": "v1",
        "admitted_chain_ids": ["eip155:8453"]
    });
    let missing_chains = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid"
    });
    let bad_retries_type = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "max_retry_attempts": 300
    });
    let bad_intents_type = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "max_sponsored_intents_per_identity_window": -1
    });

    // Act
    let zero_rtt_true_res = admit_paymaster_settings_from_value(&zero_rtt_true);
    let zero_rtt_str_res = admit_paymaster_settings_from_value(&zero_rtt_str);
    let paid_true_res = admit_paymaster_settings_from_value(&paid_true);
    let wrong_replay_res = admit_paymaster_settings_from_value(&wrong_replay);
    let unknown_replay_res = admit_paymaster_settings_from_value(&unknown_replay);
    let missing_endpoint_res = admit_paymaster_settings_from_value(&missing_endpoint);
    let missing_chains_res = admit_paymaster_settings_from_value(&missing_chains);
    let bad_retries_type_res = admit_paymaster_settings_from_value(&bad_retries_type);
    let bad_intents_type_res = admit_paymaster_settings_from_value(&bad_intents_type);

    // Assert
    assert_eq!(
        zero_rtt_true_res,
        Err(PaymasterSettingsConfigurationRefusal::ZeroRttForbidden)
    );
    assert_eq!(
        zero_rtt_str_res,
        Err(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
            field: PaymasterSettingKey::ZeroRttEarlyDataEnabled,
        })
    );
    assert_eq!(
        paid_true_res,
        Err(PaymasterSettingsConfigurationRefusal::NonzeroPaidSponsorshipForbidden)
    );
    assert_eq!(
        wrong_replay_res,
        Err(
            PaymasterSettingsConfigurationRefusal::InvalidReplayKeyingMode {
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            }
        )
    );
    assert_eq!(
        unknown_replay_res,
        Err(PaymasterSettingsConfigurationRefusal::KeyCommitment(
            KeyCommitmentError::UnknownIdentifierName {
                domain: KeyCommitmentDomain::ReplayKeyingMode,
                unrecognized_name: "signature_bytes".to_owned(),
            }
        ))
    );
    assert_eq!(
        missing_endpoint_res,
        Err(
            PaymasterSettingsConfigurationRefusal::MissingRequiredField {
                field: PaymasterSettingKey::EndpointUrl,
            }
        )
    );
    assert_eq!(
        missing_chains_res,
        Err(
            PaymasterSettingsConfigurationRefusal::MissingRequiredField {
                field: PaymasterSettingKey::AdmittedChainIds,
            }
        )
    );
    assert_eq!(
        bad_retries_type_res,
        Err(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
            field: PaymasterSettingKey::MaxRetryAttempts,
        })
    );
    assert_eq!(
        bad_intents_type_res,
        Err(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
            field: PaymasterSettingKey::MaxSponsoredIntentsPerIdentityWindow,
        })
    );
} // admit_from_value_enforces_policy_guards_required_fields_and_field_types

/// Covers: XA-11, LC-13, LC07, RO-01, RO-02, LC-10, BRANCH-ADMIT-VALUE-TLS-OR-IDENTIFIER-REFUSAL, BRANCH-ADMIT-VALUE-BOUNDS-OR-SETTINGS-REFUSAL
/// Contract: admit_paymaster_settings_from_value delegates CAIP-2, quota-form, action, TLS-group, pinned-commitment hex, liability-bounds, retry-backoff, and settings validation to their owning constructors.
/// Arrange: documents with invalid CAIP-2 chain ID, invalid quota form, invalid action name, invalid TLS group, malformed/all-zero pinned hex, invalid liability hierarchy, and Lock action.
/// Act: invoke admit_paymaster_settings_from_value on each document.
/// Assert: each returns the exact propagated callee or domain refusal unchanged.
#[test]
fn admit_from_value_propagates_tls_identifier_and_bounds_refusals() {
    // Arrange
    let bad_caip2 = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:0"]
    });
    let bad_quota = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["chainpq:512001"],
        "accepted_quota_allowance_forms": ["unknown_quota_form"]
    });
    let bad_action = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "accepted_actions": ["not_an_action"]
    });
    let bad_tls_group = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "tls_fallback_floor_group": "x25519"
    });
    let bad_hex_len = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "pinned_mldsa87_key_commitment_hex": "abcd"
    });
    let bad_hex_upper = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "pinned_mldsa87_key_commitment_hex": "AA".repeat(64)
    });
    let zero_hex = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "pinned_mldsa87_key_commitment_hex": "00".repeat(64)
    });
    let bad_liability = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "max_sponsor_units_per_intent": 1_000,
        "max_sponsor_units_per_identity_window": 500
    });
    let lock_action = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid",
        "admitted_chain_ids": ["eip155:8453"],
        "accepted_actions": ["lock"]
    });

    // Act
    let bad_caip2_res = admit_paymaster_settings_from_value(&bad_caip2);
    let bad_quota_res = admit_paymaster_settings_from_value(&bad_quota);
    let bad_action_res = admit_paymaster_settings_from_value(&bad_action);
    let bad_tls_group_res = admit_paymaster_settings_from_value(&bad_tls_group);
    let bad_hex_len_res = admit_paymaster_settings_from_value(&bad_hex_len);
    let bad_hex_upper_res = admit_paymaster_settings_from_value(&bad_hex_upper);
    let zero_hex_res = admit_paymaster_settings_from_value(&zero_hex);
    let bad_liability_res = admit_paymaster_settings_from_value(&bad_liability);
    let lock_action_res = admit_paymaster_settings_from_value(&lock_action);

    // Assert
    assert_eq!(
        bad_caip2_res,
        Err(
            PaymasterSettingsConfigurationRefusal::IntentAndVoucherForms(
                IntentAndVoucherFormsError::ZeroChainId
            )
        )
    );
    assert_eq!(
        bad_quota_res,
        Err(
            PaymasterSettingsConfigurationRefusal::SubmissionDeclaration(
                SubmissionDeclarationError::UnknownIdentifierName {
                    domain: SubmissionDeclarationDomain::QuotaAllowanceForm,
                    unrecognized_name: "unknown_quota_form".to_owned(),
                }
            )
        )
    );
    assert_eq!(
        bad_action_res,
        Err(PaymasterSettingsConfigurationRefusal::IntentAndVoucherForms(
            IntentAndVoucherFormsError::UnknownIdentifierName {
                domain: protocol_products::intent_and_voucher_forms::IntentAndVoucherDomain::IntentAction,
                unrecognized_name: "not_an_action".to_owned(),
            }
        ))
    );
    assert_eq!(
        bad_tls_group_res,
        Err(PaymasterSettingsConfigurationRefusal::KeyCommitment(
            KeyCommitmentError::UnknownIdentifierName {
                domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
                unrecognized_name: "x25519".to_owned(),
            }
        ))
    );
    assert_eq!(
        bad_hex_len_res,
        Err(
            PaymasterSettingsConfigurationRefusal::InvalidPinnedKeyCommitmentHex { byte_length: 4 }
        )
    );
    assert_eq!(
        bad_hex_upper_res,
        Err(
            PaymasterSettingsConfigurationRefusal::InvalidPinnedKeyCommitmentHex {
                byte_length: 128,
            }
        )
    );
    assert_eq!(
        zero_hex_res,
        Err(PaymasterSettingsConfigurationRefusal::KeyCommitment(
            KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment
        ))
    );
    assert_eq!(
        bad_liability_res,
        Err(
            PaymasterSettingsConfigurationRefusal::IdentityWindowLimitBelowIntentLimit {
                intent_limit_units: 1_000,
                identity_window_limit_units: 500,
            }
        )
    );
    assert_eq!(
        lock_action_res,
        Err(
            PaymasterSettingsConfigurationRefusal::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            }
        )
    );
} // admit_from_value_propagates_tls_identifier_and_bounds_refusals

/// Covers: LC-10, LC-13, LC07, RO-01, RO-02, X33, XA-01, XA-11, BRANCH-ADMIT-VALUE-VALID
/// Contract: admit_paymaster_settings_from_value applies all declared defaults for omitted optional keys across Eip155-only WebPKI and ChainPq PinnedMlDsa87Channel configurations.
/// Arrange: minimal Eip155-only JSON object (omitting optional fields) and explicit ChainPq JSON object with pinned_mldsa87_key_commitment_hex and secp384r1_mlkem1024 fallback floor.
/// Act: call admit_paymaster_settings_from_value on both documents and decode both resulting TlsProfileDescriptor receipts.
/// Assert: Eip155-only defaults to WebPkiBrowserEndpoint, empty quota forms, 25 sponsorable actions, and all declared numeric defaults; ChainPq defaults to all 3 quota forms and PinnedMlDsa87Channel with exact pinned bytes.
#[test]
fn admit_from_value_applies_declared_defaults_for_webpki_and_pinned_profiles() {
    // Arrange
    let minimal_evm = json!({
        "schema_version": "v1",
        "endpoint_url": "https://paymaster.example.invalid/rpc",
        "admitted_chain_ids": ["eip155:8453"]
    });
    let pinned_pq = json!({
        "schema_version": "v1",
        "endpoint_url": "https://pq-paymaster.example.invalid:8443/v1",
        "admitted_chain_ids": ["chainpq:512001"],
        "tls_fallback_floor_group": "secp384r1_mlkem1024",
        "pinned_mldsa87_key_commitment_hex": "ab".repeat(64)
    });

    // Act
    let evm_res = admit_paymaster_settings_from_value(&minimal_evm);
    let pq_res = admit_paymaster_settings_from_value(&pinned_pq);

    // Assert
    match evm_res {
        Ok(settings) => {
            assert_eq!(
                settings.schema_version(),
                PaymasterSettingsSchemaVersion::V1
            );
            assert_eq!(
                settings.tls_profile().form_descriptor(),
                TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
            );
            assert_eq!(
                settings.accepted_chain_namespaces(),
                &BTreeSet::from([Caip2ChainNamespace::Eip155])
            );
            assert!(settings.accepted_quota_allowance_forms().is_empty());
            assert_eq!(settings.accepted_actions().len(), 25);
            assert!(
                !settings
                    .accepted_actions()
                    .contains(&IntentActionKind::Lock)
            );
            assert_eq!(
                settings.max_call_payload_bytes(),
                DEFAULT_MAX_CALL_PAYLOAD_BYTES
            );
            assert_eq!(
                settings.max_wire_response_bytes(),
                DEFAULT_MAX_WIRE_RESPONSE_BYTES
            );
            assert_eq!(
                settings.liability_bounds().max_sponsor_units_per_intent(),
                DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT
            );
            assert_eq!(
                settings
                    .liability_bounds()
                    .max_sponsor_units_per_identity_window(),
                DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW
            );
            assert_eq!(
                settings
                    .liability_bounds()
                    .max_global_sponsor_units_per_window(),
                DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW
            );
            assert_eq!(
                settings.liability_bounds().liability_window_seconds(),
                DEFAULT_LIABILITY_WINDOW_SECONDS
            );
            assert_eq!(
                settings
                    .liability_bounds()
                    .max_sponsored_intents_per_identity_window(),
                DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW
            );
            assert_eq!(
                settings.retry_backoff().call_deadline_millis(),
                DEFAULT_CALL_DEADLINE_MILLIS
            );
            assert_eq!(
                settings.retry_backoff().max_retry_attempts(),
                DEFAULT_MAX_RETRY_ATTEMPTS
            );
            assert_eq!(
                settings.retry_backoff().initial_backoff_millis(),
                DEFAULT_INITIAL_BACKOFF_MILLIS
            );
            assert_eq!(
                settings.retry_backoff().max_backoff_millis(),
                DEFAULT_MAX_BACKOFF_MILLIS
            );
        }
        Err(err) => assert_eq!(format!("{err}"), "expected valid minimal EVM settings"),
    }

    match pq_res {
        Ok(settings) => {
            assert_eq!(
                settings.tls_profile().form_descriptor(),
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
            );
            assert_eq!(
                settings.accepted_quota_allowance_forms(),
                &QuotaAllowanceFormDescriptor::ALL.into_iter().collect()
            );
            let decoded =
                settings
                    .tls_profile()
                    .decode_receipt(TlsProfileDescriptorReceiptParams {
                        accepted_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    });
            match decoded {
                Ok(TlsProfileDescriptorView::PinnedMlDsa87Channel(view)) => {
                    assert_eq!(
                        view.fallback_floor_group,
                        TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024
                    );
                    assert_eq!(view.pinned_mldsa87_key_commitment, [0xAB_u8; 64]);
                    assert!(!view.zero_rtt_early_data_enabled);
                }
                Ok(TlsProfileDescriptorView::WebPkiBrowserEndpoint(_)) => {
                    assert_eq!("webpki", "pinned");
                }
                Err(err) => assert_eq!(format!("{err}"), "expected valid pinned TLS receipt"),
            }
        }
        Err(err) => assert_eq!(format!("{err}"), "expected valid pinned PQ settings"),
    }
} // admit_from_value_applies_declared_defaults_for_webpki_and_pinned_profiles
