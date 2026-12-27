//! Unit tests for closed identifiers, `PaymasterSettingsConfigurationRefusal` formatting/source/Send+Sync, and `test-support` mocks in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::KeyCommitmentError;
use submission_port::declaration::SubmissionDeclarationError;

use super::interface::{
    AdmitPaymasterSettingsFromBytesFn, AdmitPaymasterSettingsFromValueFn, PaymasterSettingKey,
    PaymasterSettingsConfigurationRefusal, PaymasterSettingsDomain, PaymasterSettingsSchemaVersion,
};
use super::mock::{
    mock_admit_paymaster_settings_from_bytes, mock_admit_paymaster_settings_from_value,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN
/// Contract: PaymasterSettingsDomain, PaymasterSettingsSchemaVersion, and PaymasterSettingKey ALL slices are strictly ascending in Ord and nonzero wire_code and round-trip via try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL slices of PaymasterSettingsDomain (3), PaymasterSettingsSchemaVersion (1), and PaymasterSettingKey (21).
/// Act: iterate each ALL slice checking Ord, nonzero ascending wire codes, distinct spellings, and round-trip admissions.
/// Assert: every variant round-trips identically by name and wire_code with strictly ascending Ord and wire codes starting at 1.
#[test]
fn closed_identifiers_round_trip_names_and_wire_codes_in_canonical_order() {
    // Arrange
    let domains = PaymasterSettingsDomain::ALL;
    let versions = PaymasterSettingsSchemaVersion::ALL;
    let keys = PaymasterSettingKey::ALL;

    // Act
    let domain_set: BTreeSet<PaymasterSettingsDomain> = domains.into_iter().collect();
    let version_set: BTreeSet<PaymasterSettingsSchemaVersion> = versions.into_iter().collect();
    let key_set: BTreeSet<PaymasterSettingKey> = keys.into_iter().collect();

    // Assert
    assert_eq!(domains.len(), 3);
    assert_eq!(domain_set.len(), 3);
    for pair in domains.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for (idx, &variant) in domains.iter().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(0);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            PaymasterSettingsDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            PaymasterSettingsDomain::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            PaymasterSettingsDomain::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            PaymasterSettingsDomain::try_from(expected_code),
            Ok(variant)
        );
    }

    assert_eq!(versions.len(), 1);
    assert_eq!(version_set.len(), 1);
    assert_eq!(PaymasterSettingsSchemaVersion::V1.name(), "v1");
    assert_eq!(PaymasterSettingsSchemaVersion::V1.wire_code(), 1_u8);
    assert_eq!(
        PaymasterSettingsSchemaVersion::try_from_name("v1"),
        Ok(PaymasterSettingsSchemaVersion::V1)
    );
    assert_eq!(
        PaymasterSettingsSchemaVersion::try_from("v1"),
        Ok(PaymasterSettingsSchemaVersion::V1)
    );
    assert_eq!(
        PaymasterSettingsSchemaVersion::try_from_wire_code(1_u8),
        Ok(PaymasterSettingsSchemaVersion::V1)
    );
    assert_eq!(
        PaymasterSettingsSchemaVersion::try_from(1_u8),
        Ok(PaymasterSettingsSchemaVersion::V1)
    );

    assert_eq!(keys.len(), 21);
    assert_eq!(key_set.len(), 21);
    for pair in keys.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let mut names = BTreeSet::new();
    for (idx, &variant) in keys.iter().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(0);
        assert_eq!(variant.wire_code(), expected_code);
        assert!(names.insert(variant.name()));
        assert_eq!(
            PaymasterSettingKey::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(PaymasterSettingKey::try_from(variant.name()), Ok(variant));
        assert_eq!(
            PaymasterSettingKey::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(PaymasterSettingKey::try_from(expected_code), Ok(variant));
    }
    assert_eq!(
        PaymasterSettingKey::PinnedMlDsa87KeyCommitmentHex.name(),
        "pinned_mldsa87_key_commitment_hex"
    );
    assert_eq!(
        PaymasterSettingKey::ZeroRttEarlyDataEnabled.name(),
        "zero_rtt_early_data_enabled"
    );
    assert_eq!(
        PaymasterSettingKey::AllowNonzeroPaid.name(),
        "allow_nonzero_paid"
    );
    assert_eq!(
        PaymasterSettingKey::ReplayKeyingMode.name(),
        "replay_keying_mode"
    );
} // closed_identifiers_round_trip_names_and_wire_codes_in_canonical_order

/// Covers: XA-01, BRANCH-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: try_from_name and try_from_wire_code fail closed on unknown spellings, reserved 0_u8, and out-of-range wire codes across all three closed identifiers.
/// Arrange: unknown strings ("unknown", "V1", "") and invalid wire codes (0_u8, 4_u8, 2_u8, 22_u8).
/// Act: invoke try_from_name and try_from_wire_code across PaymasterSettingsDomain, PaymasterSettingsSchemaVersion, and PaymasterSettingKey.
/// Assert: each returns the exact UnknownIdentifierName or UnknownWireCode refusal with its owning PaymasterSettingsDomain.
#[test]
fn closed_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_domain_name = "unknown_domain";
    let bad_version_name = "V1";
    let bad_key_name = "extra_key";

    // Act
    let domain_name_err = PaymasterSettingsDomain::try_from_name(bad_domain_name);
    let domain_zero_err = PaymasterSettingsDomain::try_from_wire_code(0_u8);
    let domain_oob_err = PaymasterSettingsDomain::try_from_wire_code(4_u8);
    let version_name_err = PaymasterSettingsSchemaVersion::try_from_name(bad_version_name);
    let version_zero_err = PaymasterSettingsSchemaVersion::try_from_wire_code(0_u8);
    let version_oob_err = PaymasterSettingsSchemaVersion::try_from_wire_code(2_u8);
    let key_name_err = PaymasterSettingKey::try_from_name(bad_key_name);
    let key_zero_err = PaymasterSettingKey::try_from_wire_code(0_u8);
    let key_oob_err = PaymasterSettingKey::try_from_wire_code(22_u8);

    // Assert
    assert_eq!(
        domain_name_err,
        Err(
            PaymasterSettingsConfigurationRefusal::UnknownIdentifierName {
                domain: PaymasterSettingsDomain::Domain,
                unrecognized_name: bad_domain_name.to_owned(),
            }
        )
    );
    assert_eq!(
        domain_zero_err,
        Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
            domain: PaymasterSettingsDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_oob_err,
        Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
            domain: PaymasterSettingsDomain::Domain,
            wire_code: 4_u8,
        })
    );
    assert_eq!(
        version_name_err,
        Err(
            PaymasterSettingsConfigurationRefusal::UnknownIdentifierName {
                domain: PaymasterSettingsDomain::SchemaVersion,
                unrecognized_name: bad_version_name.to_owned(),
            }
        )
    );
    assert_eq!(
        version_zero_err,
        Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
            domain: PaymasterSettingsDomain::SchemaVersion,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        version_oob_err,
        Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
            domain: PaymasterSettingsDomain::SchemaVersion,
            wire_code: 2_u8,
        })
    );
    assert_eq!(
        key_name_err,
        Err(
            PaymasterSettingsConfigurationRefusal::UnknownIdentifierName {
                domain: PaymasterSettingsDomain::SettingKey,
                unrecognized_name: bad_key_name.to_owned(),
            }
        )
    );
    assert_eq!(
        key_zero_err,
        Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
            domain: PaymasterSettingsDomain::SettingKey,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        key_oob_err,
        Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode {
            domain: PaymasterSettingsDomain::SettingKey,
            wire_code: 22_u8,
        })
    );
} // closed_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: XA-01, XA-11, RO-01, RO-02, X33, LC-10, LC-13, LC07
/// Contract: PaymasterSettingsConfigurationRefusal is Send + Sync + 'static, formats non-empty Display text, and delegates Error::source solely to KeyCommitment, IntentAndVoucherForms, and SubmissionDeclaration.
/// Arrange: callee-wrapping refusal variants alongside local refusal variants and standalone function mocks.
/// Act: check Send + Sync + 'static bound, Error::source(), Display formatting, and function-pointer compatibility of standalone mocks.
/// Assert: wrapped callee errors return Some(source), local errors return None, Display is non-empty, and both mocks satisfy their function-type aliases.
#[test]
fn refusal_error_implements_display_source_and_thread_safety_and_mocks_match_fn_aliases() {
    // Arrange
    assert_send_sync_static::<PaymasterSettingsConfigurationRefusal>();
    let kc_err = PaymasterSettingsConfigurationRefusal::KeyCommitment(
        KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment,
    );
    let iv_err = PaymasterSettingsConfigurationRefusal::IntentAndVoucherForms(
        IntentAndVoucherFormsError::ZeroChainId,
    );
    let sd_err = PaymasterSettingsConfigurationRefusal::SubmissionDeclaration(
        SubmissionDeclarationError::ZeroRttMustBeDisabled,
    );
    let local_err = PaymasterSettingsConfigurationRefusal::ZeroRttForbidden;
    let bytes_mock: AdmitPaymasterSettingsFromBytesFn = mock_admit_paymaster_settings_from_bytes;
    let value_mock: AdmitPaymasterSettingsFromValueFn = mock_admit_paymaster_settings_from_value;

    // Act
    let kc_src = kc_err.source();
    let iv_src = iv_err.source();
    let sd_src = sd_err.source();
    let local_src = local_err.source();
    let mock_bytes_res = bytes_mock(b"{}");
    let mock_val_res = value_mock(&serde_json::json!({}));

    // Assert
    assert_eq!(
        kc_src.and_then(|err| err.downcast_ref::<KeyCommitmentError>()),
        Some(&KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment)
    );
    assert_eq!(
        iv_src.and_then(|err| err.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&IntentAndVoucherFormsError::ZeroChainId)
    );
    assert_eq!(
        sd_src.and_then(|err| err.downcast_ref::<SubmissionDeclarationError>()),
        Some(&SubmissionDeclarationError::ZeroRttMustBeDisabled)
    );
    assert!(local_src.is_none());
    assert!(!kc_err.to_string().is_empty());
    assert!(!iv_err.to_string().is_empty());
    assert!(!sd_err.to_string().is_empty());
    assert!(!local_err.to_string().is_empty());
    assert!(mock_bytes_res.is_ok());
    assert!(mock_val_res.is_ok());
} // refusal_error_implements_display_source_and_thread_safety_and_mocks_match_fn_aliases
