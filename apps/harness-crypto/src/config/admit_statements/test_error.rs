#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use domain::{ParameterSetIdentifierTryNewErrorReturn, SuiteIdentifierTryNewErrorReturn};
use encoding::CanonicalFieldKind;
use hashing::RootTryNewErrorReturn;
use kem::IdentityScope;
use pairing::PairingCurve;
use proof::UndeclaredDeliveryPurposeCode;

use crate::generate::provides::ContractSuiteIdentifier;

use super::admit_statements;
use super::interface::{
    AdmitStatementsErrorReturn, CanonicalValueRefusal, ContextField, ContextRefusal,
    ContextRelation, HexRefusal, IdentityField, IdentityRefusal,
};
use super::mock::{
    build_admit_statements_deps, build_admit_statements_params, build_admit_statements_payload,
};

/// Contract: Deployment records → `Err(AdmitStatementsErrorReturn::
///   DeploymentRecord { suite: ContractSuiteIdentifier::Evm, curve:
///   PairingCurve::Bn254, refusal })` with
///   `CanonicalValueRefusal::UnknownKind { text }`.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind `"unknown"`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `DeploymentRecord` refusal by whole
///   `assert_eq!`.
#[test]
fn admit_statements_refuses_an_unknown_deployment_record_kind() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = "unknown".to_string();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::UnknownKind {
                text: "unknown".to_string()
            }
        })
    );
    // admit_statements_refuses_an_unknown_deployment_record_kind
}

/// Contract: the naming rule → a kind text equals a member's canonical
///   `name()` spelling whole and case-sensitively.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind `"FIXED_BYTES20"`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `DeploymentRecord` refusal by whole
///   `assert_eq!`.
#[test]
fn admit_statements_refuses_a_kind_name_that_differs_only_in_case() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = "FIXED_BYTES20".to_string();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::UnknownKind {
                text: "FIXED_BYTES20".to_string()
            }
        })
    );
    // admit_statements_refuses_a_kind_name_that_differs_only_in_case
}

/// Contract: Deployment records → an outer key naming no member of
///   `CONTRACT_SUITE_IDENTIFIERS` returns
///   `Err(AdmitStatementsErrorReturn::DeploymentSuite { text })`.
/// Arrange: the default payload with a deployment record under outer key
///   `"other_suite"`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals `Err(AdmitStatementsErrorReturn::
///   DeploymentSuite { text: "other_suite".to_string() })` by whole
///   `assert_eq!`.
#[test]
fn admit_statements_refuses_an_unknown_deployment_suite_key() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists")
        .clone();
    payload.deployment_records.insert(
        "other_suite".to_string(),
        BTreeMap::from([(PairingCurve::Bn254.name().to_string(), record)]),
    );
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentSuite {
            text: "other_suite".to_string()
        })
    );
    // admit_statements_refuses_an_unknown_deployment_suite_key
}

/// Contract: Deployment records → an inner key naming no member of
///   `PAIRING_CURVES` beneath an admitted suite returns
///   `Err(AdmitStatementsErrorReturn::DeploymentCurve { suite:
///   ContractSuiteIdentifier::Evm, text })`.
/// Arrange: the default payload with a deployment record under
///   `ContractSuiteIdentifier::Evm.name()` and inner key `"curve_z"`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `DeploymentCurve` refusal by whole
///   `assert_eq!`.
#[test]
fn admit_statements_refuses_an_unknown_deployment_curve_key() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists")
        .clone();
    payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .expect("the default deployment suite exists")
        .insert("curve_z".to_string(), record);
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentCurve {
            suite: ContractSuiteIdentifier::Evm,
            text: "curve_z".to_string()
        })
    );
    // admit_statements_refuses_an_unknown_deployment_curve_key
}

/// Contract: Deployment records → a known entry whose value is refused
///   returns `Err(AdmitStatementsErrorReturn::DeploymentRecord { suite:
///   ContractSuiteIdentifier::Evm, curve: PairingCurve::Bls12381, refusal })`.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bls12381.name()` of kind `"unknown"`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `DeploymentRecord` refusal by whole
///   `assert_eq!`.
#[test]
fn admit_statements_refuses_a_deployment_record_naming_its_keys() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bls12381.name().to_string()))
        .expect("the default bls12381 deployment record exists");
    record.kind = "unknown".to_string();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bls12381,
            refusal: CanonicalValueRefusal::UnknownKind {
                text: "unknown".to_string()
            }
        })
    );
    // admit_statements_refuses_a_deployment_record_naming_its_keys
}

/// Contract: Hex → a text lacking `0x` is
///   `CanonicalValueRefusal::Hex(HexRefusal::Malformed { text })`.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind
///   `CanonicalFieldKind::FixedBytes20.name()` and 40 digits without the
///   prefix.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the malformed hex refusal carrying that text by
///   whole `assert_eq!`.
#[test]
fn admit_statements_refuses_a_hex_text_without_the_prefix() {
    // Arrange
    let text = "11".repeat(20);
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = CanonicalFieldKind::FixedBytes20.name().to_string();
    record.value = text.clone();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::Hex(HexRefusal::Malformed { text })
        })
    );
    // admit_statements_refuses_a_hex_text_without_the_prefix
}

/// Contract: Hex → an odd count of digits is malformed.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind
///   `CanonicalFieldKind::FixedBytes20.name()` and `0x` followed by 39 digits.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the malformed hex refusal carrying that text by
///   whole `assert_eq!`.
#[test]
fn admit_statements_refuses_a_hex_text_of_an_odd_digit_count() {
    // Arrange
    let text = format!("0x{}", "1".repeat(39));
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = CanonicalFieldKind::FixedBytes20.name().to_string();
    record.value = text.clone();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::Hex(HexRefusal::Malformed { text })
        })
    );
    // admit_statements_refuses_a_hex_text_of_an_odd_digit_count
}

/// Contract: Hex → a character outside the hexadecimal digits is malformed.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind
///   `CanonicalFieldKind::FixedBytes20.name()` and `0x` followed by 39 digits
///   and `g`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the malformed hex refusal carrying that text by
///   whole `assert_eq!`.
#[test]
fn admit_statements_refuses_a_hex_text_with_a_character_that_is_not_a_digit() {
    // Arrange
    let text = format!("0x{}g", "1".repeat(39));
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = CanonicalFieldKind::FixedBytes20.name().to_string();
    record.value = text.clone();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::Hex(HexRefusal::Malformed { text })
        })
    );
    // admit_statements_refuses_a_hex_text_with_a_character_that_is_not_a_digit
}

/// Contract: Hex → the prefix is `0x` whole and case-sensitively.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind
///   `CanonicalFieldKind::FixedBytes20.name()` and `0X` followed by 40 digits.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the malformed hex refusal carrying that text by
///   whole `assert_eq!`.
#[test]
fn admit_statements_refuses_an_uppercase_prefix() {
    // Arrange
    let text = format!("0X{}", "11".repeat(20));
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = CanonicalFieldKind::FixedBytes20.name().to_string();
    record.value = text.clone();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::Hex(HexRefusal::Malformed { text })
        })
    );
    // admit_statements_refuses_an_uppercase_prefix
}

/// Contract: Hex → a width other than the kind's is `HexRefusal::WrongWidth
///   { expected, actual }`.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind
///   `CanonicalFieldKind::FixedBytes20.name()` and `0x` followed by 19 bytes.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the wrong-width refusal by whole `assert_eq!`.
#[test]
fn admit_statements_refuses_a_fixed_width_text_of_the_wrong_width() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = CanonicalFieldKind::FixedBytes20.name().to_string();
    record.value = format!("0x{}", "11".repeat(19));
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::Hex(HexRefusal::WrongWidth {
                expected: 20,
                actual: 19
            })
        })
    );
    // admit_statements_refuses_a_fixed_width_text_of_the_wrong_width
}

/// Contract: Decimal → an empty text, a sign, and a character outside the
///   digits are `CanonicalValueRefusal::MalformedDecimal { text }`.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind
///   `CanonicalFieldKind::Unsigned64.name()` and text `""`, then `"+1"`, then
///   `"1a"`, then `"-1"`.
/// Act:     `admit_statements`, once per text.
/// Assert:  each result equals the malformed-decimal refusal carrying that
///   text by whole `assert_eq!`.
#[test]
fn admit_statements_refuses_a_decimal_text_that_is_empty_or_not_digits() {
    // Arrange — the deps and params are invariant across every text.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    for text in ["", "+1", "1a", "-1"] {
        let mut payload = build_admit_statements_payload(Default::default());
        let record = payload
            .deployment_records
            .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
            .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
            .expect("the default deployment record exists");
        record.kind = CanonicalFieldKind::Unsigned64.name().to_string();
        record.value = text.to_string();
        // Act
        let result = admit_statements(&deps, params, payload);
        // Assert
        assert_eq!(
            result.err(),
            Some(AdmitStatementsErrorReturn::DeploymentRecord {
                suite: ContractSuiteIdentifier::Evm,
                curve: PairingCurve::Bn254,
                refusal: CanonicalValueRefusal::MalformedDecimal {
                    text: text.to_string()
                }
            })
        );
    }
    // admit_statements_refuses_a_decimal_text_that_is_empty_or_not_digits
}

/// Contract: Range → a text above the maximum is
///   `CanonicalValueRefusal::OutOfRange { text }`.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind
///   `CanonicalFieldKind::Unsigned16.name()` and `"65536"`, then
///   `CanonicalFieldKind::Unsigned32.name()` and `"4294967296"`, then
///   `CanonicalFieldKind::Unsigned64.name()` and `"18446744073709551616"`,
///   then `CanonicalFieldKind::Unsigned256.name()` and the 256-bit maximum's
///   decimal text plus one.
/// Act:     `admit_statements`, once per payload.
/// Assert:  each result equals the out-of-range refusal carrying that text by
///   whole `assert_eq!`.
#[test]
fn admit_statements_refuses_a_decimal_above_the_kinds_maximum() {
    // Arrange — each case is the kind and the text one above its maximum.
    let cases: Vec<(CanonicalFieldKind, &str)> = vec![
        (CanonicalFieldKind::Unsigned16, "65536"),
        (CanonicalFieldKind::Unsigned32, "4294967296"),
        (CanonicalFieldKind::Unsigned64, "18446744073709551616"),
        (
            CanonicalFieldKind::Unsigned256,
            "115792089237316195423570985008687907853269984665640564039457584007913129639936",
        ),
    ];
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    for (kind, text) in cases {
        let mut payload = build_admit_statements_payload(Default::default());
        let record = payload
            .deployment_records
            .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
            .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
            .expect("the default deployment record exists");
        record.kind = kind.name().to_string();
        record.value = text.to_string();
        // Act
        let result = admit_statements(&deps, params, payload);
        // Assert
        assert_eq!(
            result.err(),
            Some(AdmitStatementsErrorReturn::DeploymentRecord {
                suite: ContractSuiteIdentifier::Evm,
                curve: PairingCurve::Bn254,
                refusal: CanonicalValueRefusal::OutOfRange {
                    text: text.to_string()
                }
            })
        );
    }
    // admit_statements_refuses_a_decimal_above_the_kinds_maximum
}

/// Contract: Context → a refused canonical value names the relation and the
///   key that held it.
/// Arrange: the default payload with the `transfer` table's `old_interval` of
///   kind `"unknown"`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `Context` refusal at
///   `ContextRelation::Transfer`, `ContextField::OldInterval`.
#[test]
fn admit_statements_refuses_a_context_value_with_its_relation_and_field() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.statements.transfer.old_interval.kind = "unknown".to_string();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Transfer,
            field: ContextField::OldInterval,
            refusal: ContextRefusal::Value(CanonicalValueRefusal::UnknownKind {
                text: "unknown".to_string()
            })
        })
    );
    // admit_statements_refuses_a_context_value_with_its_relation_and_field
}

/// Contract: Context → each relation's table names itself in the refusal.
/// Arrange: the default payload with the `mint` table's `buyer` kind
///   `"unknown"`, then the `transfer` table's.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the results equal the `Context` refusal at `ContextField::Buyer`
///   with `ContextRelation::Mint` and `ContextRelation::Transfer`.
#[test]
fn admit_statements_names_the_relation_that_held_the_refused_value() {
    // Arrange — the deps and params are invariant; each case is the relation
    // whose `buyer` holds the unknown kind.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    let cases = [ContextRelation::Mint, ContextRelation::Transfer];
    for relation in cases {
        let mut payload = build_admit_statements_payload(Default::default());
        match relation {
            ContextRelation::Mint => {
                payload.statements.mint.buyer.kind = "unknown".to_string();
            }
            ContextRelation::Transfer => {
                payload.statements.transfer.buyer.kind = "unknown".to_string();
            }
        }
        // Act
        let result = admit_statements(&deps, params, payload);
        // Assert
        assert_eq!(
            result.err(),
            Some(AdmitStatementsErrorReturn::Context {
                relation,
                field: ContextField::Buyer,
                refusal: ContextRefusal::Value(CanonicalValueRefusal::UnknownKind {
                    text: "unknown".to_string()
                })
            })
        );
    }
    // admit_statements_names_the_relation_that_held_the_refused_value
}

/// Contract: Context → a suite identifier text that is not hex of the
///   declared width is `ContextRefusal::Hex(refusal)` at
///   `ContextField::SuiteIdentifier`.
/// Arrange: the default payload with the `mint` table's `suite_identifier`
///   `0x` followed by 31 bytes.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `Context` refusal at `SuiteIdentifier` with
///   `Hex(HexRefusal::WrongWidth { expected: 32, actual: 31 })`.
#[test]
fn admit_statements_refuses_a_malformed_suite_identifier_text() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.statements.mint.suite_identifier = format!("0x{}", "22".repeat(31));
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Mint,
            field: ContextField::SuiteIdentifier,
            refusal: ContextRefusal::Hex(HexRefusal::WrongWidth {
                expected: 32,
                actual: 31
            })
        })
    );
    // admit_statements_refuses_a_malformed_suite_identifier_text
}

/// Contract: Context → a version above `u16::MAX` is
///   `ContextRefusal::SuiteVersion { version }`.
/// Arrange: the default payload with the `mint` table's `suite_version`
///   `65536`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `Context` refusal at
///   `ContextField::SuiteVersion` with `SuiteVersion { version: 65536 }`.
#[test]
fn admit_statements_refuses_a_suite_version_above_sixteen_bits() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.statements.mint.suite_version = 65536;
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Mint,
            field: ContextField::SuiteVersion,
            refusal: ContextRefusal::SuiteVersion { version: 65536 }
        })
    );
    // admit_statements_refuses_a_suite_version_above_sixteen_bits
}

/// Contract: Context → the domain constructor's refusal is carried unchanged.
/// Arrange: the default payload with the `mint` table's `suite_identifier` of
///   32 zero bytes, then `suite_version` `0`.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the results equal the `Context` refusal at
///   `ContextField::SuiteIdentifier` with
///   `Suite(SuiteIdentifierTryNewErrorReturn::AllZeroIdentifier)` and
///   `Suite(SuiteIdentifierTryNewErrorReturn::ZeroVersion)`.
#[test]
fn admit_statements_returns_the_suite_identifiers_refusals_whole() {
    // Arrange — a suite identifier of 32 zero bytes.
    let mut all_zero = build_admit_statements_payload(Default::default());
    all_zero.statements.mint.suite_identifier = format!("0x{}", "00".repeat(32));
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        all_zero,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Mint,
            field: ContextField::SuiteIdentifier,
            refusal: ContextRefusal::Suite(SuiteIdentifierTryNewErrorReturn::AllZeroIdentifier)
        })
    );

    // Arrange — a suite version of zero.
    let mut zero_version = build_admit_statements_payload(Default::default());
    zero_version.statements.mint.suite_version = 0;
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        zero_version,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Mint,
            field: ContextField::SuiteIdentifier,
            refusal: ContextRefusal::Suite(SuiteIdentifierTryNewErrorReturn::ZeroVersion)
        })
    );
    // admit_statements_returns_the_suite_identifiers_refusals_whole
}

/// Contract: Context → an asset root of the wrong width is a hex refusal and
///   an all-zero root is the root type's refusal, both at
///   `ContextField::AssetRoot`.
/// Arrange: the default payload with the `transfer` table's `asset_root` 31
///   bytes, then 32 zero bytes.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the results equal the `Context` refusal at `AssetRoot` with
///   `Hex(HexRefusal::WrongWidth { expected: 32, actual: 31 })` and
///   `Root(RootTryNewErrorReturn::AllZero)`.
#[test]
fn admit_statements_returns_the_roots_refusals_whole() {
    // Arrange — an asset root of 31 bytes.
    let mut wrong_width = build_admit_statements_payload(Default::default());
    wrong_width.statements.transfer.asset_root = format!("0x{}", "44".repeat(31));
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        wrong_width,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Transfer,
            field: ContextField::AssetRoot,
            refusal: ContextRefusal::Hex(HexRefusal::WrongWidth {
                expected: 32,
                actual: 31
            })
        })
    );

    // Arrange — an asset root of 32 zero bytes.
    let mut all_zero = build_admit_statements_payload(Default::default());
    all_zero.statements.transfer.asset_root = format!("0x{}", "00".repeat(32));
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        all_zero,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Transfer,
            field: ContextField::AssetRoot,
            refusal: ContextRefusal::Root(RootTryNewErrorReturn::AllZero)
        })
    );
    // admit_statements_returns_the_roots_refusals_whole
}

/// Contract: Context → a parameter-set identifier of the wrong width is a
///   hex refusal and an all-zero one is the domain constructor's refusal.
/// Arrange: the default payload with the `transfer` table's
///   `parameter_set_identifier` 31 bytes, then 32 zero bytes.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the results equal the `Context` refusal at
///   `ParameterSetIdentifier` with `Hex(HexRefusal::WrongWidth { expected:
///   32, actual: 31 })` and
///   `ParameterSet(ParameterSetIdentifierTryNewErrorReturn::AllZero)`.
#[test]
fn admit_statements_returns_the_parameter_set_identifiers_refusals_whole() {
    // Arrange — a parameter-set identifier of 31 bytes.
    let mut wrong_width = build_admit_statements_payload(Default::default());
    wrong_width.statements.transfer.parameter_set_identifier = format!("0x{}", "33".repeat(31));
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        wrong_width,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Transfer,
            field: ContextField::ParameterSetIdentifier,
            refusal: ContextRefusal::Hex(HexRefusal::WrongWidth {
                expected: 32,
                actual: 31
            })
        })
    );

    // Arrange — a parameter-set identifier of 32 zero bytes.
    let mut all_zero = build_admit_statements_payload(Default::default());
    all_zero.statements.transfer.parameter_set_identifier = format!("0x{}", "00".repeat(32));
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        all_zero,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Transfer,
            field: ContextField::ParameterSetIdentifier,
            refusal: ContextRefusal::ParameterSet(ParameterSetIdentifierTryNewErrorReturn::AllZero)
        })
    );
    // admit_statements_returns_the_parameter_set_identifiers_refusals_whole
}

/// Contract: Purposes → a mint context refuses a transfer code and a
///   transfer context refuses a mint code, each with the code.
/// Arrange: the default payload with the `mint` table's `purpose` `2`, then
///   the `transfer` table's `purpose` `1`, then the `transfer` table's
///   `purpose` `4`, then the `mint` table's `purpose` `0`.
/// Act:     `admit_statements`, once per payload.
/// Assert:  each result equals the `Context` refusal at
///   `ContextField::Purpose` with `Purpose(UndeclaredDeliveryPurposeCode
///   { code })` carrying that code, and the relation of the refused table.
#[test]
fn admit_statements_refuses_a_purpose_code_of_the_other_relation() {
    // Arrange — each case is the relation and the refused code.
    let cases: Vec<(ContextRelation, u16)> = vec![
        (ContextRelation::Mint, 2),
        (ContextRelation::Transfer, 1),
        (ContextRelation::Transfer, 4),
        (ContextRelation::Mint, 0),
    ];
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    for (relation, code) in cases {
        let mut payload = build_admit_statements_payload(Default::default());
        match relation {
            ContextRelation::Mint => {
                payload.statements.mint.purpose = code;
            }
            ContextRelation::Transfer => {
                payload.statements.transfer.purpose = code;
            }
        }
        // Act
        let result = admit_statements(&deps, params, payload);
        // Assert
        assert_eq!(
            result.err(),
            Some(AdmitStatementsErrorReturn::Context {
                relation,
                field: ContextField::Purpose,
                refusal: ContextRefusal::Purpose(UndeclaredDeliveryPurposeCode { code })
            })
        );
    }
    // admit_statements_refuses_a_purpose_code_of_the_other_relation
}

/// Contract: Identities → under `IdentityScope::Asset` a length other than
///   32 bytes is refused with that length.
/// Arrange: the default payload with `scope` `IdentityScope::Asset`, `proof`
///   32 bytes, and `mapping` of 32 bytes then 31 bytes.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `Identity` refusal at
///   `IdentityField::Mapping { index: 1 }`.
#[test]
fn admit_statements_refuses_an_asset_scope_identity_of_the_wrong_width() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.scope = IdentityScope::Asset;
    payload.identities.proof = format!("0x{}", "71".repeat(32));
    payload.identities.mapping = vec![
        format!("0x{}", "72".repeat(32)),
        format!("0x{}", "73".repeat(31)),
    ];
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Identity {
            identity: IdentityField::Mapping { index: 1 },
            refusal: IdentityRefusal::Hex(HexRefusal::WrongWidth {
                expected: 32,
                actual: 31
            })
        })
    );
    // admit_statements_refuses_an_asset_scope_identity_of_the_wrong_width
}

/// Contract: Identities → an all-zero asset identity is
///   `IdentityRefusal::Root(RootTryNewErrorReturn::AllZero)`, carried
///   unchanged.
/// Arrange: the default payload with `scope` `IdentityScope::Asset`, a valid
///   `mapping`, and `proof` 32 zero bytes.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `Identity` refusal at `IdentityField::Proof`
///   with `Root(RootTryNewErrorReturn::AllZero)`.
#[test]
fn admit_statements_refuses_an_all_zero_asset_scope_identity_with_the_root_types_refusal() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.scope = IdentityScope::Asset;
    payload.identities.proof = format!("0x{}", "00".repeat(32));
    payload.identities.mapping = vec![format!("0x{}", "72".repeat(32))];
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Identity {
            identity: IdentityField::Proof,
            refusal: IdentityRefusal::Root(RootTryNewErrorReturn::AllZero)
        })
    );
    // admit_statements_refuses_an_all_zero_asset_scope_identity_with_the_root_types_refusal
}

/// Contract: Identities → under `IdentityScope::Entitlement` a text that is
///   not `0x` and an even count of digits is
///   `IdentityRefusal::Hex(HexRefusal::Malformed { text })`.
/// Arrange: the default payload with `proof` `"aa01"`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `Identity` refusal at `IdentityField::Proof`
///   with `Hex(HexRefusal::Malformed { text: "aa01".to_string() })`.
#[test]
fn admit_statements_refuses_a_malformed_entitlement_scope_identity() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.identities.proof = "aa01".to_string();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Identity {
            identity: IdentityField::Proof,
            refusal: IdentityRefusal::Hex(HexRefusal::Malformed {
                text: "aa01".to_string()
            })
        })
    );
    // admit_statements_refuses_a_malformed_entitlement_scope_identity
}

/// Contract: Ordering → the first refused text in the stated order returns
///   and later texts are unread.
/// Arrange: the default payload with the record under
///   `PairingCurve::Bn254.name()` of kind `"unknown"`, a zero
///   `mint.suite_identifier`, and a malformed `proof`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `DeploymentRecord` refusal carrying the
///   admitted keys by whole `assert_eq!`.
#[test]
fn admit_statements_returns_the_first_refusal_in_the_stated_order() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = "unknown".to_string();
    payload.statements.mint.suite_identifier = format!("0x{}", "00".repeat(32));
    payload.identities.proof = "aa01".to_string();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentRecord {
            suite: ContractSuiteIdentifier::Evm,
            curve: PairingCurve::Bn254,
            refusal: CanonicalValueRefusal::UnknownKind {
                text: "unknown".to_string()
            }
        })
    );
    // admit_statements_returns_the_first_refusal_in_the_stated_order
}

/// Contract: Ordering → a refused context returns before a refused identity.
/// Arrange: the default payload with the `transfer` table's `asset_root` of
///   32 zero bytes and a malformed `proof`.
/// Act:     `admit_statements`, once.
/// Assert:  the result equals the `Context` refusal at
///   `ContextRelation::Transfer`, `ContextField::AssetRoot`.
#[test]
fn admit_statements_admits_the_deployment_records_before_the_statements_and_the_statements_before_the_identities()
 {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.statements.transfer.asset_root = format!("0x{}", "00".repeat(32));
    payload.identities.proof = "aa01".to_string();
    // Act
    let result = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::Context {
            relation: ContextRelation::Transfer,
            field: ContextField::AssetRoot,
            refusal: ContextRefusal::Root(RootTryNewErrorReturn::AllZero)
        })
    );
    // admit_statements_admits_the_deployment_records_before_the_statements_and_the_statements_before_the_identities
}
