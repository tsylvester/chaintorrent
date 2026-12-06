#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use domain::{
    ParameterSetIdentifierConstructorParamsOverrides, SuiteIdentifierConstructorParamsOverrides,
    build_parameter_set_identifier, build_suite_identifier,
};
use encoding::{CANONICAL_FIELD_KINDS, CanonicalFieldKind, CanonicalFieldValue};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::IdentityScope;
use pairing::PairingCurve;

use crate::generate::provides::ContractSuiteIdentifier;

use super::admit_statements;
use super::interface::AdmittedIdentity;
use super::mock::{
    AdmittedIdentitiesOverrides, build_admit_statements_deps, build_admit_statements_params,
    build_admit_statements_payload, build_admitted_identities, build_admitted_statements,
    representative_canonical_value,
};

/// Contract: Success → the default payload admits to the default admitted
///   deployment records, statements, and identities.
/// Arrange: `build_admit_statements_payload(Default::default())`.
/// Act:     `admit_statements`, once.
/// Assert:  the result is `Ok`; its `deployment_records` equals
///   `BTreeMap::from` the default `ContractSuiteIdentifier::Evm` outer key
///   and `PairingCurve::Bn254` and `PairingCurve::Bls12381` inner keys to
///   their independently expected fixed-byte values; its `statements.mint`
///   and `transfer` equal the contexts
///   `build_admitted_statements(Default::default())` holds, and their
///   purposes' codes equal `1` and `2`; its `identities` equals
///   `build_admitted_identities(Default::default())`.
#[test]
fn admit_statements_admits_the_default_payload() {
    // Arrange
    let payload = build_admit_statements_payload(Default::default());
    let expected_deployment_records = BTreeMap::from([(
        ContractSuiteIdentifier::Evm,
        BTreeMap::from([
            (
                PairingCurve::Bn254,
                CanonicalFieldValue::FixedBytes20([0x22; 20]),
            ),
            (
                PairingCurve::Bls12381,
                CanonicalFieldValue::FixedBytes20([0x24; 20]),
            ),
        ]),
    )]);
    let expected_statements = build_admitted_statements(Default::default());
    let expected_identities = build_admitted_identities(Default::default());
    // Act
    let success = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    assert_eq!(success.deployment_records, expected_deployment_records);
    assert_eq!(success.statements.mint, expected_statements.mint);
    assert_eq!(success.statements.mint_purpose.code(), 1);
    assert_eq!(success.statements.transfer, expected_statements.transfer);
    assert_eq!(success.statements.transfer_purpose.code(), 2);
    assert_eq!(success.identities, expected_identities);
    // admit_statements_admits_the_default_payload
}

/// Contract: Deployment records and Context → a `0x` text of exactly the
///   kind's width admits to the kind's variant.
/// Arrange: for each fixed-width member of `CANONICAL_FIELD_KINDS`, the
///   default payload with the record under `PairingCurve::Bn254` of that kind
///   and the text and variant `representative_canonical_value` returns.
/// Act:     `admit_statements`, once per kind.
/// Assert:  the admitted value under typed `ContractSuiteIdentifier::Evm` and
///   `PairingCurve::Bn254` equals the variant.
#[test]
fn admit_statements_admits_a_fixed_width_value_of_each_declared_kind() {
    // Arrange — the deps and params are invariant across every kind.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    // Act / Assert — every fixed-width member of `CANONICAL_FIELD_KINDS` in turn.
    for kind in CANONICAL_FIELD_KINDS {
        if !matches!(
            kind,
            CanonicalFieldKind::FixedBytes32 | CanonicalFieldKind::FixedBytes20
        ) {
            continue;
        }
        let (text, variant) = representative_canonical_value(*kind);
        let mut payload = build_admit_statements_payload(Default::default());
        let record = payload
            .deployment_records
            .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
            .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
            .expect("the default deployment record exists");
        record.kind = (*kind).name().to_string();
        record.value = text;
        let admitted = admit_statements(&deps, params, payload).expect("the admission succeeds");
        let admitted_value = admitted
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .and_then(|records| records.get(&PairingCurve::Bn254))
            .expect("the admitted deployment record exists");
        assert_eq!(admitted_value, &variant);
    }
    // admit_statements_admits_a_fixed_width_value_of_each_declared_kind
}

/// Contract: Deployment records and Context → `Text` preserves the raw string
///   and `Bytes` decodes the supplied hex through `bytes_from_hex`.
/// Arrange: `Text` and `Bytes` cases from `representative_canonical_value`,
///   each in a deployment record under `PairingCurve::Bn254` and in
///   `source_entitlement`.
/// Act:     `admit_statements`, once per case.
/// Assert:  the record and `source_entitlement` hold the independently
///   expected `CanonicalFieldValue::Text` or `CanonicalFieldValue::Bytes`
///   value.
#[test]
fn admit_statements_admits_text_and_bytes_canonical_values() {
    // Arrange — the deps and params are invariant across the two cases.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    // Act / Assert — `Text`, then `Bytes`.
    for kind in [CanonicalFieldKind::Text, CanonicalFieldKind::Bytes] {
        let (text, variant) = representative_canonical_value(kind);
        let mut payload = build_admit_statements_payload(Default::default());
        let record = payload
            .deployment_records
            .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
            .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
            .expect("the default deployment record exists");
        record.kind = kind.name().to_string();
        record.value = text.clone();
        payload.statements.mint.source_entitlement.kind = kind.name().to_string();
        payload.statements.mint.source_entitlement.value = text;
        let admitted = admit_statements(&deps, params, payload).expect("the admission succeeds");
        let admitted_value = admitted
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .and_then(|records| records.get(&PairingCurve::Bn254))
            .expect("the admitted deployment record exists");
        assert_eq!(admitted_value, &variant);
        assert_eq!(admitted.statements.mint.source_entitlement, variant);
    }
    // admit_statements_admits_text_and_bytes_canonical_values
}

/// Contract: Hex digits → uppercase and lowercase digits name the same byte.
/// Arrange: the default payload with the record under `PairingCurve::Bn254`
///   of kind `FixedBytes20` and the text `0x` followed by 20 bytes of `AB`.
/// Act:     `admit_statements`, once.
/// Assert:  the admitted record's value equals
///   `CanonicalFieldValue::FixedBytes20([0xab; 20])`.
#[test]
fn admit_statements_admits_a_fixed_width_value_whatever_the_case_of_its_digits() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = CanonicalFieldKind::FixedBytes20.name().to_string();
    record.value = format!("0x{}", "AB".repeat(20));
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    let admitted_value = admitted
        .deployment_records
        .get(&ContractSuiteIdentifier::Evm)
        .and_then(|records| records.get(&PairingCurve::Bn254))
        .expect("the admitted deployment record exists");
    assert_eq!(
        admitted_value,
        &CanonicalFieldValue::FixedBytes20([0xab; 20])
    );
    // admit_statements_admits_a_fixed_width_value_whatever_the_case_of_its_digits
}

/// Contract: Deployment records and Context → a decimal text admits to the
///   kind's variant over the integer.
/// Arrange: for each unsigned member of `CANONICAL_FIELD_KINDS`, the default
///   payload with the record under `PairingCurve::Bn254` of that kind and the
///   text and variant `representative_canonical_value` returns.
/// Act:     `admit_statements`, once per kind.
/// Assert:  the admitted value under typed `ContractSuiteIdentifier::Evm` and
///   `PairingCurve::Bn254` equals the variant.
#[test]
fn admit_statements_admits_an_unsigned_value_of_each_declared_kind() {
    // Arrange — the deps and params are invariant across every kind.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    // Act / Assert — every unsigned member of `CANONICAL_FIELD_KINDS` in turn.
    for kind in CANONICAL_FIELD_KINDS {
        if !matches!(
            kind,
            CanonicalFieldKind::Unsigned16
                | CanonicalFieldKind::Unsigned32
                | CanonicalFieldKind::Unsigned64
                | CanonicalFieldKind::Unsigned256
        ) {
            continue;
        }
        let (text, variant) = representative_canonical_value(*kind);
        let mut payload = build_admit_statements_payload(Default::default());
        let record = payload
            .deployment_records
            .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
            .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
            .expect("the default deployment record exists");
        record.kind = (*kind).name().to_string();
        record.value = text;
        let admitted = admit_statements(&deps, params, payload).expect("the admission succeeds");
        let admitted_value = admitted
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .and_then(|records| records.get(&PairingCurve::Bn254))
            .expect("the admitted deployment record exists");
        assert_eq!(admitted_value, &variant);
    }
    // admit_statements_admits_an_unsigned_value_of_each_declared_kind
}

/// Contract: Range → zero and the kind's largest integer are admitted.
/// Arrange: the default payload with the record under `PairingCurve::Bn254`
///   of kind `Unsigned16` and text `"65535"`, then `Unsigned32` and
///   `"4294967295"`, then `Unsigned64` and `"18446744073709551615"`, then
///   `Unsigned256` and the 256-bit maximum's decimal text, then `Unsigned256`
///   and `"0"`.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the admitted values equal `Unsigned16(u16::MAX)`,
///   `Unsigned32(u32::MAX)`, `Unsigned64(u64::MAX)`,
///   `Unsigned256([0xff; 32])`, and `Unsigned256([0x00; 32])`.
#[test]
fn admit_statements_admits_zero_and_the_maximum_of_each_unsigned_kind() {
    // Arrange — each case is the kind, its text, and the admitted variant.
    let cases: Vec<(CanonicalFieldKind, &str, CanonicalFieldValue)> = vec![
        (
            CanonicalFieldKind::Unsigned16,
            "65535",
            CanonicalFieldValue::Unsigned16(u16::MAX),
        ),
        (
            CanonicalFieldKind::Unsigned32,
            "4294967295",
            CanonicalFieldValue::Unsigned32(u32::MAX),
        ),
        (
            CanonicalFieldKind::Unsigned64,
            "18446744073709551615",
            CanonicalFieldValue::Unsigned64(u64::MAX),
        ),
        (
            CanonicalFieldKind::Unsigned256,
            "115792089237316195423570985008687907853269984665640564039457584007913129639935",
            CanonicalFieldValue::Unsigned256([0xff; 32]),
        ),
        (
            CanonicalFieldKind::Unsigned256,
            "0",
            CanonicalFieldValue::Unsigned256([0x00; 32]),
        ),
    ];
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    for (kind, text, variant) in cases {
        let mut payload = build_admit_statements_payload(Default::default());
        let record = payload
            .deployment_records
            .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
            .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
            .expect("the default deployment record exists");
        record.kind = kind.name().to_string();
        record.value = text.to_string();
        // Act
        let admitted = admit_statements(&deps, params, payload).expect("the admission succeeds");
        // Assert
        let admitted_value = admitted
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .and_then(|records| records.get(&PairingCurve::Bn254))
            .expect("the admitted deployment record exists");
        assert_eq!(admitted_value, &variant);
    }
    // admit_statements_admits_zero_and_the_maximum_of_each_unsigned_kind
}

/// Contract: Decimal → leading zeros do not change the integer.
/// Arrange: the default payload with the record under `PairingCurve::Bn254`
///   of kind `Unsigned256` and text `"0007"`.
/// Act:     `admit_statements`, once.
/// Assert:  the admitted record's value equals `Unsigned256` of 31 zero bytes
///   then `0x07`.
#[test]
fn admit_statements_admits_a_decimal_text_with_leading_zeros_as_its_integer() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default deployment record exists");
    record.kind = CanonicalFieldKind::Unsigned256.name().to_string();
    record.value = "0007".to_string();
    let mut expected = [0u8; 32];
    expected[31] = 0x07;
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    let admitted_value = admitted
        .deployment_records
        .get(&ContractSuiteIdentifier::Evm)
        .and_then(|records| records.get(&PairingCurve::Bn254))
        .expect("the admitted deployment record exists");
    assert_eq!(
        admitted_value,
        &CanonicalFieldValue::Unsigned256(expected)
    );
    // admit_statements_admits_a_decimal_text_with_leading_zeros_as_its_integer
}

/// Contract: Deployment records → outer text is admitted through
///   `CONTRACT_SUITE_IDENTIFIERS` and inner text through `PAIRING_CURVES`, and
///   each value is inserted beneath those typed keys.
/// Arrange: the default payload with distinct `FixedBytes20` records under
///   real `PairingCurve::Bn254.name()` and `PairingCurve::Bls12381.name()`
///   keys of `ContractSuiteIdentifier::Evm.name()`.
/// Act:     `admit_statements`, once.
/// Assert:  `deployment_records` equals `BTreeMap::from` with typed
///   `ContractSuiteIdentifier::Evm` as outer key and `PairingCurve::Bn254`
///   and `PairingCurve::Bls12381` as inner keys, holding each independently
///   expected `CanonicalFieldValue::FixedBytes20`.
#[test]
fn admit_statements_admits_each_deployment_record_beneath_its_own_admitted_keys() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    let bn254_record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
        .expect("the default bn254 deployment record exists");
    bn254_record.kind = CanonicalFieldKind::FixedBytes20.name().to_string();
    bn254_record.value = format!("0x{}", "aa".repeat(20));
    let bls12381_record = payload
        .deployment_records
        .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
        .and_then(|records| records.get_mut(&PairingCurve::Bls12381.name().to_string()))
        .expect("the default bls12381 deployment record exists");
    bls12381_record.kind = CanonicalFieldKind::FixedBytes20.name().to_string();
    bls12381_record.value = format!("0x{}", "bb".repeat(20));
    let expected = BTreeMap::from([(
        ContractSuiteIdentifier::Evm,
        BTreeMap::from([
            (
                PairingCurve::Bn254,
                CanonicalFieldValue::FixedBytes20([0xaa; 20]),
            ),
            (
                PairingCurve::Bls12381,
                CanonicalFieldValue::FixedBytes20([0xbb; 20]),
            ),
        ]),
    )]);
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    assert_eq!(admitted.deployment_records, expected);
    // admit_statements_admits_each_deployment_record_beneath_its_own_admitted_keys
}

/// Contract: Context → the suite identifier with its narrowed version, the
///   root, and the parameter-set identifier are the domain values the texts
///   name.
/// Arrange: the default payload with the `transfer` table's
///   `suite_identifier` `0x` followed by 32 bytes each `0x55`, `suite_version`
///   `7`, `asset_root` 32 bytes each `0x56`, and `parameter_set_identifier`
///   32 bytes each `0x57`.
/// Act:     `admit_statements`, once.
/// Assert:  `statements.transfer` equals the default context with
///   `build_suite_identifier` of those bytes and version `7`, `build_root` of
///   the root bytes, and `build_parameter_set_identifier` of the set bytes,
///   and `statements.mint` still equals the default.
#[test]
fn admit_statements_admits_the_domain_values_of_each_context() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.statements.transfer.suite_identifier = format!("0x{}", "55".repeat(32));
    payload.statements.transfer.suite_version = 7;
    payload.statements.transfer.asset_root = format!("0x{}", "56".repeat(32));
    payload.statements.transfer.parameter_set_identifier = format!("0x{}", "57".repeat(32));
    let mut expected_transfer = build_admitted_statements(Default::default()).transfer;
    expected_transfer.suite_identifier =
        build_suite_identifier(SuiteIdentifierConstructorParamsOverrides {
            identifier: Some([0x55; 32]),
            version: Some(7),
        });
    expected_transfer.asset_root = build_root(RootConstructorParamsOverrides {
        bytes: Some([0x56; 32]),
    });
    expected_transfer.parameter_set_identifier =
        build_parameter_set_identifier(ParameterSetIdentifierConstructorParamsOverrides {
            bytes: Some([0x57; 32]),
        });
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    assert_eq!(admitted.statements.transfer, expected_transfer);
    assert_eq!(
        admitted.statements.mint,
        build_admitted_statements(Default::default()).mint
    );
    // admit_statements_admits_the_domain_values_of_each_context
}

/// Contract: Context → `expiry` is carried unchanged.
/// Arrange: the default payload with the `transfer` table's `expiry` `42`.
/// Act:     `admit_statements`, once.
/// Assert:  `statements.transfer.expiry` equals `42` and the mint context's
///   equals the default.
#[test]
fn admit_statements_carries_each_contexts_expiry_as_the_document_holds_it() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.statements.transfer.expiry = 42;
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    assert_eq!(admitted.statements.transfer.expiry, 42);
    assert_eq!(
        admitted.statements.mint.expiry,
        build_admitted_statements(Default::default()).mint.expiry
    );
    // admit_statements_carries_each_contexts_expiry_as_the_document_holds_it
}

/// Contract: Purposes → a mint context admits the mint and replacement codes
///   and a transfer context the transfer and grant codes.
/// Arrange: the default payload with `mint.purpose` `4` and `transfer.purpose`
///   `3`.
/// Act:     `admit_statements`, once.
/// Assert:  `mint_purpose.code()` equals `4` and `transfer_purpose.code()`
///   equals `3`.
#[test]
fn admit_statements_admits_each_relations_declared_purpose_codes() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.statements.mint.purpose = 4;
    payload.statements.transfer.purpose = 3;
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    assert_eq!(admitted.statements.mint_purpose.code(), 4);
    assert_eq!(admitted.statements.transfer_purpose.code(), 3);
    // admit_statements_admits_each_relations_declared_purpose_codes
}

/// Contract: Identities → under `IdentityScope::Asset` each text of 32 bytes
///   admits to `AdmittedIdentity::Asset` over a `Root`.
/// Arrange: the default payload with `scope` `IdentityScope::Asset` and
///   `identities` of `proof` 32 bytes each `0x71`, and `mapping` of 32 bytes
///   each `0x72` then 32 bytes each `0x73`.
/// Act:     `admit_statements`, once.
/// Assert:  `identities` equals `AdmittedIdentities` holding
///   `AdmittedIdentity::Asset` over `build_root` of those bytes, the mapping
///   in that order.
#[test]
fn admit_statements_admits_the_asset_scope_identities_as_roots() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.scope = IdentityScope::Asset;
    payload.identities.proof = format!("0x{}", "71".repeat(32));
    payload.identities.mapping = vec![
        format!("0x{}", "72".repeat(32)),
        format!("0x{}", "73".repeat(32)),
    ];
    let expected = build_admitted_identities(AdmittedIdentitiesOverrides {
        proof: Some(AdmittedIdentity::Asset {
            root: build_root(RootConstructorParamsOverrides {
                bytes: Some([0x71; 32]),
            }),
        }),
        mapping: Some(vec![
            AdmittedIdentity::Asset {
                root: build_root(RootConstructorParamsOverrides {
                    bytes: Some([0x72; 32]),
                }),
            },
            AdmittedIdentity::Asset {
                root: build_root(RootConstructorParamsOverrides {
                    bytes: Some([0x73; 32]),
                }),
            },
        ]),
    });
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    assert_eq!(admitted.identities, expected);
    // admit_statements_admits_the_asset_scope_identities_as_roots
}

/// Contract: Identities → under `IdentityScope::Entitlement` each text admits
///   to its decoded bytes whatever the length, an empty digit string included.
/// Arrange: the default payload with `identities` of `proof` `0x` and
///   `mapping` of `0x0102` and `0x`.
/// Act:     `admit_statements`, once.
/// Assert:  `identities` equals `AdmittedIdentity::Entitlement` over `vec![]`
///   and over `vec![0x01, 0x02]` and `vec![]`.
#[test]
fn admit_statements_admits_the_entitlement_scope_identities_as_canonical_bytes() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.identities.proof = "0x".to_string();
    payload.identities.mapping = vec!["0x0102".to_string(), "0x".to_string()];
    let expected = build_admitted_identities(AdmittedIdentitiesOverrides {
        proof: Some(AdmittedIdentity::Entitlement {
            canonical: Vec::new(),
        }),
        mapping: Some(vec![
            AdmittedIdentity::Entitlement {
                canonical: vec![0x01, 0x02],
            },
            AdmittedIdentity::Entitlement {
                canonical: Vec::new(),
            },
        ]),
    });
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    assert_eq!(admitted.identities, expected);
    // admit_statements_admits_the_entitlement_scope_identities_as_canonical_bytes
}

/// Contract: Identities → an empty mapping list admits to an empty list.
/// Arrange: the default payload with `mapping` empty.
/// Act:     `admit_statements`, once.
/// Assert:  `identities.mapping` is empty and `proof` equals the default's.
#[test]
fn admit_statements_admits_an_empty_mapping_list_as_empty() {
    // Arrange
    let mut payload = build_admit_statements_payload(Default::default());
    payload.identities.mapping = Vec::new();
    // Act
    let admitted = admit_statements(
        &build_admit_statements_deps(Default::default()),
        build_admit_statements_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds");
    // Assert
    assert!(admitted.identities.mapping.is_empty());
    assert_eq!(
        admitted.identities.proof,
        build_admitted_identities(Default::default()).proof
    );
    // admit_statements_admits_an_empty_mapping_list_as_empty
}
