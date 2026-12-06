#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use encoding::{CANONICAL_FIELD_KINDS, CanonicalFieldKind, CanonicalFieldValue};
use hashing::{RootConstructorParamsOverrides, build_root};
use kem::IdentityScope;
use pairing::{PAIRING_CURVES, PairingCurve};

use crate::generate::provides::{CONTRACT_SUITE_IDENTIFIERS, ContractSuiteIdentifier};

use super::super::layers::provides::{
    CanonicalValueTable, CanonicalValueTableOverrides, DeploymentRecordsTable,
    build_canonical_value_table,
};
use super::admit_statements;
use super::interface::{
    AdmitStatementsErrorReturn, AdmittedDeploymentRecords, AdmittedIdentity, CanonicalValueRefusal,
};
use super::mock::{
    AdmitStatementsPayloadOverrides, AdmittedIdentitiesOverrides, build_admit_statements_deps,
    build_admit_statements_params, build_admit_statements_payload, build_admitted_identities,
    representative_canonical_value,
};

fn canonical_record(kind: String, value: String) -> CanonicalValueTable {
    build_canonical_value_table(CanonicalValueTableOverrides {
        kind: Some(kind),
        value: Some(value),
    })
}

fn fixed_bytes20_record(byte: u8) -> CanonicalValueTable {
    let digits = format!("{byte:02x}");
    canonical_record(
        CanonicalFieldKind::FixedBytes20.name().to_string(),
        format!("0x{}", digits.repeat(20)),
    )
}

fn canonical_deployment_records() -> (DeploymentRecordsTable, AdmittedDeploymentRecords) {
    let mut records = DeploymentRecordsTable::new();
    let mut expected = AdmittedDeploymentRecords::new();
    for (suite_index, suite) in CONTRACT_SUITE_IDENTIFIERS.iter().enumerate() {
        let mut suite_records = BTreeMap::new();
        let mut expected_suite_records = BTreeMap::new();
        for (curve_index, curve) in PAIRING_CURVES.iter().enumerate() {
            let case_index = suite_index * PAIRING_CURVES.len() + curve_index;
            let byte = u8::try_from(case_index % 200 + 1)
                .expect("the generated deployment-record byte fits in a byte");
            suite_records.insert((*curve).name().to_string(), fixed_bytes20_record(byte));
            expected_suite_records.insert(*curve, CanonicalFieldValue::FixedBytes20([byte; 20]));
        }
        records.insert((*suite).name().to_string(), suite_records);
        expected.insert(*suite, expected_suite_records);
    }
    (records, expected)
}

/// Contract: `each_deployment_record_is_admitted_beneath_its_own_admitted_keys`
///   → deployment records hold canonical values beneath
///   `ContractSuiteIdentifier::Evm.name()` and real `PairingCurve` spellings;
///   `Ok` holds each value beneath the corresponding typed suite and curve,
///   with the empty map preserved; every real key varies; unknown outer text
///   is refused `DeploymentSuite { text }` and unknown inner text
///   `DeploymentCurve { suite: Evm, text }`; an unchecked key, string-keyed
///   output, dropped entry, or substituted key fails.
/// Arrange: payloads using canonical `name()` inputs over every real member of
///   `CONTRACT_SUITE_IDENTIFIERS` and `PAIRING_CURVES`, an empty map, an
///   unknown outer key, and an unknown inner key beneath
///   `ContractSuiteIdentifier::Evm.name()`.
/// Act:     `admit_statements`, once per payload.
/// Assert:  `Ok` maps each independently expected value under its typed
///   `ContractSuiteIdentifier` and `PairingCurve` keys, preserves the empty
///   map, and refuses unknown outer and inner keys with `DeploymentSuite` and
///   `DeploymentCurve` by whole `assert_eq!`.
/// Boundary: the real `admit_statements`, `kind_named`, `canonical_value`,
///   typed key admission through `CONTRACT_SUITE_IDENTIFIERS` and
///   `PAIRING_CURVES`, and the real hex, decimal, and constructor routes.
/// Mocked:  none.
#[test]
fn each_deployment_record_is_admitted_beneath_its_own_admitted_keys() {
    // Arrange — the deps and params are invariant across every payload.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());

    // Arrange — canonical `name()` inputs over every real suite and curve.
    let (deployment_records, expected) = canonical_deployment_records();
    let payload = build_admit_statements_payload(AdmitStatementsPayloadOverrides {
        deployment_records: Some(deployment_records),
        ..Default::default()
    });
    // Act
    let admitted = admit_statements(&deps, params, payload).expect("the admission succeeds");
    // Assert
    assert_eq!(admitted.deployment_records, expected);

    // Arrange — the empty map.
    let payload = build_admit_statements_payload(AdmitStatementsPayloadOverrides {
        deployment_records: Some(DeploymentRecordsTable::new()),
        ..Default::default()
    });
    // Act
    let admitted = admit_statements(&deps, params, payload).expect("the admission succeeds");
    // Assert
    assert_eq!(
        admitted.deployment_records,
        AdmittedDeploymentRecords::new()
    );

    // Arrange — an unknown outer key.
    let mut records = DeploymentRecordsTable::new();
    records.insert(
        "other_suite".to_string(),
        BTreeMap::from([(
            PairingCurve::Bn254.name().to_string(),
            fixed_bytes20_record(0xe1),
        )]),
    );
    let payload = build_admit_statements_payload(AdmitStatementsPayloadOverrides {
        deployment_records: Some(records),
        ..Default::default()
    });
    // Act
    let result = admit_statements(&deps, params, payload);
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentSuite {
            text: "other_suite".to_string()
        })
    );

    // Arrange — an unknown inner key beneath `ContractSuiteIdentifier::Evm.name()`.
    let mut records = DeploymentRecordsTable::new();
    records.insert(
        ContractSuiteIdentifier::Evm.name().to_string(),
        BTreeMap::from([("curve_z".to_string(), fixed_bytes20_record(0xe2))]),
    );
    let payload = build_admit_statements_payload(AdmitStatementsPayloadOverrides {
        deployment_records: Some(records),
        ..Default::default()
    });
    // Act
    let result = admit_statements(&deps, params, payload);
    // Assert
    assert_eq!(
        result.err(),
        Some(AdmitStatementsErrorReturn::DeploymentCurve {
            suite: ContractSuiteIdentifier::Evm,
            text: "curve_z".to_string()
        })
    );
    // each_deployment_record_is_admitted_beneath_its_own_admitted_keys
}

/// Contract: `a_malformed_deployment_record_is_refused_with_its_admitted_keys`
///   → a known `Evm`/real-curve entry whose `kind` text names no member of
///   `CANONICAL_FIELD_KINDS` returns `Err(AdmitStatementsErrorReturn::
///   DeploymentRecord { suite: ContractSuiteIdentifier::Evm, curve: the
///   entry's PairingCurve, refusal: CanonicalValueRefusal::UnknownKind
///   { text } })`; a refusal carrying another pair of keys or no typed key
///   differs.
/// Arrange: a payload per real `PairingCurve` with a known
///   `ContractSuiteIdentifier::Evm.name()` key whose `kind` names no member of
///   `CANONICAL_FIELD_KINDS`.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the result equals the `DeploymentRecord` refusal carrying the
///   entry's typed curve by whole `assert_eq!`.
/// Boundary: the real `admit_statements`, `kind_named`, `canonical_value`,
///   typed key admission through `CONTRACT_SUITE_IDENTIFIERS` and
///   `PAIRING_CURVES`, and the real hex, decimal, and constructor routes.
/// Mocked:  none.
#[test]
fn a_malformed_deployment_record_is_refused_with_its_admitted_keys() {
    // Arrange — the deps, params, and unknown kind are invariant.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    let text = "unknown".to_string();
    // Act / Assert — every real pairing curve in turn.
    for curve in PAIRING_CURVES {
        let mut records = DeploymentRecordsTable::new();
        records.insert(
            ContractSuiteIdentifier::Evm.name().to_string(),
            BTreeMap::from([(
                (*curve).name().to_string(),
                canonical_record(text.clone(), "0x".to_string()),
            )]),
        );
        let payload = build_admit_statements_payload(AdmitStatementsPayloadOverrides {
            deployment_records: Some(records),
            ..Default::default()
        });
        let result = admit_statements(&deps, params, payload);
        assert_eq!(
            result.err(),
            Some(AdmitStatementsErrorReturn::DeploymentRecord {
                suite: ContractSuiteIdentifier::Evm,
                curve: *curve,
                refusal: CanonicalValueRefusal::UnknownKind {
                    text: text.clone()
                }
            })
        );
    }
    // a_malformed_deployment_record_is_refused_with_its_admitted_keys
}

/// Contract: `every_declared_kind_admits_its_value_text_to_its_own_variant` →
///   canonical values name every member of all eight `CANONICAL_FIELD_KINDS`
///   by its `name()` with an admitted value text; `Ok` holds that kind's
///   variant over the bytes, integer, raw string, or decoded bytes; every kind
///   varies in a deployment record and `source_entitlement`, with fixed-width
///   text in either case, decimals at zero and maximum, `Text` preserved, and
///   `Bytes` decoded by `bytes_from_hex`; a wrong width, decimal read as hex,
///   truncation, excluded `Text` or `Bytes`, or a variant chosen by position
///   differs.
/// Arrange: for each member of `CANONICAL_FIELD_KINDS`, including `Text` and
///   `Bytes`, a payload whose deployment record under
///   `ContractSuiteIdentifier::Evm.name()` and `PairingCurve::Bn254.name()` has
///   kind text `member.name()` and whose value text and independently expected
///   variant are those `representative_canonical_value` returns, then the same
///   in a context's `source_entitlement`.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the result is `Ok` and the admitted value under typed
///   `ContractSuiteIdentifier::Evm` and `PairingCurve::Bn254` and in
///   `source_entitlement` equals the expected variant.
/// Boundary: the real `admit_statements`, `kind_named`, `canonical_value`,
///   typed key admission through `CONTRACT_SUITE_IDENTIFIERS` and
///   `PAIRING_CURVES`, and the hex, decimal, and constructor functions over
///   the real declared sets.
/// Mocked:  none.
#[test]
fn every_declared_kind_admits_its_value_text_to_its_own_variant() {
    // Arrange — the deps and params are invariant across every member.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    // Act / Assert — every member of `CANONICAL_FIELD_KINDS` in turn.
    for kind in CANONICAL_FIELD_KINDS {
        let (text, variant) = representative_canonical_value(*kind);
        let mut payload = build_admit_statements_payload(Default::default());
        let record = payload
            .deployment_records
            .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
            .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
            .expect("the default deployment record exists");
        record.kind = (*kind).name().to_string();
        record.value = text.clone();
        payload.statements.mint.source_entitlement.kind = (*kind).name().to_string();
        payload.statements.mint.source_entitlement.value = text;
        let admitted = admit_statements(&deps, params, payload).expect("the member is admitted");
        let admitted_value = admitted
            .deployment_records
            .get(&ContractSuiteIdentifier::Evm)
            .and_then(|records| records.get(&PairingCurve::Bn254))
            .expect("the admitted deployment record exists");
        assert_eq!(admitted_value, &variant);
        assert_eq!(admitted.statements.mint.source_entitlement, variant);
    }
    // every_declared_kind_admits_its_value_text_to_its_own_variant
}

/// Contract: `a_kind_outside_the_declared_sets_is_never_admitted` → a
///   deployment record whose `kind` text names no member of
///   `CANONICAL_FIELD_KINDS` returns `Err(AdmitStatementsErrorReturn::
///   DeploymentRecord { suite: ContractSuiteIdentifier::Evm, curve: the
///   entry's PairingCurve, refusal: CanonicalValueRefusal::UnknownKind
///   { text } })` carrying the admitted keys; each unknown text varies, with
///   `Text` and `Bytes` already proven as admitted kinds; only text outside
///   the canonical set reaches this refusal.
/// Arrange: payloads whose deployment record under
///   `ContractSuiteIdentifier::Evm.name()` and `PairingCurve::Bn254.name()` has
///   kind text outside `CANONICAL_FIELD_KINDS`, including `"unknown"` and
///   `"FIXED_BYTES20"`.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the result equals the `DeploymentRecord` refusal at typed `Evm`
///   and `Bn254` with `UnknownKind` carrying the text by whole `assert_eq!`.
/// Boundary: the real `admit_statements`, `kind_named`, `canonical_value`,
///   typed key admission through `CONTRACT_SUITE_IDENTIFIERS` and
///   `PAIRING_CURVES`, and the hex, decimal, and constructor functions over
///   the real declared sets.
/// Mocked:  none.
#[test]
fn a_kind_outside_the_declared_sets_is_never_admitted() {
    // Arrange — the deps and params are invariant across the texts.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());
    // Act / Assert — each text outside the canonical `name()` spellings.
    for text in ["unknown", "FIXED_BYTES20"] {
        let mut payload = build_admit_statements_payload(Default::default());
        let record = payload
            .deployment_records
            .get_mut(&ContractSuiteIdentifier::Evm.name().to_string())
            .and_then(|records| records.get_mut(&PairingCurve::Bn254.name().to_string()))
            .expect("the default deployment record exists");
        record.kind = text.to_string();
        let result = admit_statements(&deps, params, payload);
        assert_eq!(
            result.err(),
            Some(AdmitStatementsErrorReturn::DeploymentRecord {
                suite: ContractSuiteIdentifier::Evm,
                curve: PairingCurve::Bn254,
                refusal: CanonicalValueRefusal::UnknownKind {
                    text: text.to_string()
                }
            })
        );
    }
    // a_kind_outside_the_declared_sets_is_never_admitted
}

/// Contract: `identities_are_admitted_under_the_scope_the_payload_names` →
///   `admit_statements` over a payload whose identities are 32-byte hex texts
///   and whose `scope` is `IdentityScope::Asset`, and over identities of
///   differing lengths with `IdentityScope::Entitlement`, returns the asset
///   scope's `AdmittedIdentity::Asset` over a `Root` holding the text's bytes
///   for the proof and each mapping entry in the document's order, and the
///   entitlement scope's `AdmittedIdentity::Entitlement` over the decoded
///   bytes.
/// Arrange: a payload per scope — the asset payloads holding 32-byte
///   identities and an empty mapping list, the entitlement payload holding
///   identities of differing lengths and an empty digit string.
/// Act:     `admit_statements`, once per payload.
/// Assert:  the result is `Ok` and each admitted identity equals the shape
///   its scope names over the bytes the text holds, the mapping in order.
/// Boundary: the real `admit_statements`, `kind_named`, `canonical_value`,
///   typed key admission through `CONTRACT_SUITE_IDENTIFIERS` and
///   `PAIRING_CURVES`, and the real hex, decimal, and constructor routes.
/// Mocked:  none.
#[test]
fn identities_are_admitted_under_the_scope_the_payload_names() {
    // Arrange — the deps and params are invariant across every payload.
    let deps = build_admit_statements_deps(Default::default());
    let params = build_admit_statements_params(Default::default());

    // Asset scope — a proof and two mapping entries of 32 bytes, in order.
    let mut asset = build_admit_statements_payload(Default::default());
    asset.scope = IdentityScope::Asset;
    asset.identities.proof = format!("0x{}", "71".repeat(32));
    asset.identities.mapping = vec![
        format!("0x{}", "72".repeat(32)),
        format!("0x{}", "73".repeat(32)),
    ];
    // Act
    let admitted = admit_statements(&deps, params, asset).expect("the admission succeeds");
    // Assert
    assert_eq!(
        admitted.identities,
        build_admitted_identities(AdmittedIdentitiesOverrides {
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
        })
    );

    // Asset scope — an empty mapping list.
    let mut empty_mapping = build_admit_statements_payload(Default::default());
    empty_mapping.scope = IdentityScope::Asset;
    empty_mapping.identities.proof = format!("0x{}", "71".repeat(32));
    empty_mapping.identities.mapping = Vec::new();
    // Act
    let admitted = admit_statements(&deps, params, empty_mapping).expect("the admission succeeds");
    // Assert
    assert!(admitted.identities.mapping.is_empty());

    // Entitlement scope — identities of differing lengths and an empty digit
    // string.
    let mut entitlement = build_admit_statements_payload(Default::default());
    entitlement.identities.proof = "0xaa01".to_string();
    entitlement.identities.mapping = vec!["0x0102".to_string(), "0x".to_string()];
    // Act
    let admitted = admit_statements(&deps, params, entitlement).expect("the admission succeeds");
    // Assert
    assert_eq!(
        admitted.identities,
        build_admitted_identities(AdmittedIdentitiesOverrides {
            proof: Some(AdmittedIdentity::Entitlement {
                canonical: vec![0xaa, 0x01],
            }),
            mapping: Some(vec![
                AdmittedIdentity::Entitlement {
                    canonical: vec![0x01, 0x02],
                },
                AdmittedIdentity::Entitlement { canonical: vec![] },
            ]),
        })
    );
    // identities_are_admitted_under_the_scope_the_payload_names
}

// Private surface enumeration — every own entry of the spec's private surface
// and the block that proves it:
//   every_declared_kind_admits_its_value_text_to_its_own_variant
//     → every_declared_kind_admits_its_value_text_to_its_own_variant
//   a_kind_outside_the_declared_sets_is_never_admitted
//     → a_kind_outside_the_declared_sets_is_never_admitted
//   identities_are_admitted_under_the_scope_the_payload_names
//     → identities_are_admitted_under_the_scope_the_payload_names
//   each_deployment_record_is_admitted_beneath_its_own_admitted_keys
//     → each_deployment_record_is_admitted_beneath_its_own_admitted_keys
//   a_malformed_deployment_record_is_refused_with_its_admitted_keys
//     → a_malformed_deployment_record_is_refused_with_its_admitted_keys
