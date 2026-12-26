//! Unit tests for `Kmac256SettingsConfigurationRefusal` secret-free `Display` and `Error::source`, canonical closed-set `Ord` ordering, and persisted regression replay ahead of seeded `proptest` malformed-input checks.

#![allow(clippy::expect_used)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use kdf_port::declaration::KdfIdentifier;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    AdmitKmac256SettingsDeps, AdmitKmac256SettingsDepsOverrides,
    AdmitKmac256SettingsEmptyObjectParamsOverrides, AdmitKmac256SettingsParams,
    AdmitKmac256SettingsParamsOverrides, AdmitKmac256SettingsPayload,
    AdmitKmac256SettingsPayloadConstructorParams,
    AdmitKmac256SettingsPayloadConstructorParamsCorruptions,
    AdmitKmac256SettingsPayloadConstructorParamsOverrides,
    AdmitKmac256SettingsSuccessReturnOverrides, Kmac256Settings,
    Kmac256SettingsAdmittedParamsOverrides, Kmac256SettingsConfigurationRefusal,
    Kmac256SettingsConstructorParams, Kmac256SettingsConstructorParamsOverrides,
    Kmac256SettingsJsonKind, admit_kmac256_settings, arb_malformed_json_kind_name,
    arb_malformed_json_kind_wire_code, arb_malformed_kmac256_settings_json,
    build_admit_kmac256_settings_deps, build_admit_kmac256_settings_empty_object_params,
    build_admit_kmac256_settings_params, build_admit_kmac256_settings_payload,
    build_admit_kmac256_settings_payload_constructor_params,
    build_admit_kmac256_settings_success_return, build_kmac256_settings,
    build_kmac256_settings_admitted_params, build_kmac256_settings_constructor_params,
    invalidate_admit_kmac256_settings_payload_constructor_params,
    malformed_json_kind_name_regression_fixtures,
    malformed_json_kind_wire_code_regression_fixtures,
    malformed_kmac256_settings_json_regression_fixtures,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05@v2, BRANCH-SETTINGS-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: every Kmac256SettingsConfigurationRefusal variant is Send + Sync + 'static, formats a deterministic secret-free Display diagnostic from canonical name() spellings, wire codes, and canonically ordered key names alone (never untrusted JSON values, raw unrecognized names, or Debug identifier text), and returns None from Error::source.
/// Arrange: all five Kmac256SettingsConfigurationRefusal variants populated with sentinel raw strings and an actual admit_kmac256_settings refusal from a JSON object holding a sentinel secret value.
/// Act: format each variant via std::fmt::Display and query std::error::Error::source.
/// Assert: every formatted message is non-empty, contains expected canonical spellings/codes/ordered keys, omits "SENTINEL_SECRET" and Debug variant names, and returns None from Error::source.
#[test]
fn configuration_refusal_display_is_secret_free_and_thread_safe_with_no_inner_source() {
    // Arrange
    assert_send_sync_static::<Kmac256SettingsConfigurationRefusal>();
    let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let params =
        build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides::default());
    let live_payload = invalidate_admit_kmac256_settings_payload_constructor_params(
        AdmitKmac256SettingsPayloadConstructorParamsCorruptions {
            non_object_document: None,
            unexpected_entries: Some(BTreeMap::from([
                (
                    "zeta_key".to_owned(),
                    serde_json::Value::String("SENTINEL_SECRET_LIVE_VALUE".to_owned()),
                ),
                (
                    "alpha_key".to_owned(),
                    serde_json::Value::String("SENTINEL_SECRET_SECOND_VALUE".to_owned()),
                ),
            ])),
        },
    );
    let live_unexpected_keys_refusal =
        admit_kmac256_settings(&deps, params, live_payload).unwrap_err();

    let cases = [
        (
            "unrecognized_json_kind_name",
            Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
                unrecognized_name: "SENTINEL_SECRET_RAW_KIND_NAME".to_owned(),
            },
            "29",
        ),
        (
            "invalid_json_kind_wire_code",
            Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code: 0_u8 },
            "0",
        ),
        (
            "non_object_document",
            Kmac256SettingsConfigurationRefusal::NonObjectDocument {
                member: KdfIdentifier::Kmac256,
                actual_kind: Kmac256SettingsJsonKind::Array,
            },
            "array",
        ),
        (
            "unexpected_keys",
            live_unexpected_keys_refusal,
            "alpha_key, zeta_key",
        ),
        (
            "member_mismatch",
            Kmac256SettingsConfigurationRefusal::MemberMismatch {
                expected_member: KdfIdentifier::Kmac256,
                actual_member: KdfIdentifier::Blake3Keyed,
            },
            "blake3_keyed",
        ),
    ];

    for (case_name, refusal, required_fragment) in cases {
        // Act
        let rendered = refusal.to_string();
        let inner_source = refusal.source();

        // Assert
        assert!(!rendered.is_empty(), "{case_name}: non-empty Display");
        assert!(
            rendered.contains(required_fragment),
            "{case_name}: missing expected fragment {required_fragment:?} in {rendered:?}"
        );
        assert!(
            !rendered.contains("SENTINEL_SECRET"),
            "{case_name}: Display leaked untrusted text: {rendered:?}"
        );
        assert!(
            !rendered.contains("Kmac256")
                && !rendered.contains("Blake3Keyed")
                && !rendered.contains("Array"),
            "{case_name}: Display formatted Debug identifier text: {rendered:?}"
        );
        assert!(
            inner_source.is_none(),
            "{case_name}: Error::source must be None"
        );
    }
} // configuration_refusal_display_is_secret_free_and_thread_safe_with_no_inner_source

/// Covers: CR-05@v2, BRANCH-SETTINGS-CLOSED-SET-ORDER
/// Contract: derived Ord orders Kmac256SettingsJsonKind strictly in declaration and ascending wire_code order matching ALL, and orders every owned settings struct and refusal variant deterministically by declared variant and field order.
/// Arrange: Kmac256SettingsJsonKind::ALL, built settings value objects and parameter records, and ordered variant/field sequences of Kmac256SettingsConfigurationRefusal.
/// Act: compare elements through PartialOrd, Ord, wire_code projections, and BTreeSet collection.
/// Assert: Kmac256SettingsJsonKind::ALL is strictly ascending in Ord and wire_code with matching BTreeSet order, singleton zero-setting structs compare Equal and deduplicate in BTreeSet, params order Kmac256 before Blake3Keyed, and refusal variants order strictly by declared variant then field.
#[test]
fn closed_sets_value_objects_and_refusals_order_deterministically() {
    // Arrange
    let deps_a = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let deps_b = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let params_kmac = build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides {
        member: Some(KdfIdentifier::Kmac256),
    });
    let params_blake3 = build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
    });
    let empty_params = build_admit_kmac256_settings_empty_object_params(
        AdmitKmac256SettingsEmptyObjectParamsOverrides::default(),
    );
    let payload = build_admit_kmac256_settings_payload(
        AdmitKmac256SettingsPayloadConstructorParamsOverrides::default(),
    );
    let admitted_params =
        build_kmac256_settings_admitted_params(Kmac256SettingsAdmittedParamsOverrides::default());
    let settings = build_kmac256_settings(Kmac256SettingsConstructorParamsOverrides::default());
    let success_return = build_admit_kmac256_settings_success_return(
        AdmitKmac256SettingsSuccessReturnOverrides::default(),
    );
    let ordered_refusals = [
        Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
            unrecognized_name: "alpha".to_owned(),
        },
        Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
            unrecognized_name: "beta".to_owned(),
        },
        Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code: 0_u8 },
        Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code: 7_u8 },
        Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Kmac256,
            actual_kind: Kmac256SettingsJsonKind::Null,
        },
        Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Kmac256,
            actual_kind: Kmac256SettingsJsonKind::Array,
        },
        Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: Kmac256SettingsJsonKind::Array,
        },
        Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
            member: KdfIdentifier::Kmac256,
            unexpected_keys: BTreeSet::from(["a_key".to_owned()]),
        },
        Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
            member: KdfIdentifier::Kmac256,
            unexpected_keys: BTreeSet::from(["b_key".to_owned()]),
        },
        Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
            member: KdfIdentifier::Blake3Keyed,
            unexpected_keys: BTreeSet::from(["b_key".to_owned()]),
        },
        Kmac256SettingsConfigurationRefusal::MemberMismatch {
            expected_member: KdfIdentifier::Kmac256,
            actual_member: KdfIdentifier::Kmac256,
        },
        Kmac256SettingsConfigurationRefusal::MemberMismatch {
            expected_member: KdfIdentifier::Kmac256,
            actual_member: KdfIdentifier::Blake3Keyed,
        },
        Kmac256SettingsConfigurationRefusal::MemberMismatch {
            expected_member: KdfIdentifier::Blake3Keyed,
            actual_member: KdfIdentifier::Blake3Keyed,
        },
    ];

    // Act
    let collected_kinds: Vec<Kmac256SettingsJsonKind> = Kmac256SettingsJsonKind::ALL
        .iter()
        .copied()
        .collect::<BTreeSet<Kmac256SettingsJsonKind>>()
        .into_iter()
        .collect();
    let collected_params: Vec<super::AdmitKmac256SettingsParams> =
        BTreeSet::from([params_blake3, params_kmac])
            .into_iter()
            .collect();
    let collected_refusals: Vec<Kmac256SettingsConfigurationRefusal> = ordered_refusals
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<Kmac256SettingsConfigurationRefusal>>()
        .into_iter()
        .collect();

    // Assert
    for pair in Kmac256SettingsJsonKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(collected_kinds.as_slice(), &Kmac256SettingsJsonKind::ALL);
    assert_eq!(deps_a.cmp(&deps_b), Ordering::Equal);
    assert_eq!(BTreeSet::from([deps_a, deps_b]).len(), 1);
    assert!(params_kmac < params_blake3);
    assert_eq!(collected_params, vec![params_kmac, params_blake3]);
    assert_eq!(empty_params.cmp(&empty_params), Ordering::Equal);
    assert_eq!(payload.cmp(&payload), Ordering::Equal);
    assert_eq!(admitted_params.cmp(&admitted_params), Ordering::Equal);
    assert_eq!(settings.cmp(&settings), Ordering::Equal);
    assert_eq!(success_return.cmp(&success_return), Ordering::Equal);
    assert_eq!(BTreeSet::from([settings, settings]).len(), 1);
    for pair in ordered_refusals.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(collected_refusals.as_slice(), &ordered_refusals);
} // closed_sets_value_objects_and_refusals_order_deterministically

fn assert_malformed_json_document_refused(
    deps: &AdmitKmac256SettingsDeps,
    params: AdmitKmac256SettingsParams,
    payload_params: AdmitKmac256SettingsPayloadConstructorParams,
    settings_params: Kmac256SettingsConstructorParams,
    raw_doc: &serde_json::Value,
) {
    // Act
    let payload_outcome = AdmitKmac256SettingsPayload::try_new(payload_params);
    let settings_outcome = Kmac256Settings::try_new(settings_params);
    let admit_outcome = admit_kmac256_settings(deps, params, raw_doc.clone());

    // Assert
    let expected_refusal = match raw_doc {
        serde_json::Value::Null => Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Kmac256,
            actual_kind: Kmac256SettingsJsonKind::Null,
        },
        serde_json::Value::Bool(_) => Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Kmac256,
            actual_kind: Kmac256SettingsJsonKind::Bool,
        },
        serde_json::Value::Number(_) => Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Kmac256,
            actual_kind: Kmac256SettingsJsonKind::Number,
        },
        serde_json::Value::String(_) => Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Kmac256,
            actual_kind: Kmac256SettingsJsonKind::String,
        },
        serde_json::Value::Array(_) => Kmac256SettingsConfigurationRefusal::NonObjectDocument {
            member: KdfIdentifier::Kmac256,
            actual_kind: Kmac256SettingsJsonKind::Array,
        },
        serde_json::Value::Object(map) => {
            let unexpected_keys: BTreeSet<String> = map.keys().cloned().collect();
            Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
                member: KdfIdentifier::Kmac256,
                unexpected_keys,
            }
        }
    };

    assert_eq!(payload_outcome, Err(expected_refusal.clone()));
    assert_eq!(settings_outcome, Err(expected_refusal.clone()));
    assert_eq!(admit_outcome, Err(expected_refusal));
}

/// Covers: CR-05@v2, BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME, BRANCH-JSON-KIND-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-ADMIT-SETTINGS-NON-OBJECT@v2, BRANCH-ADMIT-SETTINGS-EXTRA-KEYS@v2
/// Contract: persisted regression fixtures replay ahead of seeded proptest malformed-input generators, and every malformed JSON settings document, kind name, and wire code fails closed with the exact Kmac256SettingsConfigurationRefusal variant.
/// Arrange: persisted regression slices for JSON documents, kind names, and wire codes, followed by a deterministic ChaCha-seeded TestRunner over arb_malformed_kmac256_settings_json, arb_malformed_json_kind_name, and arb_malformed_json_kind_wire_code.
/// Act: evaluate every persisted regression fixture first, then generate and evaluate 64 seeded proptest samples per malformed-input strategy.
/// Assert: every persisted and generated malformed input returns the exact expected refusal variant across AdmitKmac256SettingsPayload::try_new, Kmac256Settings::try_new, admit_kmac256_settings, Kmac256SettingsJsonKind::try_from_name, and Kmac256SettingsJsonKind::try_from_wire_code.
#[test]
fn malformed_regression_fixtures_and_seeded_proptest_generators_fail_closed() {
    // Arrange
    let deps = build_admit_kmac256_settings_deps(AdmitKmac256SettingsDepsOverrides::default());
    let params =
        build_admit_kmac256_settings_params(AdmitKmac256SettingsParamsOverrides::default());
    let json_fixtures = malformed_kmac256_settings_json_regression_fixtures();
    let name_fixtures = malformed_json_kind_name_regression_fixtures();
    let code_fixtures = malformed_json_kind_wire_code_regression_fixtures();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5A_u8; 32]),
    );
    let json_strategy = arb_malformed_kmac256_settings_json();
    let name_strategy = arb_malformed_json_kind_name();
    let code_strategy = arb_malformed_json_kind_wire_code();

    assert!(!json_fixtures.is_empty());
    for raw_doc in json_fixtures {
        let payload_params = build_admit_kmac256_settings_payload_constructor_params(
            AdmitKmac256SettingsPayloadConstructorParamsOverrides {
                document: Some(raw_doc.clone()),
            },
        );
        let settings_params =
            build_kmac256_settings_constructor_params(Kmac256SettingsConstructorParamsOverrides {
                document: Some(raw_doc.clone()),
            });
        assert_malformed_json_document_refused(
            &deps,
            params,
            payload_params,
            settings_params,
            raw_doc,
        );
    }
    for &bad_name in name_fixtures {
        // Act
        let outcome = Kmac256SettingsJsonKind::try_from_name(bad_name);

        // Assert
        assert_eq!(
            outcome,
            Err(
                Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
                    unrecognized_name: bad_name.to_owned(),
                }
            )
        );
    }
    for &bad_code in code_fixtures {
        // Act
        let outcome = Kmac256SettingsJsonKind::try_from_wire_code(bad_code);

        // Assert
        assert_eq!(
            outcome,
            Err(
                Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode {
                    wire_code: bad_code,
                }
            )
        );
    }

    for _ in 0..64 {
        let bad_doc = json_strategy
            .new_tree(&mut runner)
            .expect("json strategy produces value tree")
            .current();
        let payload_params = build_admit_kmac256_settings_payload_constructor_params(
            AdmitKmac256SettingsPayloadConstructorParamsOverrides {
                document: Some(bad_doc.clone()),
            },
        );
        let settings_params =
            build_kmac256_settings_constructor_params(Kmac256SettingsConstructorParamsOverrides {
                document: Some(bad_doc.clone()),
            });
        assert_malformed_json_document_refused(
            &deps,
            params,
            payload_params,
            settings_params,
            &bad_doc,
        );

        let bad_name = name_strategy
            .new_tree(&mut runner)
            .expect("name strategy produces value tree")
            .current();
        // Act
        let name_outcome = Kmac256SettingsJsonKind::try_from_name(&bad_name);

        // Assert
        assert_eq!(
            name_outcome,
            Err(
                Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
                    unrecognized_name: bad_name,
                }
            )
        );

        let bad_code = code_strategy
            .new_tree(&mut runner)
            .expect("wire-code strategy produces value tree")
            .current();
        // Act
        let code_outcome = Kmac256SettingsJsonKind::try_from_wire_code(bad_code);

        // Assert
        assert_eq!(
            code_outcome,
            Err(
                Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode {
                    wire_code: bad_code,
                }
            )
        );
    }
} // malformed_regression_fixtures_and_seeded_proptest_generators_fail_closed

/// Covers: CR-05@v2, BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME
/// Contract: boundary spellings outside Kmac256SettingsJsonKind::ALL fail closed via try_from_name and TryFrom<&str> with UnrecognizedJsonKindName carrying the exact rejected text.
/// Arrange: persisted malformed JSON document-kind name regression fixtures (empty, padded, uppercase, NUL-suffixed, and non-JSON kind spellings).
/// Act: invoke Kmac256SettingsJsonKind::try_from_name and Kmac256SettingsJsonKind::try_from on each fixture.
/// Assert: every fixture returns Err(Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName { unrecognized_name: fixture.to_owned() }).
#[test]
fn json_kind_try_from_name_refuses_unknown_spellings() {
    // Arrange
    let fixtures = malformed_json_kind_name_regression_fixtures();

    // Act & Assert
    assert!(!fixtures.is_empty());
    for &candidate in fixtures {
        // Act
        let from_method = Kmac256SettingsJsonKind::try_from_name(candidate);
        let from_trait = Kmac256SettingsJsonKind::try_from(candidate);

        // Assert
        let expected = Err(
            Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
                unrecognized_name: candidate.to_owned(),
            },
        );
        assert_eq!(from_method, expected, "try_from_name({candidate:?})");
        assert_eq!(from_trait, expected, "TryFrom<&str>({candidate:?})");
    }
} // json_kind_try_from_name_refuses_unknown_spellings

/// Covers: CR-05@v2, BRANCH-JSON-KIND-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: boundary wire codes outside 1_u8..=6_u8 (including reserved 0_u8 and codes >= 7_u8) fail closed via try_from_wire_code and TryFrom<u8> with InvalidJsonKindWireCode.
/// Arrange: persisted malformed wire-code regression fixtures spanning reserved 0_u8, 7_u8, and u8::MAX.
/// Act: invoke Kmac256SettingsJsonKind::try_from_wire_code and Kmac256SettingsJsonKind::try_from on each wire code.
/// Assert: reserved 0_u8 is included and every invalid wire code returns Err(Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code }).
#[test]
fn json_kind_try_from_wire_code_refuses_zero_and_out_of_range_codes() {
    // Arrange
    let fixtures = malformed_json_kind_wire_code_regression_fixtures();

    // Act & Assert
    assert!(fixtures.contains(&0_u8));
    for &wire_code in fixtures {
        // Act
        let from_method = Kmac256SettingsJsonKind::try_from_wire_code(wire_code);
        let from_trait = Kmac256SettingsJsonKind::try_from(wire_code);

        // Assert
        let expected =
            Err(Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code });
        assert_eq!(from_method, expected, "try_from_wire_code({wire_code})");
        assert_eq!(from_trait, expected, "TryFrom<u8>({wire_code})");
    }
} // json_kind_try_from_wire_code_refuses_zero_and_out_of_range_codes
