//! Unit tests proving `CR-09` zero-setting admission, payload narrowing, fixed member identity, closed-set spellings and ordering, secret-free error diagnostics, and regression-first deterministic seeded malformed-settings replay for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use proof_port::declaration::DeliveryProofIdentifier;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::admit_schnorr_bls12_381_arkworks_settings;
use super::interface::{
    AdmitSchnorrBls12_381ArkworksSettingsDeps, AdmitSchnorrBls12_381ArkworksSettingsFn,
    AdmitSchnorrBls12_381ArkworksSettingsParams, AdmitSchnorrBls12_381ArkworksSettingsReturn,
    NonObjectJsonKind, SchnorrBls12_381ArkworksSettings, SchnorrBls12_381ArkworksSettingsError,
    SchnorrBls12_381ArkworksSettingsPayload, SchnorrBls12_381ArkworksSettingsPayloadReturn,
};
use super::mock::{
    AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides,
    AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides, MALFORMED_SETTINGS_REGRESSION_CORPUS,
    MalformedSettingsDocumentCase, MalformedSettingsDocumentCaseOverrides,
    MalformedSettingsDocumentKind, SchnorrBls12_381ArkworksSettingsOverrides,
    SchnorrBls12_381ArkworksSettingsPayloadOverrides,
    arb_malformed_schnorr_bls12_381_arkworks_settings_document,
    build_admit_schnorr_bls12_381_arkworks_settings_deps,
    build_admit_schnorr_bls12_381_arkworks_settings_params, build_malformed_settings_document_case,
    build_schnorr_bls12_381_arkworks_settings, build_schnorr_bls12_381_arkworks_settings_payload,
    build_valid_schnorr_bls12_381_arkworks_settings_document,
    invalidate_schnorr_bls12_381_arkworks_settings_document,
    malformed_settings_document_strategy_for_kind, malformed_settings_regression_cases,
    mock_admit_schnorr_bls12_381_arkworks_settings,
};

const SEEDED_CASES_PER_KIND: u32 = 12;
const SEEDED_COMBINED_CASES: u32 = 40;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

const fn project_member_via_const(
    payload: SchnorrBls12_381ArkworksSettingsPayload,
) -> DeliveryProofIdentifier {
    SchnorrBls12_381ArkworksSettings::from_payload(payload).member_identifier()
}

fn expected_refusal_for_malformed(
    document: &serde_json::Value,
) -> SchnorrBls12_381ArkworksSettingsError {
    match document {
        serde_json::Value::Null => SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            actual_kind: NonObjectJsonKind::Null,
        },
        serde_json::Value::Bool(_) => SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            actual_kind: NonObjectJsonKind::Bool,
        },
        serde_json::Value::Number(_) => SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            actual_kind: NonObjectJsonKind::Number,
        },
        serde_json::Value::String(_) => SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            actual_kind: NonObjectJsonKind::String,
        },
        serde_json::Value::Array(_) => SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            actual_kind: NonObjectJsonKind::Array,
        },
        serde_json::Value::Object(entries) => {
            assert!(
                !entries.is_empty(),
                "malformed settings object must contain at least one unexpected key"
            );
            SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
                member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                unexpected_keys: entries.keys().cloned().collect(),
            }
        }
    }
}

struct EvaluatedMalformedCase {
    expected_kind: Option<MalformedSettingsDocumentKind>,
    actual_kind: MalformedSettingsDocumentKind,
    expected_refusal: SchnorrBls12_381ArkworksSettingsError,
    via_admit: AdmitSchnorrBls12_381ArkworksSettingsReturn,
    via_payload: SchnorrBls12_381ArkworksSettingsPayloadReturn,
}

fn evaluate_malformed_case(
    deps: &AdmitSchnorrBls12_381ArkworksSettingsDeps,
    params: AdmitSchnorrBls12_381ArkworksSettingsParams,
    case: &MalformedSettingsDocumentCase,
    expected_kind: Option<MalformedSettingsDocumentKind>,
) -> EvaluatedMalformedCase {
    let expected_refusal = expected_refusal_for_malformed(&case.document);
    let via_admit = admit_schnorr_bls12_381_arkworks_settings(deps, params, case.document.clone());
    let via_payload = SchnorrBls12_381ArkworksSettingsPayload::try_new(case.document.clone());
    EvaluatedMalformedCase {
        expected_kind,
        actual_kind: case.kind,
        expected_refusal,
        via_admit,
        via_payload,
    }
}

fn assert_evaluated_refusal(evaluated: &EvaluatedMalformedCase, check_no_sentinel: bool) {
    if let Some(expected_kind) = evaluated.expected_kind {
        assert_eq!(evaluated.actual_kind, expected_kind);
    }
    assert_eq!(evaluated.via_admit, Err(evaluated.expected_refusal.clone()));
    assert_eq!(
        evaluated.via_payload,
        Err(evaluated.expected_refusal.clone())
    );
    assert!(evaluated.expected_refusal.source().is_none());

    let display_text = evaluated.expected_refusal.to_string();
    let debug_text = format!("{:?}", evaluated.expected_refusal);
    assert!(display_text.contains(DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()));
    assert!(!display_text.contains("SchnorrBls12_381Arkworks"));
    if check_no_sentinel {
        assert!(!display_text.contains("SENTINEL_"));
        assert!(!debug_text.contains("SENTINEL_"));
    }
    match &evaluated.expected_refusal {
        SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
            member_identifier,
            actual_kind,
        } => {
            assert_eq!(
                *member_identifier,
                DeliveryProofIdentifier::SchnorrBls12_381Arkworks
            );
            assert!(display_text.contains(actual_kind.name()));
        }
        SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
            member_identifier,
            unexpected_keys,
        } => {
            assert_eq!(
                *member_identifier,
                DeliveryProofIdentifier::SchnorrBls12_381Arkworks
            );
            assert!(!unexpected_keys.is_empty());
            for key in unexpected_keys {
                assert!(display_text.contains(&format!("\"{key}\"")));
            }
        }
    }
}

/// Covers: CR-09, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT, BRANCH-SETTINGS-MEMBER-IDENTIFIER
/// Contract: admit_schnorr_bls12_381_arkworks_settings conforms to AdmitSchnorrBls12_381ArkworksSettingsFn, narrows {} via SchnorrBls12_381ArkworksSettingsPayload::try_new, and constructs SchnorrBls12_381ArkworksSettings via from_payload fixed to DeliveryProofIdentifier::SchnorrBls12_381Arkworks.
/// Arrange: built deps, params, valid empty JSON object {}, expected admitted settings, and both production and mock AdmitSchnorrBls12_381ArkworksSettingsFn bindings.
/// Act: invoke admit_schnorr_bls12_381_arkworks_settings, mock_admit_schnorr_bls12_381_arkworks_settings, try_new, and from_payload on the empty JSON object.
/// Assert: all admission paths return Ok matching expected settings whose member_identifier() equals DeliveryProofIdentifier::SchnorrBls12_381Arkworks.
#[test]
fn admit_settings_admits_empty_object_for_schnorr_bls12_381_arkworks() {
    // Arrange
    let admit: AdmitSchnorrBls12_381ArkworksSettingsFn = admit_schnorr_bls12_381_arkworks_settings;
    let mock_fn: AdmitSchnorrBls12_381ArkworksSettingsFn =
        mock_admit_schnorr_bls12_381_arkworks_settings;
    let deps = build_admit_schnorr_bls12_381_arkworks_settings_deps(
        AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides::default(),
    );
    let params = build_admit_schnorr_bls12_381_arkworks_settings_params(
        AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides::default(),
    );
    let document = build_valid_schnorr_bls12_381_arkworks_settings_document();
    let expected = build_schnorr_bls12_381_arkworks_settings(
        SchnorrBls12_381ArkworksSettingsOverrides::default(),
    );

    // Act
    let actual = admit(&deps, params, document.clone());
    let mocked = mock_fn(&deps, params, document.clone());
    let via_payload = SchnorrBls12_381ArkworksSettingsPayload::try_new(document)
        .map(SchnorrBls12_381ArkworksSettings::from_payload);

    // Assert
    assert_eq!(actual, Ok(expected));
    assert_eq!(mocked, Ok(expected));
    assert_eq!(via_payload, Ok(expected));
    assert_eq!(
        expected.member_identifier(),
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
    );
} // admit_settings_admits_empty_object_for_schnorr_bls12_381_arkworks

/// Covers: CR-09, BRANCH-SETTINGS-REFUSE-NON-OBJECT-JSON
/// Contract: admit_schnorr_bls12_381_arkworks_settings and SchnorrBls12_381ArkworksSettingsPayload::try_new fail closed with ExpectedJsonObject for every non-object JSON kind (Null, Bool, Number, String, Array) without coercing null into {}.
/// Arrange: built deps, params, and all five non-object MalformedSettingsDocumentKind invalidated documents paired with expected NonObjectJsonKind variants.
/// Act: invoke admit_schnorr_bls12_381_arkworks_settings and try_new across all five non-object JSON documents.
/// Assert: both entry points return Err(ExpectedJsonObject) with DeliveryProofIdentifier::SchnorrBls12_381Arkworks and the exact NonObjectJsonKind for every case.
#[test]
fn admit_settings_refuses_every_non_object_json_kind_without_coercion() {
    // Arrange
    let deps = build_admit_schnorr_bls12_381_arkworks_settings_deps(
        AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides::default(),
    );
    let params = build_admit_schnorr_bls12_381_arkworks_settings_params(
        AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides::default(),
    );
    let cases: [(MalformedSettingsDocumentKind, NonObjectJsonKind); 5] = [
        (
            MalformedSettingsDocumentKind::NullLiteral,
            NonObjectJsonKind::Null,
        ),
        (
            MalformedSettingsDocumentKind::BoolFlag,
            NonObjectJsonKind::Bool,
        ),
        (
            MalformedSettingsDocumentKind::NumberDatum,
            NonObjectJsonKind::Number,
        ),
        (
            MalformedSettingsDocumentKind::StringAtom,
            NonObjectJsonKind::String,
        ),
        (
            MalformedSettingsDocumentKind::ArraySequence,
            NonObjectJsonKind::Array,
        ),
    ];

    // Act
    let outcomes: Vec<(
        AdmitSchnorrBls12_381ArkworksSettingsReturn,
        SchnorrBls12_381ArkworksSettingsPayloadReturn,
        SchnorrBls12_381ArkworksSettingsError,
    )> = cases
        .into_iter()
        .map(|(fault_kind, expected_kind)| {
            let document = invalidate_schnorr_bls12_381_arkworks_settings_document(fault_kind);
            let admit_outcome =
                admit_schnorr_bls12_381_arkworks_settings(&deps, params, document.clone());
            let payload_outcome = SchnorrBls12_381ArkworksSettingsPayload::try_new(document);
            let expected = SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
                member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                actual_kind: expected_kind,
            };
            (admit_outcome, payload_outcome, expected)
        })
        .collect();

    // Assert
    for (admit_outcome, payload_outcome, expected) in outcomes {
        assert_eq!(admit_outcome, Err(expected.clone()));
        assert_eq!(payload_outcome, Err(expected));
    }
} // admit_settings_refuses_every_non_object_json_kind_without_coercion

/// Covers: CR-09, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS
/// Contract: admit_schnorr_bls12_381_arkworks_settings and SchnorrBls12_381ArkworksSettingsPayload::try_new fail closed with UnexpectedKeys carrying a non-empty sorted BTreeSet of rejected key names while dropping all JSON values.
/// Arrange: built deps, params, and malformed JSON object cases covering SingleProperty, MultipleEntries, NestedSubtree, SecretField, and BlankKey.
/// Act: invoke admit_schnorr_bls12_381_arkworks_settings and try_new on all five extra-key JSON object documents.
/// Assert: every call returns Err(UnexpectedKeys) with DeliveryProofIdentifier::SchnorrBls12_381Arkworks and the exact sorted BTreeSet of rejected keys.
#[test]
fn admit_settings_refuses_extra_keys_with_sorted_names_and_dropped_values() {
    // Arrange
    let deps = build_admit_schnorr_bls12_381_arkworks_settings_deps(
        AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides::default(),
    );
    let params = build_admit_schnorr_bls12_381_arkworks_settings_params(
        AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides::default(),
    );
    let single = build_malformed_settings_document_case(MalformedSettingsDocumentCaseOverrides {
        kind: Some(MalformedSettingsDocumentKind::SingleProperty),
        document: None,
    });
    let multiple = build_malformed_settings_document_case(MalformedSettingsDocumentCaseOverrides {
        kind: Some(MalformedSettingsDocumentKind::MultipleEntries),
        document: None,
    });
    let nested = build_malformed_settings_document_case(MalformedSettingsDocumentCaseOverrides {
        kind: Some(MalformedSettingsDocumentKind::NestedSubtree),
        document: None,
    });
    let secret = build_malformed_settings_document_case(MalformedSettingsDocumentCaseOverrides {
        kind: Some(MalformedSettingsDocumentKind::SecretField),
        document: None,
    });
    let blank = build_malformed_settings_document_case(MalformedSettingsDocumentCaseOverrides {
        kind: Some(MalformedSettingsDocumentKind::BlankKey),
        document: None,
    });

    // Act
    let single_out = admit_schnorr_bls12_381_arkworks_settings(&deps, params, single.document);
    let multiple_out =
        admit_schnorr_bls12_381_arkworks_settings(&deps, params, multiple.document.clone());
    let multiple_payload = SchnorrBls12_381ArkworksSettingsPayload::try_new(multiple.document);
    let nested_out = admit_schnorr_bls12_381_arkworks_settings(&deps, params, nested.document);
    let secret_out = admit_schnorr_bls12_381_arkworks_settings(&deps, params, secret.document);
    let blank_out = admit_schnorr_bls12_381_arkworks_settings(&deps, params, blank.document);

    // Assert
    assert_eq!(
        single_out,
        Err(SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            unexpected_keys: BTreeSet::from([String::from("unexpected_setting")]),
        })
    );
    let expected_multiple = SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
        member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
        unexpected_keys: BTreeSet::from([
            String::from("alpha_setting"),
            String::from("zeta_setting"),
        ]),
    };
    assert_eq!(multiple_out, Err(expected_multiple.clone()));
    assert_eq!(multiple_payload, Err(expected_multiple));
    assert_eq!(
        nested_out,
        Err(SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            unexpected_keys: BTreeSet::from([String::from("nested_group")]),
        })
    );
    assert_eq!(
        secret_out,
        Err(SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            unexpected_keys: BTreeSet::from([String::from("secret_witness_seed")]),
        })
    );
    assert_eq!(
        blank_out,
        Err(SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
            member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            unexpected_keys: BTreeSet::from([String::new()]),
        })
    );
} // admit_settings_refuses_extra_keys_with_sorted_names_and_dropped_values

/// Covers: CR-09, BRANCH-SETTINGS-MEMBER-IDENTIFIER
/// Contract: SchnorrBls12_381ArkworksSettings::member_identifier is a total const projection returning DeliveryProofIdentifier::SchnorrBls12_381Arkworks.
/// Arrange: a narrowed SchnorrBls12_381ArkworksSettingsPayload built via the test-support builder and a constructed SchnorrBls12_381ArkworksSettings.
/// Act: evaluate member_identifier() through a const fn helper and directly on the built settings value.
/// Assert: both projections equal DeliveryProofIdentifier::SchnorrBls12_381Arkworks and its canonical spelling equals "schnorr_bls12_381_arkworks".
#[test]
fn admitted_settings_member_identifier_is_const_schnorr_bls12_381_arkworks() {
    // Arrange
    let payload = build_schnorr_bls12_381_arkworks_settings_payload(
        SchnorrBls12_381ArkworksSettingsPayloadOverrides::default(),
    );
    let settings =
        build_schnorr_bls12_381_arkworks_settings(SchnorrBls12_381ArkworksSettingsOverrides {
            payload: Some(payload),
        });

    // Act
    let const_projected = project_member_via_const(payload);
    let direct_projected = settings.member_identifier();

    // Assert
    assert_eq!(
        const_projected,
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
    );
    assert_eq!(
        direct_projected,
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
    );
    assert_eq!(direct_projected.name(), "schnorr_bls12_381_arkworks");
} // admitted_settings_member_identifier_is_const_schnorr_bls12_381_arkworks

/// Covers: CR-09, BRANCH-NON-OBJECT-JSON-KIND-SPELLING-AND-ORDER
/// Contract: NonObjectJsonKind::ALL lists all five non-object JSON kinds in strictly ascending Ord order with distinct lowercase spellings, and every closed-set value in settings supports Ord and BTreeSet membership.
/// Arrange: NonObjectJsonKind::ALL, MalformedSettingsDocumentKind::ALL, and built instances of deps, params, payload, and settings.
/// Act: project NonObjectJsonKind::name across ALL, insert reversed ALL into BTreeSet, verify pairwise Ord ordering, and insert closed-set settings values into BTreeSets.
/// Assert: spellings equal ["null", "bool", "number", "string", "array"], ALL arrays are strictly ascending with distinct spellings, BTreeSet iteration order matches ALL, and every closed-set value inserts cleanly into BTreeSet.
#[test]
fn non_object_json_kind_spellings_and_closed_set_ordering_hold() {
    // Arrange
    let all_kinds = NonObjectJsonKind::ALL;
    let all_fault_kinds = MalformedSettingsDocumentKind::ALL;
    let deps = build_admit_schnorr_bls12_381_arkworks_settings_deps(
        AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides::default(),
    );
    let params = build_admit_schnorr_bls12_381_arkworks_settings_params(
        AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides::default(),
    );
    let payload = build_schnorr_bls12_381_arkworks_settings_payload(
        SchnorrBls12_381ArkworksSettingsPayloadOverrides::default(),
    );
    let settings = build_schnorr_bls12_381_arkworks_settings(
        SchnorrBls12_381ArkworksSettingsOverrides::default(),
    );

    // Act
    let spellings = all_kinds.map(NonObjectJsonKind::name);
    let unique_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    let ordered_kinds: Vec<NonObjectJsonKind> = all_kinds
        .into_iter()
        .rev()
        .collect::<BTreeSet<NonObjectJsonKind>>()
        .into_iter()
        .collect();
    let fault_spellings: BTreeSet<&'static str> = all_fault_kinds
        .into_iter()
        .map(MalformedSettingsDocumentKind::name)
        .collect();
    let deps_set = BTreeSet::from([deps]);
    let params_set = BTreeSet::from([params]);
    let payload_set = BTreeSet::from([payload]);
    let settings_set = BTreeSet::from([settings]);

    // Assert
    assert_eq!(spellings, ["null", "bool", "number", "string", "array"]);
    assert_eq!(unique_spellings.len(), all_kinds.len());
    assert!(all_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered_kinds, all_kinds);
    assert!(all_fault_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(fault_spellings.len(), all_fault_kinds.len());
    assert_eq!(deps_set.len(), 1);
    assert_eq!(params_set.len(), 1);
    assert_eq!(payload_set.len(), 1);
    assert_eq!(settings_set.len(), 1);
} // non_object_json_kind_spellings_and_closed_set_ordering_hold

/// Covers: CR-09, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: SchnorrBls12_381ArkworksSettingsError is Send + Sync + 'static, renders secret-free Display text using DeliveryProofIdentifier::name and NonObjectJsonKind::name or sorted key names while omitting all untrusted JSON values, and returns None from Error::source.
/// Arrange: built deps, params, and invalidated StringAtom and MultipleEntries documents carrying sentinel values.
/// Act: verify Send + Sync + 'static bounds, admit both malformed documents to obtain refusals, format Display and Debug text on both refusals, and query Error::source().
/// Assert: Display includes "schnorr_bls12_381_arkworks" with "string" or sorted keys ["alpha_setting", "zeta_setting"], neither Display nor Debug contains any sentinel secret value, and Error::source() is None on both variants.
#[test]
fn settings_error_display_is_secret_free_and_source_is_none_and_thread_safe() {
    // Arrange
    let deps = build_admit_schnorr_bls12_381_arkworks_settings_deps(
        AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides::default(),
    );
    let params = build_admit_schnorr_bls12_381_arkworks_settings_params(
        AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides::default(),
    );
    let string_doc = invalidate_schnorr_bls12_381_arkworks_settings_document(
        MalformedSettingsDocumentKind::StringAtom,
    );
    let extra_doc = invalidate_schnorr_bls12_381_arkworks_settings_document(
        MalformedSettingsDocumentKind::MultipleEntries,
    );

    // Act
    assert_send_sync_static::<SchnorrBls12_381ArkworksSettingsError>();
    let expected_obj_err = admit_schnorr_bls12_381_arkworks_settings(&deps, params, string_doc)
        .expect_err("JSON string must fail closed");
    let unexpected_keys_err = admit_schnorr_bls12_381_arkworks_settings(&deps, params, extra_doc)
        .expect_err("extra keys must fail closed");
    let expected_obj_display = expected_obj_err.to_string();
    let expected_obj_debug = format!("{expected_obj_err:?}");
    let unexpected_keys_display = unexpected_keys_err.to_string();
    let unexpected_keys_debug = format!("{unexpected_keys_err:?}");

    // Assert
    assert!(expected_obj_display.contains("schnorr_bls12_381_arkworks"));
    assert!(expected_obj_display.contains("string"));
    assert!(!expected_obj_display.contains("SENTINEL_"));
    assert!(!expected_obj_debug.contains("SENTINEL_"));
    assert!(unexpected_keys_display.contains("schnorr_bls12_381_arkworks"));
    assert!(unexpected_keys_display.contains("[\"alpha_setting\", \"zeta_setting\"]"));
    assert!(!unexpected_keys_display.contains("SENTINEL_"));
    assert!(!unexpected_keys_debug.contains("SENTINEL_"));
    assert!(expected_obj_err.source().is_none());
    assert!(unexpected_keys_err.source().is_none());
} // settings_error_display_is_secret_free_and_source_is_none_and_thread_safe

/// Covers: CR-09, BRANCH-SETTINGS-REFUSE-NON-OBJECT-JSON, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: persisted reduced regression fixtures replay strictly ahead of fresh deterministic ChaCha-seeded shrinking proptest samples across every MalformedSettingsDocumentKind variant, and every sample fails closed with secret-free diagnostics.
/// Arrange: built deps and params, MALFORMED_SETTINGS_REGRESSION_CORPUS spanning all ten MalformedSettingsDocumentKind variants, and deterministic ChaCha-seeded TestRunners for per-kind and combined strategies.
/// Act: evaluate every persisted regression fixture first, then generate, shrink, and evaluate deterministic seeded proptest samples for each fault kind and the combined strategy.
/// Assert: regression corpus covers all ten MalformedSettingsDocumentKind variants without leaking sentinel values, and every replayed, generated, and shrunk malformed case returns the exact expected refusal with secret-free Display/Debug and None Error::source.
#[test]
fn persisted_regressions_replay_before_seeded_shrinking_malformed_samples() {
    // Arrange
    let deps = build_admit_schnorr_bls12_381_arkworks_settings_deps(
        AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides::default(),
    );
    let params = build_admit_schnorr_bls12_381_arkworks_settings_params(
        AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides::default(),
    );
    let regression_cases = malformed_settings_regression_cases();
    let covered_regression_kinds: BTreeSet<MalformedSettingsDocumentKind> =
        MALFORMED_SETTINGS_REGRESSION_CORPUS
            .iter()
            .map(|fixture| fixture.kind)
            .collect();
    let expected_all_kinds: BTreeSet<MalformedSettingsDocumentKind> =
        MalformedSettingsDocumentKind::ALL.into_iter().collect();
    let base_seed = [0x91_u8; 32];

    // Act
    let regression_evaluations: Vec<EvaluatedMalformedCase> = regression_cases
        .iter()
        .map(|case| evaluate_malformed_case(&deps, params, case, Some(case.kind)))
        .collect();

    let mut generated_evaluations: Vec<EvaluatedMalformedCase> = Vec::new();
    for (kind_index, kind) in MalformedSettingsDocumentKind::ALL.into_iter().enumerate() {
        let mut seed = base_seed;
        seed[0] ^= u8::try_from(kind_index).expect("ten fault kinds fit in u8");
        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: SEEDED_CASES_PER_KIND,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
        );
        let strategy = malformed_settings_document_strategy_for_kind(kind);
        for _ in 0..SEEDED_CASES_PER_KIND {
            let mut tree = strategy
                .new_tree(&mut runner)
                .expect("malformed settings kind strategy must generate a tree");
            let current = tree.current();
            generated_evaluations.push(evaluate_malformed_case(
                &deps,
                params,
                &current,
                Some(kind),
            ));
            if tree.simplify() {
                let shrunk = tree.current();
                generated_evaluations.push(evaluate_malformed_case(
                    &deps,
                    params,
                    &shrunk,
                    Some(kind),
                ));
            }
        }
    }

    let mut combined_runner = TestRunner::new_with_rng(
        Config {
            cases: SEEDED_COMBINED_CASES,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &base_seed),
    );
    let combined_strategy = arb_malformed_schnorr_bls12_381_arkworks_settings_document();
    for _ in 0..SEEDED_COMBINED_CASES {
        let mut tree = combined_strategy
            .new_tree(&mut combined_runner)
            .expect("combined malformed settings strategy must generate a tree");
        let current = tree.current();
        generated_evaluations.push(evaluate_malformed_case(&deps, params, &current, None));
        if tree.simplify() {
            let shrunk = tree.current();
            generated_evaluations.push(evaluate_malformed_case(&deps, params, &shrunk, None));
        }
    }

    // Assert
    assert_eq!(covered_regression_kinds, expected_all_kinds);
    assert_eq!(
        regression_evaluations.len(),
        MALFORMED_SETTINGS_REGRESSION_CORPUS.len()
    );
    for evaluated in &regression_evaluations {
        assert_evaluated_refusal(evaluated, true);
    }
    assert!(!generated_evaluations.is_empty());
    for evaluated in &generated_evaluations {
        let check_sentinel = evaluated.actual_kind == MalformedSettingsDocumentKind::SecretField;
        assert_evaluated_refusal(evaluated, check_sentinel);
    }
} // persisted_regressions_replay_before_seeded_shrinking_malformed_samples
