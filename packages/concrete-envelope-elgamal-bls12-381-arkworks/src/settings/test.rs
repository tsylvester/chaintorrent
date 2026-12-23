//! Unit tests proving core `CR-04` obligations and branch contracts in [`super`]: zero-setting admission, payload guard, member identifiers, closed-set spellings and ordering, and secret-free configuration refusal formatting.

use std::collections::BTreeSet;
use std::error::Error;

use envelope_port::declaration::EnvelopeIdentifier;

use super::admit_settings;
use super::interface::{
    AdmitSettingsDeps, AdmitSettingsFn, AdmitSettingsParams, AdmitSettingsPayload,
    AdmitSettingsSuccessReturn, ElgamalBls12_381ArkworksConfigurationRefusal,
    ElgamalBls12_381ArkworksSettings, NonObjectJsonKind,
};
use super::mock::{
    AdmitSettingsDepsOverrides, AdmitSettingsParamsOverrides, AdmitSettingsPayloadOverrides,
    AdmitSettingsSuccessReturnOverrides, ElgamalBls12_381ArkworksSettingsOverrides,
    MalformedSettingsKind, MalformedSettingsSampleOverrides, build_admit_settings_deps,
    build_admit_settings_params, build_admit_settings_payload, build_admit_settings_success_return,
    build_elgamal_bls12_381_arkworks_settings, build_malformed_settings_sample,
    build_valid_settings_document, invalidate_settings_document, mock_admit_settings,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-04, BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT
/// Contract: admit_settings conforms to AdmitSettingsFn and admits an empty JSON object {} into ElgamalBls12_381ArkworksSettings bound to EnvelopeIdentifier::ElgamalBls12_381Arkworks.
/// Arrange: built AdmitSettingsDeps, AdmitSettingsParams, valid empty JSON object {}, and the AdmitSettingsFn binding alongside mock_admit_settings.
/// Act: invoke admit_settings via AdmitSettingsFn and invoke mock_admit_settings on the empty JSON object.
/// Assert: both return Ok matching build_admit_settings_success_return with settings.member_identifier() equal to EnvelopeIdentifier::ElgamalBls12_381Arkworks.
#[test]
fn admit_settings_admits_empty_json_object_for_elgamal_bls12_381_arkworks() {
    // Arrange
    let admit: AdmitSettingsFn = admit_settings;
    let mock_fn: AdmitSettingsFn = mock_admit_settings;
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let document = build_valid_settings_document();
    let expected = build_admit_settings_success_return(AdmitSettingsSuccessReturnOverrides {
        settings: Some(build_elgamal_bls12_381_arkworks_settings(
            ElgamalBls12_381ArkworksSettingsOverrides::default(),
        )),
    });

    // Act
    let actual = admit(&deps, params, document.clone());
    let mocked = mock_fn(&deps, params, document);

    // Assert
    assert_eq!(actual, Ok(expected));
    assert_eq!(mocked, Ok(expected));
    assert_eq!(
        expected.settings.member_identifier(),
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
} // admit_settings_admits_empty_json_object_for_elgamal_bls12_381_arkworks

/// Covers: CR-04, BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT
/// Contract: admit_settings fails closed with NonObjectDocument for every non-object JSON value (Null, Boolean, Number, Text, Array) without coercing null into {}.
/// Arrange: built AdmitSettingsDeps, AdmitSettingsParams, and all five non-object MalformedSettingsKind invalidated documents paired with expected NonObjectJsonKind variants.
/// Act: invoke admit_settings across all five non-object JSON documents.
/// Assert: every call returns Err(NonObjectDocument) with member EnvelopeIdentifier::ElgamalBls12_381Arkworks and the exact NonObjectJsonKind.
#[test]
fn admit_settings_refuses_every_non_object_json_kind_without_null_coercion() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let cases: [(MalformedSettingsKind, NonObjectJsonKind); 5] = [
        (MalformedSettingsKind::NullLiteral, NonObjectJsonKind::Null),
        (MalformedSettingsKind::BoolFlag, NonObjectJsonKind::Boolean),
        (
            MalformedSettingsKind::NumberScalar,
            NonObjectJsonKind::Number,
        ),
        (MalformedSettingsKind::TextPayload, NonObjectJsonKind::Text),
        (MalformedSettingsKind::ArrayItems, NonObjectJsonKind::Array),
    ];

    // Act
    let outcomes: Vec<(
        super::interface::AdmitSettingsReturn,
        ElgamalBls12_381ArkworksConfigurationRefusal,
    )> = cases
        .into_iter()
        .map(|(fault_kind, expected_kind)| {
            let document = invalidate_settings_document(fault_kind);
            let outcome = admit_settings(&deps, params, document);
            let expected = ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: expected_kind,
            };
            (outcome, expected)
        })
        .collect();

    // Assert
    for (outcome, expected) in outcomes {
        assert_eq!(outcome, Err(expected));
    }
} // admit_settings_refuses_every_non_object_json_kind_without_null_coercion

/// Covers: CR-04, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS
/// Contract: admit_settings fails closed with UnexpectedKeys carrying a sorted non-empty BTreeSet of all extra keys (including empty-string keys, nested objects, and null-valued keys) while dropping all key values.
/// Arrange: built AdmitSettingsDeps, AdmitSettingsParams, and malformed object documents for SingleProperty, ManyEntries, NestedMap, and BlankKey.
/// Act: invoke admit_settings on each extra-key JSON object.
/// Assert: every call returns Err(UnexpectedKeys) with member ElgamalBls12_381Arkworks and the exact sorted BTreeSet of unexpected key names.
#[test]
fn admit_settings_refuses_extra_keys_including_blank_nested_and_null_values() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let single_sample = build_malformed_settings_sample(MalformedSettingsSampleOverrides {
        kind: Some(MalformedSettingsKind::SingleProperty),
        document: None,
    });
    let many_sample = build_malformed_settings_sample(MalformedSettingsSampleOverrides {
        kind: Some(MalformedSettingsKind::ManyEntries),
        document: None,
    });
    let nested_sample = build_malformed_settings_sample(MalformedSettingsSampleOverrides {
        kind: Some(MalformedSettingsKind::NestedMap),
        document: None,
    });
    let blank_sample = build_malformed_settings_sample(MalformedSettingsSampleOverrides {
        kind: Some(MalformedSettingsKind::BlankKey),
        document: None,
    });

    // Act
    let single_outcome = admit_settings(&deps, params, single_sample.document);
    let many_outcome = admit_settings(&deps, params, many_sample.document);
    let nested_outcome = admit_settings(&deps, params, nested_sample.document);
    let blank_outcome = admit_settings(&deps, params, blank_sample.document);

    // Assert
    assert_eq!(
        single_outcome,
        Err(
            ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                unexpected_keys: BTreeSet::from([String::from("unexpected_setting")]),
            }
        )
    );
    assert_eq!(
        many_outcome,
        Err(
            ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                unexpected_keys: BTreeSet::from([
                    String::from("alpha_setting"),
                    String::from("zeta_setting"),
                ]),
            }
        )
    );
    assert_eq!(
        nested_outcome,
        Err(
            ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                unexpected_keys: BTreeSet::from([String::from("nested_group")]),
            }
        )
    );
    assert_eq!(
        blank_outcome,
        Err(
            ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                unexpected_keys: BTreeSet::from([String::new()]),
            }
        )
    );
} // admit_settings_refuses_extra_keys_including_blank_nested_and_null_values

/// Covers: CR-04, BRANCH-PAYLOAD-GUARD-EMPTY-OBJECT
/// Contract: AdmitSettingsPayload::try_from_value and TryFrom<serde_json::Value> admit an empty JSON object {} and match build_admit_settings_payload.
/// Arrange: valid empty JSON object {} from build_valid_settings_document and expected payload from build_admit_settings_payload.
/// Act: narrow {} through both AdmitSettingsPayload::try_from_value and AdmitSettingsPayload::try_from.
/// Assert: both return Ok equal to the built AdmitSettingsPayload.
#[test]
fn payload_guard_admits_empty_object_via_try_from_value_and_try_from() {
    // Arrange
    let document = build_valid_settings_document();
    let expected = build_admit_settings_payload(AdmitSettingsPayloadOverrides::default());

    // Act
    let via_fn = AdmitSettingsPayload::try_from_value(document.clone());
    let via_trait = AdmitSettingsPayload::try_from(document);

    // Assert
    assert_eq!(via_fn, Ok(expected));
    assert_eq!(via_trait, Ok(expected));
} // payload_guard_admits_empty_object_via_try_from_value_and_try_from

/// Covers: CR-04, BRANCH-PAYLOAD-GUARD-NON-OBJECT
/// Contract: AdmitSettingsPayload::try_from_value and TryFrom<serde_json::Value> classify every non-object JSON value into its exact NonObjectJsonKind and fail closed.
/// Arrange: all five non-object JSON documents produced by invalidate_settings_document paired with their expected NonObjectJsonKind.
/// Act: invoke both try_from_value and TryFrom on every non-object document.
/// Assert: both paths return Err(NonObjectDocument) with member ElgamalBls12_381Arkworks and the exact NonObjectJsonKind.
#[test]
fn payload_guard_refuses_all_five_non_object_json_kinds() {
    // Arrange
    let cases: [(MalformedSettingsKind, NonObjectJsonKind); 5] = [
        (MalformedSettingsKind::NullLiteral, NonObjectJsonKind::Null),
        (MalformedSettingsKind::BoolFlag, NonObjectJsonKind::Boolean),
        (
            MalformedSettingsKind::NumberScalar,
            NonObjectJsonKind::Number,
        ),
        (MalformedSettingsKind::TextPayload, NonObjectJsonKind::Text),
        (MalformedSettingsKind::ArrayItems, NonObjectJsonKind::Array),
    ];

    // Act
    let results: Vec<(
        super::interface::AdmitSettingsPayloadReturn,
        super::interface::AdmitSettingsPayloadReturn,
        ElgamalBls12_381ArkworksConfigurationRefusal,
    )> = cases
        .into_iter()
        .map(|(fault_kind, expected_kind)| {
            let document = invalidate_settings_document(fault_kind);
            let via_fn = AdmitSettingsPayload::try_from_value(document.clone());
            let via_trait = AdmitSettingsPayload::try_from(document);
            let expected = ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: expected_kind,
            };
            (via_fn, via_trait, expected)
        })
        .collect();

    // Assert
    for (via_fn, via_trait, expected) in results {
        assert_eq!(via_fn, Err(expected.clone()));
        assert_eq!(via_trait, Err(expected));
    }
} // payload_guard_refuses_all_five_non_object_json_kinds

/// Covers: CR-04, BRANCH-PAYLOAD-GUARD-EXTRA-KEYS
/// Contract: AdmitSettingsPayload::try_from_value and TryFrom<serde_json::Value> collect all extra keys into a deterministic BTreeSet independent of insertion order and drop all values.
/// Arrange: two JSON objects with identical unexpected keys inserted in opposite orders (one carrying a null value and one carrying a secret string).
/// Act: narrow both documents via try_from_value and TryFrom.
/// Assert: all four calls return the identical Err(UnexpectedKeys) carrying sorted keys ["alpha_setting", "zeta_setting"].
#[test]
fn payload_guard_refuses_extra_keys_deterministically_across_insertion_order() {
    // Arrange
    let first_doc = invalidate_settings_document(MalformedSettingsKind::ManyEntries);
    let mut reversed_map = serde_json::Map::new();
    reversed_map.insert(
        String::from("alpha_setting"),
        serde_json::Value::String(String::from("SENTINEL_REVERSED_ALPHA")),
    );
    reversed_map.insert(String::from("zeta_setting"), serde_json::Value::Null);
    let reversed_doc = serde_json::Value::Object(reversed_map);
    let expected = ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
        member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
        unexpected_keys: BTreeSet::from([
            String::from("alpha_setting"),
            String::from("zeta_setting"),
        ]),
    };

    // Act
    let first_fn = AdmitSettingsPayload::try_from_value(first_doc.clone());
    let first_trait = AdmitSettingsPayload::try_from(first_doc);
    let reversed_fn = AdmitSettingsPayload::try_from_value(reversed_doc.clone());
    let reversed_trait = AdmitSettingsPayload::try_from(reversed_doc);

    // Assert
    assert_eq!(first_fn, Err(expected.clone()));
    assert_eq!(first_trait, Err(expected.clone()));
    assert_eq!(reversed_fn, Err(expected.clone()));
    assert_eq!(reversed_trait, Err(expected));
} // payload_guard_refuses_extra_keys_deterministically_across_insertion_order

/// Covers: CR-04, BRANCH-SETTINGS-MEMBER-IDENTIFIER
/// Contract: member_identifier returns EnvelopeIdentifier::ElgamalBls12_381Arkworks on validated ElgamalBls12_381ArkworksSettings and on every ElgamalBls12_381ArkworksConfigurationRefusal variant, and all owned types satisfy Send + Sync + 'static.
/// Arrange: built ElgamalBls12_381ArkworksSettings, a NonObjectDocument refusal, and an UnexpectedKeys refusal.
/// Act: query member_identifier() on all three values and verify static Send + Sync + 'static bounds.
/// Assert: all three member_identifier() calls return EnvelopeIdentifier::ElgamalBls12_381Arkworks.
#[test]
fn member_identifier_returns_elgamal_bls12_381_arkworks_across_settings_and_refusals() {
    // Arrange
    let settings = build_elgamal_bls12_381_arkworks_settings(
        ElgamalBls12_381ArkworksSettingsOverrides::default(),
    );
    let non_object_refusal = ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
        member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
        actual_kind: NonObjectJsonKind::Array,
    };
    let extra_keys_refusal = ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
        member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
        unexpected_keys: BTreeSet::from([String::from("extra")]),
    };

    // Act
    assert_send_sync_static::<AdmitSettingsDeps>();
    assert_send_sync_static::<AdmitSettingsParams>();
    assert_send_sync_static::<AdmitSettingsPayload>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksSettings>();
    assert_send_sync_static::<AdmitSettingsSuccessReturn>();
    assert_send_sync_static::<NonObjectJsonKind>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksConfigurationRefusal>();
    let settings_member = settings.member_identifier();
    let non_object_member = non_object_refusal.member_identifier();
    let extra_keys_member = extra_keys_refusal.member_identifier();

    // Assert
    assert_eq!(
        settings_member,
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert_eq!(
        non_object_member,
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert_eq!(
        extra_keys_member,
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
} // member_identifier_returns_elgamal_bls12_381_arkworks_across_settings_and_refusals

/// Covers: CR-04, BRANCH-NON-OBJECT-JSON-KIND-SPELLING
/// Contract: NonObjectJsonKind::name maps all five closed variants to distinct canonical spellings ("null", "boolean", "number", "string", "array") and MalformedSettingsKind::name maps all nine variants to distinct spellings.
/// Arrange: NonObjectJsonKind::ALL and MalformedSettingsKind::ALL.
/// Act: project name() across both closed-set arrays and collect distinct spellings into BTreeSets.
/// Assert: NonObjectJsonKind spellings equal ["null", "boolean", "number", "string", "array"] with 5 unique entries, and MalformedSettingsKind spellings have 9 unique canonical entries.
#[test]
fn non_object_json_kind_and_malformed_kind_expose_distinct_canonical_spellings() {
    // Arrange
    let json_kinds = NonObjectJsonKind::ALL;
    let fault_kinds = MalformedSettingsKind::ALL;

    // Act
    let json_spellings = json_kinds.map(NonObjectJsonKind::name);
    let unique_json_spellings: BTreeSet<&'static str> = json_spellings.into_iter().collect();
    let fault_spellings = fault_kinds.map(MalformedSettingsKind::name);
    let unique_fault_spellings: BTreeSet<&'static str> = fault_spellings.into_iter().collect();

    // Assert
    assert_eq!(
        json_spellings,
        ["null", "boolean", "number", "string", "array"]
    );
    assert_eq!(unique_json_spellings.len(), json_kinds.len());
    assert_eq!(
        fault_spellings,
        [
            "null_literal",
            "bool_flag",
            "number_scalar",
            "text_payload",
            "array_items",
            "single_property",
            "many_entries",
            "nested_map",
            "blank_key",
        ]
    );
    assert_eq!(unique_fault_spellings.len(), fault_kinds.len());
} // non_object_json_kind_and_malformed_kind_expose_distinct_canonical_spellings

/// Covers: CR-04, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders NonObjectJsonKind::ALL and MalformedSettingsKind::ALL strictly ascending and supports BTreeSet membership across all five owned settings structs.
/// Arrange: NonObjectJsonKind::ALL, MalformedSettingsKind::ALL, and built instances of AdmitSettingsDeps, AdmitSettingsParams, AdmitSettingsPayload, ElgamalBls12_381ArkworksSettings, and AdmitSettingsSuccessReturn.
/// Act: verify strict ascending pairwise comparison across ALL, insert reversed arrays into BTreeSets, and insert built owned structs into BTreeSets.
/// Assert: both ALL arrays are strictly ascending, BTreeSet iteration matches declaration order, and every owned settings struct deduplicates in BTreeSet with Equal Ord ordering.
#[test]
fn closed_sets_and_owned_settings_structs_follow_derived_total_order() {
    // Arrange
    let json_kinds = NonObjectJsonKind::ALL;
    let fault_kinds = MalformedSettingsKind::ALL;
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let payload = build_admit_settings_payload(AdmitSettingsPayloadOverrides::default());
    let settings = build_elgamal_bls12_381_arkworks_settings(
        ElgamalBls12_381ArkworksSettingsOverrides::default(),
    );
    let success =
        build_admit_settings_success_return(AdmitSettingsSuccessReturnOverrides::default());

    // Act
    let ordered_json_kinds: Vec<NonObjectJsonKind> = json_kinds
        .into_iter()
        .rev()
        .collect::<BTreeSet<NonObjectJsonKind>>()
        .into_iter()
        .collect();
    let ordered_fault_kinds: Vec<MalformedSettingsKind> = fault_kinds
        .into_iter()
        .rev()
        .collect::<BTreeSet<MalformedSettingsKind>>()
        .into_iter()
        .collect();
    let deps_set = BTreeSet::from([deps, deps]);
    let params_set = BTreeSet::from([params, params]);
    let payload_set = BTreeSet::from([payload, payload]);
    let settings_set = BTreeSet::from([settings, settings]);
    let success_set = BTreeSet::from([success, success]);

    // Assert
    assert!(json_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(fault_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered_json_kinds, json_kinds);
    assert_eq!(ordered_fault_kinds, fault_kinds);
    assert_eq!(deps_set.len(), 1);
    assert_eq!(params_set.len(), 1);
    assert_eq!(payload_set.len(), 1);
    assert_eq!(settings_set.len(), 1);
    assert_eq!(success_set.len(), 1);
    assert_eq!(deps.cmp(&deps), std::cmp::Ordering::Equal);
    assert_eq!(params.cmp(&params), std::cmp::Ordering::Equal);
    assert_eq!(payload.cmp(&payload), std::cmp::Ordering::Equal);
    assert_eq!(settings.cmp(&settings), std::cmp::Ordering::Equal);
    assert_eq!(success.cmp(&success), std::cmp::Ordering::Equal);
} // closed_sets_and_owned_settings_structs_follow_derived_total_order

/// Covers: CR-04, BRANCH-CONFIGURATION-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: Display renders member.name() (never Debug enum text) and either actual_kind.name() or sorted unexpected key names without leaking any secret value, and Error::source returns None.
/// Arrange: all five NonObjectDocument refusals and an UnexpectedKeys refusal originating from a multi-key document with secret string values plus a blank-key refusal.
/// Act: format each refusal through Display and query Error::source().
/// Assert: Display includes EnvelopeIdentifier::ElgamalBls12_381Arkworks.name(), excludes Debug variant name "ElgamalBls12_381Arkworks", includes actual_kind.name() or sorted key names in ascending order, omits every sentinel value, and source() returns None.
#[test]
fn configuration_refusal_display_is_secret_free_deterministic_and_source_is_none() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let many_doc = invalidate_settings_document(MalformedSettingsKind::ManyEntries);
    let blank_doc = invalidate_settings_document(MalformedSettingsKind::BlankKey);

    // Act
    let non_object_renders: Vec<(NonObjectJsonKind, String, bool)> = NonObjectJsonKind::ALL
        .into_iter()
        .map(|kind| {
            let refusal = ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: kind,
            };
            let rendered = refusal.to_string();
            let source_is_none = refusal.source().is_none();
            (kind, rendered, source_is_none)
        })
        .collect();
    let many_refusal =
        admit_settings(&deps, params, many_doc).expect_err("many-entry document must be refused");
    let many_rendered = many_refusal.to_string();
    let blank_refusal =
        admit_settings(&deps, params, blank_doc).expect_err("blank-key document must be refused");
    let blank_rendered = blank_refusal.to_string();

    // Assert
    let canonical_member = EnvelopeIdentifier::ElgamalBls12_381Arkworks.name();
    for (kind, rendered, source_is_none) in non_object_renders {
        assert!(rendered.contains(canonical_member));
        assert!(rendered.contains(kind.name()));
        assert!(!rendered.contains("ElgamalBls12_381Arkworks"));
        assert!(source_is_none);
    }
    assert!(many_rendered.contains(canonical_member));
    assert!(!many_rendered.contains("ElgamalBls12_381Arkworks"));
    let alpha_pos = many_rendered
        .find("\"alpha_setting\"")
        .expect("sorted key alpha_setting must appear in Display");
    let zeta_pos = many_rendered
        .find("\"zeta_setting\"")
        .expect("sorted key zeta_setting must appear in Display");
    assert!(alpha_pos < zeta_pos);
    assert!(!many_rendered.contains("SENTINEL_ZETA_VALUE"));
    assert!(many_refusal.source().is_none());
    assert!(blank_rendered.contains(canonical_member));
    assert!(blank_rendered.contains("\"\""));
    assert!(!blank_rendered.contains("SENTINEL_BLANK_KEY_VALUE"));
    assert!(blank_refusal.source().is_none());
} // configuration_refusal_display_is_secret_free_deterministic_and_source_is_none
