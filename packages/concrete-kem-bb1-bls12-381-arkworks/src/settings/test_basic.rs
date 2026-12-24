//! Unit tests proving `CR-08` basic value-object, closed-set ordering, error-projection, and empty-object admission contracts for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use kem_port::declaration::KemIdentifier;

use super::{
    Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides,
    Bb1Bls12_381ArkworksSettingsAdmissionFn, Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides,
    Bb1Bls12_381ArkworksSettingsError, Bb1Bls12_381ArkworksSettingsOverrides,
    Bb1Bls12_381ArkworksZeroSettingsParams, Bb1Bls12_381ArkworksZeroSettingsParamsOverrides,
    NonObjectJsonValueKind, admit_bb1_bls12_381_arkworks_settings,
    build_bb1_bls12_381_arkworks_settings, build_bb1_bls12_381_arkworks_settings_admission_deps,
    build_bb1_bls12_381_arkworks_settings_admission_params,
    build_bb1_bls12_381_arkworks_zero_settings_params,
    build_valid_bb1_bls12_381_arkworks_settings_document,
    mock_admit_bb1_bls12_381_arkworks_settings,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-08, BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME
/// Contract: NonObjectJsonValueKind::ALL lists all five non-object kinds in strictly ascending derived Ord order, BTreeSet iteration matches ALL, and name(self) maps each variant to its distinct canonical lowercase snake-case spelling.
/// Arrange: table of all five NonObjectJsonValueKind variants paired with their expected canonical spellings, plus NonObjectJsonValueKind::ALL inserted in reverse into a BTreeSet.
/// Act: query name(self) on each row, collect spellings into a BTreeSet, inspect pairwise Ord order on ALL, and collect the reversed BTreeSet back to a Vec.
/// Assert: every row matches its canonical spelling, all five spellings are distinct, ALL is strictly ascending under Ord, and BTreeSet iteration order equals ALL.
#[test]
fn non_object_json_value_kind_all_order_and_names_are_canonical() {
    // Arrange
    let cases = [
        (
            "BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME::null",
            NonObjectJsonValueKind::Null,
            "null",
        ),
        (
            "BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME::bool",
            NonObjectJsonValueKind::Bool,
            "bool",
        ),
        (
            "BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME::number",
            NonObjectJsonValueKind::Number,
            "number",
        ),
        (
            "BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME::string",
            NonObjectJsonValueKind::String,
            "string",
        ),
        (
            "BRANCH-NON-OBJECT-JSON-VALUE-KIND-NAME::array",
            NonObjectJsonValueKind::Array,
            "array",
        ),
    ];
    let all = NonObjectJsonValueKind::ALL;

    // Act
    let evaluated: Vec<(&str, &'static str, &str)> = cases
        .into_iter()
        .map(|(case_name, kind, expected_name)| (case_name, kind.name(), expected_name))
        .collect();
    let distinct_names: BTreeSet<&'static str> = evaluated
        .iter()
        .map(|(_, actual_name, _)| *actual_name)
        .collect();
    let ordered_from_reversed: Vec<NonObjectJsonValueKind> = all
        .into_iter()
        .rev()
        .collect::<BTreeSet<NonObjectJsonValueKind>>()
        .into_iter()
        .collect();
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);

    // Assert
    for (case_name, actual_name, expected_name) in evaluated {
        assert_eq!(actual_name, expected_name, "case {case_name}");
    }
    assert_eq!(distinct_names.len(), all.len());
    assert!(strictly_ascending);
    assert_eq!(ordered_from_reversed, all);
} // non_object_json_value_kind_all_order_and_names_are_canonical

/// Covers: CR-08, BRANCH-ZERO-SETTINGS-CONSTRUCT
/// Contract: Bb1Bls12_381ArkworksSettings::new infallibly constructs a zero-setting value bound to KemIdentifier::Bb1Bls12_381Arkworks at const-eval and runtime and matches its owned-object builder.
/// Arrange: const-evaluated Bb1Bls12_381ArkworksSettings::new, built Bb1Bls12_381ArkworksZeroSettingsParams, and built Bb1Bls12_381ArkworksSettings.
/// Act: construct settings from built params and query member_identifier(self) on const, constructed, and built values.
/// Assert: const member identifier equals KemIdentifier::Bb1Bls12_381Arkworks, constructed equals const and built values, and member_identifier(self) equals KemIdentifier::Bb1Bls12_381Arkworks.
#[test]
fn zero_settings_new_binds_bb1_bls12_381_arkworks_infallibly() {
    // Arrange
    const CONST_SETTINGS: Bb1Bls12_381ArkworksSettings =
        Bb1Bls12_381ArkworksSettings::new(Bb1Bls12_381ArkworksZeroSettingsParams {});
    const CONST_MEMBER: KemIdentifier = CONST_SETTINGS.member_identifier();
    let params = build_bb1_bls12_381_arkworks_zero_settings_params(
        Bb1Bls12_381ArkworksZeroSettingsParamsOverrides::default(),
    );
    let built_settings =
        build_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsOverrides::default());

    // Act
    let constructed = Bb1Bls12_381ArkworksSettings::new(params);
    let runtime_member = constructed.member_identifier();

    // Assert
    assert_eq!(CONST_MEMBER, KemIdentifier::Bb1Bls12_381Arkworks);
    assert_eq!(runtime_member, KemIdentifier::Bb1Bls12_381Arkworks);
    assert_eq!(constructed, CONST_SETTINGS);
    assert_eq!(constructed, built_settings);
} // zero_settings_new_binds_bb1_bls12_381_arkworks_infallibly

/// Covers: CR-08, BRANCH-SETTINGS-ERROR-MEMBER
/// Contract: Bb1Bls12_381ArkworksSettingsError::member projects the bound KemIdentifier on every variant (including const-eval), satisfies Send + Sync + 'static, returns None from Error::source, and renders Display using member.name() and canonical variant details.
/// Arrange: const NonObjectDocument refusal and a table of NonObjectDocument and UnexpectedKeys refusals for KemIdentifier::Bb1Bls12_381Arkworks and KemIdentifier::C12MpCat5.
/// Act: assert Send + Sync + 'static, project member(&self) on each row, format Display text, and query std::error::Error::source.
/// Assert: const and runtime member(&self) match each variant's stored KemIdentifier, source() is None, and Display contains member.name() plus actual_kind.name() or sorted keys.
#[test]
fn settings_error_member_display_source_and_thread_safety_hold() {
    // Arrange
    const CONST_NON_OBJECT_ERROR: Bb1Bls12_381ArkworksSettingsError =
        Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Array,
        };
    const CONST_PROJECTED_MEMBER: KemIdentifier = CONST_NON_OBJECT_ERROR.member();
    let cases = [
        (
            "BRANCH-SETTINGS-ERROR-MEMBER::non_object_bb1",
            Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
                member: KemIdentifier::Bb1Bls12_381Arkworks,
                actual_kind: NonObjectJsonValueKind::Null,
            },
            KemIdentifier::Bb1Bls12_381Arkworks,
            "null",
        ),
        (
            "BRANCH-SETTINGS-ERROR-MEMBER::non_object_other_member",
            Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
                member: KemIdentifier::C12MpCat5,
                actual_kind: NonObjectJsonValueKind::Bool,
            },
            KemIdentifier::C12MpCat5,
            "bool",
        ),
        (
            "BRANCH-SETTINGS-ERROR-MEMBER::unexpected_keys_bb1",
            Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
                member: KemIdentifier::Bb1Bls12_381Arkworks,
                unexpected_keys: BTreeSet::from([String::from("alpha"), String::from("beta")]),
            },
            KemIdentifier::Bb1Bls12_381Arkworks,
            "\"alpha\", \"beta\"",
        ),
    ];

    // Act
    assert_send_sync_static::<Bb1Bls12_381ArkworksSettingsError>();
    let evaluated: Vec<(&str, KemIdentifier, String, bool, KemIdentifier, &str)> = cases
        .into_iter()
        .map(|(case_name, error, expected_member, expected_fragment)| {
            let projected_member = error.member();
            let display_text = error.to_string();
            let source_is_none = error.source().is_none();
            (
                case_name,
                projected_member,
                display_text,
                source_is_none,
                expected_member,
                expected_fragment,
            )
        })
        .collect();

    // Assert
    assert_eq!(CONST_PROJECTED_MEMBER, KemIdentifier::Bb1Bls12_381Arkworks);
    for (
        case_name,
        projected_member,
        display_text,
        source_is_none,
        expected_member,
        expected_fragment,
    ) in evaluated
    {
        assert_eq!(projected_member, expected_member, "case {case_name}");
        assert!(source_is_none, "case {case_name}");
        assert!(
            display_text.contains(expected_member.name()),
            "case {case_name}: display '{display_text}' missing member name"
        );
        assert!(
            display_text.contains(expected_fragment),
            "case {case_name}: display '{display_text}' missing fragment '{expected_fragment}'"
        );
    }
} // settings_error_member_display_source_and_thread_safety_hold

/// Covers: CR-08, BRANCH-ADMIT-EMPTY-OBJECT
/// Contract: admit_bb1_bls12_381_arkworks_settings conforms to Bb1Bls12_381ArkworksSettingsAdmissionFn, admits an empty JSON object into Bb1Bls12_381ArkworksSettings bound to KemIdentifier::Bb1Bls12_381Arkworks, and matches its standalone function mock on valid input.
/// Arrange: built deps, built params, valid empty JSON object {}, and both production and mock bindings typed as Bb1Bls12_381ArkworksSettingsAdmissionFn.
/// Act: invoke admit_bb1_bls12_381_arkworks_settings and mock_admit_bb1_bls12_381_arkworks_settings through Bb1Bls12_381ArkworksSettingsAdmissionFn bindings.
/// Assert: both return Ok(built settings) with member_identifier() == KemIdentifier::Bb1Bls12_381Arkworks.
#[test]
fn admit_settings_accepts_empty_json_object_and_matches_fn_signature() {
    // Arrange
    let deps = build_bb1_bls12_381_arkworks_settings_admission_deps(
        Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_bb1_bls12_381_arkworks_settings_admission_params(
        Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides::default(),
    );
    let expected =
        build_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsOverrides::default());
    let production_fn: Bb1Bls12_381ArkworksSettingsAdmissionFn =
        admit_bb1_bls12_381_arkworks_settings;
    let mock_fn: Bb1Bls12_381ArkworksSettingsAdmissionFn =
        mock_admit_bb1_bls12_381_arkworks_settings;
    let empty_doc = build_valid_bb1_bls12_381_arkworks_settings_document();
    let mock_doc = build_valid_bb1_bls12_381_arkworks_settings_document();

    // Act
    let admitted = production_fn(&deps, params, empty_doc);
    let mocked = mock_fn(&deps, params, mock_doc);

    // Assert
    assert_eq!(admitted, Ok(expected));
    assert_eq!(mocked, Ok(expected));
    assert_eq!(
        expected.member_identifier(),
        KemIdentifier::Bb1Bls12_381Arkworks
    );
} // admit_settings_accepts_empty_json_object_and_matches_fn_signature
