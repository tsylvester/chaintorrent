#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use super::super::layers::provides::{
    GenerateKindTableOverrides, GenerateTableOverrides, build_generate_kind_table,
    build_generate_table,
};
use super::admit_generate;
use super::interface::{ADMIT_GENERATE_DEPS, AdmitGenerateErrorReturn};
use super::mock::{
    AdmitGeneratePayloadOverrides, build_admit_generate_params, build_admit_generate_payload,
};
use crate::generate::provides::{
    GENERATE_CONCRETES, MsmTermCountConstructorParamsOverrides, VECTOR_KINDS,
    VectorCountConstructorParamsOverrides, VectorKindConfigurationOverrides,
    VectorKindQuantitiesOverrides, build_generate_concrete, build_msm_term_count,
    build_vector_count, build_vector_kind_configuration, build_vector_kind_quantities,
};

/// Contract: `every_declared_kind_is_admitted_to_its_own_configuration` →
///   `admit_generate` over a document whose selection names each member of
///   `GENERATE_CONCRETES` by canonical `name()`, whose member table is empty,
///   and whose `kinds` names one member of `VECTOR_KINDS` by canonical
///   `name()` returns `Ok` whose `admitted.kinds` holds the
///   `VectorKindConfiguration` of that kind with the quantities the document
///   holds, whose `concrete` is the `GenerateSelection` the family's real
///   selection admission returns at the member's declared defaults, and whose
///   `identifier` is the member the selection text names; the same block
///   proves `every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain`,
///   `a_document_supplying_nothing_selects_the_declared_defaults_admitted_by_the_real_constructors`,
///   and `the_selected_default_names_are_distinct_across_the_kinds_and_the_libraries`.
/// Arrange: for each member of `GENERATE_CONCRETES`, each member of
///   `VECTOR_KINDS`, and all eight presence combinations of count `2`, terms
///   `4`, and message length `32`, a payload from
///   `build_admit_generate_payload` using canonical `name()` inputs and an
///   empty member table, with the expected `GenerateSelection` built
///   independently by `build_generate_concrete` and the expected
///   configuration built through the generate family's builders.
/// Act:     `admit_generate(&ADMIT_GENERATE_DEPS, …)`, once per payload.
/// Assert:  the result is `Ok`, `admitted.kinds` equals the expected
///   configuration, `admitted.concrete` equals the independently built
///   default `GenerateSelection`, and `admitted.identifier` equals the
///   member.
/// Boundary: the real `admit_generate`, `member_named`,
///   `admit_generate_selection` with `ADMIT_GENERATE_SELECTION_DEPS`,
///   `SolidityGenerateSettingsDocument::try_from`,
///   `lookup_generate_declaration`, `admit_solidity_generate_settings`,
///   `VectorCount::try_new`, and `MsmTermCount::try_new` over the real
///   declared sets.
/// Mocked:  none.
#[test]
fn every_declared_kind_is_admitted_to_its_own_configuration() {
    let combinations = [
        (None, None, None),
        (Some(2), None, None),
        (None, Some(4), None),
        (None, None, Some(32)),
        (Some(2), Some(4), None),
        (Some(2), None, Some(32)),
        (None, Some(4), Some(32)),
        (Some(2), Some(4), Some(32)),
    ];
    for &member in GENERATE_CONCRETES {
        for &kind in VECTOR_KINDS {
            for (count, terms, message_length) in combinations {
                // Arrange
                let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
                    selection: Some(member.name().to_string()),
                    generate: Some(build_generate_table(GenerateTableOverrides {
                        kinds: Some(BTreeMap::from([(
                            kind.name().to_string(),
                            build_generate_kind_table(GenerateKindTableOverrides {
                                count: Some(count),
                                terms: Some(terms),
                                message_length: Some(message_length),
                            }),
                        )])),
                        members: Some(BTreeMap::new()),
                    })),
                });
                let expected_configuration =
                    build_vector_kind_configuration(VectorKindConfigurationOverrides {
                        kind: Some(kind),
                        quantities: Some(build_vector_kind_quantities(
                            VectorKindQuantitiesOverrides {
                                count: Some(count.map(|count| {
                                    build_vector_count(VectorCountConstructorParamsOverrides {
                                        count: Some(count),
                                    })
                                })),
                                terms: Some(terms.map(|terms| {
                                    build_msm_term_count(MsmTermCountConstructorParamsOverrides {
                                        count: Some(terms),
                                    })
                                })),
                                message_length: Some(message_length),
                            },
                        )),
                    });
                let expected_selection = build_generate_concrete(member, Default::default());

                // Act
                let admitted = admit_generate(
                    &ADMIT_GENERATE_DEPS,
                    build_admit_generate_params(Default::default()),
                    payload,
                )
                .expect("the declared selection and kind are admitted")
                .admitted;

                // Assert
                assert_eq!(admitted.kinds, vec![expected_configuration]);
                assert_eq!(admitted.concrete, expected_selection);
                assert_eq!(admitted.identifier, member);
            }
        }
    }
    // every_declared_kind_is_admitted_to_its_own_configuration
}

/// Contract: `an_undeclared_name_is_never_admitted` → a selection whose text
///   is the canonical mock spelling `"mock"` and a kind key no member of
///   `VECTOR_KINDS` spells by canonical `name()` are refused, the first as
///   `Generate` and the second as `Kind`, each carrying its text.
/// Arrange: one payload whose `selection` is `"mock"` and one payload whose
///   `kinds` key is `"unknown"`, the other values admitted through canonical
///   `name()` spellings and valid quantities.
/// Act:     `admit_generate(&ADMIT_GENERATE_DEPS, …)`, once per payload.
/// Assert:  `Err(AdmitGenerateErrorReturn::Generate { text:
///   "mock".to_string() })` and `Err(AdmitGenerateErrorReturn::Kind { text:
///   "unknown".to_string() })` by whole `assert_eq!`.
/// Boundary: the real `admit_generate`, `member_named`,
///   `admit_generate_selection` with `ADMIT_GENERATE_SELECTION_DEPS`,
///   `SolidityGenerateSettingsDocument::try_from`,
///   `lookup_generate_declaration`, `admit_solidity_generate_settings`,
///   `VectorCount::try_new`, and `MsmTermCount::try_new` over the real
///   declared sets.
/// Mocked:  none.
#[test]
fn an_undeclared_name_is_never_admitted() {
    // Arrange
    let selection_payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: Some("mock".to_string()),
        generate: None,
    });
    let kind_payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: Some(GENERATE_CONCRETES[0].name().to_string()),
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::from([(
                "unknown".to_string(),
                build_generate_kind_table(Default::default()),
            )])),
            members: Some(BTreeMap::new()),
        })),
    });

    // Act / Assert
    assert_eq!(
        admit_generate(
            &ADMIT_GENERATE_DEPS,
            build_admit_generate_params(Default::default()),
            selection_payload,
        ),
        Err(AdmitGenerateErrorReturn::Generate {
            text: "mock".to_string()
        })
    );
    assert_eq!(
        admit_generate(
            &ADMIT_GENERATE_DEPS,
            build_admit_generate_params(Default::default()),
            kind_payload,
        ),
        Err(AdmitGenerateErrorReturn::Kind {
            text: "unknown".to_string()
        })
    );
    // an_undeclared_name_is_never_admitted
}

// Private-surface enumeration — every own entry and the block that proves it:
//   every_declared_kind_is_admitted_to_its_own_configuration
//     → every_declared_kind_is_admitted_to_its_own_configuration, also proving
//       the absorbed entries
//       every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain,
//       a_document_supplying_nothing_selects_the_declared_defaults_admitted_by_the_real_constructors,
//       and the_selected_default_names_are_distinct_across_the_kinds_and_the_libraries
//   an_undeclared_name_is_never_admitted
//     → an_undeclared_name_is_never_admitted
