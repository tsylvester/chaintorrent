#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use super::super::layers::provides::{
    GenerateKindTableOverrides, GenerateTableOverrides, build_generate_kind_table,
    build_generate_table,
};
use super::admit_generate;
use super::mock::{
    AdmitGeneratePayloadOverrides, build_admit_generate_deps, build_admit_generate_params,
    build_admit_generate_payload, build_admitted_generate,
};
use crate::generate::provides::{
    AdmitGenerateSelectionDeps, AdmitGenerateSelectionFn, AdmitGenerateSelectionParams,
    AdmitGenerateSelectionReturn, AdmitGenerateSelectionSuccessReturnOverrides, GENERATE_CONCRETES,
    MsmTermCountConstructorParamsOverrides, VectorCountConstructorParamsOverrides, VectorKind,
    VectorKindConfigurationOverrides, VectorKindQuantitiesOverrides,
    build_admit_generate_selection_success_return, build_generate_concrete, build_msm_term_count,
    build_vector_count, build_vector_kind_configuration, build_vector_kind_quantities,
    mock_admit_generate_selection,
};

/// Contract: Success → a payload whose selection text, member table, and
///   quantities admit to the `GenerateSelection` the injected selection
///   admission returns and the kind configuration built from the same values.
/// Arrange: `build_admit_generate_deps(mock_admit_generate_selection,
///   Default::default())` and `build_admit_generate_payload(Default::default())`.
/// Act:     `admit_generate`, once.
/// Assert:  the result is `Ok` and its `admitted` equals
///   `build_admitted_generate(Default::default())`.
#[test]
fn admit_generate_admits_the_default_payload() {
    // Arrange
    let deps = build_admit_generate_deps(mock_admit_generate_selection, Default::default());
    let payload = build_admit_generate_payload(Default::default());
    let expected = build_admitted_generate(Default::default());
    // Act
    let result = admit_generate(
        &deps,
        build_admit_generate_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(result.expect("the admission succeeds").admitted, expected);
    // admit_generate_admits_the_default_payload
}

/// Contract: Member's table → the `GenerateSelection` the injected
///   `deps.admit_generate_selection` returns over the member's own table is
///   the `concrete` the admitted value holds.
/// Arrange: `build_admit_generate_deps(mock_admit_generate_selection,
///   Default::default())` and the default payload.
/// Act:     `admit_generate`, once.
/// Assert:  `admitted.concrete` equals the independently built
///   `build_generate_concrete(GENERATE_CONCRETES[0], Default::default())`.
#[test]
fn admit_generate_admits_the_concrete_the_member_selection_returns() {
    // Arrange
    let deps = build_admit_generate_deps(mock_admit_generate_selection, Default::default());
    let payload = build_admit_generate_payload(Default::default());
    let expected = build_generate_concrete(GENERATE_CONCRETES[0], Default::default());
    // Act
    let admitted = admit_generate(
        &deps,
        build_admit_generate_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.concrete, expected);
    // admit_generate_admits_the_concrete_the_member_selection_returns
}

/// Contract: Member's table → a `members` map holding no entry at the
///   selection's key passes an empty object to `deps.admit_generate_selection`.
/// Arrange: the default payload with `members` empty, and
///   `build_admit_generate_deps` injecting a production-typed
///   `AdmitGenerateSelectionFn` that accepts only an empty JSON object and
///   returns `Ok` carrying `build_generate_concrete(GENERATE_CONCRETES[0],
///   Default::default())`.
/// Act:     `admit_generate`, once.
/// Assert:  the result is `Ok` and `admitted.concrete` equals
///   `build_generate_concrete(GENERATE_CONCRETES[0], Default::default())`,
///   proving the empty-object mapping.
#[test]
fn admit_generate_admits_an_absent_member_table_as_the_empty_object() {
    // Arrange
    fn selection_accepts_only_empty_object(
        _deps: &AdmitGenerateSelectionDeps,
        _params: AdmitGenerateSelectionParams,
        payload: serde_json::Value,
    ) -> AdmitGenerateSelectionReturn {
        let _: AdmitGenerateSelectionFn = selection_accepts_only_empty_object;
        assert_eq!(payload, serde_json::json!({}));
        Ok(build_admit_generate_selection_success_return(
            AdmitGenerateSelectionSuccessReturnOverrides {
                selection: Some(build_generate_concrete(
                    GENERATE_CONCRETES[0],
                    Default::default(),
                )),
            },
        ))
    }

    let deps = build_admit_generate_deps(selection_accepts_only_empty_object, Default::default());
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: None,
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: None,
            members: Some(BTreeMap::new()),
        })),
    });
    let expected = build_generate_concrete(GENERATE_CONCRETES[0], Default::default());
    // Act
    let result = admit_generate(
        &deps,
        build_admit_generate_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result.expect("the admission succeeds").admitted.concrete,
        expected
    );
    // admit_generate_admits_an_absent_member_table_as_the_empty_object
}

/// Contract: Kinds → each entry admitted over `VECTOR_KINDS`, the
///   configurations holding their entries in the map's key order.
/// Arrange: two `kinds` entries keyed `VectorKind::HashToScalar.name()` and
///   `VectorKind::G1Addition.name()` with distinct counts, inserted in that
///   order, and the expected configurations built in key order, `G1Addition`
///   first.
/// Act:     `admit_generate`, once.
/// Assert:  `admitted.kinds` equals the two `VectorKindConfiguration`s in key
///   order.
#[test]
fn admit_generate_admits_each_kind_in_key_order() {
    // Arrange
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: None,
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::from([
                (
                    VectorKind::HashToScalar.name().to_string(),
                    build_generate_kind_table(GenerateKindTableOverrides {
                        count: Some(Some(3)),
                        terms: None,
                        message_length: None,
                    }),
                ),
                (
                    VectorKind::G1Addition.name().to_string(),
                    build_generate_kind_table(GenerateKindTableOverrides {
                        count: Some(Some(2)),
                        terms: None,
                        message_length: None,
                    }),
                ),
            ])),
            members: None,
        })),
    });
    let expected_kinds = vec![
        build_vector_kind_configuration(VectorKindConfigurationOverrides {
            kind: Some(VectorKind::G1Addition),
            quantities: Some(build_vector_kind_quantities(
                VectorKindQuantitiesOverrides {
                    count: Some(Some(build_vector_count(
                        VectorCountConstructorParamsOverrides { count: Some(2) },
                    ))),
                    terms: Some(None),
                    message_length: Some(None),
                },
            )),
        }),
        build_vector_kind_configuration(VectorKindConfigurationOverrides {
            kind: Some(VectorKind::HashToScalar),
            quantities: Some(build_vector_kind_quantities(
                VectorKindQuantitiesOverrides {
                    count: Some(Some(build_vector_count(
                        VectorCountConstructorParamsOverrides { count: Some(3) },
                    ))),
                    terms: Some(None),
                    message_length: Some(None),
                },
            )),
        }),
    ];
    // Act
    let admitted = admit_generate(
        &build_admit_generate_deps(mock_admit_generate_selection, Default::default()),
        build_admit_generate_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.kinds, expected_kinds);
    // admit_generate_admits_each_kind_in_key_order
}

/// Contract: Count, Terms, and Message length → a quantity present is
///   admitted and a quantity absent stays absent.
/// Arrange: three entries keyed by canonical `name()` from `VECTOR_KINDS`:
///   `count` `Some(3)` and `terms` `Some(4)`; `count` `Some(5)` and
///   `message_length` `Some(32)`; and none of the three.
/// Act:     `admit_generate`, once.
/// Assert:  each `VectorKindConfiguration`'s quantities equal
///   `VectorKindQuantities` built from `build_vector_count` and
///   `build_msm_term_count` over those numbers and the message length as
///   given, and `None` where the entry holds none.
#[test]
fn admit_generate_carries_the_quantities_each_entry_holds() {
    // Arrange
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: None,
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::from([
                (
                    VectorKind::DecodeRejection.name().to_string(),
                    build_generate_kind_table(GenerateKindTableOverrides {
                        count: Some(None),
                        terms: Some(None),
                        message_length: Some(None),
                    }),
                ),
                (
                    VectorKind::G1MultiScalarMultiplication.name().to_string(),
                    build_generate_kind_table(GenerateKindTableOverrides {
                        count: Some(Some(3)),
                        terms: Some(Some(4)),
                        message_length: Some(None),
                    }),
                ),
                (
                    VectorKind::HashToScalar.name().to_string(),
                    build_generate_kind_table(GenerateKindTableOverrides {
                        count: Some(Some(5)),
                        terms: Some(None),
                        message_length: Some(Some(32)),
                    }),
                ),
            ])),
            members: None,
        })),
    });
    let expected_kinds = vec![
        build_vector_kind_configuration(VectorKindConfigurationOverrides {
            kind: Some(VectorKind::DecodeRejection),
            quantities: Some(build_vector_kind_quantities(
                VectorKindQuantitiesOverrides {
                    count: Some(None),
                    terms: Some(None),
                    message_length: Some(None),
                },
            )),
        }),
        build_vector_kind_configuration(VectorKindConfigurationOverrides {
            kind: Some(VectorKind::G1MultiScalarMultiplication),
            quantities: Some(build_vector_kind_quantities(
                VectorKindQuantitiesOverrides {
                    count: Some(Some(build_vector_count(
                        VectorCountConstructorParamsOverrides { count: Some(3) },
                    ))),
                    terms: Some(Some(build_msm_term_count(
                        MsmTermCountConstructorParamsOverrides { count: Some(4) },
                    ))),
                    message_length: Some(None),
                },
            )),
        }),
        build_vector_kind_configuration(VectorKindConfigurationOverrides {
            kind: Some(VectorKind::HashToScalar),
            quantities: Some(build_vector_kind_quantities(
                VectorKindQuantitiesOverrides {
                    count: Some(Some(build_vector_count(
                        VectorCountConstructorParamsOverrides { count: Some(5) },
                    ))),
                    terms: Some(None),
                    message_length: Some(Some(32)),
                },
            )),
        }),
    ];
    // Act
    let admitted = admit_generate(
        &build_admit_generate_deps(mock_admit_generate_selection, Default::default()),
        build_admit_generate_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.kinds, expected_kinds);
    // admit_generate_carries_the_quantities_each_entry_holds
}

/// Contract: Kinds → the function admits each kind it is given, and the kind
///   set is the generate factory's to admit.
/// Arrange: `kinds` empty.
/// Act:     `admit_generate`, once.
/// Assert:  the result is `Ok` and `admitted.kinds` is empty.
#[test]
fn admit_generate_admits_a_document_naming_no_kinds() {
    // Arrange
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: None,
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::new()),
            members: None,
        })),
    });
    // Act
    let result = admit_generate(
        &build_admit_generate_deps(mock_admit_generate_selection, Default::default()),
        build_admit_generate_params(Default::default()),
        payload,
    );
    // Assert
    assert!(
        result
            .expect("the admission succeeds")
            .admitted
            .kinds
            .is_empty()
    );
    // admit_generate_admits_a_document_naming_no_kinds
}
