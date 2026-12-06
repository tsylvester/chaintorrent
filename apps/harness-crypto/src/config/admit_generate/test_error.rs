#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use super::super::layers::provides::{
    GenerateKindTableOverrides, GenerateTableOverrides, build_generate_kind_table,
    build_generate_table,
};
use super::admit_generate;
use super::interface::AdmitGenerateErrorReturn;
use super::mock::{
    AdmitGeneratePayloadOverrides, build_admit_generate_deps, build_admit_generate_params,
    build_admit_generate_payload,
};
use crate::generate::provides::{
    AdmitGenerateSelectionDeps, AdmitGenerateSelectionErrorReturn, AdmitGenerateSelectionFn,
    AdmitGenerateSelectionParams, AdmitGenerateSelectionReturn, GenerateConcrete,
    MsmTermCountTryNewErrorReturn, VectorCountTryNewErrorReturn, VectorKind,
    mock_admit_generate_selection,
};

/// Contract: Selection → `Err(AdmitGenerateErrorReturn::Generate { text })`.
/// Arrange: the default payload with `selection` `"unknown"` and
///   `build_admit_generate_deps(mock_admit_generate_selection,
///   Default::default())`.
/// Act:     `admit_generate`, once.
/// Assert:  the result equals `Err(AdmitGenerateErrorReturn::Generate { text:
///   "unknown".to_string() })` by whole `assert_eq!`.
#[test]
fn admit_generate_refuses_an_unknown_selection() {
    // Arrange
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: Some("unknown".to_string()),
        generate: None,
    });
    // Act
    let result = admit_generate(
        &build_admit_generate_deps(mock_admit_generate_selection, Default::default()),
        build_admit_generate_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitGenerateErrorReturn::Generate {
            text: "unknown".to_string()
        })
    );
    // admit_generate_refuses_an_unknown_selection
}

/// Contract: Selection → the canonical mock spelling `"mock"` is never a
///   member of `GENERATE_CONCRETES`.
/// Arrange: the default payload with `selection` `"mock"` and
///   `build_admit_generate_deps(mock_admit_generate_selection,
///   Default::default())`.
/// Act:     `admit_generate`, once.
/// Assert:  the result equals `Err(AdmitGenerateErrorReturn::Generate { text:
///   "mock".to_string() })` by whole `assert_eq!`.
#[test]
fn admit_generate_refuses_the_mock_selections_name() {
    // Arrange
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: Some("mock".to_string()),
        generate: None,
    });
    // Act
    let result = admit_generate(
        &build_admit_generate_deps(mock_admit_generate_selection, Default::default()),
        build_admit_generate_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitGenerateErrorReturn::Generate {
            text: "mock".to_string()
        })
    );
    // admit_generate_refuses_the_mock_selections_name
}

/// Contract: Member's table → the injected `deps.admit_generate_selection`
///   refusal reaches the caller unchanged in `GenerateSelection`.
/// Arrange: the default payload and `build_admit_generate_deps` injecting a
///   production-typed `AdmitGenerateSelectionFn` returning
///   `Err(AdmitGenerateSelectionErrorReturn::UnexpectedSettings { concrete:
///   GenerateConcrete::Mock })`.
/// Act:     `admit_generate`, once.
/// Assert:  the result equals
///   `Err(AdmitGenerateErrorReturn::GenerateSelection(
///   AdmitGenerateSelectionErrorReturn::UnexpectedSettings { concrete:
///   GenerateConcrete::Mock }))` by whole `assert_eq!`.
#[test]
fn admit_generate_carries_the_member_selections_refusal_whole() {
    // Arrange
    fn refusing_selection(
        _deps: &AdmitGenerateSelectionDeps,
        _params: AdmitGenerateSelectionParams,
        _payload: serde_json::Value,
    ) -> AdmitGenerateSelectionReturn {
        let _: AdmitGenerateSelectionFn = refusing_selection;
        Err(AdmitGenerateSelectionErrorReturn::UnexpectedSettings {
            concrete: GenerateConcrete::Mock,
        })
    }

    let payload = build_admit_generate_payload(Default::default());
    // Act
    let result = admit_generate(
        &build_admit_generate_deps(refusing_selection, Default::default()),
        build_admit_generate_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitGenerateErrorReturn::GenerateSelection(
            AdmitGenerateSelectionErrorReturn::UnexpectedSettings {
                concrete: GenerateConcrete::Mock
            }
        ))
    );
    // admit_generate_carries_the_member_selections_refusal_whole
}

/// Contract: Kinds → `Err(AdmitGenerateErrorReturn::Kind { text })`.
/// Arrange: the default payload with the entry's key `"unknown"` and
///   `build_admit_generate_deps(mock_admit_generate_selection,
///   Default::default())`.
/// Act:     `admit_generate`, once.
/// Assert:  the result equals `Err(AdmitGenerateErrorReturn::Kind { text:
///   "unknown".to_string() })`.
#[test]
fn admit_generate_refuses_an_unknown_kind() {
    // Arrange
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: None,
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::from([(
                "unknown".to_string(),
                build_generate_kind_table(Default::default()),
            )])),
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
    assert_eq!(
        result,
        Err(AdmitGenerateErrorReturn::Kind {
            text: "unknown".to_string()
        })
    );
    // admit_generate_refuses_an_unknown_kind
}

/// Contract: the naming rule → a text equals a member's canonical `name()`
///   whole and case-sensitively.
/// Arrange: the default payload with the entry's key
///   `VectorKind::G1Addition.name().to_uppercase()` and
///   `build_admit_generate_deps(mock_admit_generate_selection,
///   Default::default())`.
/// Act:     `admit_generate`, once.
/// Assert:  the result equals `Err(AdmitGenerateErrorReturn::Kind { text })`
///   with `text` that uppercase spelling by whole `assert_eq!`.
#[test]
fn admit_generate_refuses_a_kind_name_that_differs_only_in_case() {
    // Arrange
    let text = VectorKind::G1Addition.name().to_uppercase();
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: None,
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::from([(
                text.clone(),
                build_generate_kind_table(Default::default()),
            )])),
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
    assert_eq!(result, Err(AdmitGenerateErrorReturn::Kind { text }));
    // admit_generate_refuses_a_kind_name_that_differs_only_in_case
}

/// Contract: Count → `Err(AdmitGenerateErrorReturn::Count { kind:
///   VectorKind::G1Addition, error })`, the constructor's refusal unchanged.
/// Arrange: the default payload with the entry's `count` `Some(0)` and
///   `build_admit_generate_deps(mock_admit_generate_selection,
///   Default::default())`.
/// Act:     `admit_generate`, once.
/// Assert:  the result equals `Err(AdmitGenerateErrorReturn::Count { kind:
///   VectorKind::G1Addition, error: VectorCountTryNewErrorReturn::Zero })` by
///   whole `assert_eq!`.
#[test]
fn admit_generate_refuses_a_zero_count_with_its_kind() {
    // Arrange
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: None,
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::from([(
                VectorKind::G1Addition.name().to_string(),
                build_generate_kind_table(GenerateKindTableOverrides {
                    count: Some(Some(0)),
                    terms: None,
                    message_length: None,
                }),
            )])),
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
    assert_eq!(
        result,
        Err(AdmitGenerateErrorReturn::Count {
            kind: VectorKind::G1Addition,
            error: VectorCountTryNewErrorReturn::Zero
        })
    );
    // admit_generate_refuses_a_zero_count_with_its_kind
}

/// Contract: Terms → `Err(AdmitGenerateErrorReturn::Terms { kind:
///   VectorKind::G1Addition, error })`.
/// Arrange: the default payload with the entry's `terms` `Some(0)` and
///   `build_admit_generate_deps(mock_admit_generate_selection,
///   Default::default())`.
/// Act:     `admit_generate`, once.
/// Assert:  the result equals `Err(AdmitGenerateErrorReturn::Terms { kind:
///   VectorKind::G1Addition, error: MsmTermCountTryNewErrorReturn::Zero })` by
///   whole `assert_eq!`.
#[test]
fn admit_generate_refuses_a_zero_term_count_with_its_kind() {
    // Arrange
    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: None,
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::from([(
                VectorKind::G1Addition.name().to_string(),
                build_generate_kind_table(GenerateKindTableOverrides {
                    count: None,
                    terms: Some(Some(0)),
                    message_length: None,
                }),
            )])),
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
    assert_eq!(
        result,
        Err(AdmitGenerateErrorReturn::Terms {
            kind: VectorKind::G1Addition,
            error: MsmTermCountTryNewErrorReturn::Zero
        })
    );
    // admit_generate_refuses_a_zero_term_count_with_its_kind
}

/// Contract: Ordering → the first refused value in the stated order returns
///   and later values are unread.
/// Arrange: the default payload with `selection` `"unknown"` and the entry's
///   `count` `Some(0)`, and `build_admit_generate_deps` injecting a
///   production-typed `AdmitGenerateSelectionFn` that panics if called.
/// Act:     `admit_generate`, once.
/// Assert:  the result equals `Err(AdmitGenerateErrorReturn::Generate { text:
///   "unknown".to_string() })` by whole `assert_eq!`, proving the selection
///   function is never called after an unknown selection text.
#[test]
fn admit_generate_returns_the_first_refusal_in_the_stated_order() {
    // Arrange
    fn selection_never_called(
        _deps: &AdmitGenerateSelectionDeps,
        _params: AdmitGenerateSelectionParams,
        _payload: serde_json::Value,
    ) -> AdmitGenerateSelectionReturn {
        let _: AdmitGenerateSelectionFn = selection_never_called;
        panic!("the selection admission is unread after an unknown selection")
    }

    let payload = build_admit_generate_payload(AdmitGeneratePayloadOverrides {
        selection: Some("unknown".to_string()),
        generate: Some(build_generate_table(GenerateTableOverrides {
            kinds: Some(BTreeMap::from([(
                VectorKind::G1Addition.name().to_string(),
                build_generate_kind_table(GenerateKindTableOverrides {
                    count: Some(Some(0)),
                    terms: None,
                    message_length: None,
                }),
            )])),
            members: None,
        })),
    });
    // Act
    let result = admit_generate(
        &build_admit_generate_deps(selection_never_called, Default::default()),
        build_admit_generate_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitGenerateErrorReturn::Generate {
            text: "unknown".to_string()
        })
    );
    // admit_generate_returns_the_first_refusal_in_the_stated_order
}
