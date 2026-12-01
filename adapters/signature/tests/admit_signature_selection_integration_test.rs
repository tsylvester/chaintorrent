#![cfg(feature = "mocks")]
#![allow(clippy::expect_used)]

use serde_json::{Map, Value};
use signature::{
    AdmitSignatureSelectionErrorReturn, AdmitSignatureSelectionParamsOverrides,
    LookupSignatureDeclarationParamsOverrides, SIGNATURE_CONCRETES, SignatureConcrete,
    admit_signature_selection, build_admit_signature_selection_deps,
    build_admit_signature_selection_params, build_lookup_signature_declaration_deps,
    build_lookup_signature_declaration_params, build_lookup_signature_declaration_payload,
    lookup_signature_declaration,
};

/// Contract: an outside caller admitting every real member and the mock member
///   over null and empty documents receives that member as its selection and
///   reads a declaration naming the same member without an adapter.
/// Arrange:  the public params builder overriding `concrete` with each member
///   of `SIGNATURE_CONCRETES` in declared order and then with `Mock`, each over
///   `Value::Null` and `Value::Object(Map::new())`; the public fieldless deps
///   and payload builders for the lookup.
/// Act:      the real public `admit_signature_selection` and then the real
///   public `lookup_signature_declaration` on the returned selection once per
///   arranged case.
/// Assert:   each success's `selection` equals the independently named member
///   and each declaration's `concrete` equals that selection, with no adapter
///   supplied or returned.
/// Boundary: the crate's public `admit_signature_selection` and
///   `lookup_signature_declaration` route to the concrete interface constants
///   and the factory mock's independent declaration constant.
/// Mocked:   no collaborator is mocked; only official public builders arrange
///   the calls, and the mock case uses the official mock member and
///   declaration.
#[test]
fn every_admitted_signature_selection_declares_the_member_it_names() {
    // Arrange
    let deps = build_lookup_signature_declaration_deps(Default::default());
    let expected = [
        SignatureConcrete::Ed25519,
        SignatureConcrete::Ed25519,
        SignatureConcrete::Secp256k1,
        SignatureConcrete::Secp256k1,
        SignatureConcrete::MlDsa65,
        SignatureConcrete::MlDsa65,
        SignatureConcrete::Mock,
        SignatureConcrete::Mock,
    ];

    // Act
    let mut selections = Vec::new();
    let mut declaration_concretes = Vec::new();
    for member in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain([SignatureConcrete::Mock])
    {
        for document in [Value::Null, Value::Object(Map::new())] {
            let admitted = admit_signature_selection(
                &build_admit_signature_selection_deps(Default::default()),
                build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
                    concrete: Some(member),
                }),
                document,
            )
            .expect("null and empty settings documents are admitted");
            let Ok(looked_up) = lookup_signature_declaration(
                &deps,
                build_lookup_signature_declaration_params(
                    LookupSignatureDeclarationParamsOverrides {
                        concrete: Some(admitted.selection),
                    },
                ),
                build_lookup_signature_declaration_payload(Default::default()),
            );
            selections.push(admitted.selection);
            declaration_concretes.push(looked_up.declaration.concrete);
        }
    }

    // Assert
    assert_eq!(selections.as_slice(), expected.as_slice());
    assert_eq!(declaration_concretes.as_slice(), selections.as_slice());
}
// every_admitted_signature_selection_declares_the_member_it_names

/// Contract: every real member and the mock member supplying a non-empty
///   settings object through the public admission returns the whole
///   `UnexpectedSettings { concrete }` error naming that member.
/// Arrange:  the public deps and params builders for each member of
///   `SIGNATURE_CONCRETES` in declared order and then `Mock`; non-empty
///   objects whose sole key is `unexpected`, carrying `true` for Ed25519,
///   `false` for secp256k1, `0` for ML-DSA-65, and `null` for the mock, with
///   null and empty documents as the accepted counterexamples.
/// Act:      the real public `admit_signature_selection` once per arranged
///   member and non-empty object.
/// Assert:   each whole result equals
///   `Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete })`
///   with `concrete` independently stated as the member arranged.
/// Boundary: the crate's public `admit_signature_selection` and its
///   `AdmitSignatureSelectionPayload` entry conversion, with no declaration
///   lookup or adapter constructor.
/// Mocked:   no collaborator is mocked; only official public deps and params
///   builders arrange the calls, and the mock case uses the official mock
///   member.
#[test]
fn every_document_supplying_a_signature_setting_is_refused_with_its_member() {
    // Arrange
    let deps = build_admit_signature_selection_deps(Default::default());
    let cases = [
        (SignatureConcrete::Ed25519, Value::Bool(true)),
        (SignatureConcrete::Secp256k1, Value::Bool(false)),
        (SignatureConcrete::MlDsa65, Value::from(0)),
        (SignatureConcrete::Mock, Value::Null),
    ];

    // Act
    for (member, setting) in cases {
        let mut document = Map::new();
        document.insert("unexpected".into(), setting);
        let result = admit_signature_selection(
            &deps,
            build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
                concrete: Some(member),
            }),
            Value::Object(document),
        );

        // Assert
        assert_eq!(
            result,
            Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete: member }),
        );
    }
}
// every_document_supplying_a_signature_setting_is_refused_with_its_member

/// Contract: every real member and the mock member supplying a non-object JSON
///   value through the public admission returns the whole
///   `UnexpectedSettings { concrete }` error naming that member.
/// Arrange:  the public deps and params builders for each member of
///   `SIGNATURE_CONCRETES` in declared order and then `Mock`; payload
///   `Value::Bool(true)` for each, with null and empty documents as the
///   accepted counterexamples.
/// Act:      the real public `admit_signature_selection` once per arranged
///   member and non-object value.
/// Assert:   each whole result equals
///   `Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete })`
///   with `concrete` independently stated as the member arranged.
/// Boundary: the crate's public `admit_signature_selection` and its
///   `AdmitSignatureSelectionPayload` entry conversion, with no declaration
///   lookup or adapter constructor.
/// Mocked:   no collaborator is mocked; only official public deps and params
///   builders arrange the calls, and the mock case uses the official mock
///   member.
#[test]
fn every_non_object_signature_settings_document_is_refused_with_its_member() {
    // Arrange
    let deps = build_admit_signature_selection_deps(Default::default());

    // Act
    for member in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain([SignatureConcrete::Mock])
    {
        let result = admit_signature_selection(
            &deps,
            build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
                concrete: Some(member),
            }),
            Value::Bool(true),
        );

        // Assert
        assert_eq!(
            result,
            Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete: member }),
        );
    }
}
// every_non_object_signature_settings_document_is_refused_with_its_member

// Public-surface enumeration: the own entries
//   `every_admitted_signature_selection_declares_the_member_it_names`,
//   proven by `every_admitted_signature_selection_declares_the_member_it_names`;
//   `every_document_supplying_a_signature_setting_is_refused_with_its_member`,
//   proven by `every_document_supplying_a_signature_setting_is_refused_with_its_member`; and
//   `every_non_object_signature_settings_document_is_refused_with_its_member`,
//   proven by `every_non_object_signature_settings_document_is_refused_with_its_member`.
