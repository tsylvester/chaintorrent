#![allow(clippy::expect_used)]

use serde_json::{Map, Value};

use crate::factory::provides::{
    SIGNATURE_CONCRETES, SignatureConcrete, SignatureDeclaration, SignatureLayer,
    SignatureSchemeIdentifier,
};
use crate::lookup_signature_declaration::provides::{
    LookupSignatureDeclarationParamsOverrides, build_lookup_signature_declaration_deps,
    build_lookup_signature_declaration_params, build_lookup_signature_declaration_payload,
    lookup_signature_declaration,
};

use super::admit_signature_selection;
use super::provides::{
    AdmitSignatureSelectionParamsOverrides, build_admit_signature_selection_deps,
    build_admit_signature_selection_params,
};

/// Contract: every real member and the mock member admitted over null and empty
///   documents returns that member as its selection, and the declaration read
///   for that selection declares the same member.
/// Arrange: every member of `SIGNATURE_CONCRETES` and `Mock`, each over both
///   accepted document forms, so a repeated or substituted member fails.
/// Act:     real `admit_signature_selection`, then real
///   `lookup_signature_declaration` on the returned selection for every
///   arranged case.
/// Assert:  each success's `selection` equals the independently named member
///   and each lookup success's `declaration.concrete` equals that selection;
///   no member or accepted document form is skipped.
/// Boundary: `admit_signature_selection` into `lookup_signature_declaration`
///   and the selected concrete interface's declaration constant, with no
///   adapter constructor.
/// Mocked:  no collaborator is mocked; the mock case uses the family's official
///   mock member and its independent declaration.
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

/// Contract: after settings-free admission of every real member and the mock
///   member, the real declaration lookup returns that member's complete
///   declaration without an adapter instance.
/// Arrange: the same per-member admitted selections and both accepted document
///   forms; lookup params for each returned selection; the eight expected
///   declarations stated as independent literals; no adapter fixture.
/// Act:     the real admission and real lookup once per arranged member and
///   accepted document form.
/// Assert:  the eight complete declarations equal the independent Ed25519,
///   secp256k1, ML-DSA-65, and mock declarations, each repeated for the second
///   accepted document form; no member or form is skipped.
/// Boundary: selection admission into `lookup_signature_declaration` and every
///   concrete interface constant plus the factory mock's independent
///   declaration constant, with no adapter constructor.
/// Mocked:  no collaborator is mocked; official params, deps, and payload
///   builders arrange every call.
#[test]
fn each_identifier_returns_its_declaration_without_constructing_its_member() {
    // Arrange
    let deps = build_lookup_signature_declaration_deps(Default::default());
    let expected = [
        SignatureDeclaration {
            concrete: SignatureConcrete::Ed25519,
            scheme: SignatureSchemeIdentifier::Ed25519,
            public_key_length: 32,
            signature_length: 64,
            recovery_supported: false,
            layers: &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
            adapter_version: 1,
            interface_version: 1,
        },
        SignatureDeclaration {
            concrete: SignatureConcrete::Ed25519,
            scheme: SignatureSchemeIdentifier::Ed25519,
            public_key_length: 32,
            signature_length: 64,
            recovery_supported: false,
            layers: &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
            adapter_version: 1,
            interface_version: 1,
        },
        SignatureDeclaration {
            concrete: SignatureConcrete::Secp256k1,
            scheme: SignatureSchemeIdentifier::Secp256k1,
            public_key_length: 33,
            signature_length: 65,
            recovery_supported: true,
            layers: &[SignatureLayer::Chain],
            adapter_version: 1,
            interface_version: 1,
        },
        SignatureDeclaration {
            concrete: SignatureConcrete::Secp256k1,
            scheme: SignatureSchemeIdentifier::Secp256k1,
            public_key_length: 33,
            signature_length: 65,
            recovery_supported: true,
            layers: &[SignatureLayer::Chain],
            adapter_version: 1,
            interface_version: 1,
        },
        SignatureDeclaration {
            concrete: SignatureConcrete::MlDsa65,
            scheme: SignatureSchemeIdentifier::MlDsa65,
            public_key_length: 1952,
            signature_length: 3309,
            recovery_supported: false,
            layers: &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
            adapter_version: 1,
            interface_version: 1,
        },
        SignatureDeclaration {
            concrete: SignatureConcrete::MlDsa65,
            scheme: SignatureSchemeIdentifier::MlDsa65,
            public_key_length: 1952,
            signature_length: 3309,
            recovery_supported: false,
            layers: &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
            adapter_version: 1,
            interface_version: 1,
        },
        SignatureDeclaration {
            concrete: SignatureConcrete::Mock,
            scheme: SignatureSchemeIdentifier::Ed25519,
            public_key_length: 32,
            signature_length: 32,
            recovery_supported: false,
            layers: &[SignatureLayer::Handshake],
            adapter_version: 1,
            interface_version: 1,
        },
        SignatureDeclaration {
            concrete: SignatureConcrete::Mock,
            scheme: SignatureSchemeIdentifier::Ed25519,
            public_key_length: 32,
            signature_length: 32,
            recovery_supported: false,
            layers: &[SignatureLayer::Handshake],
            adapter_version: 1,
            interface_version: 1,
        },
    ];

    // Act
    let mut declarations = Vec::new();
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
            declarations.push(looked_up.declaration);
        }
    }

    // Assert
    assert_eq!(declarations.as_slice(), expected.as_slice());
}
// each_identifier_returns_its_declaration_without_constructing_its_member
