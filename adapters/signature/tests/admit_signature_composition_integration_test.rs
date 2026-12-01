#![cfg(feature = "mocks")]

use signature::{
    AdmitSignatureCompositionDepsOverrides, AdmitSignatureCompositionErrorReturn,
    AdmitSignatureCompositionParamsOverrides, AdmitSignatureCompositionSuccessReturn,
    SIGNATURE_CONCRETES, SignatureCompositionDisagreement, SignatureConcrete,
    SignatureConcreteOverrides, SignatureDeclaration, SignatureLayer, SignatureSchemeIdentifier,
    admit_signature_composition, build_admit_signature_composition_deps,
    build_admit_signature_composition_params, build_admit_signature_composition_payload,
    build_signature_concrete, lookup_signature_declaration,
};

/// Contract: an outside caller receives every real member's and the mock
///   member's admitted selection and complete compatible declaration
///   without an adapter.
/// Arrange:  the public `build_signature_concrete` at default overrides for
///   every member of `SIGNATURE_CONCRETES` and `SignatureConcrete::Mock`
///   directly, each served layer, and public composition deps and params
///   builders with the lookup handle overridden to the real public lookup;
///   the four expected declarations stated as independent literals.
/// Act:      `admit_signature_composition` once per arranged case through
///   the crate's public surface.
/// Assert:   each success's selection and complete declaration equal the
///   independently stated member values, and no result contains an adapter.
/// Boundary: the crate's public composition-admission route through the
///   public real `lookup_signature_declaration` to each interface-held
///   declaration.
/// Mocked:   no collaborator is mocked; only official public builders
///   arrange the calls, and the mock case uses the official mock member and
///   declaration.
#[test]
fn every_compatible_signature_composition_returns_its_admitted_selection_without_construction() {
    // Arrange
    let deps = build_admit_signature_composition_deps(AdmitSignatureCompositionDepsOverrides {
        lookup_signature_declaration: Some(lookup_signature_declaration),
    });
    let declarations = [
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
    ];

    // Act
    let mut results = Vec::new();
    let mut expected = Vec::new();
    for (member, declaration) in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain([SignatureConcrete::Mock])
        .zip(declarations)
    {
        let selection = match member {
            SignatureConcrete::Mock => SignatureConcrete::Mock,
            real => build_signature_concrete(real, SignatureConcreteOverrides::default()),
        };
        for &layer in declaration.layers {
            let params = build_admit_signature_composition_params(
                AdmitSignatureCompositionParamsOverrides {
                    selection: Some(selection),
                    scheme: Some(declaration.scheme),
                    layer: Some(layer),
                    public_key_length: Some(declaration.public_key_length),
                    signature_length: Some(declaration.signature_length),
                    recovery_supported: Some(declaration.recovery_supported),
                },
            );
            let payload = build_admit_signature_composition_payload(Default::default());
            results.push(admit_signature_composition(&deps, params, payload));
            expected.push(Ok(AdmitSignatureCompositionSuccessReturn {
                selection,
                declaration,
            }));
        }
    }

    // Assert
    assert_eq!(results, expected);
}
// every_compatible_signature_composition_returns_its_admitted_selection_without_construction

/// Contract: an outside caller receives the whole `Incompatible` for each
///   independent requirement disagreement and for all five together before
///   any adapter or signature operation.
/// Arrange:  the public Ed25519 selection from
///   `build_signature_concrete(SignatureConcrete::Ed25519, ..)` and the five
///   independent mismatching requirement sets plus the complete secp256k1
///   requirement set, with public composition deps using the real public
///   lookup.
/// Act:      `admit_signature_composition` once per arranged requirement
///   set through the crate's public surface.
/// Assert:   every whole result equals the independently stated
///   `Incompatible` values and disagreement order asserted by the private
///   integration block, each naming `Ed25519`, by `assert_eq!`.
/// Boundary: the crate's public composition admission and real public
///   declaration lookup, ending at the typed refusal with no adapter
///   constructor or signing.
/// Mocked:   no collaborator is mocked; official public selection, deps,
///   params, and payload builders arrange every call.
#[test]
fn every_signature_requirement_disagreement_is_refused_as_incompatible_before_construction() {
    // Arrange
    let deps = build_admit_signature_composition_deps(AdmitSignatureCompositionDepsOverrides {
        lookup_signature_declaration: Some(lookup_signature_declaration),
    });
    let ed25519 = build_signature_concrete(
        SignatureConcrete::Ed25519,
        SignatureConcreteOverrides::default(),
    );
    let cases: [(
        AdmitSignatureCompositionParamsOverrides,
        Vec<SignatureCompositionDisagreement>,
    ); 6] = [
        (
            AdmitSignatureCompositionParamsOverrides {
                selection: Some(ed25519),
                scheme: Some(SignatureSchemeIdentifier::Secp256k1),
                signature_length: Some(64),
                ..Default::default()
            },
            vec![SignatureCompositionDisagreement::Scheme {
                required: SignatureSchemeIdentifier::Secp256k1,
                declared: SignatureSchemeIdentifier::Ed25519,
            }],
        ),
        (
            AdmitSignatureCompositionParamsOverrides {
                selection: Some(ed25519),
                layer: Some(SignatureLayer::Chain),
                signature_length: Some(64),
                ..Default::default()
            },
            vec![SignatureCompositionDisagreement::Layers {
                required: SignatureLayer::Chain,
                declared: &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
            }],
        ),
        (
            AdmitSignatureCompositionParamsOverrides {
                selection: Some(ed25519),
                public_key_length: Some(33),
                signature_length: Some(64),
                ..Default::default()
            },
            vec![SignatureCompositionDisagreement::PublicKeyLength {
                required: 33,
                declared: 32,
            }],
        ),
        (
            AdmitSignatureCompositionParamsOverrides {
                selection: Some(ed25519),
                signature_length: Some(65),
                ..Default::default()
            },
            vec![SignatureCompositionDisagreement::SignatureLength {
                required: 65,
                declared: 64,
            }],
        ),
        (
            AdmitSignatureCompositionParamsOverrides {
                selection: Some(ed25519),
                signature_length: Some(64),
                recovery_supported: Some(true),
                ..Default::default()
            },
            vec![SignatureCompositionDisagreement::RecoverySupport {
                required: true,
                declared: false,
            }],
        ),
        (
            AdmitSignatureCompositionParamsOverrides {
                selection: Some(ed25519),
                scheme: Some(SignatureSchemeIdentifier::Secp256k1),
                layer: Some(SignatureLayer::Chain),
                public_key_length: Some(33),
                signature_length: Some(65),
                recovery_supported: Some(true),
            },
            vec![
                SignatureCompositionDisagreement::Scheme {
                    required: SignatureSchemeIdentifier::Secp256k1,
                    declared: SignatureSchemeIdentifier::Ed25519,
                },
                SignatureCompositionDisagreement::Layers {
                    required: SignatureLayer::Chain,
                    declared: &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
                },
                SignatureCompositionDisagreement::PublicKeyLength {
                    required: 33,
                    declared: 32,
                },
                SignatureCompositionDisagreement::SignatureLength {
                    required: 65,
                    declared: 64,
                },
                SignatureCompositionDisagreement::RecoverySupport {
                    required: true,
                    declared: false,
                },
            ],
        ),
    ];

    // Act / Assert
    for (overrides, disagreements) in cases {
        let params = build_admit_signature_composition_params(overrides);
        let payload = build_admit_signature_composition_payload(Default::default());
        let result = admit_signature_composition(&deps, params, payload);
        assert_eq!(
            result,
            Err(AdmitSignatureCompositionErrorReturn::Incompatible {
                concrete: SignatureConcrete::Ed25519,
                disagreements,
            }),
        );
    }
}
// every_signature_requirement_disagreement_is_refused_as_incompatible_before_construction

// Public-surface enumeration: the own entries
//   `every_compatible_signature_composition_returns_its_admitted_selection_without_construction`
//   and
//   `every_signature_requirement_disagreement_is_refused_as_incompatible_before_construction`
//   are proven by the blocks of the same names; the absorbed
//   `each_identifier_returns_its_declaration_without_constructing_its_member`
//   entry is not carried to this public surface.
