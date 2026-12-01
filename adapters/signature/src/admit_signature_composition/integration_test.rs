use super::admit_signature_composition;
use super::provides::{
    AdmitSignatureCompositionDepsOverrides, AdmitSignatureCompositionErrorReturn,
    AdmitSignatureCompositionParamsOverrides, AdmitSignatureCompositionSuccessReturn,
    SignatureCompositionDisagreement, build_admit_signature_composition_deps,
    build_admit_signature_composition_params, build_admit_signature_composition_payload,
};
use crate::factory::provides::{
    SIGNATURE_CONCRETES, SignatureConcrete, SignatureConcreteOverrides, SignatureDeclaration,
    SignatureLayer, SignatureSchemeIdentifier, build_signature_concrete,
};
use crate::lookup_signature_declaration::provides::lookup_signature_declaration;

/// Contract: every real member selected through its declared-selection
///   builder and the directly selected mock member composed with its
///   declared scheme, each served layer, lengths, and recovery support
///   returns that selection and declaration without an adapter.
/// Arrange: composition deps with the real `lookup_signature_declaration`
///   override; every member of `SIGNATURE_CONCRETES` through
///   `build_signature_concrete` at default overrides and `Mock` directly —
///   Ed25519 and ML-DSA-65 over both `Handshake` and `ContentSigning`,
///   secp256k1 over `Chain`, and the mock over `Handshake` — with each
///   member's declared values stated as independent literals.
/// Act:     `admit_signature_composition` with the real injected lookup once
///   per arranged member-layer case.
/// Assert:  each success's selection equals the independently named member
///   and its complete declaration equals the member's independently stated
///   scheme, lengths, recovery support, served layers, and versions; no
///   member or served layer is skipped.
/// Boundary: `admit_signature_composition` then the real
///   `lookup_signature_declaration` ending at each interface-held
///   declaration, with no adapter constructor.
/// Mocked:  no collaborator is mocked; the additional mock case uses the
///   family's official mock member and independent declaration.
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
            real => build_signature_concrete(real, SignatureConcreteOverrides),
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

/// Contract: each independent disagreement and all five together return the
///   whole `Incompatible` naming the selected member and every
///   required-versus-declared difference in requirement order, without an
///   adapter.
/// Arrange: composition deps with the real `lookup_signature_declaration`
///   override; the Ed25519 selection from
///   `build_signature_concrete(SignatureConcrete::Ed25519, ..)`; requirement
///   overrides producing scheme-only, layer-only, public-key-length-only,
///   signature-length-only, and recovery-only disagreements, then the
///   complete secp256k1 requirement set producing all five against
///   Ed25519's declaration.
/// Act:     `admit_signature_composition` with the real injected lookup for
///   each arranged requirement set.
/// Assert:  the independent cases return respectively `Scheme { required:
///   Secp256k1, declared: Ed25519 }`, `Layers { required: Chain, declared:
///   [Handshake, ContentSigning] }`, `PublicKeyLength { required: 33,
///   declared: 32 }`, `SignatureLength { required: 65, declared: 64 }`, and
///   `RecoverySupport { required: true, declared: false }`; the combined
///   case returns all five in that order and every error names `Ed25519`,
///   by whole-value `assert_eq!`.
/// Boundary: `admit_signature_composition` and the real Ed25519 declaration
///   lookup, ending at the typed refusal with no adapter constructor or
///   signature call.
/// Mocked:  no collaborator is mocked; official builders arrange the
///   selections, deps, params, and fieldless payloads.
#[test]
fn every_signature_requirement_disagreement_is_refused_as_incompatible_before_construction() {
    // Arrange
    let deps = build_admit_signature_composition_deps(AdmitSignatureCompositionDepsOverrides {
        lookup_signature_declaration: Some(lookup_signature_declaration),
    });
    let ed25519 = build_signature_concrete(SignatureConcrete::Ed25519, SignatureConcreteOverrides);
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

/// Contract: real composition's real declaration lookup returns every real
///   member's and the mock member's complete declaration without an adapter
///   instance.
/// Arrange: composition deps with the real `lookup_signature_declaration`
///   override; every member of `SIGNATURE_CONCRETES` through
///   `build_signature_concrete` at default overrides and `Mock` directly,
///   with each member's compatible requirements.
/// Act:     `admit_signature_composition` once per arranged member and
///   observe the declaration carried by composition's success.
/// Assert:  Ed25519's declaration has scheme `Ed25519`, lengths `32` and
///   `64`, no recovery, layers `[Handshake, ContentSigning]`, and versions
///   `1`; secp256k1's has scheme `Secp256k1`, lengths `33` and `65`,
///   recovery, layers `[Chain]`, and versions `1`; ML-DSA-65's has scheme
///   `MlDsa65`, lengths `1952` and `3309`, no recovery, layers `[Handshake,
///   ContentSigning]`, and versions `1`; the mock declaration has concrete
///   `Mock`, scheme `Ed25519`, lengths `32` and `32`, no recovery, layers
///   `[Handshake]`, and versions `1`.
/// Boundary: the absorbed lookup entry's route through composition into
///   every concrete interface constant and the factory mock's independent
///   declaration constant, with no adapter constructor.
/// Mocked:  no collaborator is mocked; official params, deps, payload, and
///   declared-selection builders arrange every call.
#[test]
fn each_identifier_returns_its_declaration_without_constructing_its_member() {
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
            real => build_signature_concrete(real, SignatureConcreteOverrides),
        };
        let params =
            build_admit_signature_composition_params(AdmitSignatureCompositionParamsOverrides {
                selection: Some(selection),
                scheme: Some(declaration.scheme),
                layer: Some(declaration.layers[0]),
                public_key_length: Some(declaration.public_key_length),
                signature_length: Some(declaration.signature_length),
                recovery_supported: Some(declaration.recovery_supported),
            });
        let payload = build_admit_signature_composition_payload(Default::default());
        results.push(admit_signature_composition(&deps, params, payload));
        expected.push(Ok(AdmitSignatureCompositionSuccessReturn {
            selection,
            declaration,
        }));
    }

    // Assert
    assert_eq!(results, expected);
}
// each_identifier_returns_its_declaration_without_constructing_its_member

// Private-surface enumeration: the own entries
//   `every_compatible_signature_composition_returns_its_admitted_selection_without_construction`
//   and
//   `every_signature_requirement_disagreement_is_refused_as_incompatible_before_construction`
//   and the absorbed `each_identifier_returns_its_declaration_without_constructing_its_member`
//   entry are proven by the three blocks of the same names, one block per
//   entry.
