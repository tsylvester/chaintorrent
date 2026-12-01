use super::admit_signature_composition;
use super::provides::{
    AdmitSignatureCompositionErrorReturn, AdmitSignatureCompositionParamsOverrides,
    AdmitSignatureCompositionSuccessReturn, SignatureCompositionDisagreement,
    build_admit_signature_composition_deps, build_admit_signature_composition_params,
    build_admit_signature_composition_payload,
};
use crate::factory::provides::{
    SignatureConcrete, SignatureDeclaration, SignatureLayer, SignatureSchemeIdentifier,
};

/// Contract: requirements agreeing with the declaration the lookup returns for
///   `SignatureConcrete::Mock` → `Ok` carrying the mock selection and that
///   complete declaration.
/// Arrange: the deps builder with no override, whose lookup handle is
///   `mock_lookup_signature_declaration`; the fieldless payload builder; the
///   params builder with no override — selection `Mock`, scheme `Ed25519`,
///   layer `Handshake`, lengths `32` and `32`, and no recovery.
/// Act:     `admit_signature_composition` once on the built deps, params, and
///   payload.
/// Assert:  the whole result equals `Ok` with selection
///   `SignatureConcrete::Mock` and declaration `concrete` `Mock`, `scheme`
///   `Ed25519`, `public_key_length` `32`, `signature_length` `32`,
///   `recovery_supported` `false`, `layers` `[Handshake]`, `adapter_version`
///   `1`, and `interface_version` `1`, each an independent literal.
#[test]
fn a_compatible_composition_returns_the_admitted_selection_and_declaration() {
    // Arrange
    let deps = build_admit_signature_composition_deps(Default::default());
    let params = build_admit_signature_composition_params(Default::default());
    let payload = build_admit_signature_composition_payload(Default::default());

    // Act
    let result = admit_signature_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(AdmitSignatureCompositionSuccessReturn {
            selection: SignatureConcrete::Mock,
            declaration: SignatureDeclaration {
                concrete: SignatureConcrete::Mock,
                scheme: SignatureSchemeIdentifier::Ed25519,
                public_key_length: 32,
                signature_length: 32,
                recovery_supported: false,
                layers: &[SignatureLayer::Handshake],
                adapter_version: 1,
                interface_version: 1,
            },
        }),
    );
}
// a_compatible_composition_returns_the_admitted_selection_and_declaration

/// Contract: a required scheme differing from the declaration's scheme →
///   `Incompatible` containing the scheme disagreement.
/// Arrange: the default deps and payload; the params builder overriding
///   `scheme` with `Secp256k1` while every other requirement agrees with the
///   default mock declaration.
/// Act:     `admit_signature_composition` once.
/// Assert:  the whole result equals `Err(Incompatible { concrete: Mock,
///   disagreements: [Scheme { required: Secp256k1, declared: Ed25519 }] })`,
///   each value an independent literal.
#[test]
fn a_scheme_disagreement_is_refused_as_incompatible() {
    // Arrange
    let deps = build_admit_signature_composition_deps(Default::default());
    let params =
        build_admit_signature_composition_params(AdmitSignatureCompositionParamsOverrides {
            scheme: Some(SignatureSchemeIdentifier::Secp256k1),
            ..Default::default()
        });
    let payload = build_admit_signature_composition_payload(Default::default());

    // Act
    let result = admit_signature_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureCompositionErrorReturn::Incompatible {
            concrete: SignatureConcrete::Mock,
            disagreements: vec![SignatureCompositionDisagreement::Scheme {
                required: SignatureSchemeIdentifier::Secp256k1,
                declared: SignatureSchemeIdentifier::Ed25519,
            }],
        }),
    );
}
// a_scheme_disagreement_is_refused_as_incompatible

/// Contract: a required layer absent from the declaration's served layers →
///   `Incompatible` containing the layers disagreement.
/// Arrange: the default deps and payload; the params builder overriding
///   `layer` with `Chain`, which the mock declaration does not serve.
/// Act:     `admit_signature_composition` once.
/// Assert:  the whole result equals `Err(Incompatible { concrete: Mock,
///   disagreements: [Layers { required: Chain, declared: [Handshake] }] })`,
///   each value an independent literal.
#[test]
fn an_unserved_layer_is_refused_as_incompatible() {
    // Arrange
    let deps = build_admit_signature_composition_deps(Default::default());
    let params =
        build_admit_signature_composition_params(AdmitSignatureCompositionParamsOverrides {
            layer: Some(SignatureLayer::Chain),
            ..Default::default()
        });
    let payload = build_admit_signature_composition_payload(Default::default());

    // Act
    let result = admit_signature_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureCompositionErrorReturn::Incompatible {
            concrete: SignatureConcrete::Mock,
            disagreements: vec![SignatureCompositionDisagreement::Layers {
                required: SignatureLayer::Chain,
                declared: &[SignatureLayer::Handshake],
            }],
        }),
    );
}
// an_unserved_layer_is_refused_as_incompatible

/// Contract: a required public-key length differing from the declaration's
///   length → `Incompatible` containing the public-key-length disagreement.
/// Arrange: the default deps and payload; the params builder overriding
///   `public_key_length` with `33` while every other requirement agrees with
///   the default mock declaration.
/// Act:     `admit_signature_composition` once.
/// Assert:  the whole result equals `Err(Incompatible { concrete: Mock,
///   disagreements: [PublicKeyLength { required: 33, declared: 32 }] })`,
///   each value an independent literal.
#[test]
fn a_public_key_length_disagreement_is_refused_as_incompatible() {
    // Arrange
    let deps = build_admit_signature_composition_deps(Default::default());
    let params =
        build_admit_signature_composition_params(AdmitSignatureCompositionParamsOverrides {
            public_key_length: Some(33),
            ..Default::default()
        });
    let payload = build_admit_signature_composition_payload(Default::default());

    // Act
    let result = admit_signature_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureCompositionErrorReturn::Incompatible {
            concrete: SignatureConcrete::Mock,
            disagreements: vec![SignatureCompositionDisagreement::PublicKeyLength {
                required: 33,
                declared: 32,
            },],
        }),
    );
}
// a_public_key_length_disagreement_is_refused_as_incompatible

/// Contract: a required signature length differing from the declaration's
///   length → `Incompatible` containing the signature-length disagreement.
/// Arrange: the default deps and payload; the params builder overriding
///   `signature_length` with `64` while every other requirement agrees with
///   the default mock declaration.
/// Act:     `admit_signature_composition` once.
/// Assert:  the whole result equals `Err(Incompatible { concrete: Mock,
///   disagreements: [SignatureLength { required: 64, declared: 32 }] })`,
///   each value an independent literal.
#[test]
fn a_signature_length_disagreement_is_refused_as_incompatible() {
    // Arrange
    let deps = build_admit_signature_composition_deps(Default::default());
    let params =
        build_admit_signature_composition_params(AdmitSignatureCompositionParamsOverrides {
            signature_length: Some(64),
            ..Default::default()
        });
    let payload = build_admit_signature_composition_payload(Default::default());

    // Act
    let result = admit_signature_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureCompositionErrorReturn::Incompatible {
            concrete: SignatureConcrete::Mock,
            disagreements: vec![SignatureCompositionDisagreement::SignatureLength {
                required: 64,
                declared: 32,
            },],
        }),
    );
}
// a_signature_length_disagreement_is_refused_as_incompatible

/// Contract: required recovery support differing from the declaration's
///   support → `Incompatible` containing the recovery-support disagreement.
/// Arrange: the default deps and payload; the params builder overriding
///   `recovery_supported` with `true` while every other requirement agrees
///   with the default mock declaration.
/// Act:     `admit_signature_composition` once.
/// Assert:  the whole result equals `Err(Incompatible { concrete: Mock,
///   disagreements: [RecoverySupport { required: true, declared: false }] })`,
///   each value an independent literal.
#[test]
fn a_recovery_support_disagreement_is_refused_as_incompatible() {
    // Arrange
    let deps = build_admit_signature_composition_deps(Default::default());
    let params =
        build_admit_signature_composition_params(AdmitSignatureCompositionParamsOverrides {
            recovery_supported: Some(true),
            ..Default::default()
        });
    let payload = build_admit_signature_composition_payload(Default::default());

    // Act
    let result = admit_signature_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureCompositionErrorReturn::Incompatible {
            concrete: SignatureConcrete::Mock,
            disagreements: vec![SignatureCompositionDisagreement::RecoverySupport {
                required: true,
                declared: false,
            },],
        }),
    );
}
// a_recovery_support_disagreement_is_refused_as_incompatible

/// Contract: all five requirements disagreeing together → one `Incompatible`
///   carrying every disagreement in scheme, layer, public-key-length,
///   signature-length, recovery-support order.
/// Arrange: the default deps and payload; the params builder overriding
///   `scheme` with `Secp256k1`, `layer` with `Chain`, `public_key_length`
///   with `33`, `signature_length` with `65`, and `recovery_supported` with
///   `true`.
/// Act:     `admit_signature_composition` once.
/// Assert:  the whole result names `Mock` and its disagreement sequence
///   equals the independently stated `Scheme`, `Layers`, `PublicKeyLength`,
///   `SignatureLength`, and `RecoverySupport` values with declared scheme
///   `Ed25519`, layers `[Handshake]`, lengths `32` and `32`, and no recovery.
#[test]
fn every_disagreement_is_returned_in_requirement_order() {
    // Arrange
    let deps = build_admit_signature_composition_deps(Default::default());
    let params =
        build_admit_signature_composition_params(AdmitSignatureCompositionParamsOverrides {
            scheme: Some(SignatureSchemeIdentifier::Secp256k1),
            layer: Some(SignatureLayer::Chain),
            public_key_length: Some(33),
            signature_length: Some(65),
            recovery_supported: Some(true),
            ..Default::default()
        });
    let payload = build_admit_signature_composition_payload(Default::default());

    // Act
    let result = admit_signature_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AdmitSignatureCompositionErrorReturn::Incompatible {
            concrete: SignatureConcrete::Mock,
            disagreements: vec![
                SignatureCompositionDisagreement::Scheme {
                    required: SignatureSchemeIdentifier::Secp256k1,
                    declared: SignatureSchemeIdentifier::Ed25519,
                },
                SignatureCompositionDisagreement::Layers {
                    required: SignatureLayer::Chain,
                    declared: &[SignatureLayer::Handshake],
                },
                SignatureCompositionDisagreement::PublicKeyLength {
                    required: 33,
                    declared: 32,
                },
                SignatureCompositionDisagreement::SignatureLength {
                    required: 65,
                    declared: 32,
                },
                SignatureCompositionDisagreement::RecoverySupport {
                    required: true,
                    declared: false,
                },
            ],
        }),
    );
}
// every_disagreement_is_returned_in_requirement_order
