use super::lookup_signature_declaration;
use super::provides::{
    LookupSignatureDeclarationParamsOverrides, build_lookup_signature_declaration_deps,
    build_lookup_signature_declaration_params, build_lookup_signature_declaration_payload,
};
use crate::factory::provides::{SignatureConcrete, SignatureLayer, SignatureSchemeIdentifier};

/// Contract: `SignatureConcrete::Ed25519` → `Ok` with Ed25519's declaration and
///   no adapter constructed.
/// Arrange: `build_lookup_signature_declaration_deps` and
///   `build_lookup_signature_declaration_payload` with no override; the params
///   from `build_lookup_signature_declaration_params` with `concrete`
///   overridden to `SignatureConcrete::Ed25519`; no adapter fixture.
/// Act:     `lookup_signature_declaration` once on the built deps, params, and
///   payload.
/// Assert:  `concrete` equals `SignatureConcrete::Ed25519`, `scheme` equals
///   `SignatureSchemeIdentifier::Ed25519`, `public_key_length` equals `32`,
///   `signature_length` equals `64`, `recovery_supported` is `false`, `layers`
///   equals `[SignatureLayer::Handshake, SignatureLayer::ContentSigning]`,
///   `adapter_version` equals `1`, and `interface_version` equals `1`, each an
///   independent literal.
#[test]
fn ed25519_returns_its_declaration_without_an_adapter() {
    // Arrange
    let deps = build_lookup_signature_declaration_deps(Default::default());
    let params =
        build_lookup_signature_declaration_params(LookupSignatureDeclarationParamsOverrides {
            concrete: Some(SignatureConcrete::Ed25519),
        });
    let payload = build_lookup_signature_declaration_payload(Default::default());

    // Act
    let result = lookup_signature_declaration(&deps, params, payload);

    // Assert
    let Ok(success) = result;
    assert_eq!(success.declaration.concrete, SignatureConcrete::Ed25519);
    assert_eq!(
        success.declaration.scheme,
        SignatureSchemeIdentifier::Ed25519
    );
    assert_eq!(success.declaration.public_key_length, 32);
    assert_eq!(success.declaration.signature_length, 64);
    assert!(!success.declaration.recovery_supported);
    assert_eq!(
        success.declaration.layers,
        &[SignatureLayer::Handshake, SignatureLayer::ContentSigning]
    );
    assert_eq!(success.declaration.adapter_version, 1);
    assert_eq!(success.declaration.interface_version, 1);
}
// ed25519_returns_its_declaration_without_an_adapter

/// Contract: `SignatureConcrete::Secp256k1` → `Ok` with secp256k1's declaration
///   and no adapter constructed.
/// Arrange: the fieldless deps and payload from their builders; the params
///   from `build_lookup_signature_declaration_params` with `concrete`
///   overridden to `SignatureConcrete::Secp256k1`; no adapter fixture.
/// Act:     `lookup_signature_declaration` once.
/// Assert:  `concrete` equals `SignatureConcrete::Secp256k1`, `scheme` equals
///   `SignatureSchemeIdentifier::Secp256k1`, `public_key_length` equals `33`,
///   `signature_length` equals `65`, `recovery_supported` is `true`, `layers`
///   equals `[SignatureLayer::Chain]`, `adapter_version` equals `1`, and
///   `interface_version` equals `1`, each an independent literal.
#[test]
fn secp256k1_returns_its_declaration_without_an_adapter() {
    // Arrange
    let deps = build_lookup_signature_declaration_deps(Default::default());
    let params =
        build_lookup_signature_declaration_params(LookupSignatureDeclarationParamsOverrides {
            concrete: Some(SignatureConcrete::Secp256k1),
        });
    let payload = build_lookup_signature_declaration_payload(Default::default());

    // Act
    let result = lookup_signature_declaration(&deps, params, payload);

    // Assert
    let Ok(success) = result;
    assert_eq!(success.declaration.concrete, SignatureConcrete::Secp256k1);
    assert_eq!(
        success.declaration.scheme,
        SignatureSchemeIdentifier::Secp256k1
    );
    assert_eq!(success.declaration.public_key_length, 33);
    assert_eq!(success.declaration.signature_length, 65);
    assert!(success.declaration.recovery_supported);
    assert_eq!(success.declaration.layers, &[SignatureLayer::Chain]);
    assert_eq!(success.declaration.adapter_version, 1);
    assert_eq!(success.declaration.interface_version, 1);
}
// secp256k1_returns_its_declaration_without_an_adapter

/// Contract: `SignatureConcrete::MlDsa65` → `Ok` with ML-DSA-65's declaration
///   and no adapter constructed.
/// Arrange: the fieldless deps and payload from their builders; the params
///   from `build_lookup_signature_declaration_params` with `concrete`
///   overridden to `SignatureConcrete::MlDsa65`; no adapter fixture.
/// Act:     `lookup_signature_declaration` once.
/// Assert:  `concrete` equals `SignatureConcrete::MlDsa65`, `scheme` equals
///   `SignatureSchemeIdentifier::MlDsa65`, `public_key_length` equals `1952`,
///   `signature_length` equals `3309`, `recovery_supported` is `false`,
///   `layers` equals `[SignatureLayer::Handshake,
///   SignatureLayer::ContentSigning]`, `adapter_version` equals `1`, and
///   `interface_version` equals `1`, each an independent literal.
#[test]
fn ml_dsa_65_returns_its_declaration_without_an_adapter() {
    // Arrange
    let deps = build_lookup_signature_declaration_deps(Default::default());
    let params =
        build_lookup_signature_declaration_params(LookupSignatureDeclarationParamsOverrides {
            concrete: Some(SignatureConcrete::MlDsa65),
        });
    let payload = build_lookup_signature_declaration_payload(Default::default());

    // Act
    let result = lookup_signature_declaration(&deps, params, payload);

    // Assert
    let Ok(success) = result;
    assert_eq!(success.declaration.concrete, SignatureConcrete::MlDsa65);
    assert_eq!(
        success.declaration.scheme,
        SignatureSchemeIdentifier::MlDsa65
    );
    assert_eq!(success.declaration.public_key_length, 1952);
    assert_eq!(success.declaration.signature_length, 3309);
    assert!(!success.declaration.recovery_supported);
    assert_eq!(
        success.declaration.layers,
        &[SignatureLayer::Handshake, SignatureLayer::ContentSigning]
    );
    assert_eq!(success.declaration.adapter_version, 1);
    assert_eq!(success.declaration.interface_version, 1);
}
// ml_dsa_65_returns_its_declaration_without_an_adapter

/// Contract: `SignatureConcrete::Mock` → `Ok` with the mock declaration and no
///   adapter constructed.
/// Arrange: the fieldless deps and payload from their builders; the params
///   from `build_lookup_signature_declaration_params` with `concrete`
///   overridden to `SignatureConcrete::Mock`; no adapter fixture.
/// Act:     `lookup_signature_declaration` once.
/// Assert:  `concrete` equals `SignatureConcrete::Mock`, `scheme` equals
///   `SignatureSchemeIdentifier::Ed25519`, `public_key_length` equals `32`,
///   `signature_length` equals `32`, `recovery_supported` is `false`, `layers`
///   equals `[SignatureLayer::Handshake]`, `adapter_version` equals `1`, and
///   `interface_version` equals `1`, each an independent literal.
#[test]
fn mock_returns_its_independent_declaration_without_an_adapter() {
    // Arrange
    let deps = build_lookup_signature_declaration_deps(Default::default());
    let params =
        build_lookup_signature_declaration_params(LookupSignatureDeclarationParamsOverrides {
            concrete: Some(SignatureConcrete::Mock),
        });
    let payload = build_lookup_signature_declaration_payload(Default::default());

    // Act
    let result = lookup_signature_declaration(&deps, params, payload);

    // Assert
    let Ok(success) = result;
    assert_eq!(success.declaration.concrete, SignatureConcrete::Mock);
    assert_eq!(
        success.declaration.scheme,
        SignatureSchemeIdentifier::Ed25519
    );
    assert_eq!(success.declaration.public_key_length, 32);
    assert_eq!(success.declaration.signature_length, 32);
    assert!(!success.declaration.recovery_supported);
    assert_eq!(success.declaration.layers, &[SignatureLayer::Handshake]);
    assert_eq!(success.declaration.adapter_version, 1);
    assert_eq!(success.declaration.interface_version, 1);
}
// mock_returns_its_independent_declaration_without_an_adapter
