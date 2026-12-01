use super::lookup_signature_declaration;
use super::provides::{
    LookupSignatureDeclarationParamsOverrides, build_lookup_signature_declaration_deps,
    build_lookup_signature_declaration_params, build_lookup_signature_declaration_payload,
};
use crate::factory::provides::{
    SIGNATURE_CONCRETES, SignatureConcrete, SignatureDeclaration, SignatureLayer,
    SignatureSchemeIdentifier,
};

/// Contract: every real member and the mock member returns its own complete
///   declaration without an adapter instance.
/// Arrange: the params from `build_lookup_signature_declaration_params` with
///   `concrete` overridden to each member of `SIGNATURE_CONCRETES` in declared
///   order, then to `SignatureConcrete::Mock`; the fieldless deps and payload
///   from their builders; the four expected declarations stated as
///   independent literals.
/// Act:     `lookup_signature_declaration` once per arranged member through
///   the crate-internal path.
/// Assert:  the four complete declarations equal the independent Ed25519,
///   secp256k1, ML-DSA-65, and mock declarations; no member is skipped and no
///   adapter is constructed.
/// Boundary: `lookup_signature_declaration` to the concrete interface
///   constants and the factory mock's declaration constant, with no
///   outer-edge collaborator.
/// Mocked:  no collaborator is mocked; the mock branch reads only the
///   independent declaration authored by `signature/ed25519`.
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
    let mut declarations = Vec::new();
    for member in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain([SignatureConcrete::Mock])
    {
        let params =
            build_lookup_signature_declaration_params(LookupSignatureDeclarationParamsOverrides {
                concrete: Some(member),
            });
        let payload = build_lookup_signature_declaration_payload(Default::default());
        let result = lookup_signature_declaration(&deps, params, payload);
        let Ok(success) = result;
        declarations.push(success.declaration);
    }

    // Assert
    assert_eq!(declarations.as_slice(), expected.as_slice());
}
// each_identifier_returns_its_declaration_without_constructing_its_member
