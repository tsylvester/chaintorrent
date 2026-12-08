#![cfg(feature = "mocks")]

use signature::{
    LookupSignatureDeclarationParamsOverrides, SIGNATURE_CONCRETES, SignatureConcrete,
    SignatureDeclaration, SignatureLayer, SignatureSchemeIdentifier,
    build_lookup_signature_declaration_deps, build_lookup_signature_declaration_params,
    build_lookup_signature_declaration_payload, lookup_signature_declaration,
};

/// Contract: an outside caller receives the matching complete declaration
///   for every real member and the mock member without supplying or
///   receiving an adapter.
/// Arrange:  the public params builder overriding `concrete` with each
///   member of `SIGNATURE_CONCRETES` in declared order, then with `Mock`;
///   the public fieldless deps and payload builders; the four expected
///   declarations stated as independent `SignatureDeclaration` literals.
/// Act:      `lookup_signature_declaration` once per arranged member
///   through the crate's public surface.
/// Assert:   every complete declaration equals the independent field values
///   stated in `test.rs`; no result contains an adapter.
/// Boundary: the crate's public `lookup_signature_declaration` route to the
///   concrete interface constants and the factory mock's independent
///   declaration constant.
/// Mocked:   no collaborator is mocked; only the official parameter, deps,
///   and payload builders arrange the call, and the mock branch reads the
///   independent mock declaration.
#[test]
fn each_identifier_returns_its_declaration_without_constructing_its_member() {
    // Arrange
    let deps = build_lookup_signature_declaration_deps(Default::default());
    let expected: [SignatureDeclaration; 4] = [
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
    let mut observed: Vec<SignatureDeclaration> = Vec::new();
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
        observed.push(success.declaration);
    }

    // Assert
    assert_eq!(observed.as_slice(), expected.as_slice());
}
// each_identifier_returns_its_declaration_without_constructing_its_member

// Public-surface enumeration: the own entry
//   `each_identifier_returns_its_declaration_without_constructing_its_member`,
//   proven by `each_identifier_returns_its_declaration_without_constructing_its_member`.
