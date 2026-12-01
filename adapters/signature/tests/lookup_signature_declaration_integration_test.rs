#![cfg(feature = "mocks")]

use signature::{
    LookupSignatureDeclarationParamsOverrides, SIGNATURE_CONCRETES, SignatureConcrete,
    SignatureLayer, SignatureSchemeIdentifier, build_lookup_signature_declaration_deps,
    build_lookup_signature_declaration_params, build_lookup_signature_declaration_payload,
    lookup_signature_declaration,
};

/// Contract: an outside caller receives the matching complete declaration
///   for every real member and the mock member without supplying or
///   receiving an adapter.
/// Arrange:  the public params builder overriding `concrete` with each
///   member of `SIGNATURE_CONCRETES` in declared order, then with `Mock`;
///   the public fieldless deps and payload builders; the four expected
///   declarations stated as independent field-value tuples.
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
    let expected: [(
        SignatureConcrete,
        SignatureSchemeIdentifier,
        usize,
        usize,
        bool,
        &'static [SignatureLayer],
        u32,
        u32,
    ); 4] = [
        (
            SignatureConcrete::Ed25519,
            SignatureSchemeIdentifier::Ed25519,
            32,
            64,
            false,
            &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
            1,
            1,
        ),
        (
            SignatureConcrete::Secp256k1,
            SignatureSchemeIdentifier::Secp256k1,
            33,
            65,
            true,
            &[SignatureLayer::Chain],
            1,
            1,
        ),
        (
            SignatureConcrete::MlDsa65,
            SignatureSchemeIdentifier::MlDsa65,
            1952,
            3309,
            false,
            &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
            1,
            1,
        ),
        (
            SignatureConcrete::Mock,
            SignatureSchemeIdentifier::Ed25519,
            32,
            32,
            false,
            &[SignatureLayer::Handshake],
            1,
            1,
        ),
    ];

    // Act
    let mut observed = Vec::new();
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
        observed.push((
            success.declaration.concrete,
            success.declaration.scheme,
            success.declaration.public_key_length,
            success.declaration.signature_length,
            success.declaration.recovery_supported,
            success.declaration.layers,
            success.declaration.adapter_version,
            success.declaration.interface_version,
        ));
    }

    // Assert
    assert_eq!(observed.as_slice(), expected.as_slice());
}
// each_identifier_returns_its_declaration_without_constructing_its_member

// Public-surface enumeration: the own entry
//   `each_identifier_returns_its_declaration_without_constructing_its_member`,
//   proven by `each_identifier_returns_its_declaration_without_constructing_its_member`.
