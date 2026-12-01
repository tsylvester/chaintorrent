use super::provides::{
    SIGNATURE_CONCRETES, SIGNATURE_LAYERS, SIGNATURE_SCHEME_IDENTIFIERS, SignatureConcrete,
    SignatureConcreteConstructorParamsOverrides, SignatureConcreteOverrides,
    SignatureConcreteTryNewErrorReturn, SignatureLayer, SignatureLayerConstructorParamsOverrides,
    SignatureLayerTryNewErrorReturn, SignatureSchemeIdentifier,
    SignatureSchemeIdentifierConstructorParamsOverrides,
    SignatureSchemeIdentifierTryNewErrorReturn, build_signature_concrete,
    build_signature_concrete_constructor_params, build_signature_layer_constructor_params,
    build_signature_scheme_identifier_constructor_params,
};

/// Contract: `SIGNATURE_CONCRETES` holds `Ed25519`, `Secp256k1`, and
///   `MlDsa65`, `SIGNATURE_SCHEME_IDENTIFIERS` holds `Ed25519`, `Secp256k1`,
///   and `MlDsa65` with `wire_code()` `1`, `2`, and `3`, and
///   `SIGNATURE_LAYERS` holds `Handshake`, `ContentSigning`, and `Chain`,
///   every `name()` spelling distinct, no mock member in a real set; each
///   `try_new` admits every declared spelling and refuses unknown text with
///   the complete `Unknown { text }` error; `SignatureConcrete::try_new`
///   refuses `mock`; `build_signature_concrete` returns each real member's
///   settings-free selection.
/// Collaborators: `SignatureConcrete::try_new`,
///   `SignatureSchemeIdentifier::try_new`, `SignatureLayer::try_new`, each
///   member's `name()` and `wire_code()`, and `build_signature_concrete`,
///   all running for real; fixtures
///   `build_signature_concrete_constructor_params`,
///   `build_signature_scheme_identifier_constructor_params`, and
///   `build_signature_layer_constructor_params`.
/// Arrange: each member's `name()` through
///   `build_signature_concrete_constructor_params`,
///   `build_signature_scheme_identifier_constructor_params`, and
///   `build_signature_layer_constructor_params` overriding `text`, and one
///   `text` no member spells.
/// Act:     read `SIGNATURE_CONCRETES`, `SIGNATURE_SCHEME_IDENTIFIERS`,
///   `SIGNATURE_LAYERS`, each member's `name()`, and each
///   `SignatureSchemeIdentifier`'s `wire_code()`; each `try_new` over each
///   declared spelling and over the unknown text; `build_signature_concrete`
///   over each member of `SIGNATURE_CONCRETES` with
///   `SignatureConcreteOverrides::default()`.
/// Assert:  each declared set equals its members in order, the spellings
///   `ed25519`, `secp256k1`, `ml_dsa_65`, `handshake`, `content_signing`,
///   and `chain` are distinct and `mock` appears in no real set, the wire
///   codes are `1`, `2`, and `3`, each `try_new` over a member's spelling
///   returns `Ok` of that member and over the unknown text the whole
///   `Unknown { text }` error, `SignatureConcrete::try_new` over `mock`
///   returns the whole `Unknown { text }` error carrying `mock`, and
///   `build_signature_concrete` returns each member for the member of the
///   same name, each expectation an independent literal.
#[test]
fn declared_sets_and_try_new_cover_the_real_members() {
    // Arrange
    let unknown_text = "not_a_member".to_string();

    // Assert
    assert_eq!(
        SIGNATURE_CONCRETES,
        [
            SignatureConcrete::Ed25519,
            SignatureConcrete::Secp256k1,
            SignatureConcrete::MlDsa65,
        ],
    );
    assert_eq!(
        SIGNATURE_SCHEME_IDENTIFIERS,
        [
            SignatureSchemeIdentifier::Ed25519,
            SignatureSchemeIdentifier::Secp256k1,
            SignatureSchemeIdentifier::MlDsa65,
        ],
    );
    assert_eq!(
        SIGNATURE_LAYERS,
        [
            SignatureLayer::Handshake,
            SignatureLayer::ContentSigning,
            SignatureLayer::Chain,
        ],
    );
    assert_eq!(SIGNATURE_CONCRETES[0].name(), "ed25519");
    assert_eq!(SIGNATURE_CONCRETES[1].name(), "secp256k1");
    assert_eq!(SIGNATURE_CONCRETES[2].name(), "ml_dsa_65");
    assert_eq!(SIGNATURE_SCHEME_IDENTIFIERS[0].name(), "ed25519");
    assert_eq!(SIGNATURE_SCHEME_IDENTIFIERS[1].name(), "secp256k1");
    assert_eq!(SIGNATURE_SCHEME_IDENTIFIERS[2].name(), "ml_dsa_65");
    assert_eq!(SIGNATURE_LAYERS[0].name(), "handshake");
    assert_eq!(SIGNATURE_LAYERS[1].name(), "content_signing");
    assert_eq!(SIGNATURE_LAYERS[2].name(), "chain");
    assert_eq!(SIGNATURE_SCHEME_IDENTIFIERS[0].wire_code(), 1);
    assert_eq!(SIGNATURE_SCHEME_IDENTIFIERS[1].wire_code(), 2);
    assert_eq!(SIGNATURE_SCHEME_IDENTIFIERS[2].wire_code(), 3);

    for member in SIGNATURE_CONCRETES {
        assert_eq!(
            SignatureConcrete::try_new(build_signature_concrete_constructor_params(
                SignatureConcreteConstructorParamsOverrides {
                    text: Some(member.name().to_string()),
                },
            )),
            Ok(*member),
        );
    }
    for member in SIGNATURE_SCHEME_IDENTIFIERS {
        assert_eq!(
            SignatureSchemeIdentifier::try_new(
                build_signature_scheme_identifier_constructor_params(
                    SignatureSchemeIdentifierConstructorParamsOverrides {
                        text: Some(member.name().to_string()),
                    },
                ),
            ),
            Ok(*member),
        );
    }
    for member in SIGNATURE_LAYERS {
        assert_eq!(
            SignatureLayer::try_new(build_signature_layer_constructor_params(
                SignatureLayerConstructorParamsOverrides {
                    text: Some(member.name().to_string()),
                },
            )),
            Ok(*member),
        );
    }
    assert_eq!(
        SignatureConcrete::try_new(build_signature_concrete_constructor_params(
            SignatureConcreteConstructorParamsOverrides {
                text: Some(unknown_text.clone()),
            },
        )),
        Err(SignatureConcreteTryNewErrorReturn::Unknown {
            text: unknown_text.clone(),
        }),
    );
    assert_eq!(
        SignatureSchemeIdentifier::try_new(build_signature_scheme_identifier_constructor_params(
            SignatureSchemeIdentifierConstructorParamsOverrides {
                text: Some(unknown_text.clone()),
            },
        ),),
        Err(SignatureSchemeIdentifierTryNewErrorReturn::Unknown {
            text: unknown_text.clone(),
        }),
    );
    assert_eq!(
        SignatureLayer::try_new(build_signature_layer_constructor_params(
            SignatureLayerConstructorParamsOverrides {
                text: Some(unknown_text.clone()),
            },
        )),
        Err(SignatureLayerTryNewErrorReturn::Unknown {
            text: unknown_text.clone(),
        }),
    );
    assert_eq!(
        SignatureConcrete::try_new(build_signature_concrete_constructor_params(
            SignatureConcreteConstructorParamsOverrides {
                text: Some("mock".to_string()),
            },
        )),
        Err(SignatureConcreteTryNewErrorReturn::Unknown {
            text: "mock".to_string(),
        }),
    );

    for member in SIGNATURE_CONCRETES {
        assert_eq!(
            build_signature_concrete(*member, SignatureConcreteOverrides),
            *member,
        );
    }
}
// declared_sets_and_try_new_cover_the_real_members
