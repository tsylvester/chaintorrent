#![cfg(feature = "mocks")]
#![allow(clippy::expect_used)]

use domain::{Secret, build_secret};
use random::{
    CreateRandomSourceParamsOverrides, MockIRandomSourceAdapterFailureMode, RandomSourceKind,
    build_create_random_source_params,
};
use serde_json::Value;
use signature::{
    AdmitSignatureCompositionDepsOverrides, AdmitSignatureCompositionErrorReturn,
    AdmitSignatureSelectionParamsOverrides, ConsumeSignatureParams, ConsumeSignaturePayload,
    CreateSignatureDepsOverrides, CreateSignatureErrorReturn, CreateSignatureParamsOverrides,
    ISignatureAdapter, ISignatureConsumer, SIGNATURE_CONCRETES, SIGNATURE_INTERFACE_VERSION,
    SignErrorReturn, SignatureCompositionDisagreement, SignatureConcrete, SignatureDeclaration,
    SignatureLayer, SignatureSchemeIdentifier, admit_signature_composition,
    admit_signature_selection, build_admit_signature_composition_deps,
    build_admit_signature_selection_deps, build_admit_signature_selection_params,
    build_create_signature_deps, build_create_signature_params, build_create_signature_payload,
    build_sign_params, build_sign_payload, create_signature, lookup_signature_declaration,
};

/// Contract: entry `every_selection_is_constructed_as_the_concrete_it_names`,
///   absorbing `signature/admit_signature_selection`'s
///   `every_admitted_signature_selection_declares_the_member_it_names`; given
///   a member's admitted selection, `create_signature` hands the consumer
///   the concrete the selection names and the declaration the admission
///   resolved → `Ok` whose output is that declaration, the associated
///   types' `type_name` paths, and the member's signature of a 31-byte
///   message under the `FillBytesRefused` selection.
/// Collaborators: the real public `admit_signature_selection`, the real
///   public `admit_signature_composition` over a deps carrying the real
///   public `lookup_signature_declaration`, the arm's `try_new` — for
///   `MlDsa65` inside `create_random_source`'s consumer — and
///   `consume_signature` calling the handed adapter's `sign`; fixtures
///   `build_admit_signature_selection_deps`,
///   `build_admit_signature_selection_params`,
///   `build_admit_signature_composition_deps`,
///   `build_create_signature_deps`, `build_create_signature_params`,
///   `build_create_signature_payload`, `build_create_random_source_params`,
///   `build_secret`, `build_sign_params`, and `build_sign_payload`.
/// Arrange: `Consumer` holding a borrowed `Secret<Vec<u8>>` and a borrowed
///   message, with `type Output = (SignatureDeclaration, &'static str,
///   &'static str, Result<(), SignErrorReturn>)` and `consume_signature`
///   returning the declaration, both associated types' `type_name` paths,
///   and the adapter's `sign` result with its success value replaced by
///   `()`; `build_secret` over
///   the 32 bytes `01` through `20`, the message the 31 bytes `01` through
///   `1F`; `random_source` selecting `FillBytesRefused` for every case;
///   every member of `SIGNATURE_CONCRETES` in turn, its selection obtained
///   through public `admit_signature_selection` over `Value::Null`.
/// Act:     `create_signature(&deps, params, payload)` per member.
/// Assert:  the declaration field equals the member's whole declaration
///   literal by `assert_eq!`; the type-name fields equal the concrete's
///   `type_name` paths — `Ed25519`'s
///   `signature::ed25519::interface::Ed25519PublicKey` and
///   `signature::ed25519::interface::Ed25519Signature`, `Secp256k1`'s
///   `signature::secp256k1::interface::Secp256k1PublicKey` and
///   `signature::secp256k1::interface::Secp256k1Signature`, `MlDsa65`'s
///   `signature::ml_dsa_65::interface::MlDsa65PublicKey` and
///   `signature::ml_dsa_65::interface::MlDsa65Signature` — and the
///   signature field satisfies `matches!(signature, Ok(()))` for
///   `Ed25519`, `matches!(signature, Err(SignErrorReturn::
///   MessageLength { expected: 32, actual: 31 }))` for `Secp256k1`, and
///   `matches!(signature, Err(SignErrorReturn::MlDsa65(_)))` for `MlDsa65`.
/// Boundary: the public `create_signature`; the real chain is
///   `admit_signature_selection`, `create_signature`,
///   `admit_signature_composition`, `lookup_signature_declaration` inside
///   its deps, the arm's `try_new` — for `MlDsa65` inside
///   `create_random_source`'s consumer — `consume_signature`, and `sign`.
/// Mocked:  only the selected random outer edge, the `FillBytesRefused`
///   source selected in `params.random_source`.
#[test]
fn every_selection_is_constructed_as_the_concrete_it_names() {
    // Arrange
    struct Consumer<'a> {
        secret: &'a Secret<Vec<u8>>,
        message: &'a [u8],
    }

    impl ISignatureConsumer for Consumer<'_> {
        type Output = (
            SignatureDeclaration,
            &'static str,
            &'static str,
            Result<(), SignErrorReturn>,
        );

        fn consume_signature<S: ISignatureAdapter>(
            &self,
            _params: ConsumeSignatureParams,
            payload: ConsumeSignaturePayload<S>,
        ) -> Self::Output {
            (
                payload.declaration,
                core::any::type_name::<S::PublicKey>(),
                core::any::type_name::<S::Signature>(),
                payload
                    .adapter
                    .sign(
                        build_sign_params(Default::default()),
                        build_sign_payload(self.secret, self.message, Default::default()),
                    )
                    .map(|_| ()),
            )
        }
    }

    let secret = build_secret(
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ],
        Default::default(),
    );
    let message: &[u8] = &[
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F,
    ];
    let deps = build_create_signature_deps(
        Consumer {
            secret: &secret,
            message,
        },
        CreateSignatureDepsOverrides {
            admit_signature_composition: Some(admit_signature_composition),
            admit_signature_composition_deps: Some(build_admit_signature_composition_deps(
                AdmitSignatureCompositionDepsOverrides {
                    lookup_signature_declaration: Some(lookup_signature_declaration),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    for member in SIGNATURE_CONCRETES.iter().copied() {
        let selection = admit_signature_selection(
            &build_admit_signature_selection_deps(Default::default()),
            build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
                concrete: Some(member),
                ..Default::default()
            }),
            Value::Null,
        )
        .expect("every real member's selection is admitted")
        .selection;
        let (
            scheme,
            layer,
            public_key_length,
            signature_length,
            recovery_supported,
            declaration,
            key_type_name,
            signature_type_name,
        ) = match member {
            SignatureConcrete::Ed25519 => (
                SignatureSchemeIdentifier::Ed25519,
                SignatureLayer::Handshake,
                32,
                64,
                false,
                SignatureDeclaration {
                    concrete: SignatureConcrete::Ed25519,
                    scheme: SignatureSchemeIdentifier::Ed25519,
                    public_key_length: 32,
                    signature_length: 64,
                    recovery_supported: false,
                    layers: &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
                    adapter_version: 1,
                    interface_version: SIGNATURE_INTERFACE_VERSION,
                },
                "signature::ed25519::interface::Ed25519PublicKey",
                "signature::ed25519::interface::Ed25519Signature",
            ),
            SignatureConcrete::Secp256k1 => (
                SignatureSchemeIdentifier::Secp256k1,
                SignatureLayer::Chain,
                33,
                65,
                true,
                SignatureDeclaration {
                    concrete: SignatureConcrete::Secp256k1,
                    scheme: SignatureSchemeIdentifier::Secp256k1,
                    public_key_length: 33,
                    signature_length: 65,
                    recovery_supported: true,
                    layers: &[SignatureLayer::Chain],
                    adapter_version: 1,
                    interface_version: SIGNATURE_INTERFACE_VERSION,
                },
                "signature::secp256k1::interface::Secp256k1PublicKey",
                "signature::secp256k1::interface::Secp256k1Signature",
            ),
            SignatureConcrete::MlDsa65 => (
                SignatureSchemeIdentifier::MlDsa65,
                SignatureLayer::Handshake,
                1952,
                3309,
                false,
                SignatureDeclaration {
                    concrete: SignatureConcrete::MlDsa65,
                    scheme: SignatureSchemeIdentifier::MlDsa65,
                    public_key_length: 1952,
                    signature_length: 3309,
                    recovery_supported: false,
                    layers: &[SignatureLayer::Handshake, SignatureLayer::ContentSigning],
                    adapter_version: 1,
                    interface_version: SIGNATURE_INTERFACE_VERSION,
                },
                "signature::ml_dsa_65::interface::MlDsa65PublicKey",
                "signature::ml_dsa_65::interface::MlDsa65Signature",
            ),
            SignatureConcrete::Mock => continue,
        };
        let params = build_create_signature_params(CreateSignatureParamsOverrides {
            concrete: Some(selection),
            scheme: Some(scheme),
            layer: Some(layer),
            public_key_length: Some(public_key_length),
            signature_length: Some(signature_length),
            recovery_supported: Some(recovery_supported),
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::Mock(
                        MockIRandomSourceAdapterFailureMode::FillBytesRefused,
                    )),
                    ..Default::default()
                },
            )),
        });
        let payload = build_create_signature_payload(Default::default());

        // Act
        let result = create_signature(&deps, params, payload);

        // Assert
        let (declared, observed_key_type_name, observed_signature_type_name, signature) = result
            .expect("every member's admitted selection constructs its concrete")
            .output;
        assert_eq!(declared, declaration);
        assert_eq!(observed_key_type_name, key_type_name);
        assert_eq!(observed_signature_type_name, signature_type_name);
        match member {
            SignatureConcrete::Ed25519 => {
                assert!(matches!(signature, Ok(())));
            }
            SignatureConcrete::Secp256k1 => {
                assert!(matches!(
                    signature,
                    Err(SignErrorReturn::MessageLength {
                        expected: 32,
                        actual: 31
                    }),
                ));
            }
            SignatureConcrete::MlDsa65 => {
                assert!(matches!(signature, Err(SignErrorReturn::MlDsa65(_))));
            }
            SignatureConcrete::Mock => {}
        }
    }
}
// every_selection_is_constructed_as_the_concrete_it_names

/// Contract: entry
///   `every_member_refuses_a_substituted_scheme_before_construction`;
///   `create_signature` with a member's admitted selection and its `scheme`
///   requirement substituted by another real member's scheme returns
///   `Err(CreateSignatureErrorReturn::Composition(Incompatible))` naming
///   the member and its scheme disagreement before construction.
/// Collaborators: the real public `admit_signature_selection`, the real
///   public `admit_signature_composition` over a deps carrying the real
///   public `lookup_signature_declaration`, ending at the typed refusal;
///   the block-local `Consumer` in `deps`, never called; fixtures
///   `build_admit_signature_selection_deps`,
///   `build_admit_signature_selection_params`,
///   `build_admit_signature_composition_deps`,
///   `build_create_signature_deps`, `build_create_signature_params`,
///   `build_create_signature_payload`, and
///   `build_create_random_source_params`.
/// Arrange: as the private block of the same name over
///   `SIGNATURE_CONCRETES`, each member's selection obtained through public
///   `admit_signature_selection` and its `scheme` override at a sibling
///   member's scheme — `Secp256k1` for `Ed25519`, `Ed25519` for
///   `Secp256k1`, and `Ed25519` for `MlDsa65` — every other requirement at
///   the member's declared value.
/// Act:     `create_signature(&deps, params, payload)` per member.
/// Assert:  as the private block of the same name, the whole
///   `Err(CreateSignatureErrorReturn::Composition(..))` wrapping
///   `Incompatible` naming the member and carrying its scheme disagreement
///   alone by `assert_eq!`.
/// Boundary: the public `create_signature`; the real chain is
///   `admit_signature_selection`, `create_signature`,
///   `admit_signature_composition`, and `lookup_signature_declaration`
///   inside its deps, ending at the typed refusal.
/// Mocked:  none; the random selection in `params.random_source` is never
///   reached.
#[test]
fn every_member_refuses_a_substituted_scheme_before_construction() {
    // Arrange
    struct Consumer;

    impl ISignatureConsumer for Consumer {
        type Output = ();

        fn consume_signature<S: ISignatureAdapter>(
            &self,
            _params: ConsumeSignatureParams,
            _payload: ConsumeSignaturePayload<S>,
        ) -> Self::Output {
        }
    }

    let deps = build_create_signature_deps(
        Consumer,
        CreateSignatureDepsOverrides {
            admit_signature_composition: Some(admit_signature_composition),
            admit_signature_composition_deps: Some(build_admit_signature_composition_deps(
                AdmitSignatureCompositionDepsOverrides {
                    lookup_signature_declaration: Some(lookup_signature_declaration),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    for member in SIGNATURE_CONCRETES.iter().copied() {
        let selection = admit_signature_selection(
            &build_admit_signature_selection_deps(Default::default()),
            build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
                concrete: Some(member),
                ..Default::default()
            }),
            Value::Null,
        )
        .expect("every real member's selection is admitted")
        .selection;
        let (scheme, layer, public_key_length, signature_length, recovery_supported, expected) =
            match member {
                SignatureConcrete::Ed25519 => (
                    SignatureSchemeIdentifier::Secp256k1,
                    SignatureLayer::Handshake,
                    32,
                    64,
                    false,
                    AdmitSignatureCompositionErrorReturn::Incompatible {
                        concrete: SignatureConcrete::Ed25519,
                        disagreements: vec![SignatureCompositionDisagreement::Scheme {
                            required: SignatureSchemeIdentifier::Secp256k1,
                            declared: SignatureSchemeIdentifier::Ed25519,
                        }],
                    },
                ),
                SignatureConcrete::Secp256k1 => (
                    SignatureSchemeIdentifier::Ed25519,
                    SignatureLayer::Chain,
                    33,
                    65,
                    true,
                    AdmitSignatureCompositionErrorReturn::Incompatible {
                        concrete: SignatureConcrete::Secp256k1,
                        disagreements: vec![SignatureCompositionDisagreement::Scheme {
                            required: SignatureSchemeIdentifier::Ed25519,
                            declared: SignatureSchemeIdentifier::Secp256k1,
                        }],
                    },
                ),
                SignatureConcrete::MlDsa65 => (
                    SignatureSchemeIdentifier::Ed25519,
                    SignatureLayer::Handshake,
                    1952,
                    3309,
                    false,
                    AdmitSignatureCompositionErrorReturn::Incompatible {
                        concrete: SignatureConcrete::MlDsa65,
                        disagreements: vec![SignatureCompositionDisagreement::Scheme {
                            required: SignatureSchemeIdentifier::Ed25519,
                            declared: SignatureSchemeIdentifier::MlDsa65,
                        }],
                    },
                ),
                SignatureConcrete::Mock => continue,
            };
        let params = build_create_signature_params(CreateSignatureParamsOverrides {
            concrete: Some(selection),
            scheme: Some(scheme),
            layer: Some(layer),
            public_key_length: Some(public_key_length),
            signature_length: Some(signature_length),
            recovery_supported: Some(recovery_supported),
            random_source: Some(build_create_random_source_params(
                CreateRandomSourceParamsOverrides {
                    kind: Some(RandomSourceKind::Mock(
                        MockIRandomSourceAdapterFailureMode::FillBytesRefused,
                    )),
                    ..Default::default()
                },
            )),
        });
        let payload = build_create_signature_payload(Default::default());

        // Act
        let result = create_signature(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(CreateSignatureErrorReturn::Composition(expected)),
        );
    }
}
// every_member_refuses_a_substituted_scheme_before_construction

/// Contract: entry
///   `every_concrete_refuses_a_secret_key_of_the_wrong_length_with_the_
///   family_flavor`; `sign` under a secret key of 31 and 33 bytes returns
///   `Err(SignErrorReturn::SecretKeyLength { expected: 32, actual })`, and
///   under 32 bytes returns `Ok`.
/// Collaborators: the real public `admit_signature_selection`, the real
///   public `admit_signature_composition` over a deps carrying the real
///   public `lookup_signature_declaration`, the arm's `try_new` — for
///   `MlDsa65` inside `create_random_source`'s consumer — and
///   `consume_signature` calling the handed adapter's `sign`; fixtures
///   `build_admit_signature_selection_deps`,
///   `build_admit_signature_selection_params`,
///   `build_admit_signature_composition_deps`,
///   `build_create_signature_deps`, `build_create_signature_params`,
///   `build_create_signature_payload`, `build_create_random_source_params`,
///   `build_secret`, `build_sign_params`, and `build_sign_payload`.
/// Arrange: as the private block of the same name over
///   `SIGNATURE_CONCRETES`, each member's selection obtained through public
///   `admit_signature_selection`, `random_source` at
///   `build_create_random_source_params(Default::default())`, the
///   succeeding mock source, `build_secret` over each key length from a
///   literal vector, and the message the 32 bytes `01` through `20`.
/// Act:     `create_signature(&deps, params, payload)` per member and key
///   length.
/// Assert:  as the private block of the same name, each by exhaustive
///   `matches!` — `SecretKeyLength { expected: 32, actual: 31 }` for the
///   31-byte key, `SecretKeyLength { expected: 32, actual: 33 }` for the
///   33-byte key, and `Ok(())` for the 32-byte key.
/// Boundary: the public `create_signature`; the real chain is
///   `admit_signature_selection`, `create_signature`,
///   `admit_signature_composition`, `lookup_signature_declaration` inside
///   its deps, the arm's `try_new` — for `MlDsa65` inside
///   `create_random_source`'s consumer — `consume_signature`, and `sign`.
/// Mocked:  only the selected random outer edge, the succeeding mock
///   source.
#[test]
fn every_concrete_refuses_a_secret_key_of_the_wrong_length_with_the_family_flavor() {
    // Arrange
    struct Consumer<'a> {
        secret: &'a Secret<Vec<u8>>,
        message: &'a [u8],
    }

    impl ISignatureConsumer for Consumer<'_> {
        type Output = Result<(), SignErrorReturn>;

        fn consume_signature<S: ISignatureAdapter>(
            &self,
            _params: ConsumeSignatureParams,
            payload: ConsumeSignaturePayload<S>,
        ) -> Self::Output {
            payload
                .adapter
                .sign(
                    build_sign_params(Default::default()),
                    build_sign_payload(self.secret, self.message, Default::default()),
                )
                .map(|_| ())
        }
    }

    let message: &[u8] = &[
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20,
    ];

    for member in SIGNATURE_CONCRETES.iter().copied() {
        let selection = admit_signature_selection(
            &build_admit_signature_selection_deps(Default::default()),
            build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
                concrete: Some(member),
                ..Default::default()
            }),
            Value::Null,
        )
        .expect("every real member's selection is admitted")
        .selection;
        let (scheme, layer, public_key_length, signature_length, recovery_supported) = match member
        {
            SignatureConcrete::Ed25519 => (
                SignatureSchemeIdentifier::Ed25519,
                SignatureLayer::Handshake,
                32,
                64,
                false,
            ),
            SignatureConcrete::Secp256k1 => (
                SignatureSchemeIdentifier::Secp256k1,
                SignatureLayer::Chain,
                33,
                65,
                true,
            ),
            SignatureConcrete::MlDsa65 => (
                SignatureSchemeIdentifier::MlDsa65,
                SignatureLayer::Handshake,
                1952,
                3309,
                false,
            ),
            SignatureConcrete::Mock => continue,
        };
        let params = || {
            build_create_signature_params(CreateSignatureParamsOverrides {
                concrete: Some(selection),
                scheme: Some(scheme),
                layer: Some(layer),
                public_key_length: Some(public_key_length),
                signature_length: Some(signature_length),
                recovery_supported: Some(recovery_supported),
                random_source: Some(build_create_random_source_params(Default::default())),
            })
        };

        // Act
        let secret = build_secret(
            vec![
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F,
            ],
            Default::default(),
        );
        let deps = build_create_signature_deps(
            Consumer {
                secret: &secret,
                message,
            },
            CreateSignatureDepsOverrides {
                admit_signature_composition: Some(admit_signature_composition),
                admit_signature_composition_deps: Some(build_admit_signature_composition_deps(
                    AdmitSignatureCompositionDepsOverrides {
                        lookup_signature_declaration: Some(lookup_signature_declaration),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let output = create_signature(
            &deps,
            params(),
            build_create_signature_payload(Default::default()),
        )
        .expect("every member's admitted selection constructs its concrete")
        .output;

        // Assert
        assert!(matches!(
            output,
            Err(SignErrorReturn::SecretKeyLength {
                expected: 32,
                actual: 31
            }),
        ));

        // Act
        let secret = build_secret(
            vec![
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F, 0x20, 0x21,
            ],
            Default::default(),
        );
        let deps = build_create_signature_deps(
            Consumer {
                secret: &secret,
                message,
            },
            CreateSignatureDepsOverrides {
                admit_signature_composition: Some(admit_signature_composition),
                admit_signature_composition_deps: Some(build_admit_signature_composition_deps(
                    AdmitSignatureCompositionDepsOverrides {
                        lookup_signature_declaration: Some(lookup_signature_declaration),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let output = create_signature(
            &deps,
            params(),
            build_create_signature_payload(Default::default()),
        )
        .expect("every member's admitted selection constructs its concrete")
        .output;

        // Assert
        assert!(matches!(
            output,
            Err(SignErrorReturn::SecretKeyLength {
                expected: 32,
                actual: 33
            }),
        ));

        // Act
        let secret = build_secret(
            vec![
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F, 0x20,
            ],
            Default::default(),
        );
        let deps = build_create_signature_deps(
            Consumer {
                secret: &secret,
                message,
            },
            CreateSignatureDepsOverrides {
                admit_signature_composition: Some(admit_signature_composition),
                admit_signature_composition_deps: Some(build_admit_signature_composition_deps(
                    AdmitSignatureCompositionDepsOverrides {
                        lookup_signature_declaration: Some(lookup_signature_declaration),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let output = create_signature(
            &deps,
            params(),
            build_create_signature_payload(Default::default()),
        )
        .expect("every member's admitted selection constructs its concrete")
        .output;

        // Assert
        assert!(matches!(output, Ok(())));
    }
}
// every_concrete_refuses_a_secret_key_of_the_wrong_length_with_the_family_flavor

/// Contract: entry `every_concrete_leaves_the_borrowed_secret_key_intact`;
///   after `sign` on the handed adapter returns `Ok`, the borrowed
///   secret's `expose()` equals the bytes it held before the call.
/// Collaborators: the real public `admit_signature_selection`, the real
///   public `admit_signature_composition` over a deps carrying the real
///   public `lookup_signature_declaration`, the arm's `try_new` — for
///   `MlDsa65` inside `create_random_source`'s consumer — and
///   `consume_signature` calling the handed adapter's `sign`, with
///   `Secret::expose` reading the result; fixtures
///   `build_admit_signature_selection_deps`,
///   `build_admit_signature_selection_params`,
///   `build_admit_signature_composition_deps`,
///   `build_create_signature_deps`, `build_create_signature_params`,
///   `build_create_signature_payload`, `build_create_random_source_params`,
///   `build_secret`, `build_sign_params`, and `build_sign_payload`.
/// Arrange: as the private block of the same name over
///   `SIGNATURE_CONCRETES`, each member's selection obtained through
///   public `admit_signature_selection`, `build_secret` over the 32 bytes
///   `01` through `20` from a literal vector, the message the 32 bytes `01`
///   through `20`, and `random_source` at
///   `build_create_random_source_params(Default::default())`, the
///   succeeding mock source.
/// Act:     `create_signature(&deps, params, payload)` per member.
/// Assert:  as the private block of the same name — `matches!(output,
///   Ok(()))` per member and `secret.expose()` equal to the literal vector
///   by `assert_eq!`.
/// Boundary: the public `create_signature`; the real chain is
///   `admit_signature_selection`, `create_signature`,
///   `admit_signature_composition`, `lookup_signature_declaration` inside
///   its deps, the arm's `try_new` — for `MlDsa65` inside
///   `create_random_source`'s consumer — `consume_signature`, and `sign`,
///   with `Secret::expose` reading the result.
/// Mocked:  only the selected random outer edge, the succeeding mock
///   source.
#[test]
fn every_concrete_leaves_the_borrowed_secret_key_intact() {
    // Arrange
    struct Consumer<'a> {
        secret: &'a Secret<Vec<u8>>,
        message: &'a [u8],
    }

    impl ISignatureConsumer for Consumer<'_> {
        type Output = Result<(), SignErrorReturn>;

        fn consume_signature<S: ISignatureAdapter>(
            &self,
            _params: ConsumeSignatureParams,
            payload: ConsumeSignaturePayload<S>,
        ) -> Self::Output {
            payload
                .adapter
                .sign(
                    build_sign_params(Default::default()),
                    build_sign_payload(self.secret, self.message, Default::default()),
                )
                .map(|_| ())
        }
    }

    let secret = build_secret(
        vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ],
        Default::default(),
    );
    let message: &[u8] = &[
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F, 0x20,
    ];
    let deps = build_create_signature_deps(
        Consumer {
            secret: &secret,
            message,
        },
        CreateSignatureDepsOverrides {
            admit_signature_composition: Some(admit_signature_composition),
            admit_signature_composition_deps: Some(build_admit_signature_composition_deps(
                AdmitSignatureCompositionDepsOverrides {
                    lookup_signature_declaration: Some(lookup_signature_declaration),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    for member in SIGNATURE_CONCRETES.iter().copied() {
        let selection = admit_signature_selection(
            &build_admit_signature_selection_deps(Default::default()),
            build_admit_signature_selection_params(AdmitSignatureSelectionParamsOverrides {
                concrete: Some(member),
                ..Default::default()
            }),
            Value::Null,
        )
        .expect("every real member's selection is admitted")
        .selection;
        let (scheme, layer, public_key_length, signature_length, recovery_supported) = match member
        {
            SignatureConcrete::Ed25519 => (
                SignatureSchemeIdentifier::Ed25519,
                SignatureLayer::Handshake,
                32,
                64,
                false,
            ),
            SignatureConcrete::Secp256k1 => (
                SignatureSchemeIdentifier::Secp256k1,
                SignatureLayer::Chain,
                33,
                65,
                true,
            ),
            SignatureConcrete::MlDsa65 => (
                SignatureSchemeIdentifier::MlDsa65,
                SignatureLayer::Handshake,
                1952,
                3309,
                false,
            ),
            SignatureConcrete::Mock => continue,
        };
        let params = build_create_signature_params(CreateSignatureParamsOverrides {
            concrete: Some(selection),
            scheme: Some(scheme),
            layer: Some(layer),
            public_key_length: Some(public_key_length),
            signature_length: Some(signature_length),
            recovery_supported: Some(recovery_supported),
            random_source: Some(build_create_random_source_params(Default::default())),
        });
        let payload = build_create_signature_payload(Default::default());

        // Act
        let result = create_signature(&deps, params, payload);

        // Assert
        let output = result
            .expect("every member's admitted selection constructs its concrete")
            .output;
        assert!(matches!(output, Ok(())));
    }
    assert_eq!(
        secret.expose(),
        &vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ],
    );
}
// every_concrete_leaves_the_borrowed_secret_key_intact
