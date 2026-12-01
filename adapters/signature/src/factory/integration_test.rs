#![allow(clippy::expect_used)]

use domain::{Secret, build_secret};
use random::{
    CreateRandomSourceParamsOverrides, FillBytesErrorReturn, MockIRandomSourceAdapterFailureMode,
    RandomSourceKind, build_create_random_source_params,
};

use super::provides::{
    ConsumeSignatureParams, ConsumeSignaturePayload, CreateSignatureDepsOverrides,
    CreateSignatureErrorReturn, CreateSignatureParamsOverrides, CreateSignatureSuccessReturn,
    ISignatureAdapter, ISignatureConsumer, MockISignatureConsumer, SIGNATURE_CONCRETES,
    SIGNATURE_INTERFACE_VERSION, SignErrorReturn, SignatureConcrete, SignatureConcreteOverrides,
    SignatureDeclaration, SignatureLayer, SignatureSchemeIdentifier, build_create_signature_deps,
    build_create_signature_params, build_create_signature_payload, build_sign_params,
    build_sign_payload, build_signature_concrete, create_signature,
};
use crate::admit_signature_composition::provides::{
    AdmitSignatureCompositionDepsOverrides, AdmitSignatureCompositionErrorReturn,
    SignatureCompositionDisagreement, admit_signature_composition,
    build_admit_signature_composition_deps,
};
use crate::ed25519::provides::{Ed25519PublicKey, Ed25519Signature};
use crate::lookup_signature_declaration::provides::lookup_signature_declaration;
use crate::ml_dsa_65::provides::{MlDsa65PublicKey, MlDsa65SignErrorReturn, MlDsa65Signature};
use crate::secp256k1::provides::{Secp256k1PublicKey, Secp256k1Signature};

/// Contract: `create_signature` is called with a member's selection and the
///   requirements its declaration declares → `Ok` whose output is the
///   declaration the admission resolved for that member and the
///   associated-type sizes of the concrete the selection names.
/// Collaborators: the real `admit_signature_composition` over a deps
///   carrying the real `lookup_signature_declaration`; each selected
///   concrete's `try_new` — for `MlDsa65` inside `create_random_source`'s
///   private `IRandomSourceConsumer` — and `consume_signature`, all running
///   for real; fixtures `build_signature_concrete`,
///   `build_create_signature_params`, `build_create_signature_deps`,
///   `build_create_signature_payload`,
///   `build_admit_signature_composition_deps`, and
///   `build_create_random_source_params`.
/// Arrange: `Consumer` with `type Output = (SignatureDeclaration, usize,
///   usize)` and `consume_signature` returning `(payload.declaration,
///   size_of::<S::PublicKey>(), size_of::<S::Signature>())`; every case of
///   the cases bullet in turn — each member of `SIGNATURE_CONCRETES` with
///   its selection from `build_signature_concrete` and the mock selection
///   `SignatureConcrete::Mock` — the params' requirements at the member's
///   declared values and `random_source` selecting `FillBytesRefused`;
///   each expectation the member's declaration as an independent literal
///   with the concrete's own associated-type sizes.
/// Act:     `create_signature(&deps, params, payload)` for the case.
/// Assert:  the whole result equals `Ok(CreateSignatureSuccessReturn {
///   output })` carrying the member's declaration literal and the
///   concrete's associated-type sizes — `32` and `32` for the mock case.
/// Boundary: the crate-internal path `create_signature` through
///   `admit_signature_composition` and the real `lookup_signature_declaration`
///   inside its deps, then the selected concrete's `try_new` — for
///   `MlDsa65` inside `create_random_source`'s private
///   `IRandomSourceConsumer` — and `consume_signature`.
/// Mocked:  only the selected random outer edge, the `FillBytesRefused`
///   source selected in `params.random_source`, which no case's arm draws
///   from in this block; `ed25519-dalek`, `alloy`, `fips204`, `domain`, and
///   `random` run as themselves.
#[test]
fn every_selection_is_constructed_as_the_concrete_it_names() {
    // Arrange
    struct Consumer;

    impl ISignatureConsumer for Consumer {
        type Output = (SignatureDeclaration, usize, usize);

        fn consume_signature<S: ISignatureAdapter>(
            &self,
            _params: ConsumeSignatureParams,
            payload: ConsumeSignaturePayload<S>,
        ) -> Self::Output {
            (
                payload.declaration,
                size_of::<S::PublicKey>(),
                size_of::<S::Signature>(),
            )
        }
    }

    let deps = build_create_signature_deps(
        Consumer,
        CreateSignatureDepsOverrides {
            admit_signature_composition: Some(admit_signature_composition),
            admit_signature_composition_deps: Some(build_admit_signature_composition_deps(
                AdmitSignatureCompositionDepsOverrides {
                    lookup_signature_declaration: Some(lookup_signature_declaration),
                },
            )),
        },
    );

    for member in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(SignatureConcrete::Mock))
    {
        let (
            concrete,
            scheme,
            layer,
            public_key_length,
            signature_length,
            recovery_supported,
            expected,
        ) = match member {
            SignatureConcrete::Ed25519 => (
                build_signature_concrete(SignatureConcrete::Ed25519, SignatureConcreteOverrides),
                SignatureSchemeIdentifier::Ed25519,
                SignatureLayer::Handshake,
                32,
                64,
                false,
                (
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
                    size_of::<Ed25519PublicKey>(),
                    size_of::<Ed25519Signature>(),
                ),
            ),
            SignatureConcrete::Secp256k1 => (
                build_signature_concrete(SignatureConcrete::Secp256k1, SignatureConcreteOverrides),
                SignatureSchemeIdentifier::Secp256k1,
                SignatureLayer::Chain,
                33,
                65,
                true,
                (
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
                    size_of::<Secp256k1PublicKey>(),
                    size_of::<Secp256k1Signature>(),
                ),
            ),
            SignatureConcrete::MlDsa65 => (
                build_signature_concrete(SignatureConcrete::MlDsa65, SignatureConcreteOverrides),
                SignatureSchemeIdentifier::MlDsa65,
                SignatureLayer::Handshake,
                1952,
                3309,
                false,
                (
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
                    size_of::<MlDsa65PublicKey>(),
                    size_of::<MlDsa65Signature>(),
                ),
            ),
            SignatureConcrete::Mock => (
                SignatureConcrete::Mock,
                SignatureSchemeIdentifier::Ed25519,
                SignatureLayer::Handshake,
                32,
                32,
                false,
                (
                    SignatureDeclaration {
                        concrete: SignatureConcrete::Mock,
                        scheme: SignatureSchemeIdentifier::Ed25519,
                        public_key_length: 32,
                        signature_length: 32,
                        recovery_supported: false,
                        layers: &[SignatureLayer::Handshake],
                        adapter_version: 1,
                        interface_version: SIGNATURE_INTERFACE_VERSION,
                    },
                    32,
                    32,
                ),
            ),
        };
        let params = build_create_signature_params(CreateSignatureParamsOverrides {
            concrete: Some(concrete),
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
                },
            )),
        });
        let payload = build_create_signature_payload(Default::default());

        // Act
        let result = create_signature(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Ok(CreateSignatureSuccessReturn { output: expected }),
        );
    }
}
// every_selection_is_constructed_as_the_concrete_it_names

/// Contract: `create_signature` is called with a member's selection and
///   requirements equal to its declaration except `scheme`, which carries
///   another real member's scheme → `Err(CreateSignatureErrorReturn::
///   Composition(AdmitSignatureCompositionErrorReturn::Incompatible {
///   concrete, disagreements }))` naming the member and carrying the
///   scheme disagreement alone, before any construction, random call, or
///   consumer.
/// Collaborators: the real `admit_signature_composition` over a deps
///   carrying the real `lookup_signature_declaration`, ending at the typed
///   refusal; `MockISignatureConsumer` in `deps`, never called; fixtures
///   `build_signature_concrete`, `build_create_signature_params`,
///   `build_create_signature_deps`, `build_create_signature_payload`,
///   `build_admit_signature_composition_deps`, and
///   `build_create_random_source_params`.
/// Arrange: `MockISignatureConsumer` in the deps; every case of the cases
///   bullet in turn with the `scheme` override at a sibling member's
///   scheme — `Secp256k1` for `Ed25519`, `Ed25519` for `Secp256k1`,
///   `Ed25519` for `MlDsa65`, and `Secp256k1` for the mock — every other
///   requirement at the member's declared value.
/// Act:     `create_signature(&deps, params, payload)` for each case.
/// Assert:  the whole result equals `Err(CreateSignatureErrorReturn::
///   Composition(..))` wrapping `Incompatible` naming the member and
///   carrying its scheme disagreement alone.
/// Boundary: the crate-internal path `create_signature` through
///   `admit_signature_composition` and the real
///   `lookup_signature_declaration` inside its deps, ending at the typed
///   refusal with no `try_new`, no `create_random_source`, and no
///   `consume_signature`.
/// Mocked:  nothing; the `FillBytesRefused` selection in
///   `params.random_source` is never reached.
#[test]
fn every_member_refuses_a_substituted_scheme_before_construction() {
    // Arrange
    let deps = build_create_signature_deps(
        MockISignatureConsumer,
        CreateSignatureDepsOverrides {
            admit_signature_composition: Some(admit_signature_composition),
            admit_signature_composition_deps: Some(build_admit_signature_composition_deps(
                AdmitSignatureCompositionDepsOverrides {
                    lookup_signature_declaration: Some(lookup_signature_declaration),
                },
            )),
        },
    );

    for member in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(SignatureConcrete::Mock))
    {
        let (
            concrete,
            scheme,
            layer,
            public_key_length,
            signature_length,
            recovery_supported,
            expected,
        ) = match member {
            SignatureConcrete::Ed25519 => (
                build_signature_concrete(SignatureConcrete::Ed25519, SignatureConcreteOverrides),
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
                build_signature_concrete(SignatureConcrete::Secp256k1, SignatureConcreteOverrides),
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
                build_signature_concrete(SignatureConcrete::MlDsa65, SignatureConcreteOverrides),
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
            SignatureConcrete::Mock => (
                SignatureConcrete::Mock,
                SignatureSchemeIdentifier::Secp256k1,
                SignatureLayer::Handshake,
                32,
                32,
                false,
                AdmitSignatureCompositionErrorReturn::Incompatible {
                    concrete: SignatureConcrete::Mock,
                    disagreements: vec![SignatureCompositionDisagreement::Scheme {
                        required: SignatureSchemeIdentifier::Secp256k1,
                        declared: SignatureSchemeIdentifier::Ed25519,
                    }],
                },
            ),
        };
        let params = build_create_signature_params(CreateSignatureParamsOverrides {
            concrete: Some(concrete),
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

/// Contract: `create_signature` is called for each member with
///   `random_source` selecting `FillBytesRefused` and a consumer that
///   signs a 31-byte message under a 32-byte secret → Ed25519's `sign`
///   returns `Ok` without drawing, secp256k1's returns
///   `Err(SignErrorReturn::MessageLength { expected: 32, actual: 31 })`
///   before any draw, and ML-DSA-65's returns `Err` whose `MlDsa65`
///   variant carries the source's `RandomSource` refusal whole.
/// Collaborators: the real `admit_signature_composition` over a deps
///   carrying the real `lookup_signature_declaration`; each selected
///   concrete's `try_new` — for `MlDsa65` inside `create_random_source`'s
///   private `IRandomSourceConsumer` over the refused source — and
///   `consume_signature` calling the handed adapter's `sign` and its draw;
///   fixtures `build_secret`, `build_sign_params`, `build_sign_payload`,
///   `build_signature_concrete`, `build_create_signature_params`,
///   `build_create_signature_deps`, `build_create_signature_payload`,
///   `build_admit_signature_composition_deps`, and
///   `build_create_random_source_params`.
/// Arrange: `Consumer` holding a borrowed `Secret<Vec<u8>>` and a borrowed
///   message, with `type Output = Result<(), SignErrorReturn>` and
///   `consume_signature` calling `payload.adapter.sign` and returning its
///   result with the success value replaced by `()`; `build_secret` over
///   the 32 bytes `01` through `20` from a literal vector; the message the
///   31 bytes `01` through `1F`; every case of the cases bullet in turn.
/// Act:     `create_signature(&deps, params, payload)` per case.
/// Assert:  `matches!(output, Ok(()))` for `Ed25519` and the mock,
///   `matches!(output, Err(SignErrorReturn::MessageLength { expected: 32,
///   actual: 31 }))` for `Secp256k1`, and `matches!(output,
///   Err(SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::RandomSource(
///   FillBytesErrorReturn::MockIRandomSourceAdapter))))` for `MlDsa65`,
///   each an exhaustive `matches!` with every numeric and nested field
///   named; `SignErrorReturn` never compared by `assert_eq!` since it
///   derives `Debug` alone.
/// Boundary: the crate-internal path `create_signature` through
///   `admit_signature_composition` and the real lookup, then the selected
///   concrete's `try_new` — for `MlDsa65` inside `create_random_source`'s
///   private `IRandomSourceConsumer` over the refused source —
///   `consume_signature`, and the handed adapter's `sign` and its draw.
/// Mocked:  only the selected random outer edge, the `FillBytesRefused`
///   source selected in `params.random_source` and reaching
///   `MlDsa65Adapter` inside the consume call; `ed25519-dalek`, `alloy`,
///   `fips204`, `domain`, and `random` run as themselves.
#[test]
fn the_ml_dsa_65_selection_relays_the_refused_draw_whole() {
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
                },
            )),
        },
    );

    for member in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(SignatureConcrete::Mock))
    {
        let (concrete, scheme, layer, public_key_length, signature_length, recovery_supported) =
            match member {
                SignatureConcrete::Ed25519 => (
                    build_signature_concrete(
                        SignatureConcrete::Ed25519,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::Ed25519,
                    SignatureLayer::Handshake,
                    32,
                    64,
                    false,
                ),
                SignatureConcrete::Secp256k1 => (
                    build_signature_concrete(
                        SignatureConcrete::Secp256k1,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::Secp256k1,
                    SignatureLayer::Chain,
                    33,
                    65,
                    true,
                ),
                SignatureConcrete::MlDsa65 => (
                    build_signature_concrete(
                        SignatureConcrete::MlDsa65,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::MlDsa65,
                    SignatureLayer::Handshake,
                    1952,
                    3309,
                    false,
                ),
                SignatureConcrete::Mock => (
                    SignatureConcrete::Mock,
                    SignatureSchemeIdentifier::Ed25519,
                    SignatureLayer::Handshake,
                    32,
                    32,
                    false,
                ),
            };
        let params = build_create_signature_params(CreateSignatureParamsOverrides {
            concrete: Some(concrete),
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
                },
            )),
        });
        let payload = build_create_signature_payload(Default::default());

        // Act
        let result = create_signature(&deps, params, payload);

        // Assert
        let output = result
            .expect("every member's selection constructs its adapter over the refused source")
            .output;
        match member {
            SignatureConcrete::Ed25519 | SignatureConcrete::Mock => {
                assert!(matches!(output, Ok(())));
            }
            SignatureConcrete::Secp256k1 => {
                assert!(matches!(
                    output,
                    Err(SignErrorReturn::MessageLength {
                        expected: 32,
                        actual: 31
                    }),
                ));
            }
            SignatureConcrete::MlDsa65 => {
                assert!(matches!(
                    output,
                    Err(SignErrorReturn::MlDsa65(
                        MlDsa65SignErrorReturn::RandomSource(
                            FillBytesErrorReturn::MockIRandomSourceAdapter,
                        ),
                    )),
                ));
            }
        }
    }
}
// the_ml_dsa_65_selection_relays_the_refused_draw_whole

/// Contract: the adapter `create_signature` hands the consumer signs a
///   32-byte message under a secret key of 31, 33, and 32 bytes →
///   `Err(SignErrorReturn::SecretKeyLength { expected: 32, actual })` for
///   31 and 33, and `Ok` for 32.
/// Collaborators: the real `admit_signature_composition` over a deps
///   carrying the real `lookup_signature_declaration`; each selected
///   concrete's `try_new` — for `MlDsa65` inside `create_random_source`'s
///   private `IRandomSourceConsumer` — and `consume_signature` calling the
///   handed adapter's `sign` and its draw; fixtures `build_secret`,
///   `build_sign_params`, `build_sign_payload`,
///   `build_signature_concrete`, `build_create_signature_params`,
///   `build_create_signature_deps`, `build_create_signature_payload`,
///   `build_admit_signature_composition_deps`, and
///   `build_create_random_source_params`.
/// Arrange: `Consumer` holding a borrowed `Secret<Vec<u8>>` and a borrowed
///   message, with `type Output = Result<(), SignErrorReturn>` and
///   `consume_signature` calling `payload.adapter.sign` and returning its
///   result with the success value replaced by `()`; `build_secret` over
///   31 bytes, over 33 bytes, and over the 32 bytes `01` through `20`,
///   each from a literal vector; the message the 32 bytes `01` through
///   `20`; `random_source` overridden with
///   `build_create_random_source_params(Default::default())`, the mock
///   source that draws, so the 32-byte case's sign completes for
///   `MlDsa65`; every case in turn.
/// Act:     `create_signature(&deps, params, payload)` per case and key
///   length.
/// Assert:  `matches!(output, Err(SignErrorReturn::SecretKeyLength {
///   expected: 32, actual: 31 }))` for the 31-byte key, `matches!(output,
///   Err(SignErrorReturn::SecretKeyLength { expected: 32, actual: 33 }))`
///   for the 33-byte key, and `matches!(output, Ok(()))` for the 32-byte
///   key, each an exhaustive `matches!` with every numeric and nested
///   field named and no `..`, `_`, or omitted payload; `SignErrorReturn`
///   never compared by `assert_eq!` since it derives `Debug` alone.
/// Boundary: the crate-internal path `create_signature` through
///   `admit_signature_composition` and the real lookup, then the selected
///   concrete's `try_new` — for `MlDsa65` inside `create_random_source`'s
///   private `IRandomSourceConsumer` — `consume_signature`, and the
///   handed adapter's `sign` and its draw.
/// Mocked:  only the selected random outer edge, the succeeding mock
///   source; `ed25519-dalek`, `alloy`, `fips204`, `domain`, and `random`
///   run as themselves.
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

    for member in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(SignatureConcrete::Mock))
    {
        let (concrete, scheme, layer, public_key_length, signature_length, recovery_supported) =
            match member {
                SignatureConcrete::Ed25519 => (
                    build_signature_concrete(
                        SignatureConcrete::Ed25519,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::Ed25519,
                    SignatureLayer::Handshake,
                    32,
                    64,
                    false,
                ),
                SignatureConcrete::Secp256k1 => (
                    build_signature_concrete(
                        SignatureConcrete::Secp256k1,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::Secp256k1,
                    SignatureLayer::Chain,
                    33,
                    65,
                    true,
                ),
                SignatureConcrete::MlDsa65 => (
                    build_signature_concrete(
                        SignatureConcrete::MlDsa65,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::MlDsa65,
                    SignatureLayer::Handshake,
                    1952,
                    3309,
                    false,
                ),
                SignatureConcrete::Mock => (
                    SignatureConcrete::Mock,
                    SignatureSchemeIdentifier::Ed25519,
                    SignatureLayer::Handshake,
                    32,
                    32,
                    false,
                ),
            };
        let params = || {
            build_create_signature_params(CreateSignatureParamsOverrides {
                concrete: Some(concrete),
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
                    },
                )),
            },
        );
        let output = create_signature(
            &deps,
            params(),
            build_create_signature_payload(Default::default()),
        )
        .expect("every member's selection constructs its adapter")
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
                    },
                )),
            },
        );
        let output = create_signature(
            &deps,
            params(),
            build_create_signature_payload(Default::default()),
        )
        .expect("every member's selection constructs its adapter")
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
                    },
                )),
            },
        );
        let output = create_signature(
            &deps,
            params(),
            build_create_signature_payload(Default::default()),
        )
        .expect("every member's selection constructs its adapter")
        .output;

        // Assert
        assert!(matches!(output, Ok(())));
    }
}
// every_concrete_refuses_a_secret_key_of_the_wrong_length_with_the_family_flavor

/// Contract: the absorbed entry `signing_leaves_the_borrowed_secret_key_
///   intact` of `signature/ed25519`, of `signature/secp256k1`, and of
///   `signature/ml_dsa_65`, in this node's terms: `sign` is called on the
///   adapter `create_signature` hands the consumer with a living
///   `Secret<Vec<u8>>` borrowed in the payload → `Ok`, and after the call
///   the secret's `expose()` equals the bytes it held before the call.
/// Collaborators: the real `admit_signature_composition` over a deps
///   carrying the real `lookup_signature_declaration`; each selected
///   concrete's `try_new` — for `MlDsa65` inside `create_random_source`'s
///   private `IRandomSourceConsumer` — and `consume_signature` calling the
///   handed adapter's `sign`, with `Secret::expose` reading the result;
///   fixtures `build_secret`, `build_sign_params`, `build_sign_payload`,
///   `build_signature_concrete`, `build_create_signature_params`,
///   `build_create_signature_deps`, `build_create_signature_payload`,
///   `build_admit_signature_composition_deps`, and
///   `build_create_random_source_params`.
/// Arrange: `build_secret` over the 32 bytes `01` through `20` from a
///   literal vector, pairwise distinct so a zeroized secret differs from
///   an intact one; the message the 32 bytes `01` through `20`; `Consumer`
///   as in the previous block over those borrows; `random_source`
///   overridden with `build_create_random_source_params(
///   Default::default())`, the succeeding mock source, so `MlDsa65`'s
///   draw succeeds; every case in turn.
/// Act:     `create_signature(&deps, params, payload)` per case.
/// Assert:  `matches!(output, Ok(()))` exhaustive with no `..`, `_`, or
///   omitted payload; the secret's `expose()` equals the literal vector of
///   those 32 bytes by `assert_eq!`.
/// Boundary: the crate-internal path `create_signature` through
///   `admit_signature_composition` and the real lookup, then the selected
///   concrete's `try_new` — for `MlDsa65` inside `create_random_source`'s
///   private `IRandomSourceConsumer` — `consume_signature`, and the handed
///   adapter's `sign`, with `Secret::expose` reading the result.
/// Mocked:  only the selected random outer edge, the succeeding mock
///   source; `ed25519-dalek`, `alloy`, and `fips204` run for real, so this
///   block proves neither the zeroization of the vendors' own key
///   material nor any concrete-owned key or signature fixture, neither
///   observable through a consumer generic over `ISignatureAdapter`.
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
                },
            )),
        },
    );

    for member in SIGNATURE_CONCRETES
        .iter()
        .copied()
        .chain(core::iter::once(SignatureConcrete::Mock))
    {
        let (concrete, scheme, layer, public_key_length, signature_length, recovery_supported) =
            match member {
                SignatureConcrete::Ed25519 => (
                    build_signature_concrete(
                        SignatureConcrete::Ed25519,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::Ed25519,
                    SignatureLayer::Handshake,
                    32,
                    64,
                    false,
                ),
                SignatureConcrete::Secp256k1 => (
                    build_signature_concrete(
                        SignatureConcrete::Secp256k1,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::Secp256k1,
                    SignatureLayer::Chain,
                    33,
                    65,
                    true,
                ),
                SignatureConcrete::MlDsa65 => (
                    build_signature_concrete(
                        SignatureConcrete::MlDsa65,
                        SignatureConcreteOverrides,
                    ),
                    SignatureSchemeIdentifier::MlDsa65,
                    SignatureLayer::Handshake,
                    1952,
                    3309,
                    false,
                ),
                SignatureConcrete::Mock => (
                    SignatureConcrete::Mock,
                    SignatureSchemeIdentifier::Ed25519,
                    SignatureLayer::Handshake,
                    32,
                    32,
                    false,
                ),
            };
        let params = build_create_signature_params(CreateSignatureParamsOverrides {
            concrete: Some(concrete),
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
            .expect("every member's selection constructs its adapter")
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
