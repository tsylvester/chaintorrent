#![allow(clippy::expect_used)]

use crate::factory::provides::{
    ISignatureAdapter, IsValidSignatureReturn, SIGNATURE_INTERFACE_VERSION, SignErrorReturn,
    SignReturn, SignatureConcrete, SignatureLayer, SignatureSchemeIdentifier,
    build_is_valid_signature_params, build_is_valid_signature_payload, build_sign_params,
    build_sign_payload,
};
use domain::build_secret;
use fips204::ml_dsa_65::{KG, PublicKey};
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use hex::decode;
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, CreateRandomSourceParamsOverrides,
    FillBytesErrorReturn, IRandomSourceAdapter, IRandomSourceConsumer,
    MockIRandomSourceAdapterFailureMode, RandomSourceKind, build_create_random_source_deps,
    build_create_random_source_params, build_create_random_source_payload, create_random_source,
};
use serde_json::{Value, from_str};

use super::provides::{
    ML_DSA_65_CONTEXT, ML_DSA_65_DECLARATION, MlDsa65Adapter, MlDsa65PublicKey,
    MlDsa65PublicKeyConstructorParamsOverrides, MlDsa65PublicKeyTryNewErrorReturn,
    MlDsa65SignErrorReturn, MlDsa65Signature, MlDsa65SignatureConstructorParamsOverrides,
    MlDsa65SignatureTryNewErrorReturn, build_ml_dsa_65_adapter,
    build_ml_dsa_65_adapter_constructor_params, build_ml_dsa_65_public_key,
    build_ml_dsa_65_public_key_constructor_params, build_ml_dsa_65_signature,
    build_ml_dsa_65_signature_constructor_params,
};

const MESSAGE: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

/// Contract: any params → Ok(MlDsa65Adapter).
/// Arrange: a Consumer whose consume_random_source returns whether the infallible
///   constructor returns Ok over the handed source.
/// Act: MlDsa65Adapter::try_new over &payload.source inside the consume method, reached
///   through create_random_source.
/// Assert: the success's output is true.
#[test]
fn try_new_returns_the_adapter() {
    // Arrange
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = bool;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            MlDsa65Adapter::try_new(build_ml_dsa_65_adapter_constructor_params(
                &payload.source,
                Default::default(),
            ))
            .is_ok()
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    assert!(created.output);
}
// try_new_returns_the_adapter

/// Contract: ML_DSA_65_DECLARATION carries the declaration the interface states, read
///   directly with no adapter instance.
/// Arrange: ML_DSA_65_DECLARATION imported from super::provides.
/// Act: read ML_DSA_65_DECLARATION.
/// Assert: concrete equals SignatureConcrete::MlDsa65; scheme equals
///   SignatureSchemeIdentifier::MlDsa65; public_key_length equals the literal 1952;
///   signature_length equals the literal 3309; recovery_supported is false; layers equals
///   the slice holding SignatureLayer::Handshake and SignatureLayer::ContentSigning;
///   adapter_version equals the literal 1; interface_version equals
///   SIGNATURE_INTERFACE_VERSION.
#[test]
fn declaration_declares_the_ml_dsa_65_concrete_scheme_lengths_layers_and_recovery() {
    // Arrange
    // `ML_DSA_65_DECLARATION` is a constant; no fixture is built.

    // Act
    let declaration = ML_DSA_65_DECLARATION;

    // Assert
    assert_eq!(declaration.concrete, SignatureConcrete::MlDsa65);
    assert_eq!(declaration.scheme, SignatureSchemeIdentifier::MlDsa65);
    assert_eq!(declaration.public_key_length, 1952);
    assert_eq!(declaration.signature_length, 3309);
    assert!(!declaration.recovery_supported);
    assert_eq!(
        declaration.layers,
        &[SignatureLayer::Handshake, SignatureLayer::ContentSigning]
    );
    assert_eq!(declaration.adapter_version, 1);
    assert_eq!(declaration.interface_version, SIGNATURE_INTERFACE_VERSION);
}
// declaration_declares_the_ml_dsa_65_concrete_scheme_lengths_layers_and_recovery

/// Contract: the declared public-key and signature lengths are the lengths fips204 fixes
///   for ML-DSA-65.
/// Arrange: ML_DSA_65_DECLARATION imported from super::provides.
/// Act: read ML_DSA_65_DECLARATION.
/// Assert: public_key_length equals fips204::ml_dsa_65::PK_LEN and signature_length equals
///   fips204::ml_dsa_65::SIG_LEN by assert_eq!.
#[test]
fn declared_lengths_equal_the_vendors_lengths() {
    // Arrange
    // `ML_DSA_65_DECLARATION` is a constant; no fixture is built.

    // Act
    let declaration = ML_DSA_65_DECLARATION;

    // Assert
    assert_eq!(declaration.public_key_length, fips204::ml_dsa_65::PK_LEN);
    assert_eq!(declaration.signature_length, fips204::ml_dsa_65::SIG_LEN);
}
// declared_lengths_equal_the_vendors_lengths

/// Contract: params.bytes of 1952 bytes → Ok(MlDsa65PublicKey) whose to_bytes returns them.
/// Arrange: build_ml_dsa_65_public_key_constructor_params overriding bytes with 1952 bytes
///   each 0x22, which differ from the builder's default, so a key that returns the default
///   bytes fails.
/// Act: MlDsa65PublicKey::try_new(params).
/// Assert: the result is Ok; to_bytes() equals an array of 1952 bytes each 0x22 written in
///   the assertion.
#[test]
fn public_key_try_new_admits_a_key_of_the_declared_length_and_returns_its_bytes() {
    // Arrange
    let params =
        build_ml_dsa_65_public_key_constructor_params(MlDsa65PublicKeyConstructorParamsOverrides {
            bytes: Some(vec![0x22; 1952]),
        });

    // Act
    let result = MlDsa65PublicKey::try_new(params);

    // Assert
    let public_key = result.expect("a public key of the declared length is admitted");
    assert_eq!(public_key.to_bytes(), [0x22; 1952]);
}
// public_key_try_new_admits_a_key_of_the_declared_length_and_returns_its_bytes

/// Contract: params.bytes of 1951 bytes → Err(MlDsa65PublicKeyTryNewErrorReturn::Length
///   { expected: 1952, actual: 1951 }).
/// Arrange: build_ml_dsa_65_public_key_constructor_params overriding bytes with 1951 bytes.
/// Act: MlDsa65PublicKey::try_new(params).
/// Assert: the result's error equals MlDsa65PublicKeyTryNewErrorReturn::Length
///   { expected: 1952, actual: 1951 } by assert_eq!.
#[test]
fn public_key_try_new_rejects_a_key_one_byte_short() {
    // Arrange
    let params =
        build_ml_dsa_65_public_key_constructor_params(MlDsa65PublicKeyConstructorParamsOverrides {
            bytes: Some(vec![0x11; 1951]),
        });

    // Act
    let result = MlDsa65PublicKey::try_new(params);

    // Assert
    assert_eq!(
        result.err(),
        Some(MlDsa65PublicKeyTryNewErrorReturn::Length {
            expected: 1952,
            actual: 1951
        })
    );
}
// public_key_try_new_rejects_a_key_one_byte_short

/// Contract: params.bytes of 1953 bytes → Err(MlDsa65PublicKeyTryNewErrorReturn::Length
///   { expected: 1952, actual: 1953 }).
/// Arrange: build_ml_dsa_65_public_key_constructor_params overriding bytes with 1953 bytes.
/// Act: MlDsa65PublicKey::try_new(params).
/// Assert: the result's error equals MlDsa65PublicKeyTryNewErrorReturn::Length
///   { expected: 1952, actual: 1953 } by assert_eq!.
#[test]
fn public_key_try_new_rejects_a_key_one_byte_long() {
    // Arrange
    let params =
        build_ml_dsa_65_public_key_constructor_params(MlDsa65PublicKeyConstructorParamsOverrides {
            bytes: Some(vec![0x11; 1953]),
        });

    // Act
    let result = MlDsa65PublicKey::try_new(params);

    // Assert
    assert_eq!(
        result.err(),
        Some(MlDsa65PublicKeyTryNewErrorReturn::Length {
            expected: 1952,
            actual: 1953
        })
    );
}
// public_key_try_new_rejects_a_key_one_byte_long

/// Contract: params.bytes of 3309 bytes → Ok(MlDsa65Signature) whose to_bytes returns them.
/// Arrange: build_ml_dsa_65_signature_constructor_params overriding bytes with 3309 bytes
///   each 0x33, which differ from the builder's default.
/// Act: MlDsa65Signature::try_new(params).
/// Assert: the result is Ok; to_bytes() equals an array of 3309 bytes each 0x33 written in
///   the assertion.
#[test]
fn signature_try_new_admits_a_signature_of_the_declared_length_and_returns_its_bytes() {
    // Arrange
    let params =
        build_ml_dsa_65_signature_constructor_params(MlDsa65SignatureConstructorParamsOverrides {
            bytes: Some(vec![0x33; 3309]),
        });

    // Act
    let result = MlDsa65Signature::try_new(params);

    // Assert
    let signature = result.expect("a signature of the declared length is admitted");
    assert_eq!(signature.to_bytes(), [0x33; 3309]);
}
// signature_try_new_admits_a_signature_of_the_declared_length_and_returns_its_bytes

/// Contract: params.bytes of 3308 bytes → Err(MlDsa65SignatureTryNewErrorReturn::Length
///   { expected: 3309, actual: 3308 }).
/// Arrange: build_ml_dsa_65_signature_constructor_params overriding bytes with 3308 bytes.
/// Act: MlDsa65Signature::try_new(params).
/// Assert: the result equals Err(MlDsa65SignatureTryNewErrorReturn::Length
///   { expected: 3309, actual: 3308 }) by assert_eq!.
#[test]
fn signature_try_new_rejects_a_signature_one_byte_short() {
    // Arrange
    let params =
        build_ml_dsa_65_signature_constructor_params(MlDsa65SignatureConstructorParamsOverrides {
            bytes: Some(vec![0x22; 3308]),
        });

    // Act
    let result = MlDsa65Signature::try_new(params);

    // Assert
    assert_eq!(
        result.err(),
        Some(MlDsa65SignatureTryNewErrorReturn::Length {
            expected: 3309,
            actual: 3308
        })
    );
}
// signature_try_new_rejects_a_signature_one_byte_short

/// Contract: params.bytes of 3310 bytes → Err(MlDsa65SignatureTryNewErrorReturn::Length
///   { expected: 3309, actual: 3310 }).
/// Arrange: build_ml_dsa_65_signature_constructor_params overriding bytes with 3310 bytes.
/// Act: MlDsa65Signature::try_new(params).
/// Assert: the result equals Err(MlDsa65SignatureTryNewErrorReturn::Length
///   { expected: 3309, actual: 3310 }) by assert_eq!.
#[test]
fn signature_try_new_rejects_a_signature_one_byte_long() {
    // Arrange
    let params =
        build_ml_dsa_65_signature_constructor_params(MlDsa65SignatureConstructorParamsOverrides {
            bytes: Some(vec![0x22; 3310]),
        });

    // Act
    let result = MlDsa65Signature::try_new(params);

    // Assert
    assert_eq!(
        result.err(),
        Some(MlDsa65SignatureTryNewErrorReturn::Length {
            expected: 3309,
            actual: 3310
        })
    );
}
// signature_try_new_rejects_a_signature_one_byte_long

/// Contract: a secret key of 31 bytes → Err(SignErrorReturn::SecretKeyLength
///   { expected: 32, actual: 31 }).
/// Arrange: build_secret over 31 bytes; the adapter built inside the block's Consumer over
///   &payload.source; build_sign_payload over that secret and the fixed message.
/// Act: adapter.sign(build_sign_params(Default::default()), payload) inside the consume
///   method.
/// Assert: the result matches Err(SignErrorReturn::SecretKeyLength { expected: 32,
///   actual: 31 }), the complete variant with both numeric fields.
#[test]
fn sign_refuses_a_secret_key_one_byte_short() {
    // Arrange
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = SignReturn<MlDsa65Signature>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            let secret = build_secret(vec![0x2a; 31], Default::default());
            adapter.sign(
                build_sign_params(Default::default()),
                build_sign_payload(&secret, &MESSAGE, Default::default()),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    assert!(matches!(
        created.output,
        Err(SignErrorReturn::SecretKeyLength {
            expected: 32,
            actual: 31
        })
    ));
}
// sign_refuses_a_secret_key_one_byte_short

/// Contract: a secret key of 33 bytes → Err(SignErrorReturn::SecretKeyLength
///   { expected: 32, actual: 33 }).
/// Arrange: build_secret over 33 bytes; the adapter built inside the block's Consumer over
///   &payload.source; build_sign_payload over that secret and the fixed message.
/// Act: adapter.sign(build_sign_params(Default::default()), payload) inside the consume
///   method.
/// Assert: the result matches Err(SignErrorReturn::SecretKeyLength { expected: 32,
///   actual: 33 }), the complete variant with both numeric fields.
#[test]
fn sign_refuses_a_secret_key_one_byte_long() {
    // Arrange
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = SignReturn<MlDsa65Signature>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            let secret = build_secret(vec![0x2a; 33], Default::default());
            adapter.sign(
                build_sign_params(Default::default()),
                build_sign_payload(&secret, &MESSAGE, Default::default()),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    assert!(matches!(
        created.output,
        Err(SignErrorReturn::SecretKeyLength {
            expected: 32,
            actual: 33
        })
    ));
}
// sign_refuses_a_secret_key_one_byte_long

/// Contract: the randomness source refuses the draw →
///   Err(SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::RandomSource(error))) with the
///   source's error unchanged.
/// Arrange: create_random_source called with build_create_random_source_params carrying the
///   kind override RandomSourceKind::Mock(MockIRandomSourceAdapterFailureMode::FillBytesRefused)
///   selected before any adapter construction, its success bound through expect; the block's
///   Consumer builds build_ml_dsa_65_adapter over &payload.source inside consume_random_source
///   and returns the sign result; build_secret over the fixed seed; build_sign_payload over
///   that secret and the fixed message.
/// Act: adapter.sign(build_sign_params(Default::default()), payload) inside the consumer
///   method.
/// Assert: the output matches Err(SignErrorReturn::MlDsa65(MlDsa65SignErrorReturn::RandomSource(
///   FillBytesErrorReturn::MockIRandomSourceAdapter))), the complete nested variant with every
///   payload field.
#[test]
fn sign_returns_the_randomness_refusal_unchanged() {
    // Arrange
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = SignReturn<MlDsa65Signature>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            let secret = build_secret(vec![0x2a; 32], Default::default());
            adapter.sign(
                build_sign_params(Default::default()),
                build_sign_payload(&secret, &MESSAGE, Default::default()),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(CreateRandomSourceParamsOverrides {
            kind: Some(RandomSourceKind::Mock(
                MockIRandomSourceAdapterFailureMode::FillBytesRefused,
            )),
        }),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    assert!(matches!(
        created.output,
        Err(SignErrorReturn::MlDsa65(
            MlDsa65SignErrorReturn::RandomSource(FillBytesErrorReturn::MockIRandomSourceAdapter)
        ))
    ));
}
// sign_returns_the_randomness_refusal_unchanged

/// Contract: the same seed and message signed twice → two signatures that differ, each
///   signature carrying its own draw.
/// Arrange: the adapter built inside the block's Consumer over &payload.source;
///   build_secret over the fixed seed; the fixed message.
/// Act: adapter.sign twice over the same payload values inside the consume method.
/// Assert: both success arms are bound through expect; the two signatures' to_bytes() are
///   not equal by assert_ne!.
#[test]
fn sign_draws_fresh_randomness_for_every_signature() {
    // Arrange
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = Vec<[u8; 3309]>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            let secret = build_secret(vec![0x2a; 32], Default::default());
            let first = adapter
                .sign(
                    build_sign_params(Default::default()),
                    build_sign_payload(&secret, &MESSAGE, Default::default()),
                )
                .expect("the first signing succeeds");
            let second = adapter
                .sign(
                    build_sign_params(Default::default()),
                    build_sign_payload(&secret, &MESSAGE, Default::default()),
                )
                .expect("the second signing succeeds");
            vec![first.signature.to_bytes(), second.signature.to_bytes()]
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    assert_ne!(created.output[0], created.output[1]);
}
// sign_draws_fresh_randomness_for_every_signature

/// Contract: a signature made under the seed of the ACVP key-generation test case verifies
///   under that test case's published public key, so the concrete's derivation of a signing
///   key from a seed is FIPS 204's key generation.
/// Arrange: acvp/prompt.json and acvp/expectedResults.json each read through include_str!
///   and parsed through serde_json::from_str into a serde_json::Value; in prompt.json, the
///   test group whose parameterSet is ML-DSA-65 is selected, its tgId read, and within its
///   tests the test whose tcId is 26 is selected and its seed read; in expectedResults.json,
///   the test group with that tgId is selected and within its tests the test whose tcId is
///   26 is selected and its pk read; the seed and the pk each decoded through hex::decode;
///   every parse, selection, read, and decode bound through expect with a message naming
///   the file and the value it did not find or decode; build_secret over the decoded seed;
///   the adapter built inside the block's Consumer over &payload.source; the fixed message.
/// Act: adapter.sign(build_sign_params(Default::default()), payload) over the seed and the
///   message inside the consume method.
/// Assert: the success arm is bound through expect; the vendor's PublicKey::try_from_bytes
///   over the decoded public key, bound through expect, verifies the signature's bytes over
///   the fixed message under ML_DSA_65_CONTEXT and returns true.
#[test]
fn sign_under_the_acvp_seed_verifies_under_the_acvp_public_key() {
    // Arrange
    let prompt: Value =
        from_str(include_str!("acvp/prompt.json")).expect("acvp/prompt.json parses as JSON");
    let expected: Value = from_str(include_str!("acvp/expectedResults.json"))
        .expect("acvp/expectedResults.json parses as JSON");
    let prompt_group = prompt
        .get("testGroups")
        .and_then(Value::as_array)
        .and_then(|groups| {
            groups.iter().find(|group| {
                group.get("parameterSet").and_then(Value::as_str) == Some("ML-DSA-65")
            })
        })
        .expect("acvp/prompt.json holds an ML-DSA-65 test group");
    let tg_id = prompt_group
        .get("tgId")
        .and_then(Value::as_u64)
        .expect("acvp/prompt.json's ML-DSA-65 group carries a tgId");
    let seed_hex = prompt_group
        .get("tests")
        .and_then(Value::as_array)
        .and_then(|tests| {
            tests
                .iter()
                .find(|test| test.get("tcId").and_then(Value::as_u64) == Some(26))
        })
        .and_then(|test| test.get("seed"))
        .and_then(Value::as_str)
        .expect("acvp/prompt.json's ML-DSA-65 group holds test tcId 26 with a seed");
    let pk_hex = expected
        .get("testGroups")
        .and_then(Value::as_array)
        .and_then(|groups| {
            groups
                .iter()
                .find(|group| group.get("tgId").and_then(Value::as_u64) == Some(tg_id))
        })
        .and_then(|group| group.get("tests"))
        .and_then(Value::as_array)
        .and_then(|tests| {
            tests
                .iter()
                .find(|test| test.get("tcId").and_then(Value::as_u64) == Some(26))
        })
        .and_then(|test| test.get("pk"))
        .and_then(Value::as_str)
        .expect("acvp/expectedResults.json holds test tcId 26 with a pk");
    let seed = decode(seed_hex).expect("acvp/prompt.json's seed decodes from hex");
    let public_key_bytes: [u8; 1952] = decode(pk_hex)
        .expect("acvp/expectedResults.json's pk decodes from hex")
        .try_into()
        .expect("acvp/expectedResults.json's pk is 1952 bytes");

    struct Consumer {
        seed: Vec<u8>,
    }

    impl IRandomSourceConsumer for Consumer {
        type Output = SignReturn<MlDsa65Signature>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            let secret = build_secret(self.seed.clone(), Default::default());
            adapter.sign(
                build_sign_params(Default::default()),
                build_sign_payload(&secret, &MESSAGE, Default::default()),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer { seed }, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let signed = created
        .output
        .expect("signing under the ACVP seed succeeds");
    let public_key = PublicKey::try_from_bytes(public_key_bytes)
        .expect("acvp/expectedResults.json's pk decodes as an ML-DSA-65 public key");
    assert!(public_key.verify(&MESSAGE, &signed.signature.to_bytes(), ML_DSA_65_CONTEXT));
}
// sign_under_the_acvp_seed_verifies_under_the_acvp_public_key

/// Contract: a signature the concrete makes verifies under the concrete's context and not
///   under the empty context.
/// Arrange: the fixed seed 2a and the vendor's public key derived from it; the adapter
///   built inside the block's Consumer over &payload.source; build_secret over that seed.
/// Act: adapter.sign(build_sign_params(Default::default()), payload) over the seed and the
///   fixed message inside the consume method.
/// Assert: the success arm is bound through expect; the vendor's verify of the signature's
///   bytes over the fixed message under the public key derived from seed 2a returns true
///   under ML_DSA_65_CONTEXT and false under the empty context.
#[test]
fn sign_signs_the_message_under_the_concrete_context() {
    // Arrange
    let (public_key, _) = KG::keygen_from_seed(&[0x2a; 32]);

    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = SignReturn<MlDsa65Signature>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            let secret = build_secret(vec![0x2a; 32], Default::default());
            adapter.sign(
                build_sign_params(Default::default()),
                build_sign_payload(&secret, &MESSAGE, Default::default()),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let signed = created
        .output
        .expect("signing under the concrete context succeeds");
    assert!(public_key.verify(&MESSAGE, &signed.signature.to_bytes(), ML_DSA_65_CONTEXT));
    assert!(!public_key.verify(&MESSAGE, &signed.signature.to_bytes(), &[]));
}
// sign_signs_the_message_under_the_concrete_context

/// Contract: a public key, the message, and the signature the key's seed made over it under
///   the concrete's context → valid: true.
/// Arrange: the oracle signature and the oracle public key; the adapter built inside the
///   block's Consumer over &payload.source; the fixed message.
/// Act: adapter.is_valid_signature(build_is_valid_signature_params(Default::default()),
///   payload) inside the consume method.
/// Assert: the success arm is bound through expect; valid is true.
#[test]
fn is_valid_signature_accepts_a_signature_made_under_the_concrete_context() {
    // Arrange
    let (vendor_public_key, private_key) = KG::keygen_from_seed(&[0x2a; 32]);
    let signature = build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
        bytes: Some(
            private_key
                .try_sign_with_seed(&[0u8; 32], &MESSAGE, ML_DSA_65_CONTEXT)
                .expect("the oracle signing succeeds")
                .to_vec(),
        ),
    });
    let public_key = build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
        bytes: Some(vendor_public_key.into_bytes().to_vec()),
    });

    struct Consumer {
        public_key: MlDsa65PublicKey,
        signature: MlDsa65Signature,
        message: Vec<u8>,
    }

    impl IRandomSourceConsumer for Consumer {
        type Output = IsValidSignatureReturn;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            adapter.is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    &self.public_key,
                    &self.message,
                    &self.signature,
                    Default::default(),
                ),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(
            Consumer {
                public_key,
                signature,
                message: MESSAGE.to_vec(),
            },
            Default::default(),
        ),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let verdict = created.output.expect("the validity check succeeds");
    assert!(verdict.valid);
}
// is_valid_signature_accepts_a_signature_made_under_the_concrete_context

/// Contract: the signature is not over these bytes → valid: false.
/// Arrange: the oracle signature and the oracle public key; the fixed message with its last
///   byte 08 changed to 09.
/// Act: adapter.is_valid_signature(params, payload) inside the consume method.
/// Assert: the success arm is bound through expect; valid is false.
#[test]
fn is_valid_signature_rejects_a_message_with_its_last_byte_changed() {
    // Arrange
    let (vendor_public_key, private_key) = KG::keygen_from_seed(&[0x2a; 32]);
    let signature = build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
        bytes: Some(
            private_key
                .try_sign_with_seed(&[0u8; 32], &MESSAGE, ML_DSA_65_CONTEXT)
                .expect("the oracle signing succeeds")
                .to_vec(),
        ),
    });
    let public_key = build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
        bytes: Some(vendor_public_key.into_bytes().to_vec()),
    });

    struct Consumer {
        public_key: MlDsa65PublicKey,
        signature: MlDsa65Signature,
        message: Vec<u8>,
    }

    impl IRandomSourceConsumer for Consumer {
        type Output = IsValidSignatureReturn;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            adapter.is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    &self.public_key,
                    &self.message,
                    &self.signature,
                    Default::default(),
                ),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(
            Consumer {
                public_key,
                signature,
                message: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09],
            },
            Default::default(),
        ),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let verdict = created.output.expect("the validity check succeeds");
    assert!(!verdict.valid);
}
// is_valid_signature_rejects_a_message_with_its_last_byte_changed

/// Contract: the signature is not over a prefix of the signed bytes → valid: false.
/// Arrange: the oracle signature and the oracle public key; the fixed message with its last
///   byte removed.
/// Act: adapter.is_valid_signature(params, payload) inside the consume method.
/// Assert: the success arm is bound through expect; valid is false.
#[test]
fn is_valid_signature_rejects_a_truncated_message() {
    // Arrange
    let (vendor_public_key, private_key) = KG::keygen_from_seed(&[0x2a; 32]);
    let signature = build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
        bytes: Some(
            private_key
                .try_sign_with_seed(&[0u8; 32], &MESSAGE, ML_DSA_65_CONTEXT)
                .expect("the oracle signing succeeds")
                .to_vec(),
        ),
    });
    let public_key = build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
        bytes: Some(vendor_public_key.into_bytes().to_vec()),
    });

    struct Consumer {
        public_key: MlDsa65PublicKey,
        signature: MlDsa65Signature,
        message: Vec<u8>,
    }

    impl IRandomSourceConsumer for Consumer {
        type Output = IsValidSignatureReturn;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            adapter.is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    &self.public_key,
                    &self.message,
                    &self.signature,
                    Default::default(),
                ),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(
            Consumer {
                public_key,
                signature,
                message: MESSAGE[..7].to_vec(),
            },
            Default::default(),
        ),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let verdict = created.output.expect("the validity check succeeds");
    assert!(!verdict.valid);
}
// is_valid_signature_rejects_a_truncated_message

/// Contract: the signature is not over bytes that extend the signed bytes → valid: false.
/// Arrange: the oracle signature and the oracle public key; the fixed message followed by
///   the byte 00.
/// Act: adapter.is_valid_signature(params, payload) inside the consume method.
/// Assert: the success arm is bound through expect; valid is false.
#[test]
fn is_valid_signature_rejects_a_message_with_a_byte_appended() {
    // Arrange
    let (vendor_public_key, private_key) = KG::keygen_from_seed(&[0x2a; 32]);
    let signature = build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
        bytes: Some(
            private_key
                .try_sign_with_seed(&[0u8; 32], &MESSAGE, ML_DSA_65_CONTEXT)
                .expect("the oracle signing succeeds")
                .to_vec(),
        ),
    });
    let public_key = build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
        bytes: Some(vendor_public_key.into_bytes().to_vec()),
    });

    struct Consumer {
        public_key: MlDsa65PublicKey,
        signature: MlDsa65Signature,
        message: Vec<u8>,
    }

    impl IRandomSourceConsumer for Consumer {
        type Output = IsValidSignatureReturn;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            adapter.is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    &self.public_key,
                    &self.message,
                    &self.signature,
                    Default::default(),
                ),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(
            Consumer {
                public_key,
                signature,
                message: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00],
            },
            Default::default(),
        ),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let verdict = created.output.expect("the validity check succeeds");
    assert!(!verdict.valid);
}
// is_valid_signature_rejects_a_message_with_a_byte_appended

/// Contract: the signature was made under another key → valid: false.
/// Arrange: the oracle signature and the fixed message; build_ml_dsa_65_public_key
///   overriding bytes with the vendor's public key derived from the seed 2b through
///   into_bytes(), so message and signature are consistent and only the key differs.
/// Act: adapter.is_valid_signature(params, payload) inside the consume method.
/// Assert: the success arm is bound through expect; valid is false.
#[test]
fn is_valid_signature_rejects_a_signature_under_another_public_key() {
    // Arrange
    let (_, private_key) = KG::keygen_from_seed(&[0x2a; 32]);
    let (other_public_key, _) = KG::keygen_from_seed(&[0x2b; 32]);
    let signature = build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
        bytes: Some(
            private_key
                .try_sign_with_seed(&[0u8; 32], &MESSAGE, ML_DSA_65_CONTEXT)
                .expect("the oracle signing succeeds")
                .to_vec(),
        ),
    });
    let public_key = build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
        bytes: Some(other_public_key.into_bytes().to_vec()),
    });

    struct Consumer {
        public_key: MlDsa65PublicKey,
        signature: MlDsa65Signature,
        message: Vec<u8>,
    }

    impl IRandomSourceConsumer for Consumer {
        type Output = IsValidSignatureReturn;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            adapter.is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    &self.public_key,
                    &self.message,
                    &self.signature,
                    Default::default(),
                ),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(
            Consumer {
                public_key,
                signature,
                message: MESSAGE.to_vec(),
            },
            Default::default(),
        ),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let verdict = created.output.expect("the validity check succeeds");
    assert!(!verdict.valid);
}
// is_valid_signature_rejects_a_signature_under_another_public_key

/// Contract: a signature whose bytes changed → valid: false.
/// Arrange: the oracle public key and the fixed message; build_ml_dsa_65_signature
///   overriding bytes with the oracle signature's bytes whose first byte is replaced by its
///   bitwise complement.
/// Act: adapter.is_valid_signature(params, payload) inside the consume method.
/// Assert: the success arm is bound through expect; valid is false.
#[test]
fn is_valid_signature_rejects_a_signature_with_a_changed_byte() {
    // Arrange
    let (vendor_public_key, private_key) = KG::keygen_from_seed(&[0x2a; 32]);
    let mut corrupted = private_key
        .try_sign_with_seed(&[0u8; 32], &MESSAGE, ML_DSA_65_CONTEXT)
        .expect("the oracle signing succeeds");
    corrupted[0] = !corrupted[0];
    let signature = build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
        bytes: Some(corrupted.to_vec()),
    });
    let public_key = build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
        bytes: Some(vendor_public_key.into_bytes().to_vec()),
    });

    struct Consumer {
        public_key: MlDsa65PublicKey,
        signature: MlDsa65Signature,
        message: Vec<u8>,
    }

    impl IRandomSourceConsumer for Consumer {
        type Output = IsValidSignatureReturn;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            adapter.is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    &self.public_key,
                    &self.message,
                    &self.signature,
                    Default::default(),
                ),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(
            Consumer {
                public_key,
                signature,
                message: MESSAGE.to_vec(),
            },
            Default::default(),
        ),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let verdict = created.output.expect("the validity check succeeds");
    assert!(!verdict.valid);
}
// is_valid_signature_rejects_a_signature_with_a_changed_byte

/// Contract: a signature valid under another context is not valid under the concrete's →
///   valid: false.
/// Arrange: the vendor's signature over the fixed message under seed 2a and the empty
///   context with randomness of 32 bytes each 00, rebuilt through build_ml_dsa_65_signature;
///   the oracle public key and the fixed message.
/// Act: adapter.is_valid_signature(params, payload) inside the consume method.
/// Assert: the success arm is bound through expect; valid is false.
#[test]
fn is_valid_signature_rejects_a_signature_made_under_the_empty_context() {
    // Arrange
    let (vendor_public_key, private_key) = KG::keygen_from_seed(&[0x2a; 32]);
    let signature = build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
        bytes: Some(
            private_key
                .try_sign_with_seed(&[0u8; 32], &MESSAGE, &[])
                .expect("the oracle empty-context signing succeeds")
                .to_vec(),
        ),
    });
    let public_key = build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
        bytes: Some(vendor_public_key.into_bytes().to_vec()),
    });

    struct Consumer {
        public_key: MlDsa65PublicKey,
        signature: MlDsa65Signature,
        message: Vec<u8>,
    }

    impl IRandomSourceConsumer for Consumer {
        type Output = IsValidSignatureReturn;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());
            adapter.is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    &self.public_key,
                    &self.message,
                    &self.signature,
                    Default::default(),
                ),
            )
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(
            Consumer {
                public_key,
                signature,
                message: MESSAGE.to_vec(),
            },
            Default::default(),
        ),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the mock source constructs");

    // Assert
    let verdict = created.output.expect("the validity check succeeds");
    assert!(!verdict.valid);
}
// is_valid_signature_rejects_a_signature_made_under_the_empty_context
