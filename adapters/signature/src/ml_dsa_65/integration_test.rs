#![allow(clippy::expect_used)]

use domain::Secret;
use fips204::ml_dsa_65::KG;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, FillBytesParams,
    FillBytesPayloadOverrides, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params,
    build_create_random_source_payload, build_fill_bytes_payload, create_random_source,
};

use super::provides::{
    ML_DSA_65_CONTEXT, MlDsa65PublicKeyConstructorParamsOverrides,
    MlDsa65SignatureConstructorParamsOverrides, build_ml_dsa_65_adapter,
    build_ml_dsa_65_public_key, build_ml_dsa_65_signature,
};
use crate::factory::provides::{
    ISignatureAdapter, build_is_valid_signature_params, build_is_valid_signature_payload,
    build_sign_params, build_sign_payload,
};

const MESSAGE: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

/// Contract: a signature `sign` makes under a drawn seed verifies under the public key the
///   vendor derives from that seed, and does not verify for the message with its last byte
///   changed, its last byte removed, or a byte appended, or under the public key of a second
///   drawn seed.
/// Arrange: two seeds of 32 bytes drawn inside the block's `Consumer` through
///   `payload.source.fill_bytes` with `build_fill_bytes_payload` overriding the length with
///   `32`, the second draw differing from the first; each seed's public key from
///   `KG::keygen_from_seed` through `into_bytes()` and `build_ml_dsa_65_public_key`; the
///   message the eight bytes `01 02 03 04 05 06 07 08`; the adapter built over
///   `&payload.source` in the same consume method.
/// Act: `adapter.sign` over the first seed and the message, then `adapter.is_valid_signature`
///   over the first public key, the signature through `build_ml_dsa_65_signature` with its
///   bytes, and each message variant, then over the second public key and the message.
/// Assert: `valid` is `true` for the signed message and `false` for each of the three
///   variants and for the second public key.
/// Boundary: `create_random_source` into `IRandomSourceConsumer::consume_random_source`,
///   inside which the seed draws run through `payload.source.fill_bytes` and the adapter
///   borrows that source for each signature's draw, ahead of the crate-internal path
///   `MlDsa65Adapter::sign` and `MlDsa65Adapter::is_valid_signature` through
///   `build_ml_dsa_65_adapter` and `MlDsa65Adapter::try_new`, over `MlDsa65PublicKey::try_new`
///   and `MlDsa65Signature::try_new`, running `KeyGen::keygen_from_seed`,
///   `Signer::try_sign_with_seed`, `Verifier::verify`, and `Zeroize::zeroize` for real, no
///   source read outside the consume method.
/// Mocked: only the randomness family's mock concrete sits at the outer edge, supplying the
///   seeds and each signature's draw inside the consume method; this block does not prove
///   the quality of any draw.
#[test]
fn signing_then_verifying_accepts_a_signature_over_the_complete_message_and_refuses_every_other_message()
 {
    // Arrange
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = Vec<bool>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let first_seed = payload
                .source
                .fill_bytes(
                    FillBytesParams,
                    build_fill_bytes_payload(FillBytesPayloadOverrides { length: Some(32) }),
                )
                .expect("the first seed draw succeeds")
                .bytes;
            let second_seed = payload
                .source
                .fill_bytes(
                    FillBytesParams,
                    build_fill_bytes_payload(FillBytesPayloadOverrides { length: Some(32) }),
                )
                .expect("the second seed draw succeeds")
                .bytes;
            assert_ne!(first_seed.expose(), second_seed.expose());
            let first_seed_bytes: [u8; 32] = first_seed
                .expose()
                .as_slice()
                .try_into()
                .expect("the first seed is 32 bytes");
            let second_seed_bytes: [u8; 32] = second_seed
                .expose()
                .as_slice()
                .try_into()
                .expect("the second seed is 32 bytes");
            let (first_vendor_public_key, _) = KG::keygen_from_seed(&first_seed_bytes);
            let (second_vendor_public_key, _) = KG::keygen_from_seed(&second_seed_bytes);
            let first_public_key =
                build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
                    bytes: Some(first_vendor_public_key.into_bytes().to_vec()),
                });
            let second_public_key =
                build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
                    bytes: Some(second_vendor_public_key.into_bytes().to_vec()),
                });
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());

            // Act
            let signed = adapter
                .sign(
                    build_sign_params(Default::default()),
                    build_sign_payload(&first_seed, &MESSAGE, Default::default()),
                )
                .expect("the signing succeeds");
            let signature = build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
                bytes: Some(signed.signature.to_bytes().to_vec()),
            });

            // Assert
            vec![
                adapter
                    .is_valid_signature(
                        build_is_valid_signature_params(Default::default()),
                        build_is_valid_signature_payload(
                            &first_public_key,
                            &MESSAGE,
                            &signature,
                            Default::default(),
                        ),
                    )
                    .expect("the validity check succeeds")
                    .valid,
                adapter
                    .is_valid_signature(
                        build_is_valid_signature_params(Default::default()),
                        build_is_valid_signature_payload(
                            &first_public_key,
                            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09],
                            &signature,
                            Default::default(),
                        ),
                    )
                    .expect("the validity check succeeds")
                    .valid,
                adapter
                    .is_valid_signature(
                        build_is_valid_signature_params(Default::default()),
                        build_is_valid_signature_payload(
                            &first_public_key,
                            &MESSAGE[..7],
                            &signature,
                            Default::default(),
                        ),
                    )
                    .expect("the validity check succeeds")
                    .valid,
                adapter
                    .is_valid_signature(
                        build_is_valid_signature_params(Default::default()),
                        build_is_valid_signature_payload(
                            &first_public_key,
                            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00],
                            &signature,
                            Default::default(),
                        ),
                    )
                    .expect("the validity check succeeds")
                    .valid,
                adapter
                    .is_valid_signature(
                        build_is_valid_signature_params(Default::default()),
                        build_is_valid_signature_payload(
                            &second_public_key,
                            &MESSAGE,
                            &signature,
                            Default::default(),
                        ),
                    )
                    .expect("the validity check succeeds")
                    .valid,
            ]
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the default mock source constructs");

    // Assert
    assert_eq!(created.output, [true, false, false, false, false]);
}
// signing_then_verifying_accepts_a_signature_over_the_complete_message_and_refuses_every_other_message

/// Contract: the vendor accepts a signature `sign` makes under `ML_DSA_65_CONTEXT` and
///   refuses it under the empty context, and `is_valid_signature` refuses a signature the
///   vendor made under the empty context for the same seed and message.
/// Arrange: a seed drawn as above and the vendor's public key for it; the message of the
///   previous block; the vendor's signature over the message under the seed and the empty
///   context, made with `try_sign_with_seed` over 32 bytes each `00`; the adapter built over
///   `&payload.source` in the same consume method.
/// Act: `adapter.sign` over the seed and the message; the vendor's `verify` over its
///   signature bytes under `ML_DSA_65_CONTEXT` and under the empty context;
///   `adapter.is_valid_signature` over the public key, the message, and the vendor's
///   empty-context signature rebuilt through `build_ml_dsa_65_signature`.
/// Assert: the vendor's verification of the concrete's signature is `true` under
///   `ML_DSA_65_CONTEXT` and `false` under the empty context; `valid` is `false` for the
///   empty-context signature.
/// Boundary: `create_random_source` into `IRandomSourceConsumer::consume_random_source`,
///   inside which the seed draw runs through `payload.source.fill_bytes` and the adapter
///   borrows that source for each signature's draw, ahead of the crate-internal path
///   `MlDsa65Adapter::sign` and `MlDsa65Adapter::is_valid_signature`, running
///   `Signer::try_sign_with_seed` and `Verifier::verify` for real, no source read outside
///   the consume method.
/// Mocked: only the randomness family's mock concrete sits at the outer edge, supplying the
///   seed and each signature's draw inside the consume method.
#[test]
fn a_signature_the_concrete_makes_is_bound_to_the_concrete_context() {
    // Arrange
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = Vec<bool>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let seed = payload
                .source
                .fill_bytes(
                    FillBytesParams,
                    build_fill_bytes_payload(FillBytesPayloadOverrides { length: Some(32) }),
                )
                .expect("the seed draw succeeds")
                .bytes;
            let seed_bytes: [u8; 32] = seed
                .expose()
                .as_slice()
                .try_into()
                .expect("the seed is 32 bytes");
            let (vendor_public_key, private_key) = KG::keygen_from_seed(&seed_bytes);
            let empty_context_signature =
                build_ml_dsa_65_signature(MlDsa65SignatureConstructorParamsOverrides {
                    bytes: Some(
                        private_key
                            .try_sign_with_seed(&[0u8; 32], &MESSAGE, &[])
                            .expect("the vendor's empty-context signing succeeds")
                            .to_vec(),
                    ),
                });
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());

            // Act
            let signed = adapter
                .sign(
                    build_sign_params(Default::default()),
                    build_sign_payload(&seed, &MESSAGE, Default::default()),
                )
                .expect("the signing succeeds");
            let signature_bytes = signed.signature.to_bytes();
            let under_context =
                vendor_public_key.verify(&MESSAGE, &signature_bytes, ML_DSA_65_CONTEXT);
            let under_empty_context = vendor_public_key.verify(&MESSAGE, &signature_bytes, &[]);
            let public_key =
                build_ml_dsa_65_public_key(MlDsa65PublicKeyConstructorParamsOverrides {
                    bytes: Some(vendor_public_key.into_bytes().to_vec()),
                });
            let empty_context_valid = adapter
                .is_valid_signature(
                    build_is_valid_signature_params(Default::default()),
                    build_is_valid_signature_payload(
                        &public_key,
                        &MESSAGE,
                        &empty_context_signature,
                        Default::default(),
                    ),
                )
                .expect("the validity check succeeds")
                .valid;

            // Assert
            vec![under_context, under_empty_context, empty_context_valid]
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the default mock source constructs");

    // Assert
    assert_eq!(created.output, [true, false, false]);
}
// a_signature_the_concrete_makes_is_bound_to_the_concrete_context

/// Contract: `sign` is called with a living `Secret<Vec<u8>>` borrowed in the payload →
///   after the call the secret's `expose()` equals the bytes it held before the call.
/// Arrange: a 32-byte seed drawn inside the block's `Consumer` through
///   `payload.source.fill_bytes`, whose bytes are not all zero, copied into a vector held
///   for comparison; the adapter built over `&payload.source` in the same consume method;
///   `build_sign_payload` over the secret and a message.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: the success arm is bound through `expect`; the secret's `expose()` equals the
///   held copy.
/// Boundary: `create_random_source` into `IRandomSourceConsumer::consume_random_source`,
///   inside which the seed draw runs through `payload.source.fill_bytes` and the adapter
///   borrows that source for each signature's draw, ahead of the crate-internal path
///   `MlDsa65Adapter::sign` through `build_ml_dsa_65_adapter`, running
///   `KeyGen::keygen_from_seed`, `Signer::try_sign_with_seed`, and `Zeroize::zeroize` for
///   real, with `Secret::expose` reading the result, no source read outside the consume
///   method.
/// Mocked: only the randomness family's mock concrete sits at the outer edge, supplying the
///   seed and each signature's draw inside the consume method.
#[test]
fn signing_leaves_the_borrowed_secret_key_intact() {
    // Arrange
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = bool;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let secret: Secret<Vec<u8>> = payload
                .source
                .fill_bytes(
                    FillBytesParams,
                    build_fill_bytes_payload(FillBytesPayloadOverrides { length: Some(32) }),
                )
                .expect("the seed draw succeeds")
                .bytes;
            let held = secret.expose().clone();
            assert!(held.iter().any(|byte| *byte != 0));
            let adapter = build_ml_dsa_65_adapter(&payload.source, Default::default());

            // Act
            adapter
                .sign(
                    build_sign_params(Default::default()),
                    build_sign_payload(&secret, &MESSAGE, Default::default()),
                )
                .expect("the signing succeeds");

            // Assert
            secret.expose() == &held
        }
    }

    // Act
    let created = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the default mock source constructs");

    // Assert
    assert!(created.output);
}
// signing_leaves_the_borrowed_secret_key_intact
