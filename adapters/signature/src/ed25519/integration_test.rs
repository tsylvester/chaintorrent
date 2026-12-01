#![allow(clippy::expect_used)]

use domain::Secret;
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, FillBytesParams,
    FillBytesPayloadOverrides, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params,
    build_create_random_source_payload, build_fill_bytes_payload, create_random_source,
};

use super::provides::{
    Ed25519PublicKeyConstructorParamsOverrides, Ed25519SignatureConstructorParamsOverrides,
    build_ed25519_adapter, build_ed25519_public_key, build_ed25519_signature,
};
use crate::factory::provides::{
    ISignatureAdapter, build_is_valid_signature_params, build_is_valid_signature_payload,
    build_sign_params, build_sign_payload,
};

/// Contract: own entry
///   `signing_then_verifying_accepts_a_signature_over_the_complete_message_and_refuses_every_other_message`.
///   A signature `sign` makes under a drawn secret key verifies under the public
///   key derived from that secret key, and does not verify for the message with
///   its last byte changed, its last byte removed, or a byte appended, or under
///   the public key of a second drawn secret key.
/// Boundary: `create_random_source` into `IRandomSourceConsumer::consume_random_source`
///   and its two `fill_bytes` calls ahead of the crate-internal path
///   `Ed25519Adapter::sign` and `Ed25519Adapter::is_valid_signature` through
///   `build_ed25519_adapter` and `Ed25519Adapter::try_new`, over
///   `Ed25519PublicKey::try_new` and `Ed25519Signature::try_new`, running
///   `ed25519_dalek::SigningKey`, `ed25519_dalek::VerifyingKey`, and
///   `Zeroize::zeroize` for real, no adapter success field and no source read
///   outside the consume method.
/// Mocked: only the randomness family's mock concrete sits at the outer edge,
///   supplying the secret keys inside the consume method; this block does not
///   prove the quality of any draw.
/// Arrange: two secret keys of 32 bytes drawn inside the block's `Consumer`
///   through two `fill_bytes` calls on the one source a single
///   `create_random_source` call supplies, the second draw differing from the
///   first; each secret key's public key from
///   `ed25519_dalek::SigningKey::from_bytes(..).verifying_key().to_bytes()`
///   through `build_ed25519_public_key`; the message the eight bytes
///   `01 02 03 04 05 06 07 08`.
/// Act: `adapter.sign` over the first secret key and the message, then
///   `adapter.is_valid_signature` over the first public key, the signature as an
///   `Ed25519Signature` from `build_ed25519_signature` with the signature's
///   bytes, and each message variant, then over the second public key and the
///   message.
/// Assert: `valid` is `true` for the signed message and `false` for each of the
///   three variants and for the second public key.
#[test]
fn signing_then_verifying_accepts_a_signature_over_the_complete_message_and_refuses_every_other_message()
 {
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = (Secret<Vec<u8>>, Secret<Vec<u8>>);

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            let first = payload
                .source
                .fill_bytes(
                    FillBytesParams,
                    build_fill_bytes_payload(FillBytesPayloadOverrides { length: Some(32) }),
                )
                .expect("the default mock source fills bytes")
                .bytes;
            let second = payload
                .source
                .fill_bytes(
                    FillBytesParams,
                    build_fill_bytes_payload(FillBytesPayloadOverrides { length: Some(32) }),
                )
                .expect("the default mock source fills bytes")
                .bytes;
            (first, second)
        }
    }

    // Arrange
    let (secret_key_one, secret_key_two) = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the default mock source constructs")
    .output;
    assert_ne!(secret_key_one.expose(), secret_key_two.expose());
    let public_key_one = build_ed25519_public_key(Ed25519PublicKeyConstructorParamsOverrides {
        bytes: Some(
            ed25519_dalek::SigningKey::from_bytes(
                &<[u8; 32]>::try_from(secret_key_one.expose().as_slice())
                    .expect("a drawn secret key is 32 bytes"),
            )
            .verifying_key()
            .to_bytes()
            .to_vec(),
        ),
    });
    let public_key_two = build_ed25519_public_key(Ed25519PublicKeyConstructorParamsOverrides {
        bytes: Some(
            ed25519_dalek::SigningKey::from_bytes(
                &<[u8; 32]>::try_from(secret_key_two.expose().as_slice())
                    .expect("a drawn secret key is 32 bytes"),
            )
            .verifying_key()
            .to_bytes()
            .to_vec(),
        ),
    });
    let adapter = build_ed25519_adapter(Default::default());
    let message: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let changed: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09];
    let truncated: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let extended: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00];

    // Act
    let signature = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret_key_one, message, Default::default()),
        )
        .expect("a 32-byte secret key signs")
        .signature;
    let signature = build_ed25519_signature(Ed25519SignatureConstructorParamsOverrides {
        bytes: Some(signature.to_bytes().to_vec()),
    });
    let is_valid = |public_key, message: &[u8]| -> bool {
        adapter
            .is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    public_key,
                    message,
                    &signature,
                    Default::default(),
                ),
            )
            .expect("verification answers")
            .valid
    };

    // Assert
    assert!(is_valid(&public_key_one, message));
    assert!(!is_valid(&public_key_one, changed));
    assert!(!is_valid(&public_key_one, truncated));
    assert!(!is_valid(&public_key_one, extended));
    assert!(!is_valid(&public_key_two, message));
}
// signing_then_verifying_accepts_a_signature_over_the_complete_message_and_refuses_every_other_message

/// Contract: own entry `signing_leaves_the_borrowed_secret_key_intact`. `sign`
///   is called with a living `Secret<Vec<u8>>` borrowed in the payload → after
///   the call the secret's `expose()` equals the bytes it held before the call.
/// Boundary: `create_random_source` delivers `payload.source` to
///   `IRandomSourceConsumer::consume_random_source`, where `fill_bytes` runs,
///   ahead of the crate-internal path `Ed25519Adapter::sign` through
///   `build_ed25519_adapter`, running `ed25519_dalek::SigningKey` and
///   `Zeroize::zeroize` for real, with `Secret::expose` reading the result, no
///   factory-returned source or trait object.
/// Mocked: only the randomness family's mock concrete sits at the outer edge,
///   supplying the secret key inside the consume method.
/// Arrange: a 32-byte secret key drawn through `create_random_source` with the
///   block's `Consumer`, whose bytes are not all zero, copied into a vector held
///   for comparison; `build_ed25519_adapter`; `build_sign_payload` over the
///   secret and a message.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: the success arm is bound through `expect`; the secret's `expose()`
///   equals the held copy.
#[test]
fn signing_leaves_the_borrowed_secret_key_intact() {
    struct Consumer;

    impl IRandomSourceConsumer for Consumer {
        type Output = Secret<Vec<u8>>;

        fn consume_random_source<K: IRandomSourceAdapter>(
            &self,
            _params: ConsumeRandomSourceParams,
            payload: ConsumeRandomSourcePayload<K>,
        ) -> Self::Output {
            payload
                .source
                .fill_bytes(
                    FillBytesParams,
                    build_fill_bytes_payload(Default::default()),
                )
                .expect("the default mock source fills bytes")
                .bytes
        }
    }

    // Arrange
    let secret_key = create_random_source(
        &build_create_random_source_deps(Consumer, Default::default()),
        build_create_random_source_params(Default::default()),
        build_create_random_source_payload(Default::default()),
    )
    .expect("the default mock source constructs")
    .output;
    assert!(secret_key.expose().iter().any(|byte| *byte != 0));
    let held = secret_key.expose().clone();
    let adapter = build_ed25519_adapter(Default::default());
    let message: &[u8] = &[0x01, 0x02, 0x03, 0x04];
    let payload = build_sign_payload(&secret_key, message, Default::default());

    // Act
    adapter
        .sign(build_sign_params(Default::default()), payload)
        .expect("a 32-byte secret key signs");

    // Assert
    assert_eq!(secret_key.expose(), &held);
}
// signing_leaves_the_borrowed_secret_key_intact
