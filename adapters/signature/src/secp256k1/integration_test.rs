#![allow(clippy::expect_used)]

use domain::Secret;
use random::{
    ConsumeRandomSourceParams, ConsumeRandomSourcePayload, FillBytesParams,
    FillBytesPayloadOverrides, IRandomSourceAdapter, IRandomSourceConsumer,
    build_create_random_source_deps, build_create_random_source_params,
    build_create_random_source_payload, build_fill_bytes_payload, create_random_source,
};

use super::interface::SECP256K1_GROUP_ORDER;
use super::provides::{
    Secp256k1PublicKeyConstructorParamsOverrides, Secp256k1Signature,
    Secp256k1SignatureConstructorParams, Secp256k1SignatureConstructorParamsOverrides,
    build_secp256k1_adapter, build_secp256k1_public_key, build_secp256k1_signature,
};
use crate::factory::provides::{
    ISignatureAdapter, build_is_valid_signature_params, build_is_valid_signature_payload,
    build_sign_params, build_sign_payload,
};

/// Contract: own entry
///   `signing_then_verifying_accepts_the_signed_digest_and_refuses_every_other_digest`.
///   A signature `sign` makes under a drawn secret key verifies under that
///   secret key's compressed public key, and does not verify for the digest
///   with its last byte changed, its first byte changed, or cut to 31 bytes,
///   or under the compressed public key of a second drawn secret key.
/// Boundary: `create_random_source` into `IRandomSourceConsumer::consume_random_source`
///   and its two `fill_bytes` calls ahead of the crate-internal path
///   `Secp256k1Adapter::sign` and `Secp256k1Adapter::is_valid_signature` through
///   `build_secp256k1_adapter` and `Secp256k1Adapter::try_new`, over
///   `Secp256k1PublicKey::try_new` and `Secp256k1Signature::try_new`, running
///   `PrivateKeySigner`, `SignerSync::sign_hash_sync`, and
///   `Signature::recover_from_prehash` for real, no source read outside the
///   consume method.
/// Mocked: only the randomness family's mock concrete sits at the outer edge,
///   supplying the secret keys inside the consume method; this block does not
///   prove the quality of any draw.
/// Arrange: two secret keys of 32 bytes drawn inside the block's `Consumer`
///   through two `fill_bytes` calls on the one source a single
///   `create_random_source` call supplies, the second draw differing from the
///   first; each key's compressed public key from
///   `PrivateKeySigner::from_slice(..)` through
///   `credential().verifying_key().to_encoded_point(true).as_bytes()` and
///   `build_secp256k1_public_key`; the digest the 32 bytes `01` through `20`.
/// Act: `adapter.sign` over the first secret key and the digest, then
///   `adapter.is_valid_signature` over the first public key, the signature
///   through `build_secp256k1_signature` with its bytes, and each digest
///   variant, then over the second public key and the digest.
/// Assert: `valid` is `true` for the signed digest and `false` for each of the
///   three variants and for the second public key.
#[test]
fn signing_then_verifying_accepts_the_signed_digest_and_refuses_every_other_digest() {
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
    let public_key_one = build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides {
        bytes: Some(
            alloy::signers::local::PrivateKeySigner::from_slice(secret_key_one.expose())
                .expect("a drawn secret key is a valid scalar")
                .credential()
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        ),
    });
    let public_key_two = build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides {
        bytes: Some(
            alloy::signers::local::PrivateKeySigner::from_slice(secret_key_two.expose())
                .expect("a drawn secret key is a valid scalar")
                .credential()
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        ),
    });
    let adapter = build_secp256k1_adapter(Default::default());
    let digest: [u8; 32] = (1u8..=32)
        .collect::<Vec<u8>>()
        .try_into()
        .expect("the digest is 32 bytes");
    let mut last_changed = digest;
    last_changed[31] ^= 0x01;
    let mut first_changed = digest;
    first_changed[0] ^= 0x01;

    // Act
    let signature = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret_key_one, &digest, Default::default()),
        )
        .expect("a 32-byte secret key and digest sign")
        .signature;
    let signature = build_secp256k1_signature(Secp256k1SignatureConstructorParamsOverrides {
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
    assert!(is_valid(&public_key_one, &digest));
    assert!(!is_valid(&public_key_one, &last_changed));
    assert!(!is_valid(&public_key_one, &first_changed));
    assert!(!is_valid(&public_key_one, &digest[..31]));
    assert!(!is_valid(&public_key_two, &digest));
}
// signing_then_verifying_accepts_the_signed_digest_and_refuses_every_other_digest

/// Contract: own entry `a_signature_the_concrete_makes_recovers_the_signing_public_key`.
///   The 65 bytes `sign` returns, read back through `Secp256k1Signature::try_new`,
///   recover over the digest the key the secret key's signer holds, and their
///   `s` is in the low half of the group order.
/// Boundary: `create_random_source` into `IRandomSourceConsumer::consume_random_source`
///   and its two `fill_bytes` calls ahead of the crate-internal path
///   `Secp256k1Adapter::sign` through `build_secp256k1_adapter` and
///   `Secp256k1Adapter::try_new`, running `PrivateKeySigner` and
///   `SignerSync::sign_hash_sync` for real, no source read outside the consume
///   method.
/// Mocked: only the randomness family's mock concrete sits at the outer edge,
///   supplying the secret keys inside the consume method.
/// Arrange: two distinct secret keys drawn as in
///   `signing_then_verifying_accepts_the_signed_digest_and_refuses_every_other_digest`;
///   the digest the 32 bytes `01` through `20`.
/// Act: `adapter.sign` over each secret key and the digest;
///   `Secp256k1Signature::try_new` over the returned bytes; the real
///   `recover_from_prehash` of the vendor signature over the digest as a `B256`.
/// Assert: for each secret key the recovered key equals the key
///   `PrivateKeySigner::from_slice(..).credential().verifying_key()` holds, and
///   `normalize_s()` of the signature returns `None`.
#[test]
fn a_signature_the_concrete_makes_recovers_the_signing_public_key() {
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
    let adapter = build_secp256k1_adapter(Default::default());
    let digest: [u8; 32] = (1u8..=32)
        .collect::<Vec<u8>>()
        .try_into()
        .expect("the digest is 32 bytes");

    // Act
    let check = |secret_key: &Secret<Vec<u8>>| {
        let made = adapter
            .sign(
                build_sign_params(Default::default()),
                build_sign_payload(secret_key, &digest, Default::default()),
            )
            .expect("a 32-byte secret key and digest sign")
            .signature;
        let read = Secp256k1Signature::try_new(Secp256k1SignatureConstructorParams {
            bytes: made.to_bytes().to_vec(),
        })
        .expect("the signature the concrete made reads back");
        let recovered = read
            .signature
            .recover_from_prehash(&alloy::primitives::B256::from(digest))
            .expect("the signature recovers a key");
        let signer = alloy::signers::local::PrivateKeySigner::from_slice(secret_key.expose())
            .expect("a drawn secret key is a valid scalar");

        // Assert
        assert_eq!(recovered, *signer.credential().verifying_key());
        assert!(read.signature.normalize_s().is_none());
    };

    check(&secret_key_one);
    check(&secret_key_two);
}
// a_signature_the_concrete_makes_recovers_the_signing_public_key

/// Contract: own entry `the_high_s_twin_of_a_valid_signature_is_refused`. The
///   twin of a signature the concrete made, `s` replaced by the group order
///   minus `s` and the recovery byte flipped, recovers the signing key and is
///   refused, while the original is accepted.
/// Boundary: `create_random_source` into `IRandomSourceConsumer::consume_random_source`
///   and its `fill_bytes` call ahead of the crate-internal path
///   `Secp256k1Adapter::sign` and `Secp256k1Adapter::is_valid_signature`,
///   running `Signature::normalize_s` and `Signature::recover_from_prehash`
///   for real, no source read outside the consume method.
/// Mocked: only the randomness family's mock concrete sits at the outer edge,
///   supplying the secret key inside the consume method.
/// Arrange: a drawn secret key and its compressed public key; the digest the
///   32 bytes `01` through `20`; the signature `sign` returns; the twin built
///   by `Signature::from_scalars_and_parity` over `r`, over the group order as
///   a `U256` minus `s`, and the opposite parity, rebuilt through
///   `build_secp256k1_signature` from its bytes.
/// Act: `adapter.is_valid_signature` over the original, then over the twin.
/// Assert: the real `recover_from_prehash` of the twin equals the signing key;
///   `valid` is `true` for the original and `false` for the twin.
#[test]
fn the_high_s_twin_of_a_valid_signature_is_refused() {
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
                    build_fill_bytes_payload(FillBytesPayloadOverrides { length: Some(32) }),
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
    let signer = alloy::signers::local::PrivateKeySigner::from_slice(secret_key.expose())
        .expect("a drawn secret key is a valid scalar");
    let public_key = build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides {
        bytes: Some(
            signer
                .credential()
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        ),
    });
    let adapter = build_secp256k1_adapter(Default::default());
    let digest: [u8; 32] = (1u8..=32)
        .collect::<Vec<u8>>()
        .try_into()
        .expect("the digest is 32 bytes");
    let made = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret_key, &digest, Default::default()),
        )
        .expect("a 32-byte secret key and digest sign")
        .signature;
    let twin_s = alloy::primitives::U256::from_be_bytes(SECP256K1_GROUP_ORDER) - made.signature.s();
    let twin = alloy::signers::Signature::from_scalars_and_parity(
        made.signature.r().into(),
        alloy::primitives::B256::from(twin_s.to_be_bytes::<32>()),
        !made.signature.v(),
    );
    let twin_signature = build_secp256k1_signature(Secp256k1SignatureConstructorParamsOverrides {
        bytes: Some(twin.as_bytes().to_vec()),
    });

    // Act
    let recovered = twin_signature
        .signature
        .recover_from_prehash(&alloy::primitives::B256::from(digest))
        .expect("the twin recovers a key");
    let is_valid = |signature: &Secp256k1Signature| -> bool {
        adapter
            .is_valid_signature(
                build_is_valid_signature_params(Default::default()),
                build_is_valid_signature_payload(
                    &public_key,
                    &digest,
                    signature,
                    Default::default(),
                ),
            )
            .expect("verification answers")
            .valid
    };

    // Assert
    assert_eq!(recovered, *signer.credential().verifying_key());
    assert!(is_valid(&made));
    assert!(!is_valid(&twin_signature));
}
// the_high_s_twin_of_a_valid_signature_is_refused

/// Contract: own entry `signing_leaves_the_borrowed_secret_key_intact`. `sign`
///   is called with a living `Secret<Vec<u8>>` borrowed in the payload → after
///   the call the secret's `expose()` equals the bytes it held before the call.
/// Boundary: `create_random_source` delivers `payload.source` to
///   `IRandomSourceConsumer::consume_random_source`, where `fill_bytes` runs,
///   ahead of the crate-internal path `Secp256k1Adapter::sign` through
///   `build_secp256k1_adapter`, running `PrivateKeySigner` for real, with
///   `Secret::expose` reading the result, no source read outside the consume
///   method.
/// Mocked: only the randomness family's mock concrete sits at the outer edge,
///   supplying the secret key inside the consume method.
/// Arrange: a 32-byte secret key drawn through `create_random_source` with the
///   block's `Consumer`, whose bytes are not all zero, copied into a vector
///   held for comparison; `build_secp256k1_adapter`; `build_sign_payload` over
///   the secret and a 32-byte digest.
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
    let adapter = build_secp256k1_adapter(Default::default());
    let digest: [u8; 32] = (1u8..=32)
        .collect::<Vec<u8>>()
        .try_into()
        .expect("the digest is 32 bytes");
    let payload = build_sign_payload(&secret_key, &digest, Default::default());

    // Act
    adapter
        .sign(build_sign_params(Default::default()), payload)
        .expect("a 32-byte secret key and digest sign");

    // Assert
    assert_eq!(secret_key.expose(), &held);
}
// signing_leaves_the_borrowed_secret_key_intact
