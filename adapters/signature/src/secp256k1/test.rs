#![allow(clippy::expect_used)]

use domain::build_secret;
use hex::decode;
use serde_json::{Value, from_str};

use crate::factory::provides::{
    ISignatureAdapter, SIGNATURE_INTERFACE_VERSION, SignErrorReturn, SignatureConcrete,
    SignatureLayer, SignatureSchemeIdentifier, build_is_valid_signature_params,
    build_is_valid_signature_payload, build_sign_params, build_sign_payload,
};

use super::interface::SECP256K1_DECLARATION;
use super::provides::{
    Secp256k1Adapter, Secp256k1AdapterConstructorParamsOverrides, Secp256k1PublicKey,
    Secp256k1PublicKeyConstructorParamsOverrides, Secp256k1PublicKeyTryNewErrorReturn,
    Secp256k1Signature, Secp256k1SignatureConstructorParamsOverrides,
    Secp256k1SignatureTryNewErrorReturn, build_secp256k1_adapter,
    build_secp256k1_adapter_constructor_params, build_secp256k1_public_key,
    build_secp256k1_public_key_constructor_params, build_secp256k1_signature,
    build_secp256k1_signature_constructor_params,
};

struct EcdsaVector {
    d: Vec<u8>,
    m: Vec<u8>,
    signature: Vec<u8>,
    recovery_id: u64,
}

fn ecdsa_vector() -> EcdsaVector {
    let value: Value = from_str(include_str!("ecdsa.json")).expect("ecdsa.json parses as JSON");
    let valid = value["valid"]
        .as_array()
        .expect("ecdsa.json holds a valid array");
    let entry = valid
        .iter()
        .find(|entry| {
            entry["description"].as_str()
                == Some("Everything should be made as simple as possible, but not simpler.")
        })
        .expect("ecdsa.json holds the simple-as-possible entry");
    let field = |label: &str| -> Vec<u8> {
        let missing = format!("ecdsa.json's entry holds a {label} field");
        let text = entry[label].as_str().expect(&missing);
        let undecodable = format!("ecdsa.json's {label} hex decodes");
        decode(text).expect(&undecodable)
    };
    EcdsaVector {
        d: field("d"),
        m: field("m"),
        signature: field("signature"),
        recovery_id: entry["recoveryId"]
            .as_u64()
            .expect("ecdsa.json's entry holds a recoveryId field"),
    }
}

/// Contract: any params → `Ok(Secp256k1Adapter)`.
/// Arrange: `build_secp256k1_adapter_constructor_params` with no override.
/// Act: `Secp256k1Adapter::try_new` on the built params.
/// Assert: the result is `Ok`.
#[test]
fn try_new_returns_the_adapter() {
    // Arrange
    let params =
        build_secp256k1_adapter_constructor_params(Secp256k1AdapterConstructorParamsOverrides);

    // Act
    let result = Secp256k1Adapter::try_new(params);

    // Assert
    assert!(result.is_ok());
    // try_new_returns_the_adapter
}

/// Contract: `SECP256K1_DECLARATION` holds the declaration the interface states, read directly with no adapter and no `declaration()` call.
/// Arrange: none; the constant needs no arrangement.
/// Act: read `SECP256K1_DECLARATION`.
/// Assert: `concrete` equals `SignatureConcrete::Secp256k1`; `scheme` equals `SignatureSchemeIdentifier::Secp256k1`; `public_key_length` equals `33`; `signature_length` equals `65`; `recovery_supported` is `true`; `layers` equals `[Chain]`; `adapter_version` equals `1`; `interface_version` equals `SIGNATURE_INTERFACE_VERSION`, each asserted as an independent value.
#[test]
fn declaration_declares_the_secp256k1_concrete_scheme_lengths_layer_and_recovery() {
    // Act
    let declaration = SECP256K1_DECLARATION;

    // Assert
    assert_eq!(declaration.concrete, SignatureConcrete::Secp256k1);
    assert_eq!(declaration.scheme, SignatureSchemeIdentifier::Secp256k1);
    assert_eq!(declaration.public_key_length, 33);
    assert_eq!(declaration.signature_length, 65);
    assert!(declaration.recovery_supported);
    assert_eq!(declaration.layers, [SignatureLayer::Chain].as_slice());
    assert_eq!(declaration.adapter_version, 1);
    assert_eq!(declaration.interface_version, SIGNATURE_INTERFACE_VERSION);
    // declaration_declares_the_secp256k1_concrete_scheme_lengths_layer_and_recovery
}

/// Contract: `params.bytes` of the 33-byte compressed encoding of a curve point → `Ok(Secp256k1PublicKey)` whose `to_bytes` returns them.
/// Arrange: `build_secp256k1_public_key_constructor_params` overriding `bytes` with the compressed encoding of the point two times the generator, which differs from the builder's default, so a key that returns the default bytes fails.
/// Act: `Secp256k1PublicKey::try_new(params)`.
/// Assert: the result is `Ok`; `to_bytes()` equals the decoded bytes written in the assertion.
#[test]
fn public_key_try_new_admits_a_compressed_key_and_returns_its_bytes() {
    // Arrange
    let params = build_secp256k1_public_key_constructor_params(
        Secp256k1PublicKeyConstructorParamsOverrides {
            bytes: Some(
                decode("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
                    .expect("the 2G compressed point hex decodes"),
            ),
        },
    );

    // Act
    let result = Secp256k1PublicKey::try_new(params);

    // Assert
    let key = result.expect("a compressed curve point is admitted");
    assert_eq!(
        key.to_bytes().as_slice(),
        decode("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
            .expect("the 2G compressed point hex decodes")
            .as_slice(),
    );
    // public_key_try_new_admits_a_compressed_key_and_returns_its_bytes
}

/// Contract: 33 bytes whose `x` is not below the field prime → `Err(Secp256k1PublicKeyTryNewErrorReturn::Point(error))`.
/// Arrange: `build_secp256k1_public_key_constructor_params` overriding `bytes` with the tag `02` followed by 32 bytes each `ff`.
/// Act: `Secp256k1PublicKey::try_new(params)`.
/// Assert: the complete outer variant is bound under `matches!` with the vendor error's source-free observable contract, and `alloy::signers::k256::ecdsa::Error::new()`, independently constructed by its full path with no import alias, is asserted to the same source-free observable contract.
#[test]
fn public_key_try_new_rejects_bytes_that_are_not_a_curve_point() {
    // Arrange
    let params = build_secp256k1_public_key_constructor_params(
        Secp256k1PublicKeyConstructorParamsOverrides {
            bytes: Some(
                decode("02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                    .expect("the off-curve encoding hex decodes"),
            ),
        },
    );

    // Act
    let result = Secp256k1PublicKey::try_new(params);

    // Assert
    assert!(matches!(
        result,
        Err(Secp256k1PublicKeyTryNewErrorReturn::Point(ref error))
            if core::error::Error::source(error).is_none()
    ));
    assert!(core::error::Error::source(&alloy::signers::k256::ecdsa::Error::new()).is_none());
    // public_key_try_new_rejects_bytes_that_are_not_a_curve_point
}

/// Contract: `params.bytes` of 32 bytes → `Err(Secp256k1PublicKeyTryNewErrorReturn::Length { expected: 33, actual: 32 })`.
/// Arrange: `build_secp256k1_public_key_constructor_params` overriding `bytes` with 32 bytes.
/// Act: `Secp256k1PublicKey::try_new(params)`.
/// Assert: the result matches `Err(Secp256k1PublicKeyTryNewErrorReturn::Length { expected: 33, actual: 32 })` under `matches!`, since the error type implements `Debug` alone.
#[test]
fn public_key_try_new_rejects_a_key_one_byte_short() {
    // Arrange
    let params = build_secp256k1_public_key_constructor_params(
        Secp256k1PublicKeyConstructorParamsOverrides {
            bytes: Some(vec![0u8; 32]),
        },
    );

    // Act
    let result = Secp256k1PublicKey::try_new(params);

    // Assert
    assert!(matches!(
        result,
        Err(Secp256k1PublicKeyTryNewErrorReturn::Length {
            expected: 33,
            actual: 32
        })
    ));
    // public_key_try_new_rejects_a_key_one_byte_short
}

/// Contract: `params.bytes` of 65 bytes → `Err(Secp256k1PublicKeyTryNewErrorReturn::Length { expected: 33, actual: 65 })`.
/// Arrange: `build_secp256k1_public_key_constructor_params` overriding `bytes` with the uncompressed encoding: the tag `04` followed by the generator's `x` and `y`.
/// Act: `Secp256k1PublicKey::try_new(params)`.
/// Assert: the result matches `Err(Secp256k1PublicKeyTryNewErrorReturn::Length { expected: 33, actual: 65 })` under `matches!`, since the error type implements `Debug` alone.
#[test]
fn public_key_try_new_rejects_the_uncompressed_encoding() {
    // Arrange
    let params = build_secp256k1_public_key_constructor_params(
        Secp256k1PublicKeyConstructorParamsOverrides {
            bytes: Some(
                decode("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
                    .expect("the uncompressed encoding hex decodes"),
            ),
        },
    );

    // Act
    let result = Secp256k1PublicKey::try_new(params);

    // Assert
    assert!(matches!(
        result,
        Err(Secp256k1PublicKeyTryNewErrorReturn::Length {
            expected: 33,
            actual: 65
        })
    ));
    // public_key_try_new_rejects_the_uncompressed_encoding
}

/// Contract: `params.bytes` of 65 bytes with the recovery byte `1c` → `Ok(Secp256k1Signature)` whose `to_bytes` returns them.
/// Arrange: `build_secp256k1_signature_constructor_params` overriding `bytes` with 64 ascending values from `0x01` followed by `1c`, whose recovery byte differs from the builder's default.
/// Act: `Secp256k1Signature::try_new(params)`.
/// Assert: the result is `Ok`; `to_bytes()` equals the 65 bytes written in the assertion.
#[test]
fn signature_try_new_admits_a_sixty_five_byte_signature_and_returns_its_bytes() {
    // Arrange
    let params = build_secp256k1_signature_constructor_params(
        Secp256k1SignatureConstructorParamsOverrides {
            bytes: Some((1u8..=64).chain([0x1c]).collect()),
        },
    );

    // Act
    let result = Secp256k1Signature::try_new(params);

    // Assert
    let signature = result.expect("a 65-byte signature is admitted");
    let expected: Vec<u8> = (1u8..=64).chain([0x1c]).collect();
    assert_eq!(signature.to_bytes().as_slice(), expected.as_slice());
    // signature_try_new_admits_a_sixty_five_byte_signature_and_returns_its_bytes
}

/// Contract: `params.bytes` of 64 bytes → `Err(Secp256k1SignatureTryNewErrorReturn::Length { expected: 65, actual: 64 })`.
/// Arrange: `build_secp256k1_signature_constructor_params` overriding `bytes` with 64 bytes.
/// Act: `Secp256k1Signature::try_new(params)`.
/// Assert: the result matches `Err(Secp256k1SignatureTryNewErrorReturn::Length { expected: 65, actual: 64 })` under `matches!`, since the error type implements `Debug` alone.
#[test]
fn signature_try_new_rejects_a_signature_one_byte_short() {
    // Arrange
    let params = build_secp256k1_signature_constructor_params(
        Secp256k1SignatureConstructorParamsOverrides {
            bytes: Some(vec![0u8; 64]),
        },
    );

    // Act
    let result = Secp256k1Signature::try_new(params);

    // Assert
    assert!(matches!(
        result,
        Err(Secp256k1SignatureTryNewErrorReturn::Length {
            expected: 65,
            actual: 64
        })
    ));
    // signature_try_new_rejects_a_signature_one_byte_short
}

/// Contract: 65 bytes whose recovery byte is `02` → `Err(Secp256k1SignatureTryNewErrorReturn::Signature(error))`.
/// Arrange: `build_secp256k1_signature_constructor_params` overriding `bytes` with the default's 64 bytes followed by `02`.
/// Act: `Secp256k1Signature::try_new(params)`.
/// Assert: `assert!(matches!(result, Err(Secp256k1SignatureTryNewErrorReturn::Signature(alloy::primitives::SignatureError::InvalidParity(2)))))`, the complete nested variant naming the refused recovery byte.
#[test]
fn signature_try_new_rejects_a_recovery_byte_the_vendor_refuses() {
    // Arrange
    let params = build_secp256k1_signature_constructor_params(
        Secp256k1SignatureConstructorParamsOverrides {
            bytes: Some(
                [0x11u8; 32]
                    .into_iter()
                    .chain([0x22; 32])
                    .chain([0x02])
                    .collect(),
            ),
        },
    );

    // Act
    let result = Secp256k1Signature::try_new(params);

    // Assert
    assert!(matches!(
        result,
        Err(Secp256k1SignatureTryNewErrorReturn::Signature(
            alloy::primitives::SignatureError::InvalidParity(2)
        ))
    ));
    // signature_try_new_rejects_a_recovery_byte_the_vendor_refuses
}

/// Contract: a 32-byte secret key and a 32-byte digest → `Ok` with the signature whose `r` and `s` are the published ones and whose recovery byte is 27 plus the published recovery identifier.
/// Arrange: `build_secret` over the known-answer entry's decoded `d`; `build_secp256k1_adapter`; `build_sign_payload` over that secret and the entry's decoded `m`.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: the success arm is bound through `expect`; the first 64 bytes of `signature.to_bytes()` equal the entry's decoded `signature` by `assert_eq!`; the last byte equals `27` plus the entry's `recoveryId` by `assert_eq!`.
#[test]
fn sign_matches_the_published_signature() {
    // Arrange
    let vector = ecdsa_vector();
    let secret = build_secret(vector.d.clone(), Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let payload = build_sign_payload(&secret, &vector.m, Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    let success = result.expect("a 32-byte secret key and digest sign");
    let bytes = success.signature.to_bytes();
    assert_eq!(&bytes[..64], vector.signature.as_slice());
    assert_eq!(u64::from(bytes[64]), 27 + vector.recovery_id);
    // sign_matches_the_published_signature
}

/// Contract: signing is deterministic.
/// Arrange: the known-answer entry's decoded `d` and `m`, as `sign_matches_the_published_signature` takes them; `build_secp256k1_adapter`.
/// Act: `adapter.sign` twice over the same payload values.
/// Assert: both success arms are bound through `expect`; the two signatures' `to_bytes()` are equal.
#[test]
fn sign_returns_the_same_signature_for_the_same_inputs() {
    // Arrange
    let vector = ecdsa_vector();
    let secret = build_secret(vector.d.clone(), Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);

    // Act
    let first = adapter.sign(
        build_sign_params(Default::default()),
        build_sign_payload(&secret, &vector.m, Default::default()),
    );
    let second = adapter.sign(
        build_sign_params(Default::default()),
        build_sign_payload(&secret, &vector.m, Default::default()),
    );

    // Assert
    let first_signature = first.expect("the first signing succeeds");
    let second_signature = second.expect("the second signing succeeds");
    assert_eq!(
        first_signature.signature.to_bytes(),
        second_signature.signature.to_bytes()
    );
    // sign_returns_the_same_signature_for_the_same_inputs
}

/// Contract: a secret key of 31 bytes → `Err(SignErrorReturn::SecretKeyLength { expected: 32, actual: 31 })`.
/// Arrange: `build_secret` over 31 bytes; `build_secp256k1_adapter`; `build_sign_payload` over that secret and a 32-byte digest.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: `assert!(matches!(result, Err(SignErrorReturn::SecretKeyLength { expected: 32, actual: 31 })))`, the complete variant and both fields, since `SignErrorReturn` implements `Debug` alone.
#[test]
fn sign_refuses_a_secret_key_one_byte_short() {
    // Arrange
    let secret = build_secret(vec![0u8; 31], Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let message: &[u8] = &[0u8; 32];
    let payload = build_sign_payload(&secret, message, Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    assert!(matches!(
        result,
        Err(SignErrorReturn::SecretKeyLength {
            expected: 32,
            actual: 31
        })
    ));
    // sign_refuses_a_secret_key_one_byte_short
}

/// Contract: a secret key of 32 zero bytes → `Err(SignErrorReturn::SecretKeyInvalid)`.
/// Arrange: `build_secret` over 32 bytes each `00`; `build_secp256k1_adapter`; `build_sign_payload` over that secret and a 32-byte digest.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: `assert!(matches!(result, Err(SignErrorReturn::SecretKeyInvalid)))`, the complete unit variant.
#[test]
fn sign_refuses_a_zero_secret_key() {
    // Arrange
    let secret = build_secret(vec![0u8; 32], Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let message: &[u8] = &[0u8; 32];
    let payload = build_sign_payload(&secret, message, Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    assert!(matches!(result, Err(SignErrorReturn::SecretKeyInvalid)));
    // sign_refuses_a_zero_secret_key
}

/// Contract: a secret key equal to the group order → `Err(SignErrorReturn::SecretKeyInvalid)`.
/// Arrange: `build_secret` over the decoded group order; `build_secp256k1_adapter`; `build_sign_payload` over that secret and a 32-byte digest.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: `assert!(matches!(result, Err(SignErrorReturn::SecretKeyInvalid)))`, the complete unit variant.
#[test]
fn sign_refuses_a_secret_key_equal_to_the_group_order() {
    // Arrange
    let secret = build_secret(
        decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .expect("the group order hex decodes"),
        Default::default(),
    );
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let message: &[u8] = &[0u8; 32];
    let payload = build_sign_payload(&secret, message, Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    assert!(matches!(result, Err(SignErrorReturn::SecretKeyInvalid)));
    // sign_refuses_a_secret_key_equal_to_the_group_order
}

/// Contract: a secret key one above the group order → `Err(SignErrorReturn::SecretKeyInvalid)`, so the lower bound, the equality boundary, and the upper boundary each fail for a distinct reason.
/// Arrange: `build_secret` over the decoded group order plus one; `build_secp256k1_adapter`; `build_sign_payload` over that secret and a 32-byte digest.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: `assert!(matches!(result, Err(SignErrorReturn::SecretKeyInvalid)))`, the complete unit variant.
#[test]
fn sign_refuses_a_secret_key_above_the_group_order() {
    // Arrange
    let secret = build_secret(
        decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142")
            .expect("the group order plus one hex decodes"),
        Default::default(),
    );
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let message: &[u8] = &[0u8; 32];
    let payload = build_sign_payload(&secret, message, Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    assert!(matches!(result, Err(SignErrorReturn::SecretKeyInvalid)));
    // sign_refuses_a_secret_key_above_the_group_order
}

/// Contract: a message of 31 bytes → `Err(SignErrorReturn::MessageLength { expected: 32, actual: 31 })`.
/// Arrange: `build_secret` over the 32 bytes `00…01`; `build_secp256k1_adapter`; `build_sign_payload` over that secret and 31 bytes.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: `assert!(matches!(result, Err(SignErrorReturn::MessageLength { expected: 32, actual: 31 })))`, the complete variant and both fields.
#[test]
fn sign_refuses_a_message_one_byte_short() {
    // Arrange
    let secret = build_secret(
        decode("0000000000000000000000000000000000000000000000000000000000000001")
            .expect("the secret key one hex decodes"),
        Default::default(),
    );
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let message: &[u8] = &[0u8; 31];
    let payload = build_sign_payload(&secret, message, Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    assert!(matches!(
        result,
        Err(SignErrorReturn::MessageLength {
            expected: 32,
            actual: 31
        })
    ));
    // sign_refuses_a_message_one_byte_short
}

/// Contract: a message of 33 bytes → `Err(SignErrorReturn::MessageLength { expected: 32, actual: 33 })`.
/// Arrange: `build_secret` over the 32 bytes `00…01`; `build_secp256k1_adapter`; `build_sign_payload` over that secret and 33 bytes.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: `assert!(matches!(result, Err(SignErrorReturn::MessageLength { expected: 32, actual: 33 })))`, the complete variant and both fields.
#[test]
fn sign_refuses_a_message_one_byte_long() {
    // Arrange
    let secret = build_secret(
        decode("0000000000000000000000000000000000000000000000000000000000000001")
            .expect("the secret key one hex decodes"),
        Default::default(),
    );
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let message: &[u8] = &[0u8; 33];
    let payload = build_sign_payload(&secret, message, Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    assert!(matches!(
        result,
        Err(SignErrorReturn::MessageLength {
            expected: 32,
            actual: 33
        })
    ));
    // sign_refuses_a_message_one_byte_long
}

/// Contract: a public key, the digest, and the signature the key's secret made over it → `valid: true`.
/// Arrange: the signature `sign` returns for the known-answer entry's decoded `d`, the secret key one, and its decoded `m`, which is the digest every later block of this group changes, rebuilt through `build_secp256k1_signature` with its bytes; `build_secp256k1_public_key` with its default, the compressed generator; `build_secp256k1_adapter`.
/// Act: `adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `true`.
#[test]
fn is_valid_signature_accepts_the_signature_the_secret_made() {
    // Arrange
    let vector = ecdsa_vector();
    let secret = build_secret(vector.d.clone(), Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let digest = vector.m;
    let made = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret, &digest, Default::default()),
        )
        .expect("a 32-byte secret key and digest sign")
        .signature;
    let signature = build_secp256k1_signature(Secp256k1SignatureConstructorParamsOverrides {
        bytes: Some(made.to_bytes().to_vec()),
    });
    let public_key =
        build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides::default());
    let payload =
        build_is_valid_signature_payload(&public_key, &digest, &signature, Default::default());

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(success.valid);
    // is_valid_signature_accepts_the_signature_the_secret_made
}

/// Contract: the signature is not over this digest → `valid: false`.
/// Arrange: the signature and public key of `is_valid_signature_accepts_the_signature_the_secret_made`; the digest with its last byte changed.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_digest_with_its_last_byte_changed() {
    // Arrange
    let vector = ecdsa_vector();
    let secret = build_secret(vector.d.clone(), Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let digest = vector.m;
    let made = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret, &digest, Default::default()),
        )
        .expect("a 32-byte secret key and digest sign")
        .signature;
    let signature = build_secp256k1_signature(Secp256k1SignatureConstructorParamsOverrides {
        bytes: Some(made.to_bytes().to_vec()),
    });
    let public_key =
        build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides::default());
    let mut changed = digest;
    changed[31] ^= 0x01;
    let payload =
        build_is_valid_signature_payload(&public_key, &changed, &signature, Default::default());

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_digest_with_its_last_byte_changed
}

/// Contract: the signature is not over this digest → `valid: false`.
/// Arrange: the signature and public key of `is_valid_signature_accepts_the_signature_the_secret_made`; the digest with its first byte changed.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_digest_with_its_first_byte_changed() {
    // Arrange
    let vector = ecdsa_vector();
    let secret = build_secret(vector.d.clone(), Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let digest = vector.m;
    let made = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret, &digest, Default::default()),
        )
        .expect("a 32-byte secret key and digest sign")
        .signature;
    let signature = build_secp256k1_signature(Secp256k1SignatureConstructorParamsOverrides {
        bytes: Some(made.to_bytes().to_vec()),
    });
    let public_key =
        build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides::default());
    let mut changed = digest;
    changed[0] ^= 0x01;
    let payload =
        build_is_valid_signature_payload(&public_key, &changed, &signature, Default::default());

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_digest_with_its_first_byte_changed
}

/// Contract: a message of 31 bytes → `valid: false`.
/// Arrange: the signature and public key of `is_valid_signature_accepts_the_signature_the_secret_made`; the first 31 bytes of the digest.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_message_that_is_not_thirty_two_bytes() {
    // Arrange
    let vector = ecdsa_vector();
    let secret = build_secret(vector.d.clone(), Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let digest = vector.m;
    let made = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret, &digest, Default::default()),
        )
        .expect("a 32-byte secret key and digest sign")
        .signature;
    let signature = build_secp256k1_signature(Secp256k1SignatureConstructorParamsOverrides {
        bytes: Some(made.to_bytes().to_vec()),
    });
    let public_key =
        build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides::default());
    let payload = build_is_valid_signature_payload(
        &public_key,
        &digest[..31],
        &signature,
        Default::default(),
    );

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_message_that_is_not_thirty_two_bytes
}

/// Contract: the signature was made under another key → `valid: false`.
/// Arrange: the signature of `is_valid_signature_accepts_the_signature_the_secret_made` and the digest; `build_secp256k1_public_key` overriding `bytes` with the compressed point two times the generator, so digest and signature are consistent and only the key differs.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_signature_under_another_public_key() {
    // Arrange
    let vector = ecdsa_vector();
    let secret = build_secret(vector.d.clone(), Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let digest = vector.m;
    let made = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret, &digest, Default::default()),
        )
        .expect("a 32-byte secret key and digest sign")
        .signature;
    let signature = build_secp256k1_signature(Secp256k1SignatureConstructorParamsOverrides {
        bytes: Some(made.to_bytes().to_vec()),
    });
    let public_key = build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides {
        bytes: Some(
            decode("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
                .expect("the 2G compressed point hex decodes"),
        ),
    });
    let payload =
        build_is_valid_signature_payload(&public_key, &digest, &signature, Default::default());

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_signature_under_another_public_key
}

/// Contract: a signature whose `r` changed recovers another key or none → `valid: false`.
/// Arrange: the public key and digest of `is_valid_signature_accepts_the_signature_the_secret_made`; `build_secp256k1_signature` overriding `bytes` with the signature's bytes whose first byte is incremented.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_signature_with_a_changed_byte() {
    // Arrange
    let vector = ecdsa_vector();
    let secret = build_secret(vector.d.clone(), Default::default());
    let adapter = build_secp256k1_adapter(Secp256k1AdapterConstructorParamsOverrides);
    let digest = vector.m;
    let made = adapter
        .sign(
            build_sign_params(Default::default()),
            build_sign_payload(&secret, &digest, Default::default()),
        )
        .expect("a 32-byte secret key and digest sign")
        .signature;
    let mut changed = made.to_bytes().to_vec();
    changed[0] = changed[0].wrapping_add(1);
    let signature = build_secp256k1_signature(Secp256k1SignatureConstructorParamsOverrides {
        bytes: Some(changed),
    });
    let public_key =
        build_secp256k1_public_key(Secp256k1PublicKeyConstructorParamsOverrides::default());
    let payload =
        build_is_valid_signature_payload(&public_key, &digest, &signature, Default::default());

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_signature_with_a_changed_byte
}
