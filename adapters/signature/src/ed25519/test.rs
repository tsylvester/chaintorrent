#![allow(clippy::expect_used)]

use domain::build_secret;
use hex::decode;

use crate::factory::provides::{
    ISignatureAdapter, SIGNATURE_CONCRETES, SIGNATURE_INTERFACE_VERSION, SIGNATURE_LAYERS,
    SIGNATURE_SCHEME_IDENTIFIERS, SignErrorReturn, SignatureConcrete,
    SignatureConcreteConstructorParamsOverrides, SignatureConcreteTryNewErrorReturn,
    SignatureLayer, SignatureLayerConstructorParamsOverrides, SignatureLayerTryNewErrorReturn,
    SignatureSchemeIdentifier, SignatureSchemeIdentifierConstructorParamsOverrides,
    SignatureSchemeIdentifierTryNewErrorReturn, build_is_valid_signature_params,
    build_is_valid_signature_payload, build_sign_params, build_sign_payload,
    build_signature_concrete, build_signature_concrete_constructor_params,
    build_signature_layer_constructor_params, build_signature_scheme_identifier_constructor_params,
};

use super::interface::ED25519_DECLARATION;
use super::provides::{
    Ed25519Adapter, Ed25519AdapterConstructorParamsOverrides, Ed25519PublicKey,
    Ed25519PublicKeyConstructorParamsOverrides, Ed25519PublicKeyTryNewErrorReturn,
    Ed25519Signature, Ed25519SignatureConstructorParamsOverrides,
    Ed25519SignatureTryNewErrorReturn, build_ed25519_adapter,
    build_ed25519_adapter_constructor_params, build_ed25519_public_key,
    build_ed25519_public_key_constructor_params, build_ed25519_signature,
    build_ed25519_signature_constructor_params,
};

struct Rfc8032Vector {
    secret_key: Vec<u8>,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn rfc_8032_vector(test: &str) -> Rfc8032Vector {
    let marker = format!("-----TEST {test}");
    let missing_block = format!("RFC 8032 holds a {marker} block");
    let mut lines = include_str!("rfc8032.txt").lines();
    loop {
        let line = lines.next().expect(&missing_block);
        if line.trim() == marker {
            break;
        }
    }
    let mut block = Vec::new();
    for line in lines {
        if line.trim().starts_with("-----TEST") {
            break;
        }
        block.push(line);
    }
    let field = |label: &str| -> Vec<u8> {
        let missing_label = format!("the {marker} block holds a {label} label");
        let index = block
            .iter()
            .position(|line| line.trim().starts_with(label))
            .expect(&missing_label);
        let mut text = String::new();
        for line in block.iter().skip(index + 1) {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || !trimmed
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())
            {
                break;
            }
            text.push_str(trimmed);
        }
        let decode_failed = format!("the {marker} block's {label} hex decodes");
        decode(&text).expect(&decode_failed)
    };
    Rfc8032Vector {
        secret_key: field("SECRET KEY:"),
        public_key: field("PUBLIC KEY:"),
        message: field("MESSAGE (length"),
        signature: field("SIGNATURE:"),
    }
}

/// Contract: any params → `Ok(Ed25519Adapter)`.
/// Arrange: `build_ed25519_adapter_constructor_params` with no override.
/// Act: `Ed25519Adapter::try_new` on the built params.
/// Assert: the result is `Ok`.
#[test]
fn try_new_returns_the_adapter() {
    // Arrange
    let params = build_ed25519_adapter_constructor_params(Ed25519AdapterConstructorParamsOverrides);

    // Act
    let result = Ed25519Adapter::try_new(params);

    // Assert
    assert!(result.is_ok());
    // try_new_returns_the_adapter
}

/// Contract: `ED25519_DECLARATION` holds the declaration the interface states, read directly with no adapter and no `declaration()` call.
/// Arrange: none; the constant needs no arrangement.
/// Act: read `ED25519_DECLARATION`.
/// Assert: `concrete` equals `SignatureConcrete::Ed25519`; `scheme` equals `SignatureSchemeIdentifier::Ed25519`; `public_key_length` equals `32`; `signature_length` equals `64`; `recovery_supported` is `false`; `layers` equals `[Handshake, ContentSigning]`; `adapter_version` equals `1`; `interface_version` equals `SIGNATURE_INTERFACE_VERSION`, each asserted as an independent value.
#[test]
fn declaration_declares_the_ed25519_concrete_scheme_lengths_layers_and_recovery() {
    // Act
    let declaration = ED25519_DECLARATION;

    // Assert
    assert_eq!(declaration.concrete, SignatureConcrete::Ed25519);
    assert_eq!(declaration.scheme, SignatureSchemeIdentifier::Ed25519);
    assert_eq!(declaration.public_key_length, 32);
    assert_eq!(declaration.signature_length, 64);
    assert!(!declaration.recovery_supported);
    assert_eq!(
        declaration.layers,
        [SignatureLayer::Handshake, SignatureLayer::ContentSigning].as_slice(),
    );
    assert_eq!(declaration.adapter_version, 1);
    assert_eq!(declaration.interface_version, SIGNATURE_INTERFACE_VERSION);
    // declaration_declares_the_ed25519_concrete_scheme_lengths_layers_and_recovery
}

/// Contract: `params.bytes` of 32 bytes → `Ok(Ed25519PublicKey)` whose `to_bytes` returns them.
/// Arrange: `build_ed25519_public_key_constructor_params` overriding `bytes` with the TEST 2 public key, a curve point that differs from the builder's default, so a key that returns the default bytes fails.
/// Act: `Ed25519PublicKey::try_new(params)`.
/// Assert: the result is `Ok`; `to_bytes()` equals the TEST 2 public key.
#[test]
fn public_key_try_new_admits_a_thirty_two_byte_key_and_returns_its_bytes() {
    // Arrange
    let vector = rfc_8032_vector("2");
    let params =
        build_ed25519_public_key_constructor_params(Ed25519PublicKeyConstructorParamsOverrides {
            bytes: Some(vector.public_key.clone()),
        });

    // Act
    let result = Ed25519PublicKey::try_new(params);

    // Assert
    let key = result.expect("a 32-byte public key is admitted");
    assert_eq!(key.to_bytes().as_slice(), vector.public_key.as_slice());
    // public_key_try_new_admits_a_thirty_two_byte_key_and_returns_its_bytes
}

/// Contract: `params.bytes` of 32 bytes that do not decompress to a curve point → `Err(Ed25519PublicKeyTryNewErrorReturn::Point(error))`.
/// Arrange: `build_ed25519_public_key_constructor_params` overriding `bytes` with the decoded `efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f`, the invalid encoding whose y value reduces to a value with no x on the curve.
/// Act: `Ed25519PublicKey::try_new(params)`.
/// Assert: the result matches `Err(Ed25519PublicKeyTryNewErrorReturn::Point(error))` under `matches!` with the carried vendor error bound and rendered non-empty, since it cannot be compared by value.
#[test]
fn public_key_try_new_rejects_bytes_that_are_not_a_curve_point() {
    // Arrange
    let params =
        build_ed25519_public_key_constructor_params(Ed25519PublicKeyConstructorParamsOverrides {
            bytes: Some(
                decode("efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                    .expect("the invalid encoding hex decodes"),
            ),
        });

    // Act
    let result = Ed25519PublicKey::try_new(params);

    // Assert
    assert!(matches!(
        result,
        Err(Ed25519PublicKeyTryNewErrorReturn::Point(ref error))
            if !error.to_string().is_empty()
    ));
    // public_key_try_new_rejects_bytes_that_are_not_a_curve_point
}

/// Contract: `params.bytes` of 31 bytes → `Err(Ed25519PublicKeyTryNewErrorReturn::Length { expected: 32, actual: 31 })`.
/// Arrange: `build_ed25519_public_key_constructor_params` overriding `bytes` with 31 bytes.
/// Act: `Ed25519PublicKey::try_new(params)`.
/// Assert: the result matches `Err(Ed25519PublicKeyTryNewErrorReturn::Length { expected: 32, actual: 31 })` under `matches!`, since the error type does not implement `PartialEq`.
#[test]
fn public_key_try_new_rejects_a_key_one_byte_short() {
    // Arrange
    let params =
        build_ed25519_public_key_constructor_params(Ed25519PublicKeyConstructorParamsOverrides {
            bytes: Some(vec![0u8; 31]),
        });

    // Act
    let result = Ed25519PublicKey::try_new(params);

    // Assert
    assert!(matches!(
        result,
        Err(Ed25519PublicKeyTryNewErrorReturn::Length {
            expected: 32,
            actual: 31
        })
    ));
    // public_key_try_new_rejects_a_key_one_byte_short
}

/// Contract: `params.bytes` of 33 bytes → `Err(Ed25519PublicKeyTryNewErrorReturn::Length { expected: 32, actual: 33 })`.
/// Arrange: `build_ed25519_public_key_constructor_params` overriding `bytes` with 33 bytes.
/// Act: `Ed25519PublicKey::try_new(params)`.
/// Assert: the result matches `Err(Ed25519PublicKeyTryNewErrorReturn::Length { expected: 32, actual: 33 })` under `matches!`, since the error type does not implement `PartialEq`.
#[test]
fn public_key_try_new_rejects_a_key_one_byte_long() {
    // Arrange
    let params =
        build_ed25519_public_key_constructor_params(Ed25519PublicKeyConstructorParamsOverrides {
            bytes: Some(vec![0u8; 33]),
        });

    // Act
    let result = Ed25519PublicKey::try_new(params);

    // Assert
    assert!(matches!(
        result,
        Err(Ed25519PublicKeyTryNewErrorReturn::Length {
            expected: 32,
            actual: 33
        })
    ));
    // public_key_try_new_rejects_a_key_one_byte_long
}

/// Contract: `params.bytes` of 64 bytes → `Ok(Ed25519Signature)` whose `to_bytes` returns them.
/// Arrange: `build_ed25519_signature_constructor_params` overriding `bytes` with 64 bytes of ascending values from `0x01`.
/// Act: `Ed25519Signature::try_new(params)`.
/// Assert: the result is `Ok`; `to_bytes()` equals the 64 ascending bytes written in the assertion.
#[test]
fn signature_try_new_admits_a_sixty_four_byte_signature_and_returns_its_bytes() {
    // Arrange
    let params =
        build_ed25519_signature_constructor_params(Ed25519SignatureConstructorParamsOverrides {
            bytes: Some((1u8..=64).collect()),
        });

    // Act
    let result = Ed25519Signature::try_new(params);

    // Assert
    let signature = result.expect("a 64-byte signature is admitted");
    assert_eq!(
        signature.to_bytes().as_slice(),
        (1u8..=64).collect::<Vec<u8>>().as_slice(),
    );
    // signature_try_new_admits_a_sixty_four_byte_signature_and_returns_its_bytes
}

/// Contract: `params.bytes` of 63 bytes → `Err(Ed25519SignatureTryNewErrorReturn::Length { expected: 64, actual: 63 })`.
/// Arrange: `build_ed25519_signature_constructor_params` overriding `bytes` with 63 bytes.
/// Act: `Ed25519Signature::try_new(params)`.
/// Assert: the result equals `Err(Ed25519SignatureTryNewErrorReturn::Length { expected: 64, actual: 63 })` by `assert_eq!`.
#[test]
fn signature_try_new_rejects_a_signature_one_byte_short() {
    // Arrange
    let params =
        build_ed25519_signature_constructor_params(Ed25519SignatureConstructorParamsOverrides {
            bytes: Some(vec![0u8; 63]),
        });

    // Act
    let result = Ed25519Signature::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(Ed25519SignatureTryNewErrorReturn::Length {
            expected: 64,
            actual: 63
        }),
    );
    // signature_try_new_rejects_a_signature_one_byte_short
}

/// Contract: a 32-byte secret key → `Ok` with the signature over the complete message.
/// Arrange: `build_secret` over the TEST 1 secret key; `build_ed25519_adapter`; `build_sign_payload` over that secret and the TEST 1 message, which is empty.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: the success arm is bound through `expect`; `signature.to_bytes()` equals the TEST 1 signature.
#[test]
fn sign_matches_the_rfc_8032_signature_for_the_empty_message() {
    // Arrange
    let vector = rfc_8032_vector("1");
    let secret = build_secret(vector.secret_key.clone(), Default::default());
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let payload = build_sign_payload(&secret, vector.message.as_slice(), Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    let success = result.expect("a 32-byte secret key signs");
    assert_eq!(
        success.signature.to_bytes().as_slice(),
        vector.signature.as_slice()
    );
    // sign_matches_the_rfc_8032_signature_for_the_empty_message
}

/// Contract: a 32-byte secret key → `Ok` with the signature over the complete message.
/// Arrange: `build_secret` over the TEST 2 secret key, so the key and the message differ from TEST 1's; `build_ed25519_adapter`; `build_sign_payload` over that secret and the TEST 2 message, its one byte.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: the success arm is bound through `expect`; `signature.to_bytes()` equals the TEST 2 signature.
#[test]
fn sign_matches_the_rfc_8032_signature_for_the_one_byte_message() {
    // Arrange
    let vector = rfc_8032_vector("2");
    let secret = build_secret(vector.secret_key.clone(), Default::default());
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let payload = build_sign_payload(&secret, vector.message.as_slice(), Default::default());

    // Act
    let result = adapter.sign(build_sign_params(Default::default()), payload);

    // Assert
    let success = result.expect("a 32-byte secret key signs");
    assert_eq!(
        success.signature.to_bytes().as_slice(),
        vector.signature.as_slice()
    );
    // sign_matches_the_rfc_8032_signature_for_the_one_byte_message
}

/// Contract: a secret key of 31 bytes → `Err(SignErrorReturn::SecretKeyLength { expected: 32, actual: 31 })`.
/// Arrange: `build_secret` over 31 bytes; `build_ed25519_adapter`; `build_sign_payload` over that secret and a message.
/// Act: `adapter.sign(build_sign_params(Default::default()), payload)`.
/// Assert: `assert!(matches!(result, Err(SignErrorReturn::SecretKeyLength { expected: 32, actual: 31 })))`, the complete error variant and both fields with no `..`, `_`, or omitted payload.
#[test]
fn sign_refuses_a_secret_key_one_byte_short() {
    // Arrange
    let secret = build_secret(vec![0u8; 31], Default::default());
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let message: &[u8] = &[0x01];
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

/// Contract: a public key, the message, and the signature the key's secret made over it → `valid: true`.
/// Arrange: `build_ed25519_public_key` and `build_ed25519_signature` overriding `bytes` with the TEST 1 public key and signature; the TEST 1 message, which is empty; `build_ed25519_adapter`.
/// Act: `adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `true`.
#[test]
fn is_valid_signature_accepts_the_rfc_8032_signature() {
    // Arrange
    let vector = rfc_8032_vector("1");
    let public_key = build_ed25519_public_key(Ed25519PublicKeyConstructorParamsOverrides {
        bytes: Some(vector.public_key.clone()),
    });
    let signature = build_ed25519_signature(Ed25519SignatureConstructorParamsOverrides {
        bytes: Some(vector.signature.clone()),
    });
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let payload = build_is_valid_signature_payload(
        &public_key,
        vector.message.as_slice(),
        &signature,
        Default::default(),
    );

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(success.valid);
    // is_valid_signature_accepts_the_rfc_8032_signature
}

/// Contract: the signature is not over these bytes → `valid: false`.
/// Arrange: the TEST 2 public key and signature through the builders' overrides; the TEST 2 message with its last byte XORed with `0x01`, so it differs from the signed message in its last byte alone.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_message_with_its_last_byte_changed() {
    // Arrange
    let vector = rfc_8032_vector("2");
    let public_key = build_ed25519_public_key(Ed25519PublicKeyConstructorParamsOverrides {
        bytes: Some(vector.public_key.clone()),
    });
    let signature = build_ed25519_signature(Ed25519SignatureConstructorParamsOverrides {
        bytes: Some(vector.signature.clone()),
    });
    let mut message = vector.message.clone();
    *message.last_mut().expect("the TEST 2 message is non-empty") ^= 0x01;
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let payload = build_is_valid_signature_payload(
        &public_key,
        message.as_slice(),
        &signature,
        Default::default(),
    );

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_message_with_its_last_byte_changed
}

/// Contract: the signature is not over a prefix of the signed bytes → `valid: false`.
/// Arrange: the TEST 2 public key and signature through the builders' overrides; the TEST 2 message with its last byte removed, a prefix of the signed message.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_truncated_message() {
    // Arrange
    let vector = rfc_8032_vector("2");
    let public_key = build_ed25519_public_key(Ed25519PublicKeyConstructorParamsOverrides {
        bytes: Some(vector.public_key.clone()),
    });
    let signature = build_ed25519_signature(Ed25519SignatureConstructorParamsOverrides {
        bytes: Some(vector.signature.clone()),
    });
    let message = &vector.message[..vector.message.len() - 1];
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let payload =
        build_is_valid_signature_payload(&public_key, message, &signature, Default::default());

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_truncated_message
}

/// Contract: the signature is not over bytes that extend the signed bytes → `valid: false`.
/// Arrange: the TEST 2 public key and signature through the builders' overrides; the TEST 2 message followed by the one appended byte `0x00`.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_message_with_a_byte_appended() {
    // Arrange
    let vector = rfc_8032_vector("2");
    let public_key = build_ed25519_public_key(Ed25519PublicKeyConstructorParamsOverrides {
        bytes: Some(vector.public_key.clone()),
    });
    let signature = build_ed25519_signature(Ed25519SignatureConstructorParamsOverrides {
        bytes: Some(vector.signature.clone()),
    });
    let mut message = vector.message.clone();
    message.push(0x00);
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let payload = build_is_valid_signature_payload(
        &public_key,
        message.as_slice(),
        &signature,
        Default::default(),
    );

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_message_with_a_byte_appended
}

/// Contract: the signature was made under another key → `valid: false`.
/// Arrange: the TEST 1 public key with the TEST 2 signature and the TEST 2 message, each through the builders' overrides, so message and signature are consistent and only the key differs.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_signature_under_another_public_key() {
    // Arrange
    let test_1 = rfc_8032_vector("1");
    let test_2 = rfc_8032_vector("2");
    let public_key = build_ed25519_public_key(Ed25519PublicKeyConstructorParamsOverrides {
        bytes: Some(test_1.public_key.clone()),
    });
    let signature = build_ed25519_signature(Ed25519SignatureConstructorParamsOverrides {
        bytes: Some(test_2.signature.clone()),
    });
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let payload = build_is_valid_signature_payload(
        &public_key,
        test_2.message.as_slice(),
        &signature,
        Default::default(),
    );

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_signature_under_another_public_key
}

/// Contract: the strict check refuses a signature whose bytes changed → `valid: false`.
/// Arrange: the TEST 1 public key through the builder's override and the TEST 1 message; `build_ed25519_signature` overriding `bytes` with the TEST 1 signature whose first byte is XORed with `0x01`.
/// Act: `adapter.is_valid_signature(params, payload)`.
/// Assert: the success arm is bound through `expect`; `valid` is `false`.
#[test]
fn is_valid_signature_rejects_a_signature_with_a_changed_byte() {
    // Arrange
    let vector = rfc_8032_vector("1");
    let public_key = build_ed25519_public_key(Ed25519PublicKeyConstructorParamsOverrides {
        bytes: Some(vector.public_key.clone()),
    });
    let mut signature_bytes = vector.signature.clone();
    signature_bytes[0] ^= 0x01;
    let signature = build_ed25519_signature(Ed25519SignatureConstructorParamsOverrides {
        bytes: Some(signature_bytes),
    });
    let adapter = build_ed25519_adapter(Ed25519AdapterConstructorParamsOverrides);
    let payload = build_is_valid_signature_payload(
        &public_key,
        vector.message.as_slice(),
        &signature,
        Default::default(),
    );

    // Act
    let result =
        adapter.is_valid_signature(build_is_valid_signature_params(Default::default()), payload);

    // Assert
    let success = result.expect("verification answers");
    assert!(!success.valid);
    // is_valid_signature_rejects_a_signature_with_a_changed_byte
}

/// Contract: `SIGNATURE_CONCRETES` holds `Ed25519`, `SIGNATURE_SCHEME_IDENTIFIERS` holds `Ed25519`, and `SIGNATURE_LAYERS` holds `Handshake` and `ContentSigning`, no mock member entering a real set, every declared `name()` spelling distinct, and `SignatureSchemeIdentifier::Ed25519.wire_code()` returning `1`.
/// Arrange: none; the declared sets and spellings need no arrangement.
/// Act: read `SIGNATURE_CONCRETES`, `SIGNATURE_SCHEME_IDENTIFIERS`, `SIGNATURE_LAYERS`, each member's `name()`, and `SignatureSchemeIdentifier::Ed25519.wire_code()`.
/// Assert: `SIGNATURE_CONCRETES` contains `SignatureConcrete::Ed25519`, `SIGNATURE_SCHEME_IDENTIFIERS` contains `SignatureSchemeIdentifier::Ed25519`, and `SIGNATURE_LAYERS` contains `SignatureLayer::Handshake` and `SignatureLayer::ContentSigning`, each by `assert!` over `contains`; the spellings `ed25519`, `handshake`, and `content_signing` are distinct and `mock` appears in no real set; `wire_code()` is `1`.
#[test]
fn declared_sets_hold_only_the_real_members_with_distinct_spellings() {
    // Act
    let concretes = SIGNATURE_CONCRETES;
    let schemes = SIGNATURE_SCHEME_IDENTIFIERS;
    let layers = SIGNATURE_LAYERS;

    // Assert
    assert!(concretes.contains(&SignatureConcrete::Ed25519));
    assert!(schemes.contains(&SignatureSchemeIdentifier::Ed25519));
    assert!(layers.contains(&SignatureLayer::Handshake));
    assert!(layers.contains(&SignatureLayer::ContentSigning));
    assert_eq!(SignatureConcrete::Ed25519.name(), "ed25519");
    assert_eq!(SignatureSchemeIdentifier::Ed25519.name(), "ed25519");
    assert_eq!(SignatureLayer::Handshake.name(), "handshake");
    assert_eq!(SignatureLayer::ContentSigning.name(), "content_signing");
    assert_ne!(
        SignatureLayer::Handshake.name(),
        SignatureLayer::ContentSigning.name()
    );
    assert!(!concretes.iter().any(|member| member.name() == "mock"));
    assert!(!schemes.iter().any(|member| member.name() == "mock"));
    assert!(!layers.iter().any(|member| member.name() == "mock"));
    assert_eq!(SignatureSchemeIdentifier::Ed25519.wire_code(), 1);
    // declared_sets_hold_only_the_real_members_with_distinct_spellings
}

/// Contract: each identifier's `try_new` admits every declared member's spelling through its constructor params and refuses the same unknown text with its whole `Unknown { text }` error; `SignatureConcrete::try_new` refuses the text `mock`; `build_signature_concrete(SignatureConcrete::Ed25519, Default::default())` returns `SignatureConcrete::Ed25519`, the settings-free real selection.
/// Arrange: each member's `name()` through the identifier constructor-params builders overriding `text`, and one `text` no member spells.
/// Act: `SignatureConcrete::try_new`, `SignatureSchemeIdentifier::try_new`, and `SignatureLayer::try_new` over each declared spelling and over the unknown text, and `build_signature_concrete` over `SignatureConcrete::Ed25519`.
/// Assert: each `try_new` over a member's declared spelling returns `Ok` of that member; each `try_new` over the unknown text returns `Err` whose whole `Unknown { text }` error carries the supplied text; `SignatureConcrete::try_new` over `mock` returns the whole `Unknown { text }` error carrying `mock`; `build_signature_concrete` returns `SignatureConcrete::Ed25519`.
#[test]
fn identifier_try_new_admits_each_declared_spelling_and_refuses_unknown_text() {
    // Arrange
    let unknown = "unknown".to_string();

    // Act
    for member in SIGNATURE_CONCRETES {
        let params = build_signature_concrete_constructor_params(
            SignatureConcreteConstructorParamsOverrides {
                text: Some(member.name().to_string()),
            },
        );
        assert_eq!(SignatureConcrete::try_new(params), Ok(*member));
    }
    for member in SIGNATURE_SCHEME_IDENTIFIERS {
        let params = build_signature_scheme_identifier_constructor_params(
            SignatureSchemeIdentifierConstructorParamsOverrides {
                text: Some(member.name().to_string()),
            },
        );
        assert_eq!(SignatureSchemeIdentifier::try_new(params), Ok(*member));
    }
    for member in SIGNATURE_LAYERS {
        let params =
            build_signature_layer_constructor_params(SignatureLayerConstructorParamsOverrides {
                text: Some(member.name().to_string()),
            });
        assert_eq!(SignatureLayer::try_new(params), Ok(*member));
    }

    // Assert
    assert_eq!(
        SignatureConcrete::try_new(build_signature_concrete_constructor_params(
            SignatureConcreteConstructorParamsOverrides {
                text: Some(unknown.clone()),
            },
        )),
        Err(SignatureConcreteTryNewErrorReturn::Unknown {
            text: unknown.clone()
        }),
    );
    assert_eq!(
        SignatureSchemeIdentifier::try_new(build_signature_scheme_identifier_constructor_params(
            SignatureSchemeIdentifierConstructorParamsOverrides {
                text: Some(unknown.clone()),
            },
        )),
        Err(SignatureSchemeIdentifierTryNewErrorReturn::Unknown {
            text: unknown.clone()
        }),
    );
    assert_eq!(
        SignatureLayer::try_new(build_signature_layer_constructor_params(
            SignatureLayerConstructorParamsOverrides {
                text: Some(unknown.clone()),
            },
        )),
        Err(SignatureLayerTryNewErrorReturn::Unknown { text: unknown }),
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
    assert_eq!(
        build_signature_concrete(SignatureConcrete::Ed25519, Default::default()),
        SignatureConcrete::Ed25519,
    );
    // identifier_try_new_admits_each_declared_spelling_and_refuses_unknown_text
}
