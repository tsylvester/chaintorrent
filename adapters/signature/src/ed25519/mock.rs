#![allow(dead_code, clippy::expect_used, clippy::too_many_arguments)]

use serde_json::{Map, Value};

use super::interface::{
    Ed25519Adapter, Ed25519AdapterConstructorParams, Ed25519PublicKey,
    Ed25519PublicKeyConstructorParams, Ed25519Signature, Ed25519SignatureConstructorParams,
};

#[derive(Default)]
pub struct Ed25519AdapterConstructorParamsOverrides;

pub fn build_ed25519_adapter_constructor_params(
    _overrides: Ed25519AdapterConstructorParamsOverrides,
) -> Ed25519AdapterConstructorParams {
    Ed25519AdapterConstructorParams
}

pub fn build_ed25519_adapter(
    overrides: Ed25519AdapterConstructorParamsOverrides,
) -> Ed25519Adapter {
    Ed25519Adapter::try_new(build_ed25519_adapter_constructor_params(overrides))
        .expect("the Ed25519 adapter constructor is infallible")
}

#[derive(Default)]
pub struct Ed25519PublicKeyConstructorParamsOverrides {
    pub bytes: Option<Vec<u8>>,
}

pub fn build_ed25519_public_key_constructor_params(
    overrides: Ed25519PublicKeyConstructorParamsOverrides,
) -> Ed25519PublicKeyConstructorParams {
    Ed25519PublicKeyConstructorParams {
        bytes: overrides.bytes.unwrap_or_else(|| {
            vec![
                0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                0xf7, 0x07, 0x51, 0x1a,
            ]
        }),
    }
}

#[derive(Default)]
pub struct Ed25519PublicKeyConstructorParamsCorruptions {
    pub bytes: Option<Value>,
}

pub fn invalidate_ed25519_public_key_constructor_params(
    corruptions: Ed25519PublicKeyConstructorParamsCorruptions,
) -> Value {
    let params = build_ed25519_public_key_constructor_params(
        Ed25519PublicKeyConstructorParamsOverrides::default(),
    );
    let mut fields = Map::new();
    fields.insert(
        "bytes".into(),
        Value::Array(
            params
                .bytes
                .iter()
                .map(|byte| Value::from(u64::from(*byte)))
                .collect(),
        ),
    );
    if let Some(bytes) = corruptions.bytes {
        fields.insert("bytes".into(), bytes);
    }
    Value::Object(fields)
}

pub fn build_ed25519_public_key(
    overrides: Ed25519PublicKeyConstructorParamsOverrides,
) -> Ed25519PublicKey {
    Ed25519PublicKey::try_new(build_ed25519_public_key_constructor_params(overrides))
        .expect("built public key constructor params are admitted")
}

#[derive(Default)]
pub struct Ed25519SignatureConstructorParamsOverrides {
    pub bytes: Option<Vec<u8>>,
}

pub fn build_ed25519_signature_constructor_params(
    overrides: Ed25519SignatureConstructorParamsOverrides,
) -> Ed25519SignatureConstructorParams {
    Ed25519SignatureConstructorParams {
        bytes: overrides.bytes.unwrap_or_else(|| {
            vec![
                0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e,
                0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65,
                0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e,
                0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
                0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
            ]
        }),
    }
}

#[derive(Default)]
pub struct Ed25519SignatureConstructorParamsCorruptions {
    pub bytes: Option<Value>,
}

pub fn invalidate_ed25519_signature_constructor_params(
    corruptions: Ed25519SignatureConstructorParamsCorruptions,
) -> Value {
    let params = build_ed25519_signature_constructor_params(
        Ed25519SignatureConstructorParamsOverrides::default(),
    );
    let mut fields = Map::new();
    fields.insert(
        "bytes".into(),
        Value::Array(
            params
                .bytes
                .iter()
                .map(|byte| Value::from(u64::from(*byte)))
                .collect(),
        ),
    );
    if let Some(bytes) = corruptions.bytes {
        fields.insert("bytes".into(), bytes);
    }
    Value::Object(fields)
}

pub fn build_ed25519_signature(
    overrides: Ed25519SignatureConstructorParamsOverrides,
) -> Ed25519Signature {
    Ed25519Signature::try_new(build_ed25519_signature_constructor_params(overrides))
        .expect("built signature constructor params are admitted")
}
