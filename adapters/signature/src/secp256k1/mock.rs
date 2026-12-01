#![allow(dead_code, clippy::expect_used, clippy::too_many_arguments)]

use serde_json::{Map, Value};

use super::interface::{
    Secp256k1Adapter, Secp256k1AdapterConstructorParams, Secp256k1PublicKey,
    Secp256k1PublicKeyConstructorParams, Secp256k1Signature, Secp256k1SignatureConstructorParams,
};

#[derive(Default)]
pub struct Secp256k1AdapterConstructorParamsOverrides;

pub fn build_secp256k1_adapter_constructor_params(
    _overrides: Secp256k1AdapterConstructorParamsOverrides,
) -> Secp256k1AdapterConstructorParams {
    Secp256k1AdapterConstructorParams
}

pub fn build_secp256k1_adapter(
    overrides: Secp256k1AdapterConstructorParamsOverrides,
) -> Secp256k1Adapter {
    Secp256k1Adapter::try_new(build_secp256k1_adapter_constructor_params(overrides))
        .expect("the secp256k1 adapter constructor is infallible")
}

#[derive(Default)]
pub struct Secp256k1PublicKeyConstructorParamsOverrides {
    pub bytes: Option<Vec<u8>>,
}

pub fn build_secp256k1_public_key_constructor_params(
    overrides: Secp256k1PublicKeyConstructorParamsOverrides,
) -> Secp256k1PublicKeyConstructorParams {
    Secp256k1PublicKeyConstructorParams {
        bytes: overrides.bytes.unwrap_or_else(|| {
            vec![
                0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
                0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
                0x5b, 0x16, 0xf8, 0x17, 0x98,
            ]
        }),
    }
}

#[derive(Default)]
pub struct Secp256k1PublicKeyConstructorParamsCorruptions {
    pub bytes: Option<Value>,
}

pub fn invalidate_secp256k1_public_key_constructor_params(
    corruptions: Secp256k1PublicKeyConstructorParamsCorruptions,
) -> Value {
    let params = build_secp256k1_public_key_constructor_params(
        Secp256k1PublicKeyConstructorParamsOverrides::default(),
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

pub fn build_secp256k1_public_key(
    overrides: Secp256k1PublicKeyConstructorParamsOverrides,
) -> Secp256k1PublicKey {
    Secp256k1PublicKey::try_new(build_secp256k1_public_key_constructor_params(overrides))
        .expect("built public key constructor params are admitted")
}

#[derive(Default)]
pub struct Secp256k1SignatureConstructorParamsOverrides {
    pub bytes: Option<Vec<u8>>,
}

pub fn build_secp256k1_signature_constructor_params(
    overrides: Secp256k1SignatureConstructorParamsOverrides,
) -> Secp256k1SignatureConstructorParams {
    Secp256k1SignatureConstructorParams {
        bytes: overrides
            .bytes
            .unwrap_or_else(|| [vec![0x11; 32], vec![0x22; 32], vec![0x1b]].concat()),
    }
}

#[derive(Default)]
pub struct Secp256k1SignatureConstructorParamsCorruptions {
    pub bytes: Option<Value>,
}

pub fn invalidate_secp256k1_signature_constructor_params(
    corruptions: Secp256k1SignatureConstructorParamsCorruptions,
) -> Value {
    let params = build_secp256k1_signature_constructor_params(
        Secp256k1SignatureConstructorParamsOverrides::default(),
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

pub fn build_secp256k1_signature(
    overrides: Secp256k1SignatureConstructorParamsOverrides,
) -> Secp256k1Signature {
    Secp256k1Signature::try_new(build_secp256k1_signature_constructor_params(overrides))
        .expect("built signature constructor params are admitted")
}
