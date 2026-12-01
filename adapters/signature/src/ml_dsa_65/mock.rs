#![allow(dead_code, clippy::expect_used, clippy::too_many_arguments)]

use serde_json::{Map, Value};

use random::IRandomSourceAdapter;

use super::interface::{
    MlDsa65Adapter, MlDsa65AdapterConstructorParams, MlDsa65PublicKey,
    MlDsa65PublicKeyConstructorParams, MlDsa65Signature, MlDsa65SignatureConstructorParams,
};

#[derive(Default)]
pub struct MlDsa65AdapterConstructorParamsOverrides;

pub fn build_ml_dsa_65_adapter_constructor_params<'a>(
    random_source: &'a dyn IRandomSourceAdapter,
    _overrides: MlDsa65AdapterConstructorParamsOverrides,
) -> MlDsa65AdapterConstructorParams<'a> {
    MlDsa65AdapterConstructorParams { random_source }
}

pub fn build_ml_dsa_65_adapter<'a>(
    random_source: &'a dyn IRandomSourceAdapter,
    overrides: MlDsa65AdapterConstructorParamsOverrides,
) -> MlDsa65Adapter<'a> {
    MlDsa65Adapter::try_new(build_ml_dsa_65_adapter_constructor_params(
        random_source,
        overrides,
    ))
    .expect("the ML-DSA-65 adapter constructor is infallible")
}

#[derive(Default)]
pub struct MlDsa65PublicKeyConstructorParamsOverrides {
    pub bytes: Option<Vec<u8>>,
}

pub fn build_ml_dsa_65_public_key_constructor_params(
    overrides: MlDsa65PublicKeyConstructorParamsOverrides,
) -> MlDsa65PublicKeyConstructorParams {
    MlDsa65PublicKeyConstructorParams {
        bytes: overrides.bytes.unwrap_or_else(|| vec![0x11; 1952]),
    }
}

#[derive(Default)]
pub struct MlDsa65PublicKeyConstructorParamsCorruptions {
    pub bytes: Option<Value>,
}

pub fn invalidate_ml_dsa_65_public_key_constructor_params(
    corruptions: MlDsa65PublicKeyConstructorParamsCorruptions,
) -> Value {
    let params = build_ml_dsa_65_public_key_constructor_params(
        MlDsa65PublicKeyConstructorParamsOverrides::default(),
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

pub fn build_ml_dsa_65_public_key(
    overrides: MlDsa65PublicKeyConstructorParamsOverrides,
) -> MlDsa65PublicKey {
    MlDsa65PublicKey::try_new(build_ml_dsa_65_public_key_constructor_params(overrides))
        .expect("built public key constructor params are admitted")
}

#[derive(Default)]
pub struct MlDsa65SignatureConstructorParamsOverrides {
    pub bytes: Option<Vec<u8>>,
}

pub fn build_ml_dsa_65_signature_constructor_params(
    overrides: MlDsa65SignatureConstructorParamsOverrides,
) -> MlDsa65SignatureConstructorParams {
    MlDsa65SignatureConstructorParams {
        bytes: overrides.bytes.unwrap_or_else(|| vec![0x22; 3309]),
    }
}

#[derive(Default)]
pub struct MlDsa65SignatureConstructorParamsCorruptions {
    pub bytes: Option<Value>,
}

pub fn invalidate_ml_dsa_65_signature_constructor_params(
    corruptions: MlDsa65SignatureConstructorParamsCorruptions,
) -> Value {
    let params = build_ml_dsa_65_signature_constructor_params(
        MlDsa65SignatureConstructorParamsOverrides::default(),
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

pub fn build_ml_dsa_65_signature(
    overrides: MlDsa65SignatureConstructorParamsOverrides,
) -> MlDsa65Signature {
    MlDsa65Signature::try_new(build_ml_dsa_65_signature_constructor_params(overrides))
        .expect("built signature constructor params are admitted")
}
