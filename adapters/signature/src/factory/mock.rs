#![allow(dead_code, clippy::expect_used, clippy::too_many_arguments)]

use core::convert::Infallible;
use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;

use domain::Secret;
use random::{CreateRandomSourceParams, build_create_random_source_params};
use serde_json::{Map, Value};

use super::interface::{
    ConsumeSignatureParams, ConsumeSignaturePayload, CreateSignatureDeps, CreateSignatureParams,
    CreateSignaturePayload, CreateSignatureReturn, CreateSignatureSuccessReturn, ISignatureAdapter,
    ISignatureConsumer, IsValidSignatureParams, IsValidSignaturePayload, IsValidSignatureReturn,
    IsValidSignatureSuccessReturn, SIGNATURE_INTERFACE_VERSION, SignErrorReturn, SignParams,
    SignPayload, SignReturn, SignSuccessReturn, SignatureConcrete,
    SignatureConcreteConstructorParams, SignatureDeclaration, SignatureLayer,
    SignatureLayerConstructorParams, SignatureSchemeIdentifier,
    SignatureSchemeIdentifierConstructorParams,
};
use crate::admit_signature_composition::provides::{
    AdmitSignatureCompositionDeps, AdmitSignatureCompositionFn,
    build_admit_signature_composition_deps, mock_admit_signature_composition,
};

pub(crate) const MOCK_I_SIGNATURE_ADAPTER_DECLARATION: SignatureDeclaration =
    SignatureDeclaration {
        concrete: SignatureConcrete::Mock,
        scheme: SignatureSchemeIdentifier::Ed25519,
        public_key_length: 32,
        signature_length: 32,
        recovery_supported: false,
        layers: &[SignatureLayer::Handshake],
        adapter_version: 1,
        interface_version: SIGNATURE_INTERFACE_VERSION,
    };

#[derive(Default)]
pub struct SignatureDeclarationOverrides {
    pub concrete: Option<SignatureConcrete>,
    pub scheme: Option<SignatureSchemeIdentifier>,
    pub public_key_length: Option<usize>,
    pub signature_length: Option<usize>,
    pub recovery_supported: Option<bool>,
    pub layers: Option<&'static [SignatureLayer]>,
    pub adapter_version: Option<u32>,
    pub interface_version: Option<u32>,
}

pub fn build_signature_declaration(
    overrides: SignatureDeclarationOverrides,
) -> SignatureDeclaration {
    SignatureDeclaration {
        concrete: overrides
            .concrete
            .unwrap_or(MOCK_I_SIGNATURE_ADAPTER_DECLARATION.concrete),
        scheme: overrides
            .scheme
            .unwrap_or(MOCK_I_SIGNATURE_ADAPTER_DECLARATION.scheme),
        public_key_length: overrides
            .public_key_length
            .unwrap_or(MOCK_I_SIGNATURE_ADAPTER_DECLARATION.public_key_length),
        signature_length: overrides
            .signature_length
            .unwrap_or(MOCK_I_SIGNATURE_ADAPTER_DECLARATION.signature_length),
        recovery_supported: overrides
            .recovery_supported
            .unwrap_or(MOCK_I_SIGNATURE_ADAPTER_DECLARATION.recovery_supported),
        layers: overrides
            .layers
            .unwrap_or(MOCK_I_SIGNATURE_ADAPTER_DECLARATION.layers),
        adapter_version: overrides
            .adapter_version
            .unwrap_or(MOCK_I_SIGNATURE_ADAPTER_DECLARATION.adapter_version),
        interface_version: overrides
            .interface_version
            .unwrap_or(MOCK_I_SIGNATURE_ADAPTER_DECLARATION.interface_version),
    }
}

#[derive(Default)]
pub struct SignatureDeclarationCorruptions {
    pub concrete: Option<Value>,
    pub scheme: Option<Value>,
    pub public_key_length: Option<Value>,
    pub signature_length: Option<Value>,
    pub recovery_supported: Option<Value>,
    pub layers: Option<Value>,
    pub adapter_version: Option<Value>,
    pub interface_version: Option<Value>,
}

pub fn invalidate_signature_declaration(corruptions: SignatureDeclarationCorruptions) -> Value {
    let declaration = build_signature_declaration(SignatureDeclarationOverrides::default());
    let mut fields = Map::new();
    fields.insert(
        "concrete".into(),
        Value::String(declaration.concrete.name().to_string()),
    );
    fields.insert(
        "scheme".into(),
        Value::from(u64::from(declaration.scheme.wire_code())),
    );
    fields.insert(
        "public_key_length".into(),
        Value::from(
            u64::try_from(declaration.public_key_length)
                .expect("a usize fits a u64 on every supported target"),
        ),
    );
    fields.insert(
        "signature_length".into(),
        Value::from(
            u64::try_from(declaration.signature_length)
                .expect("a usize fits a u64 on every supported target"),
        ),
    );
    fields.insert(
        "recovery_supported".into(),
        Value::Bool(declaration.recovery_supported),
    );
    fields.insert(
        "layers".into(),
        Value::Array(
            declaration
                .layers
                .iter()
                .map(|layer| Value::String(layer.name().to_string()))
                .collect(),
        ),
    );
    fields.insert(
        "adapter_version".into(),
        Value::from(u64::from(declaration.adapter_version)),
    );
    fields.insert(
        "interface_version".into(),
        Value::from(u64::from(declaration.interface_version)),
    );
    if let Some(concrete) = corruptions.concrete {
        fields.insert("concrete".into(), concrete);
    }
    if let Some(scheme) = corruptions.scheme {
        fields.insert("scheme".into(), scheme);
    }
    if let Some(public_key_length) = corruptions.public_key_length {
        fields.insert("public_key_length".into(), public_key_length);
    }
    if let Some(signature_length) = corruptions.signature_length {
        fields.insert("signature_length".into(), signature_length);
    }
    if let Some(recovery_supported) = corruptions.recovery_supported {
        fields.insert("recovery_supported".into(), recovery_supported);
    }
    if let Some(layers) = corruptions.layers {
        fields.insert("layers".into(), layers);
    }
    if let Some(adapter_version) = corruptions.adapter_version {
        fields.insert("adapter_version".into(), adapter_version);
    }
    if let Some(interface_version) = corruptions.interface_version {
        fields.insert("interface_version".into(), interface_version);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct SignParamsOverrides;

pub fn build_sign_params(_overrides: SignParamsOverrides) -> SignParams {
    SignParams
}

#[derive(Default)]
pub struct IsValidSignatureParamsOverrides;

pub fn build_is_valid_signature_params(
    _overrides: IsValidSignatureParamsOverrides,
) -> IsValidSignatureParams {
    IsValidSignatureParams
}

#[derive(Default)]
pub struct SignPayloadOverrides;

pub fn build_sign_payload<'a>(
    secret_key: &'a Secret<Vec<u8>>,
    message: &'a [u8],
    _overrides: SignPayloadOverrides,
) -> SignPayload<'a> {
    SignPayload {
        secret_key,
        message,
    }
}

#[derive(Default)]
pub struct IsValidSignaturePayloadOverrides;

pub fn build_is_valid_signature_payload<'a, K, S>(
    public_key: &'a K,
    message: &'a [u8],
    signature: &'a S,
    _overrides: IsValidSignaturePayloadOverrides,
) -> IsValidSignaturePayload<'a, K, S> {
    IsValidSignaturePayload {
        public_key,
        message,
        signature,
    }
}

#[derive(Default)]
pub struct SignSuccessReturnOverrides;

pub fn build_sign_success_return<S>(
    signature: S,
    _overrides: SignSuccessReturnOverrides,
) -> SignSuccessReturn<S> {
    SignSuccessReturn { signature }
}

#[derive(Default)]
pub struct IsValidSignatureSuccessReturnOverrides {
    pub valid: Option<bool>,
}

pub fn build_is_valid_signature_success_return(
    overrides: IsValidSignatureSuccessReturnOverrides,
) -> IsValidSignatureSuccessReturn {
    IsValidSignatureSuccessReturn {
        valid: overrides.valid.unwrap_or(true),
    }
}

#[derive(Default)]
pub struct IsValidSignatureSuccessReturnCorruptions {
    pub valid: Option<Value>,
}

pub fn invalidate_is_valid_signature_success_return(
    corruptions: IsValidSignatureSuccessReturnCorruptions,
) -> Value {
    let success =
        build_is_valid_signature_success_return(IsValidSignatureSuccessReturnOverrides::default());
    let mut fields = Map::new();
    fields.insert("valid".into(), Value::Bool(success.valid));
    if let Some(valid) = corruptions.valid {
        fields.insert("valid".into(), valid);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct SignatureConcreteConstructorParamsOverrides {
    pub text: Option<String>,
}

pub fn build_signature_concrete_constructor_params(
    overrides: SignatureConcreteConstructorParamsOverrides,
) -> SignatureConcreteConstructorParams {
    SignatureConcreteConstructorParams {
        text: overrides
            .text
            .unwrap_or_else(|| SignatureConcrete::Ed25519.name().to_string()),
    }
}

#[derive(Default)]
pub struct SignatureConcreteConstructorParamsCorruptions {
    pub text: Option<Value>,
}

pub fn invalidate_signature_concrete_constructor_params(
    corruptions: SignatureConcreteConstructorParamsCorruptions,
) -> Value {
    let params = build_signature_concrete_constructor_params(
        SignatureConcreteConstructorParamsOverrides::default(),
    );
    let mut fields = Map::new();
    fields.insert("text".into(), Value::String(params.text));
    if let Some(text) = corruptions.text {
        fields.insert("text".into(), text);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct SignatureSchemeIdentifierConstructorParamsOverrides {
    pub text: Option<String>,
}

pub fn build_signature_scheme_identifier_constructor_params(
    overrides: SignatureSchemeIdentifierConstructorParamsOverrides,
) -> SignatureSchemeIdentifierConstructorParams {
    SignatureSchemeIdentifierConstructorParams {
        text: overrides
            .text
            .unwrap_or_else(|| SignatureSchemeIdentifier::Ed25519.name().to_string()),
    }
}

#[derive(Default)]
pub struct SignatureSchemeIdentifierConstructorParamsCorruptions {
    pub text: Option<Value>,
}

pub fn invalidate_signature_scheme_identifier_constructor_params(
    corruptions: SignatureSchemeIdentifierConstructorParamsCorruptions,
) -> Value {
    let params = build_signature_scheme_identifier_constructor_params(
        SignatureSchemeIdentifierConstructorParamsOverrides::default(),
    );
    let mut fields = Map::new();
    fields.insert("text".into(), Value::String(params.text));
    if let Some(text) = corruptions.text {
        fields.insert("text".into(), text);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct SignatureLayerConstructorParamsOverrides {
    pub text: Option<String>,
}

pub fn build_signature_layer_constructor_params(
    overrides: SignatureLayerConstructorParamsOverrides,
) -> SignatureLayerConstructorParams {
    SignatureLayerConstructorParams {
        text: overrides
            .text
            .unwrap_or_else(|| SignatureLayer::Handshake.name().to_string()),
    }
}

#[derive(Default)]
pub struct SignatureLayerConstructorParamsCorruptions {
    pub text: Option<Value>,
}

pub fn invalidate_signature_layer_constructor_params(
    corruptions: SignatureLayerConstructorParamsCorruptions,
) -> Value {
    let params = build_signature_layer_constructor_params(
        SignatureLayerConstructorParamsOverrides::default(),
    );
    let mut fields = Map::new();
    fields.insert("text".into(), Value::String(params.text));
    if let Some(text) = corruptions.text {
        fields.insert("text".into(), text);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct SignatureConcreteOverrides;

pub fn build_signature_concrete(
    concrete: SignatureConcrete,
    _overrides: SignatureConcreteOverrides,
) -> SignatureConcrete {
    concrete
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockPublicKey {
    pub bytes: [u8; 32],
}

#[derive(Default)]
pub struct MockPublicKeyOverrides {
    pub bytes: Option<[u8; 32]>,
}

pub fn build_mock_public_key(overrides: MockPublicKeyOverrides) -> MockPublicKey {
    MockPublicKey {
        bytes: overrides.bytes.unwrap_or([0x44; 32]),
    }
}

#[derive(Default)]
pub struct MockPublicKeyCorruptions {
    pub bytes: Option<Value>,
}

pub fn invalidate_mock_public_key(corruptions: MockPublicKeyCorruptions) -> Value {
    let key = build_mock_public_key(MockPublicKeyOverrides::default());
    let mut fields = Map::new();
    fields.insert(
        "bytes".into(),
        Value::Array(
            key.bytes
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockSignature {
    pub bytes: [u8; 32],
}

#[derive(Default)]
pub struct MockSignatureOverrides {
    pub bytes: Option<[u8; 32]>,
}

pub fn build_mock_signature(overrides: MockSignatureOverrides) -> MockSignature {
    MockSignature {
        bytes: overrides.bytes.unwrap_or([0x44; 32]),
    }
}

#[derive(Default)]
pub struct MockSignatureCorruptions {
    pub bytes: Option<Value>,
}

pub fn invalidate_mock_signature(corruptions: MockSignatureCorruptions) -> Value {
    let signature = build_mock_signature(MockSignatureOverrides::default());
    let mut fields = Map::new();
    fields.insert(
        "bytes".into(),
        Value::Array(
            signature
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

pub struct MockISignatureAdapterConstructorParams;

pub(crate) type MockISignatureAdapterTryNewReturn = Result<MockISignatureAdapter, Infallible>;

pub(crate) struct MockISignatureAdapter;

impl MockISignatureAdapter {
    pub fn try_new(
        _params: MockISignatureAdapterConstructorParams,
    ) -> MockISignatureAdapterTryNewReturn {
        Ok(MockISignatureAdapter)
    }
}

fn mock_signature_bytes(public_key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let mut seed = 0u64;
    for chunk in bytes.chunks_mut(8) {
        let mut hasher = DefaultHasher::new();
        hasher.write(public_key);
        hasher.write(message);
        hasher.write_u64(seed);
        seed = hasher.finish();
        chunk.copy_from_slice(&seed.to_le_bytes());
    }
    bytes
}

impl ISignatureAdapter for MockISignatureAdapter {
    type PublicKey = MockPublicKey;
    type Signature = MockSignature;

    fn sign(&self, _params: SignParams, payload: SignPayload<'_>) -> SignReturn<Self::Signature> {
        let secret_bytes = payload.secret_key.expose();
        if secret_bytes.len() != 32 {
            return Err(SignErrorReturn::SecretKeyLength {
                expected: 32,
                actual: secret_bytes.len(),
            });
        }
        let mut public_bytes = [0u8; 32];
        for (index, byte) in secret_bytes.iter().enumerate() {
            public_bytes[index] = !byte;
        }
        Ok(SignSuccessReturn {
            signature: MockSignature {
                bytes: mock_signature_bytes(&public_bytes, payload.message),
            },
        })
    }

    fn is_valid_signature(
        &self,
        _params: IsValidSignatureParams,
        payload: IsValidSignaturePayload<'_, Self::PublicKey, Self::Signature>,
    ) -> IsValidSignatureReturn {
        let expected = mock_signature_bytes(&payload.public_key.bytes, payload.message);
        Ok(IsValidSignatureSuccessReturn {
            valid: expected == payload.signature.bytes,
        })
    }
}

#[derive(Default)]
pub struct MockISignatureAdapterConstructorParamsOverrides;

pub fn build_mock_i_signature_adapter_constructor_params(
    _overrides: MockISignatureAdapterConstructorParamsOverrides,
) -> MockISignatureAdapterConstructorParams {
    MockISignatureAdapterConstructorParams
}

pub(crate) fn build_mock_i_signature_adapter(
    overrides: MockISignatureAdapterConstructorParamsOverrides,
) -> MockISignatureAdapter {
    let Ok(adapter) = MockISignatureAdapter::try_new(
        build_mock_i_signature_adapter_constructor_params(overrides),
    );
    adapter
}

#[derive(Default)]
pub struct CreateSignatureDepsOverrides {
    pub admit_signature_composition: Option<AdmitSignatureCompositionFn>,
    pub admit_signature_composition_deps: Option<AdmitSignatureCompositionDeps>,
}

pub fn build_create_signature_deps<C: ISignatureConsumer>(
    consumer: C,
    overrides: CreateSignatureDepsOverrides,
) -> CreateSignatureDeps<C> {
    CreateSignatureDeps {
        consumer,
        admit_signature_composition: overrides
            .admit_signature_composition
            .unwrap_or(mock_admit_signature_composition),
        admit_signature_composition_deps: overrides
            .admit_signature_composition_deps
            .unwrap_or_else(|| build_admit_signature_composition_deps(Default::default())),
    }
}

#[derive(Default)]
pub struct CreateSignatureParamsOverrides {
    pub concrete: Option<SignatureConcrete>,
    pub scheme: Option<SignatureSchemeIdentifier>,
    pub layer: Option<SignatureLayer>,
    pub public_key_length: Option<usize>,
    pub signature_length: Option<usize>,
    pub recovery_supported: Option<bool>,
    pub random_source: Option<CreateRandomSourceParams>,
}

pub fn build_create_signature_params(
    overrides: CreateSignatureParamsOverrides,
) -> CreateSignatureParams {
    let declaration = build_signature_declaration(Default::default());
    CreateSignatureParams {
        concrete: overrides.concrete.unwrap_or(SignatureConcrete::Mock),
        scheme: overrides.scheme.unwrap_or(declaration.scheme),
        layer: overrides.layer.unwrap_or(declaration.layers[0]),
        public_key_length: overrides
            .public_key_length
            .unwrap_or(declaration.public_key_length),
        signature_length: overrides
            .signature_length
            .unwrap_or(declaration.signature_length),
        recovery_supported: overrides
            .recovery_supported
            .unwrap_or(declaration.recovery_supported),
        random_source: overrides
            .random_source
            .unwrap_or_else(|| build_create_random_source_params(Default::default())),
    }
}

#[derive(Default)]
pub struct CreateSignaturePayloadOverrides;

pub fn build_create_signature_payload(
    _overrides: CreateSignaturePayloadOverrides,
) -> CreateSignaturePayload {
    CreateSignaturePayload
}

#[derive(Default)]
pub struct ConsumeSignatureParamsOverrides;

pub fn build_consume_signature_params(
    _overrides: ConsumeSignatureParamsOverrides,
) -> ConsumeSignatureParams {
    ConsumeSignatureParams
}

#[derive(Default)]
pub struct ConsumeSignaturePayloadOverrides {
    pub declaration: Option<SignatureDeclaration>,
}

pub fn build_consume_signature_payload<S: ISignatureAdapter>(
    adapter: S,
    overrides: ConsumeSignaturePayloadOverrides,
) -> ConsumeSignaturePayload<S> {
    ConsumeSignaturePayload {
        adapter,
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_signature_declaration(Default::default())),
    }
}

#[derive(Default)]
pub struct CreateSignatureSuccessReturnOverrides;

pub fn build_create_signature_success_return<O>(
    output: O,
    _overrides: CreateSignatureSuccessReturnOverrides,
) -> CreateSignatureSuccessReturn<O> {
    CreateSignatureSuccessReturn { output }
}

pub struct MockISignatureConsumer;

impl ISignatureConsumer for MockISignatureConsumer {
    type Output = SignatureDeclaration;

    fn consume_signature<S: ISignatureAdapter>(
        &self,
        _params: ConsumeSignatureParams,
        payload: ConsumeSignaturePayload<S>,
    ) -> Self::Output {
        payload.declaration
    }
}

pub fn mock_create_signature<C: ISignatureConsumer>(
    deps: &CreateSignatureDeps<C>,
    _params: CreateSignatureParams,
    _payload: CreateSignaturePayload,
) -> CreateSignatureReturn<C::Output> {
    let adapter = build_mock_i_signature_adapter(Default::default());
    let output = deps.consumer.consume_signature(
        build_consume_signature_params(Default::default()),
        build_consume_signature_payload(adapter, Default::default()),
    );
    Ok(build_create_signature_success_return(
        output,
        Default::default(),
    ))
}
