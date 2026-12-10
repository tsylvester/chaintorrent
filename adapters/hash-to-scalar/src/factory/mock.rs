#![allow(dead_code, clippy::expect_used, clippy::too_many_arguments)]

use super::interface::{
    ConsumeHashToScalarParams, ConsumeHashToScalarPayload, CreateHashToScalarDeps,
    CreateHashToScalarFn, CreateHashToScalarParams, CreateHashToScalarPayload,
    CreateHashToScalarReturn, CreateHashToScalarSuccessReturn, HASH_TO_SCALAR_INTERFACE_VERSION,
    HashToScalarConcrete, HashToScalarDeclaration, HashToScalarErrorReturn, HashToScalarIdentifier,
    HashToScalarParams, HashToScalarPayload, HashToScalarReturn, HashToScalarSuccessReturn,
    IHashToScalarAdapter, IHashToScalarConsumer, MockIHashToScalarAdapterFailureMode,
};
use crate::domain_tag::provides::{DomainTag, build_domain_tag};
use crate::lookup_hash_to_scalar_declaration::provides::{
    LookupHashToScalarDeclarationFn, mock_lookup_hash_to_scalar_declaration,
};
use core::convert::Infallible;
use core::iter::once;
use core::marker::PhantomData;
use domain::{Secret, SecretConstructorParams, build_secret};
use pairing::{ISampleUniformScalar, SampleUniformScalarParams, SampleUniformScalarPayload};
use serde_json::{Map, Value};
use std::sync::OnceLock;

#[derive(Default)]
pub struct HashToScalarDeclarationOverrides {
    pub concrete: Option<HashToScalarConcrete>,
    pub identifier: Option<HashToScalarIdentifier>,
    pub adapter_version: Option<u32>,
    pub interface_version: Option<u32>,
}

pub fn build_hash_to_scalar_declaration(
    overrides: HashToScalarDeclarationOverrides,
) -> HashToScalarDeclaration {
    HashToScalarDeclaration {
        concrete: overrides.concrete.unwrap_or(HashToScalarConcrete::Mock(
            MockIHashToScalarAdapterFailureMode::Succeeds,
        )),
        identifier: overrides
            .identifier
            .unwrap_or(HashToScalarIdentifier::Keccak256V1),
        adapter_version: overrides.adapter_version.unwrap_or(1),
        interface_version: overrides
            .interface_version
            .unwrap_or(HASH_TO_SCALAR_INTERFACE_VERSION),
    }
}

#[derive(Default)]
pub struct HashToScalarDeclarationCorruptions {
    pub concrete: Option<Value>,
    pub identifier: Option<Value>,
    pub adapter_version: Option<Value>,
    pub interface_version: Option<Value>,
}

pub fn invalidate_hash_to_scalar_declaration(
    corruptions: HashToScalarDeclarationCorruptions,
) -> Value {
    let declaration = build_hash_to_scalar_declaration(Default::default());
    let mut fields = Map::new();
    fields.insert(
        "concrete".to_string(),
        Value::from(declaration.concrete.name()),
    );
    fields.insert(
        "identifier".to_string(),
        Value::from(declaration.identifier.name()),
    );
    fields.insert(
        "adapter_version".to_string(),
        Value::from(declaration.adapter_version),
    );
    fields.insert(
        "interface_version".to_string(),
        Value::from(declaration.interface_version),
    );
    if let Some(concrete) = corruptions.concrete {
        fields.insert("concrete".to_string(), concrete);
    }
    if let Some(identifier) = corruptions.identifier {
        fields.insert("identifier".to_string(), identifier);
    }
    if let Some(adapter_version) = corruptions.adapter_version {
        fields.insert("adapter_version".to_string(), adapter_version);
    }
    if let Some(interface_version) = corruptions.interface_version {
        fields.insert("interface_version".to_string(), interface_version);
    }
    Value::Object(fields)
}

static DEFAULT_HASH_TO_SCALAR_TAG: OnceLock<DomainTag> = OnceLock::new();

#[derive(Default)]
pub struct HashToScalarParamsOverrides<'a> {
    pub tag: Option<&'a DomainTag>,
}

pub fn build_hash_to_scalar_params<'a>(
    overrides: HashToScalarParamsOverrides<'a>,
) -> HashToScalarParams<'a> {
    HashToScalarParams {
        tag: overrides.tag.unwrap_or_else(|| {
            DEFAULT_HASH_TO_SCALAR_TAG.get_or_init(|| build_domain_tag(Default::default()))
        }),
    }
}

#[derive(Default)]
pub struct HashToScalarParamsCorruptions {
    pub tag: Option<Value>,
}

pub fn invalidate_hash_to_scalar_params(corruptions: HashToScalarParamsCorruptions) -> Value {
    let params = build_hash_to_scalar_params(Default::default());
    let mut fields = Map::new();
    fields.insert(
        "tag".to_string(),
        Value::from(params.tag.as_bytes().to_vec()),
    );
    if let Some(tag) = corruptions.tag {
        fields.insert("tag".to_string(), tag);
    }
    Value::Object(fields)
}

pub const HASH_TO_SCALAR_DEFAULT_MESSAGE: &[u8] = b"hash to scalar default message";

#[derive(Default)]
pub struct HashToScalarPayloadOverrides<'a> {
    pub message: Option<&'a [u8]>,
}

pub fn build_hash_to_scalar_payload<'a>(
    overrides: HashToScalarPayloadOverrides<'a>,
) -> HashToScalarPayload<'a> {
    HashToScalarPayload {
        message: overrides.message.unwrap_or(HASH_TO_SCALAR_DEFAULT_MESSAGE),
    }
}

#[derive(Default)]
pub struct HashToScalarPayloadCorruptions {
    pub message: Option<Value>,
}

pub fn invalidate_hash_to_scalar_payload(corruptions: HashToScalarPayloadCorruptions) -> Value {
    let payload = build_hash_to_scalar_payload(Default::default());
    let mut fields = Map::new();
    fields.insert("message".to_string(), Value::from(payload.message.to_vec()));
    if let Some(message) = corruptions.message {
        fields.insert("message".to_string(), message);
    }
    Value::Object(fields)
}

pub struct HashToScalarSuccessReturnOverrides<S> {
    pub scalar: Option<S>,
}

impl<S> Default for HashToScalarSuccessReturnOverrides<S> {
    fn default() -> Self {
        Self { scalar: None }
    }
}

pub fn build_hash_to_scalar_success_return<S: ISampleUniformScalar + Clone>(
    overrides: HashToScalarSuccessReturnOverrides<S>,
) -> HashToScalarSuccessReturn<S> {
    HashToScalarSuccessReturn {
        scalar: overrides.scalar.unwrap_or_else(|| {
            S::sample_from_uniform_bytes(
                SampleUniformScalarParams,
                SampleUniformScalarPayload {
                    uniform: build_secret(vec![1u8; S::UNIFORM_BYTES_LENGTH], Default::default()),
                },
            )
            .expect("a uniform input of UNIFORM_BYTES_LENGTH samples a scalar")
            .scalar
            .expose()
            .clone()
        }),
    }
}

#[derive(Default)]
pub struct HashToScalarSuccessReturnCorruptions {
    pub scalar: Option<Value>,
}

pub fn invalidate_hash_to_scalar_success_return(
    corruptions: HashToScalarSuccessReturnCorruptions,
) -> Value {
    let mut fields = Map::new();
    if let Some(scalar) = corruptions.scalar {
        fields.insert("scalar".to_string(), scalar);
    }
    Value::Object(fields)
}

pub(crate) struct MockIHashToScalarAdapter<S> {
    failure_mode: MockIHashToScalarAdapterFailureMode,
    scalar: PhantomData<S>,
}

pub(crate) struct MockIHashToScalarAdapterConstructorParams {
    pub(crate) failure_mode: MockIHashToScalarAdapterFailureMode,
}

pub(crate) type MockIHashToScalarAdapterTryNewReturn<S> =
    Result<MockIHashToScalarAdapter<S>, Infallible>;

impl<S> MockIHashToScalarAdapter<S> {
    pub(crate) fn try_new(
        params: MockIHashToScalarAdapterConstructorParams,
    ) -> MockIHashToScalarAdapterTryNewReturn<S> {
        Ok(MockIHashToScalarAdapter {
            failure_mode: params.failure_mode,
            scalar: PhantomData,
        })
    }
}

impl<S: ISampleUniformScalar + Clone> IHashToScalarAdapter<S> for MockIHashToScalarAdapter<S> {
    fn hash_to_scalar(
        &self,
        params: HashToScalarParams<'_>,
        payload: HashToScalarPayload<'_>,
    ) -> HashToScalarReturn<S> {
        let prefix = u8::try_from(params.tag.as_bytes().len()).unwrap_or(u8::MAX);
        let mut buffer = vec![0u8; S::UNIFORM_BYTES_LENGTH];
        for (index, byte) in once(prefix)
            .chain(params.tag.as_bytes().iter().copied())
            .chain(payload.message.iter().copied())
            .enumerate()
        {
            if let Some(slot) = index
                .checked_rem(buffer.len())
                .and_then(|slot| buffer.get_mut(slot))
            {
                *slot ^= byte;
            }
        }
        if self.failure_mode == MockIHashToScalarAdapterFailureMode::SamplingRefused {
            buffer = Vec::new();
        }
        let Ok(uniform) = Secret::try_new(SecretConstructorParams { value: buffer });
        match S::sample_from_uniform_bytes(
            SampleUniformScalarParams,
            SampleUniformScalarPayload { uniform },
        ) {
            Ok(success) => Ok(HashToScalarSuccessReturn {
                scalar: success.scalar.expose().clone(),
            }),
            Err(error) => Err(HashToScalarErrorReturn::Sampling(error)),
        }
    }
}

pub const MOCK_I_HASH_TO_SCALAR_ADAPTER_DECLARATION: HashToScalarDeclaration =
    HashToScalarDeclaration {
        concrete: HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::Succeeds),
        identifier: HashToScalarIdentifier::Keccak256V1,
        adapter_version: 1,
        interface_version: HASH_TO_SCALAR_INTERFACE_VERSION,
    };

#[derive(Default)]
pub struct HashToScalarConcreteOverrides;

pub fn build_hash_to_scalar_concrete(
    concrete: HashToScalarConcrete,
    _overrides: HashToScalarConcreteOverrides,
) -> HashToScalarConcrete {
    match concrete {
        HashToScalarConcrete::Keccak256 => HashToScalarConcrete::Keccak256,
        #[cfg(any(test, feature = "mocks"))]
        HashToScalarConcrete::Mock(_) => {
            HashToScalarConcrete::Mock(MockIHashToScalarAdapterFailureMode::Succeeds)
        }
    }
}

pub struct MockIHashToScalarConsumer;

impl<S: ISampleUniformScalar + Clone> IHashToScalarConsumer<S> for MockIHashToScalarConsumer {
    type Output = HashToScalarDeclaration;

    fn consume_hash_to_scalar<K: IHashToScalarAdapter<S>>(
        &self,
        _params: ConsumeHashToScalarParams,
        payload: ConsumeHashToScalarPayload<S, K>,
    ) -> Self::Output {
        payload.declaration
    }
}

#[derive(Default)]
pub struct ConsumeHashToScalarParamsOverrides;

pub fn build_consume_hash_to_scalar_params(
    _overrides: ConsumeHashToScalarParamsOverrides,
) -> ConsumeHashToScalarParams {
    ConsumeHashToScalarParams
}

#[derive(Default)]
pub struct ConsumeHashToScalarPayloadOverrides {
    pub declaration: Option<HashToScalarDeclaration>,
}

pub fn build_consume_hash_to_scalar_payload<
    S: ISampleUniformScalar + Clone,
    K: IHashToScalarAdapter<S>,
>(
    adapter: K,
    overrides: ConsumeHashToScalarPayloadOverrides,
) -> ConsumeHashToScalarPayload<S, K> {
    ConsumeHashToScalarPayload {
        adapter,
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_hash_to_scalar_declaration(Default::default())),
        scalar: PhantomData,
    }
}

#[derive(Default)]
pub struct CreateHashToScalarDepsOverrides {
    pub lookup: Option<LookupHashToScalarDeclarationFn>,
}

pub fn build_create_hash_to_scalar_deps<C>(
    consumer: C,
    overrides: CreateHashToScalarDepsOverrides,
) -> CreateHashToScalarDeps<C> {
    CreateHashToScalarDeps {
        consumer,
        lookup: overrides
            .lookup
            .unwrap_or(mock_lookup_hash_to_scalar_declaration),
    }
}

#[derive(Default)]
pub struct CreateHashToScalarParamsOverrides {
    pub concrete: Option<HashToScalarConcrete>,
}

pub fn build_create_hash_to_scalar_params(
    overrides: CreateHashToScalarParamsOverrides,
) -> CreateHashToScalarParams {
    CreateHashToScalarParams {
        concrete: overrides.concrete.unwrap_or(HashToScalarConcrete::Mock(
            MockIHashToScalarAdapterFailureMode::Succeeds,
        )),
    }
}

#[derive(Default)]
pub struct CreateHashToScalarPayloadOverrides;

pub fn build_create_hash_to_scalar_payload(
    _overrides: CreateHashToScalarPayloadOverrides,
) -> CreateHashToScalarPayload {
    CreateHashToScalarPayload
}

#[derive(Default)]
pub struct CreateHashToScalarSuccessReturnOverrides;

pub fn build_create_hash_to_scalar_success_return<O>(
    output: O,
    _overrides: CreateHashToScalarSuccessReturnOverrides,
) -> CreateHashToScalarSuccessReturn<O> {
    CreateHashToScalarSuccessReturn { output }
}

pub fn mock_create_hash_to_scalar<S: ISampleUniformScalar + Clone, C: IHashToScalarConsumer<S>>(
    deps: &CreateHashToScalarDeps<C>,
    _params: CreateHashToScalarParams,
    _payload: CreateHashToScalarPayload,
) -> CreateHashToScalarReturn<C::Output> {
    let _: CreateHashToScalarFn<S, C> = mock_create_hash_to_scalar::<S, C>;
    let Ok(adapter) =
        MockIHashToScalarAdapter::<S>::try_new(MockIHashToScalarAdapterConstructorParams {
            failure_mode: MockIHashToScalarAdapterFailureMode::Succeeds,
        });
    let output = deps.consumer.consume_hash_to_scalar(
        build_consume_hash_to_scalar_params(Default::default()),
        build_consume_hash_to_scalar_payload(adapter, Default::default()),
    );
    Ok(build_create_hash_to_scalar_success_return(
        output,
        Default::default(),
    ))
}

#[derive(Default)]
pub struct CreateHashToScalarAdapterPayloadOverrides;

pub fn build_create_hash_to_scalar_adapter_payload<C>(
    consumer: C,
    _overrides: CreateHashToScalarAdapterPayloadOverrides,
) -> super::interface::CreateHashToScalarAdapterPayload<C> {
    super::interface::CreateHashToScalarAdapterPayload { consumer }
}

pub struct MockICreateHashToScalarAdapter {
    failure_mode: super::interface::MockICreateHashToScalarAdapterFailureMode,
}

#[derive(Default)]
pub struct MockICreateHashToScalarAdapterOverrides {
    pub failure_mode: Option<super::interface::MockICreateHashToScalarAdapterFailureMode>,
}

pub fn build_mock_i_create_hash_to_scalar_adapter(
    overrides: MockICreateHashToScalarAdapterOverrides,
) -> MockICreateHashToScalarAdapter {
    MockICreateHashToScalarAdapter {
        failure_mode: overrides
            .failure_mode
            .unwrap_or(super::interface::MockICreateHashToScalarAdapterFailureMode::NoFailure),
    }
}

impl super::interface::ICreateHashToScalarAdapter for MockICreateHashToScalarAdapter {
    fn create_hash_to_scalar<S: ISampleUniformScalar + Clone, C: IHashToScalarConsumer<S>>(
        &self,
        params: CreateHashToScalarParams,
        payload: super::interface::CreateHashToScalarAdapterPayload<C>,
    ) -> CreateHashToScalarReturn<C::Output> {
        match self.failure_mode {
            super::interface::MockICreateHashToScalarAdapterFailureMode::NoFailure => {
                let inner_mode = match params.concrete {
                    HashToScalarConcrete::Mock(mode) => mode,
                    HashToScalarConcrete::Keccak256 => {
                        MockIHashToScalarAdapterFailureMode::Succeeds
                    }
                };
                let Ok(adapter) = MockIHashToScalarAdapter::<S>::try_new(
                    MockIHashToScalarAdapterConstructorParams {
                        failure_mode: inner_mode,
                    },
                );
                let output = payload.consumer.consume_hash_to_scalar(
                    build_consume_hash_to_scalar_params(Default::default()),
                    build_consume_hash_to_scalar_payload(adapter, Default::default()),
                );
                Ok(build_create_hash_to_scalar_success_return(
                    output,
                    Default::default(),
                ))
            }
            super::interface::MockICreateHashToScalarAdapterFailureMode::Refused => {
                Err(super::interface::CreateHashToScalarErrorReturn::MockICreateHashToScalarAdapter)
            }
        }
    }
}
