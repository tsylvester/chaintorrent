#![allow(dead_code, clippy::too_many_arguments)]

use super::interface::{
    CHAIN_FORMS_CONCRETES, CHAIN_FORMS_INTERFACE_VERSION, ChainFormsConcrete,
    ChainFormsConcreteConstructorParams, ChainFormsDeclaration, ChainFormsIdentifier,
    ChainFormsIdentifierConstructorParams, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    ConsumeCreateChainFormsCaseParams, ConsumeCreateChainFormsCasePayload,
    CreateChainFormsCaseDeps, CreateChainFormsCaseErrorReturn, CreateChainFormsCaseParams,
    CreateChainFormsCasePayload, CreateChainFormsCaseReturn, CreateChainFormsCaseSuccessReturn,
    CreateChainFormsDeps, CreateChainFormsErrorReturn, CreateChainFormsParams,
    CreateChainFormsPayload, CreateChainFormsReturn, CreateChainFormsSuccessReturn,
    DeriveKeyIdentifierParams, DeriveKeyIdentifierPayload, DeriveKeyIdentifierReturn,
    DeriveKeyIdentifierSuccessReturn, IChainForms, IChainFormsConsumer,
    ICreateChainFormsCaseConsumer, IIdentityForm, IntentMemberNames, SignedIntentParams,
    SignedIntentPayload, SignedIntentReturn, SignedIntentSuccessReturn,
};
use crate::admit_chain_forms_composition::provides::{
    AdmitChainFormsCompositionDeps, AdmitChainFormsCompositionFn,
    build_admit_chain_forms_composition_deps, mock_admit_chain_forms_composition,
};
use crate::lookup_chain_forms_declaration::provides::{
    LookupChainFormsDeclarationFn, mock_lookup_chain_forms_declaration,
};
use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, ConsumeEncodingParams, ConsumeEncodingPayload,
    CreateEncodingDepsOverrides, CreateEncodingParams, EncodingConcrete, EncodingDeclaration,
    EncodingIdentifier, FromFieldErrorReturn, FromFieldParams, FromFieldReturn, ICanonicalField,
    IDecoderAdapter, IEncoderAdapter, IEncodingConsumer, ToFieldParams, ToFieldReturn,
    ToFieldSuccessReturnOverrides, build_create_encoding_deps, build_create_encoding_params,
    build_create_encoding_payload, build_from_field_success_return, build_to_field_success_return,
    create_encoding, lookup_encoding_declaration,
};
use serde_json::{Map, Value};

pub(crate) const MOCK_I_CHAIN_FORMS_DECLARATION: ChainFormsDeclaration = ChainFormsDeclaration {
    concrete: ChainFormsConcrete::Mock,
    identifier: ChainFormsIdentifier::EvmV1,
    adapter_version: 1,
    interface_version: CHAIN_FORMS_INTERFACE_VERSION,
    encoding_identifier: EncodingIdentifier::EthereumAbiV1,
    key_identifier_domain_tag: b"chaintorrent/evm/key-identifier/v1",
    intent_domain_name: "ChainTorrent",
    intent_domain_version: "1",
    intent_struct_name: "Intent",
    intent_member_names: IntentMemberNames {
        identity: "identity",
        nonce: "nonce",
        expiry: "expiry",
        call: "call",
    },
    nonce_kind: CanonicalFieldKind::Unsigned64,
    expiry_kind: CanonicalFieldKind::Unsigned64,
};

#[derive(Default)]
pub struct ChainFormsDeclarationOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
    pub adapter_version: Option<u32>,
    pub interface_version: Option<u32>,
    pub encoding_identifier: Option<EncodingIdentifier>,
    pub key_identifier_domain_tag: Option<&'static [u8]>,
    pub intent_domain_name: Option<&'static str>,
    pub intent_domain_version: Option<&'static str>,
    pub intent_struct_name: Option<&'static str>,
    pub intent_member_names: Option<IntentMemberNames>,
    pub nonce_kind: Option<CanonicalFieldKind>,
    pub expiry_kind: Option<CanonicalFieldKind>,
}

pub fn build_chain_forms_declaration(
    overrides: ChainFormsDeclarationOverrides,
) -> ChainFormsDeclaration {
    ChainFormsDeclaration {
        concrete: overrides
            .concrete
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.concrete),
        identifier: overrides
            .identifier
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.identifier),
        adapter_version: overrides
            .adapter_version
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.adapter_version),
        interface_version: overrides
            .interface_version
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.interface_version),
        encoding_identifier: overrides
            .encoding_identifier
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.encoding_identifier),
        key_identifier_domain_tag: overrides
            .key_identifier_domain_tag
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.key_identifier_domain_tag),
        intent_domain_name: overrides
            .intent_domain_name
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.intent_domain_name),
        intent_domain_version: overrides
            .intent_domain_version
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.intent_domain_version),
        intent_struct_name: overrides
            .intent_struct_name
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.intent_struct_name),
        intent_member_names: overrides
            .intent_member_names
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.intent_member_names),
        nonce_kind: overrides
            .nonce_kind
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.nonce_kind),
        expiry_kind: overrides
            .expiry_kind
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.expiry_kind),
    }
}

#[derive(Default)]
pub struct ChainFormsConcreteOverrides;

pub fn build_chain_forms_concrete(
    concrete: ChainFormsConcrete,
    _overrides: ChainFormsConcreteOverrides,
) -> ChainFormsConcrete {
    match concrete {
        ChainFormsConcrete::Evm => ChainFormsConcrete::Evm,
        #[cfg(any(test, feature = "mocks"))]
        ChainFormsConcrete::Mock => ChainFormsConcrete::Mock,
    }
}

#[derive(Default)]
pub struct ChainFormsConcreteConstructorParamsOverrides {
    pub text: Option<String>,
}

pub fn build_chain_forms_concrete_constructor_params(
    overrides: ChainFormsConcreteConstructorParamsOverrides,
) -> ChainFormsConcreteConstructorParams {
    ChainFormsConcreteConstructorParams {
        text: overrides
            .text
            .unwrap_or_else(|| CHAIN_FORMS_CONCRETES[0].name().to_string()),
    }
}

#[derive(Default)]
pub struct ChainFormsConcreteConstructorParamsCorruptions {
    pub text: Option<Value>,
}

pub fn invalidate_chain_forms_concrete_constructor_params(
    corruptions: ChainFormsConcreteConstructorParamsCorruptions,
) -> Value {
    let params = build_chain_forms_concrete_constructor_params(
        ChainFormsConcreteConstructorParamsOverrides::default(),
    );
    let mut fields = Map::new();
    fields.insert("text".into(), Value::String(params.text));
    if let Some(text) = corruptions.text {
        fields.insert("text".into(), text);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct ChainFormsIdentifierConstructorParamsOverrides {
    pub text: Option<String>,
}

pub fn build_chain_forms_identifier_constructor_params(
    overrides: ChainFormsIdentifierConstructorParamsOverrides,
) -> ChainFormsIdentifierConstructorParams {
    ChainFormsIdentifierConstructorParams {
        text: overrides
            .text
            .unwrap_or_else(|| ChainFormsIdentifier::EvmV1.name().to_string()),
    }
}

#[derive(Default)]
pub struct ChainFormsIdentifierConstructorParamsCorruptions {
    pub text: Option<Value>,
}

pub fn invalidate_chain_forms_identifier_constructor_params(
    corruptions: ChainFormsIdentifierConstructorParamsCorruptions,
) -> Value {
    let params = build_chain_forms_identifier_constructor_params(
        ChainFormsIdentifierConstructorParamsOverrides::default(),
    );
    let mut fields = Map::new();
    fields.insert("text".into(), Value::String(params.text));
    if let Some(text) = corruptions.text {
        fields.insert("text".into(), text);
    }
    Value::Object(fields)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MockIdentity {
    bytes: [u8; 20],
}

impl ICanonicalField for MockIdentity {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::FixedBytes20;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(build_to_field_success_return(
            ToFieldSuccessReturnOverrides {
                field: Some(CanonicalFieldValue::FixedBytes20(payload.bytes)),
            },
        ))
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        match payload {
            CanonicalFieldValue::FixedBytes20(bytes) => Ok(build_from_field_success_return(
                MockIdentity { bytes },
                Default::default(),
            )),
            _ => Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::FixedBytes20,
            }),
        }
    }
}

impl IIdentityForm for MockIdentity {
    type KeyIdentifier = MockKeyIdentifier;

    fn derive_key_identifier(
        _params: DeriveKeyIdentifierParams,
        _payload: DeriveKeyIdentifierPayload<'_>,
    ) -> DeriveKeyIdentifierReturn<Self::KeyIdentifier> {
        Ok(DeriveKeyIdentifierSuccessReturn {
            key_identifier: build_mock_key_identifier(Default::default()),
        })
    }
}

#[derive(Default)]
pub struct MockIdentityOverrides {
    pub bytes: Option<[u8; 20]>,
}

pub(crate) fn build_mock_identity(overrides: MockIdentityOverrides) -> MockIdentity {
    MockIdentity {
        bytes: overrides.bytes.unwrap_or([0x01; 20]),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MockEntitlement {
    bytes: [u8; 32],
}

impl ICanonicalField for MockEntitlement {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::Unsigned256;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(build_to_field_success_return(
            ToFieldSuccessReturnOverrides {
                field: Some(CanonicalFieldValue::Unsigned256(payload.bytes)),
            },
        ))
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        match payload {
            CanonicalFieldValue::Unsigned256(bytes) => Ok(build_from_field_success_return(
                MockEntitlement { bytes },
                Default::default(),
            )),
            _ => Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned256,
            }),
        }
    }
}

#[derive(Default)]
pub struct MockEntitlementOverrides {
    pub bytes: Option<[u8; 32]>,
}

pub(crate) fn build_mock_entitlement(overrides: MockEntitlementOverrides) -> MockEntitlement {
    MockEntitlement {
        bytes: overrides.bytes.unwrap_or([0x01; 32]),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MockInterval {
    value: u64,
}

impl ICanonicalField for MockInterval {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::Unsigned64;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(build_to_field_success_return(
            ToFieldSuccessReturnOverrides {
                field: Some(CanonicalFieldValue::Unsigned64(payload.value)),
            },
        ))
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        match payload {
            CanonicalFieldValue::Unsigned64(value) => Ok(build_from_field_success_return(
                MockInterval { value },
                Default::default(),
            )),
            _ => Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned64,
            }),
        }
    }
}

#[derive(Default)]
pub struct MockIntervalOverrides {
    pub value: Option<u64>,
}

pub(crate) fn build_mock_interval(overrides: MockIntervalOverrides) -> MockInterval {
    MockInterval {
        value: overrides.value.unwrap_or(1),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MockChainIdentifier {
    bytes: [u8; 32],
}

impl ICanonicalField for MockChainIdentifier {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::Unsigned256;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(build_to_field_success_return(
            ToFieldSuccessReturnOverrides {
                field: Some(CanonicalFieldValue::Unsigned256(payload.bytes)),
            },
        ))
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        match payload {
            CanonicalFieldValue::Unsigned256(bytes) => Ok(build_from_field_success_return(
                MockChainIdentifier { bytes },
                Default::default(),
            )),
            _ => Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::Unsigned256,
            }),
        }
    }
}

#[derive(Default)]
pub struct MockChainIdentifierOverrides {
    pub bytes: Option<[u8; 32]>,
}

pub(crate) fn build_mock_chain_identifier(
    overrides: MockChainIdentifierOverrides,
) -> MockChainIdentifier {
    MockChainIdentifier {
        bytes: overrides.bytes.unwrap_or([0x01; 32]),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MockKeyIdentifier {
    bytes: [u8; 32],
}

impl ICanonicalField for MockKeyIdentifier {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::FixedBytes32;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(build_to_field_success_return(
            ToFieldSuccessReturnOverrides {
                field: Some(CanonicalFieldValue::FixedBytes32(payload.bytes)),
            },
        ))
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        match payload {
            CanonicalFieldValue::FixedBytes32(bytes) => Ok(build_from_field_success_return(
                MockKeyIdentifier { bytes },
                Default::default(),
            )),
            _ => Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::FixedBytes32,
            }),
        }
    }
}

#[derive(Default)]
pub struct MockKeyIdentifierOverrides {
    pub bytes: Option<[u8; 32]>,
}

pub(crate) fn build_mock_key_identifier(
    overrides: MockKeyIdentifierOverrides,
) -> MockKeyIdentifier {
    MockKeyIdentifier {
        bytes: overrides.bytes.unwrap_or([0x01; 32]),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MockSignedIntent {
    bytes: [u8; 32],
}

impl ICanonicalField for MockSignedIntent {
    const KIND: CanonicalFieldKind = CanonicalFieldKind::FixedBytes32;

    fn to_field(_params: ToFieldParams, payload: &Self) -> ToFieldReturn {
        Ok(build_to_field_success_return(
            ToFieldSuccessReturnOverrides {
                field: Some(CanonicalFieldValue::FixedBytes32(payload.bytes)),
            },
        ))
    }

    fn from_field(_params: FromFieldParams, payload: CanonicalFieldValue) -> FromFieldReturn<Self> {
        match payload {
            CanonicalFieldValue::FixedBytes32(bytes) => Ok(build_from_field_success_return(
                MockSignedIntent { bytes },
                Default::default(),
            )),
            _ => Err(FromFieldErrorReturn::WrongKind {
                expected: CanonicalFieldKind::FixedBytes32,
            }),
        }
    }
}

#[derive(Default)]
pub struct MockSignedIntentOverrides {
    pub bytes: Option<[u8; 32]>,
}

pub(crate) fn build_mock_signed_intent(overrides: MockSignedIntentOverrides) -> MockSignedIntent {
    MockSignedIntent {
        bytes: overrides.bytes.unwrap_or([0x01; 32]),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MockIChainForms;

impl IChainForms for MockIChainForms {
    type Identity = MockIdentity;
    type Entitlement = MockEntitlement;
    type Interval = MockInterval;
    type ChainIdentifier = MockChainIdentifier;
    type SignedIntent = MockSignedIntent;

    fn signed_intent(
        &self,
        _params: SignedIntentParams,
        _payload: SignedIntentPayload<'_, Self>,
    ) -> SignedIntentReturn<Self::SignedIntent> {
        Ok(SignedIntentSuccessReturn {
            signed_intent: build_mock_signed_intent(Default::default()),
        })
    }
}

#[derive(Default)]
pub struct MockIChainFormsOverrides;

pub(crate) fn build_mock_i_chain_forms(_overrides: MockIChainFormsOverrides) -> MockIChainForms {
    MockIChainForms
}

#[derive(Clone)]
pub struct MockIChainFormsConsumer;

impl IChainFormsConsumer for MockIChainFormsConsumer {
    type Output = ChainFormsDeclaration;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        _params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output {
        payload.declaration
    }
}

#[derive(Default)]
pub struct ConsumeChainFormsParamsOverrides;

pub fn build_consume_chain_forms_params(
    _overrides: ConsumeChainFormsParamsOverrides,
) -> ConsumeChainFormsParams {
    ConsumeChainFormsParams
}

#[derive(Default)]
pub struct CreateChainFormsPayloadOverrides;

pub fn build_create_chain_forms_payload(
    _overrides: CreateChainFormsPayloadOverrides,
) -> CreateChainFormsPayload {
    CreateChainFormsPayload
}

#[derive(Default)]
pub struct ConsumeChainFormsPayloadOverrides {
    pub declaration: Option<ChainFormsDeclaration>,
}

pub fn build_consume_chain_forms_payload<F: IChainForms>(
    forms: F,
    overrides: ConsumeChainFormsPayloadOverrides,
) -> ConsumeChainFormsPayload<F> {
    ConsumeChainFormsPayload {
        forms,
        declaration: overrides
            .declaration
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION),
    }
}

#[derive(Default)]
pub struct CreateChainFormsSuccessReturnOverrides;

pub fn build_create_chain_forms_success_return<O>(
    output: O,
    _overrides: CreateChainFormsSuccessReturnOverrides,
) -> CreateChainFormsSuccessReturn<O> {
    CreateChainFormsSuccessReturn { output }
}

#[derive(Default)]
pub struct CreateChainFormsDepsOverrides {
    pub lookup_chain_forms_declaration: Option<LookupChainFormsDeclarationFn>,
    pub admit_chain_forms_composition: Option<AdmitChainFormsCompositionFn>,
    pub admit_chain_forms_composition_deps: Option<AdmitChainFormsCompositionDeps>,
}

pub fn build_create_chain_forms_deps<'a, C: IChainFormsConsumer, E: IEncoderAdapter>(
    consumer: C,
    encoder: &'a E,
    overrides: CreateChainFormsDepsOverrides,
) -> CreateChainFormsDeps<'a, C, E> {
    CreateChainFormsDeps {
        consumer,
        encoder,
        lookup_chain_forms_declaration: overrides
            .lookup_chain_forms_declaration
            .unwrap_or(mock_lookup_chain_forms_declaration),
        admit_chain_forms_composition: overrides
            .admit_chain_forms_composition
            .unwrap_or(mock_admit_chain_forms_composition),
        admit_chain_forms_composition_deps: overrides
            .admit_chain_forms_composition_deps
            .unwrap_or_else(|| build_admit_chain_forms_composition_deps(Default::default())),
    }
}

#[derive(Default)]
pub struct CreateChainFormsParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
    pub identifier: Option<ChainFormsIdentifier>,
    pub encoder: Option<EncodingConcrete>,
}

pub fn build_create_chain_forms_params(
    overrides: CreateChainFormsParamsOverrides,
) -> CreateChainFormsParams {
    CreateChainFormsParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Mock),
        identifier: overrides
            .identifier
            .unwrap_or(MOCK_I_CHAIN_FORMS_DECLARATION.identifier),
        encoder: overrides.encoder.unwrap_or(EncodingConcrete::Mock),
    }
}

#[derive(Default)]
pub struct CreateChainFormsCaseDepsOverrides;

pub fn build_create_chain_forms_case_deps<K: ICreateChainFormsCaseConsumer>(
    consumer: K,
    _overrides: CreateChainFormsCaseDepsOverrides,
) -> CreateChainFormsCaseDeps<K> {
    CreateChainFormsCaseDeps { consumer }
}

#[derive(Default)]
pub struct CreateChainFormsCaseParamsOverrides {
    pub encoding: Option<CreateEncodingParams>,
}

pub fn build_create_chain_forms_case_params(
    overrides: CreateChainFormsCaseParamsOverrides,
) -> CreateChainFormsCaseParams {
    CreateChainFormsCaseParams {
        encoding: overrides
            .encoding
            .unwrap_or_else(|| build_create_encoding_params(Default::default())),
    }
}

#[derive(Default)]
pub struct CreateChainFormsCasePayloadOverrides;

pub fn build_create_chain_forms_case_payload(
    _overrides: CreateChainFormsCasePayloadOverrides,
) -> CreateChainFormsCasePayload {
    CreateChainFormsCasePayload
}

#[derive(Default)]
pub struct CreateChainFormsCaseSuccessReturnOverrides;

pub fn build_create_chain_forms_case_success_return<O>(
    output: O,
    _overrides: CreateChainFormsCaseSuccessReturnOverrides,
) -> CreateChainFormsCaseSuccessReturn<O> {
    CreateChainFormsCaseSuccessReturn { output }
}

#[derive(Default)]
pub struct ConsumeCreateChainFormsCaseParamsOverrides;

pub fn build_consume_create_chain_forms_case_params(
    _overrides: ConsumeCreateChainFormsCaseParamsOverrides,
) -> ConsumeCreateChainFormsCaseParams {
    ConsumeCreateChainFormsCaseParams
}

#[derive(Default)]
pub struct ConsumeCreateChainFormsCasePayloadOverrides;

pub fn build_consume_create_chain_forms_case_payload<'a, E: IEncoderAdapter>(
    encoder: &'a E,
    declaration: EncodingDeclaration,
    _overrides: ConsumeCreateChainFormsCasePayloadOverrides,
) -> ConsumeCreateChainFormsCasePayload<'a, E> {
    ConsumeCreateChainFormsCasePayload {
        encoder,
        declaration,
    }
}

struct CaseAtEncoding<'a, K: ICreateChainFormsCaseConsumer> {
    consumer: &'a K,
}

impl<'a, K: ICreateChainFormsCaseConsumer> IEncodingConsumer for CaseAtEncoding<'a, K> {
    type Output = K::Output;

    fn consume_encoding<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        _params: ConsumeEncodingParams,
        payload: ConsumeEncodingPayload<E>,
    ) -> Self::Output {
        self.consumer.consume_create_chain_forms_case(
            build_consume_create_chain_forms_case_params(Default::default()),
            build_consume_create_chain_forms_case_payload(
                &payload.adapter,
                payload.declaration,
                Default::default(),
            ),
        )
    }
}

pub fn create_chain_forms_case<K: ICreateChainFormsCaseConsumer>(
    deps: &CreateChainFormsCaseDeps<K>,
    params: CreateChainFormsCaseParams,
    _payload: CreateChainFormsCasePayload,
) -> CreateChainFormsCaseReturn<K::Output> {
    match create_encoding(
        &build_create_encoding_deps(
            CaseAtEncoding {
                consumer: &deps.consumer,
            },
            CreateEncodingDepsOverrides {
                lookup: Some(lookup_encoding_declaration),
            },
        ),
        params.encoding,
        build_create_encoding_payload(Default::default()),
    ) {
        Err(error) => Err(CreateChainFormsCaseErrorReturn::Encoding(error)),
        Ok(success) => Ok(build_create_chain_forms_case_success_return(
            success.output,
            Default::default(),
        )),
    }
}

pub fn mock_create_chain_forms<C: IChainFormsConsumer, E: IEncoderAdapter>(
    deps: &CreateChainFormsDeps<'_, C, E>,
    _params: CreateChainFormsParams,
    _payload: CreateChainFormsPayload,
) -> CreateChainFormsReturn<C::Output> {
    let forms: MockIChainForms = build_mock_i_chain_forms(MockIChainFormsOverrides);
    let output = deps.consumer.consume_chain_forms(
        build_consume_chain_forms_params(Default::default()),
        build_consume_chain_forms_payload(
            forms,
            ConsumeChainFormsPayloadOverrides {
                declaration: Some(MOCK_I_CHAIN_FORMS_DECLARATION),
            },
        ),
    );
    Ok(build_create_chain_forms_success_return(
        output,
        Default::default(),
    ))
}

#[derive(Default)]
pub struct CreateChainFormsAdapterPayloadOverrides;

pub fn build_create_chain_forms_adapter_payload<'a, C: IChainFormsConsumer, E: IEncoderAdapter>(
    encoder: &'a E,
    consumer: C,
    _overrides: CreateChainFormsAdapterPayloadOverrides,
) -> super::interface::CreateChainFormsAdapterPayload<'a, C, E> {
    super::interface::CreateChainFormsAdapterPayload { encoder, consumer }
}

pub struct MockICreateChainFormsAdapter {
    failure_mode: super::interface::MockICreateChainFormsAdapterFailureMode,
}

#[derive(Default)]
pub struct MockICreateChainFormsAdapterOverrides {
    pub failure_mode: Option<super::interface::MockICreateChainFormsAdapterFailureMode>,
}

pub fn build_mock_i_create_chain_forms_adapter(
    overrides: MockICreateChainFormsAdapterOverrides,
) -> MockICreateChainFormsAdapter {
    MockICreateChainFormsAdapter {
        failure_mode: overrides
            .failure_mode
            .unwrap_or(super::interface::MockICreateChainFormsAdapterFailureMode::NoFailure),
    }
}

impl super::interface::ICreateChainFormsAdapter for MockICreateChainFormsAdapter {
    fn create_chain_forms<C: IChainFormsConsumer, E: IEncoderAdapter>(
        &self,
        params: CreateChainFormsParams,
        payload: super::interface::CreateChainFormsAdapterPayload<'_, C, E>,
    ) -> CreateChainFormsReturn<C::Output> {
        match self.failure_mode {
            super::interface::MockICreateChainFormsAdapterFailureMode::NoFailure => {
                let forms: MockIChainForms = build_mock_i_chain_forms(MockIChainFormsOverrides);
                let output = payload.consumer.consume_chain_forms(
                    build_consume_chain_forms_params(Default::default()),
                    build_consume_chain_forms_payload(
                        forms,
                        ConsumeChainFormsPayloadOverrides {
                            declaration: Some(MOCK_I_CHAIN_FORMS_DECLARATION),
                        },
                    ),
                );
                Ok(build_create_chain_forms_success_return(
                    output,
                    Default::default(),
                ))
            }
            super::interface::MockICreateChainFormsAdapterFailureMode::Incompatible => Err(
                CreateChainFormsErrorReturn::Composition(
                    crate::admit_chain_forms_composition::provides::AdmitChainFormsCompositionErrorReturn::Incompatible {
                        concrete: params.concrete,
                        disagreements: Vec::new(),
                    },
                ),
            ),
        }
    }
}
