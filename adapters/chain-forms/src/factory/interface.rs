use crate::admit_chain_forms_composition::provides::{
    AdmitChainFormsCompositionDeps, AdmitChainFormsCompositionErrorReturn,
    AdmitChainFormsCompositionFn,
};
use crate::lookup_chain_forms_declaration::provides::LookupChainFormsDeclarationFn;
use core::convert::Infallible;

use encoding::{
    CanonicalFieldKind, CanonicalFieldValue, EncodingConcrete, EncodingIdentifier, ICanonicalField,
    IEncoderAdapter,
};
#[cfg(any(test, feature = "mocks"))]
use encoding::{
    CreateEncodingErrorReturn, CreateEncodingParams, EncodingDeclaration, IDecoderAdapter,
};
use signature::SignatureSchemeIdentifier;

pub const CHAIN_FORMS_INTERFACE_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainFormsConcrete {
    Evm,
    #[cfg(any(test, feature = "mocks"))]
    Mock,
}

pub const CHAIN_FORMS_CONCRETES: &[ChainFormsConcrete] = &[ChainFormsConcrete::Evm];

pub struct ChainFormsConcreteConstructorParams {
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChainFormsConcreteTryNewErrorReturn {
    Unknown { text: String },
}

pub type ChainFormsConcreteTryNewReturn =
    Result<ChainFormsConcrete, ChainFormsConcreteTryNewErrorReturn>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainFormsIdentifier {
    EvmV1,
}

pub const CHAIN_FORMS_IDENTIFIERS: &[ChainFormsIdentifier] = &[ChainFormsIdentifier::EvmV1];

pub struct ChainFormsIdentifierConstructorParams {
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChainFormsIdentifierTryNewErrorReturn {
    Unknown { text: String },
}

pub type ChainFormsIdentifierTryNewReturn =
    Result<ChainFormsIdentifier, ChainFormsIdentifierTryNewErrorReturn>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentMemberNames {
    pub identity: &'static str,
    pub nonce: &'static str,
    pub expiry: &'static str,
    pub call: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainFormsDeclaration {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
    pub adapter_version: u32,
    pub interface_version: u32,
    pub encoding_identifier: EncodingIdentifier,
    pub key_identifier_domain_tag: &'static [u8],
    pub intent_domain_name: &'static str,
    pub intent_domain_version: &'static str,
    pub intent_struct_name: &'static str,
    pub intent_member_names: IntentMemberNames,
    pub nonce_kind: CanonicalFieldKind,
    pub expiry_kind: CanonicalFieldKind,
}

pub struct DeriveKeyIdentifierParams;

pub struct DeriveKeyIdentifierPayload<'a> {
    pub scheme: SignatureSchemeIdentifier,
    pub key: &'a [u8],
}

pub struct DeriveKeyIdentifierSuccessReturn<K> {
    pub key_identifier: K,
}

pub type DeriveKeyIdentifierReturn<K> = Result<DeriveKeyIdentifierSuccessReturn<K>, Infallible>;

pub trait IIdentityForm: ICanonicalField {
    type KeyIdentifier: ICanonicalField + Clone + core::fmt::Debug + PartialEq + Eq;

    fn derive_key_identifier(
        params: DeriveKeyIdentifierParams,
        payload: DeriveKeyIdentifierPayload<'_>,
    ) -> DeriveKeyIdentifierReturn<Self::KeyIdentifier>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentField {
    pub name: String,
    pub value: CanonicalFieldValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentCall {
    pub operation: String,
    pub fields: Vec<IntentField>,
}

pub struct SignedIntentParams;

pub struct SignedIntentPayload<'a, F: IChainForms> {
    pub chain: &'a F::ChainIdentifier,
    pub contract: &'a F::Identity,
    pub identity: &'a F::Identity,
    pub nonce: CanonicalFieldValue,
    pub expiry: CanonicalFieldValue,
    pub call: &'a IntentCall,
}

pub struct SignedIntentSuccessReturn<S> {
    pub signed_intent: S,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedIntentErrorReturn {
    OperationNotIdentifier {
        operation: String,
    },
    OperationIsStructName {
        operation: String,
    },
    FieldNotIdentifier {
        name: String,
    },
    FieldRepeated {
        name: String,
    },
    NonceKind {
        expected: CanonicalFieldKind,
        actual: CanonicalFieldKind,
    },
    ExpiryKind {
        expected: CanonicalFieldKind,
        actual: CanonicalFieldKind,
    },
}

pub type SignedIntentReturn<S> = Result<SignedIntentSuccessReturn<S>, SignedIntentErrorReturn>;

pub trait IChainForms: core::fmt::Debug + PartialEq + Eq {
    type Identity: IIdentityForm + Clone + core::fmt::Debug + PartialEq + Eq;

    type Entitlement: ICanonicalField + Clone + core::fmt::Debug + PartialEq + Eq;

    type Interval: ICanonicalField + Clone + core::fmt::Debug + PartialEq + Eq;

    type ChainIdentifier: ICanonicalField + Clone + core::fmt::Debug + PartialEq + Eq;

    type SignedIntent: ICanonicalField + Clone + core::fmt::Debug + PartialEq + Eq;

    fn signed_intent(
        &self,
        params: SignedIntentParams,
        payload: SignedIntentPayload<'_, Self>,
    ) -> SignedIntentReturn<Self::SignedIntent>
    where
        Self: Sized;
}

pub trait IChainFormsConsumer {
    type Output;

    fn consume_chain_forms<F: IChainForms>(
        &self,
        params: ConsumeChainFormsParams,
        payload: ConsumeChainFormsPayload<F>,
    ) -> Self::Output;
}

pub struct ConsumeChainFormsParams;

pub struct ConsumeChainFormsPayload<F: IChainForms> {
    pub forms: F,
    pub declaration: ChainFormsDeclaration,
}

pub struct CreateChainFormsDeps<'a, C, E: IEncoderAdapter> {
    pub consumer: C,
    pub encoder: &'a E,
    pub lookup_chain_forms_declaration: LookupChainFormsDeclarationFn,
    pub admit_chain_forms_composition: AdmitChainFormsCompositionFn,
    pub admit_chain_forms_composition_deps: AdmitChainFormsCompositionDeps,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateChainFormsParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
    pub encoder: EncodingConcrete,
}

pub struct CreateChainFormsPayload;

pub struct CreateChainFormsSuccessReturn<O> {
    pub output: O,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CreateChainFormsErrorReturn {
    Composition(AdmitChainFormsCompositionErrorReturn),
    Evm(Infallible),
}

pub type CreateChainFormsReturn<O> =
    Result<CreateChainFormsSuccessReturn<O>, CreateChainFormsErrorReturn>;

pub type CreateChainFormsFn<C, E> =
    fn(
        &CreateChainFormsDeps<'_, C, E>,
        CreateChainFormsParams,
        CreateChainFormsPayload,
    ) -> CreateChainFormsReturn<<C as IChainFormsConsumer>::Output>;

#[cfg(any(test, feature = "mocks"))]
pub trait ICreateChainFormsCaseConsumer {
    type Output;

    fn consume_create_chain_forms_case<E: IEncoderAdapter + IDecoderAdapter>(
        &self,
        params: ConsumeCreateChainFormsCaseParams,
        payload: ConsumeCreateChainFormsCasePayload<'_, E>,
    ) -> Self::Output;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeCreateChainFormsCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeCreateChainFormsCasePayload<'a, E: IEncoderAdapter> {
    pub encoder: &'a E,
    pub declaration: EncodingDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateChainFormsCaseDeps<K> {
    pub consumer: K,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateChainFormsCaseParams {
    pub encoding: CreateEncodingParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct CreateChainFormsCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct CreateChainFormsCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum CreateChainFormsCaseErrorReturn {
    Encoding(CreateEncodingErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type CreateChainFormsCaseReturn<O> =
    Result<CreateChainFormsCaseSuccessReturn<O>, CreateChainFormsCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type CreateChainFormsCaseFn<K> =
    fn(
        &CreateChainFormsCaseDeps<K>,
        CreateChainFormsCaseParams,
        CreateChainFormsCasePayload,
    ) -> CreateChainFormsCaseReturn<<K as ICreateChainFormsCaseConsumer>::Output>;

pub struct CreateChainFormsAdapterPayload<'a, C: IChainFormsConsumer, E: IEncoderAdapter> {
    pub encoder: &'a E,
    pub consumer: C,
}

pub trait ICreateChainFormsAdapter {
    fn create_chain_forms<C: IChainFormsConsumer, E: IEncoderAdapter>(
        &self,
        params: CreateChainFormsParams,
        payload: CreateChainFormsAdapterPayload<'_, C, E>,
    ) -> CreateChainFormsReturn<C::Output>;
}

pub struct CreateChainFormsAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockICreateChainFormsAdapterFailureMode {
    NoFailure,
    Incompatible,
}
