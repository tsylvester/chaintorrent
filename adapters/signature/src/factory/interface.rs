use core::convert::Infallible;

use crate::admit_signature_composition::provides::{
    AdmitSignatureCompositionDeps, AdmitSignatureCompositionErrorReturn,
    AdmitSignatureCompositionFn,
};
use crate::ml_dsa_65::provides::MlDsa65SignErrorReturn;
use crate::secp256k1::provides::Secp256k1SignErrorReturn;
use domain::Secret;
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

pub const SIGNATURE_INTERFACE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureSchemeIdentifier {
    Ed25519,
    Secp256k1,
    MlDsa65,
}

pub const SIGNATURE_SCHEME_IDENTIFIERS: &[SignatureSchemeIdentifier] = &[
    SignatureSchemeIdentifier::Ed25519,
    SignatureSchemeIdentifier::Secp256k1,
    SignatureSchemeIdentifier::MlDsa65,
];

pub struct SignatureSchemeIdentifierConstructorParams {
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignatureSchemeIdentifierTryNewErrorReturn {
    Unknown { text: String },
}

pub type SignatureSchemeIdentifierTryNewReturn =
    Result<SignatureSchemeIdentifier, SignatureSchemeIdentifierTryNewErrorReturn>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureLayer {
    Handshake,
    ContentSigning,
    Chain,
}

pub const SIGNATURE_LAYERS: &[SignatureLayer] = &[
    SignatureLayer::Handshake,
    SignatureLayer::ContentSigning,
    SignatureLayer::Chain,
];

pub struct SignatureLayerConstructorParams {
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignatureLayerTryNewErrorReturn {
    Unknown { text: String },
}

pub type SignatureLayerTryNewReturn = Result<SignatureLayer, SignatureLayerTryNewErrorReturn>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureConcrete {
    Ed25519,
    Secp256k1,
    MlDsa65,
    #[cfg(any(test, feature = "mocks"))]
    Mock,
}

pub const SIGNATURE_CONCRETES: &[SignatureConcrete] = &[
    SignatureConcrete::Ed25519,
    SignatureConcrete::Secp256k1,
    SignatureConcrete::MlDsa65,
];

pub struct SignatureConcreteConstructorParams {
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignatureConcreteTryNewErrorReturn {
    Unknown { text: String },
}

pub type SignatureConcreteTryNewReturn =
    Result<SignatureConcrete, SignatureConcreteTryNewErrorReturn>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureDeclaration {
    pub concrete: SignatureConcrete,
    pub scheme: SignatureSchemeIdentifier,
    pub public_key_length: usize,
    pub signature_length: usize,
    pub recovery_supported: bool,
    pub layers: &'static [SignatureLayer],
    pub adapter_version: u32,
    pub interface_version: u32,
}

pub struct SignParams;

pub struct SignPayload<'a> {
    pub secret_key: &'a Secret<Vec<u8>>,
    pub message: &'a [u8],
}

pub struct SignSuccessReturn<S> {
    pub signature: S,
}

#[derive(Debug)]
pub enum SignErrorReturn {
    SecretKeyLength { expected: usize, actual: usize },
    MessageLength { expected: usize, actual: usize },
    SecretKeyInvalid,
    Secp256k1(Secp256k1SignErrorReturn),
    MlDsa65(MlDsa65SignErrorReturn),
}

pub type SignReturn<S> = Result<SignSuccessReturn<S>, SignErrorReturn>;

pub struct IsValidSignatureParams;

pub struct IsValidSignaturePayload<'a, K, S> {
    pub public_key: &'a K,
    pub message: &'a [u8],
    pub signature: &'a S,
}

pub struct IsValidSignatureSuccessReturn {
    pub valid: bool,
}

pub type IsValidSignatureReturn = Result<IsValidSignatureSuccessReturn, Infallible>;

pub trait ISignatureAdapter {
    type PublicKey;

    type Signature;

    fn sign(&self, params: SignParams, payload: SignPayload<'_>) -> SignReturn<Self::Signature>;

    fn is_valid_signature(
        &self,
        params: IsValidSignatureParams,
        payload: IsValidSignaturePayload<'_, Self::PublicKey, Self::Signature>,
    ) -> IsValidSignatureReturn;
}

pub struct ConsumeSignatureParams;

pub struct ConsumeSignaturePayload<S: ISignatureAdapter> {
    pub adapter: S,
    pub declaration: SignatureDeclaration,
}

pub trait ISignatureConsumer {
    type Output;

    fn consume_signature<S: ISignatureAdapter>(
        &self,
        params: ConsumeSignatureParams,
        payload: ConsumeSignaturePayload<S>,
    ) -> Self::Output;
}

pub struct CreateSignatureDeps<C: ISignatureConsumer> {
    pub consumer: C,
    pub admit_signature_composition: AdmitSignatureCompositionFn,
    pub admit_signature_composition_deps: AdmitSignatureCompositionDeps,
}

pub struct CreateSignatureParams {
    pub concrete: SignatureConcrete,
    pub scheme: SignatureSchemeIdentifier,
    pub layer: SignatureLayer,
    pub public_key_length: usize,
    pub signature_length: usize,
    pub recovery_supported: bool,
    pub random_source: CreateRandomSourceParams,
}

pub struct CreateSignaturePayload;

#[derive(Debug, PartialEq, Eq)]
pub struct CreateSignatureSuccessReturn<O> {
    pub output: O,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CreateSignatureErrorReturn {
    Composition(AdmitSignatureCompositionErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
    Ed25519(Infallible),
    Secp256k1(Infallible),
    MlDsa65(Infallible),
    #[cfg(any(test, feature = "mocks"))]
    Mock(Infallible),
}

pub type CreateSignatureReturn<O> =
    Result<CreateSignatureSuccessReturn<O>, CreateSignatureErrorReturn>;

pub type CreateSignatureFn<C> = fn(
    &CreateSignatureDeps<C>,
    CreateSignatureParams,
    CreateSignaturePayload,
) -> CreateSignatureReturn<<C as ISignatureConsumer>::Output>;
