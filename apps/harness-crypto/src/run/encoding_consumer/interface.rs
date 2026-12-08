use chain::ChainSelection;
use chain_forms::CreateChainFormsErrorReturn;
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::CanonicalFieldValue;
#[cfg(any(test, feature = "mocks"))]
use encoding::{
    CreateEncodingErrorReturn, CreateEncodingParams, EncodingDeclaration, IDecoderAdapter,
};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingArithmetic, IPairingReference, PairingDeclaration};
use proof::{DeliveryProofConcrete, DeliveryStatementVersionIdentifier};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use crate::config::provides::{
    AdmittedChainForms, AdmittedGenerate, AdmittedIdentities, AdmittedKem, AdmittedKeyAgreement,
    AdmittedStatements, AdmittedVerifier,
};
use crate::run::provides::{ChainFormsConsumerErrorReturn, DeliveryProofConsumerSuccessReturn};

pub struct EncodingConsumer<'a, P: IPairingArithmetic + IPairingReference> {
    pub(super) pairing: &'a P,
    pub(super) hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub(super) random: &'a dyn IRandomSourceAdapter,
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) statements: &'a AdmittedStatements,
    pub(super) identities: &'a AdmittedIdentities,
    pub(super) chain_forms: AdmittedChainForms,
    pub(super) chain: ChainSelection,
    pub(super) kem: AdmittedKem,
    pub(super) key_agreement: AdmittedKeyAgreement,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_record: Option<CanonicalFieldValue>,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub struct EncodingConsumerConstructorParams<'a, P: IPairingArithmetic + IPairingReference> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub random: &'a dyn IRandomSourceAdapter,
    pub pairing_declaration: PairingDeclaration,
    pub statements: &'a AdmittedStatements,
    pub identities: &'a AdmittedIdentities,
    pub chain_forms: AdmittedChainForms,
    pub chain: ChainSelection,
    pub kem: AdmittedKem,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_record: Option<CanonicalFieldValue>,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type EncodingConsumerTryNewReturn<'a, P> = Result<EncodingConsumer<'a, P>, Infallible>;

#[derive(Debug)]
pub enum EncodingConsumerErrorReturn {
    ChainForms(CreateChainFormsErrorReturn),
    ChainFormsConsumer(ChainFormsConsumerErrorReturn),
}

pub type EncodingConsumerReturn =
    Result<DeliveryProofConsumerSuccessReturn, EncodingConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IEncodingConsumerCaseConsumer {
    type Output;

    fn consume_encoding_consumer_case<P, E>(
        &self,
        params: ConsumeEncodingConsumerCaseParams,
        payload: ConsumeEncodingConsumerCasePayload<'_, P, E>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        E: IDecoderAdapter;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeEncodingConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeEncodingConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IDecoderAdapter,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub decoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct EncodingConsumerCaseDeps<C: IEncodingConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct EncodingConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct EncodingConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct EncodingConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum EncodingConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type EncodingConsumerCaseReturn<O> =
    Result<EncodingConsumerCaseSuccessReturn<O>, EncodingConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunEncodingConsumerCaseFn<C: IEncodingConsumerCaseConsumer> =
    fn(
        &EncodingConsumerCaseDeps<C>,
        EncodingConsumerCaseParams,
        EncodingConsumerCasePayload,
    ) -> EncodingConsumerCaseReturn<<C as IEncodingConsumerCaseConsumer>::Output>;
