use chain::ChainSelection;
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::CreateEncodingErrorReturn;
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingParams, IDecoderAdapter};
use hash_to_scalar::CreateHashToScalarErrorReturn;
use pairing::PairingDeclaration;
use proof::{DeliveryProofConcrete, DeliveryStatementVersionIdentifier};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use crate::config::provides::{
    AdmittedChainForms, AdmittedDeploymentRecords, AdmittedEncoding, AdmittedGenerate,
    AdmittedHashToScalar, AdmittedIdentities, AdmittedKem, AdmittedKeyAgreement,
    AdmittedStatements, AdmittedVerifier,
};
use crate::run::provides::{DeliveryProofConsumerSuccessReturn, EncodingConsumerErrorReturn};

pub struct PairingConsumer<'a> {
    pub(super) random: &'a dyn IRandomSourceAdapter,
    pub(super) statements: &'a AdmittedStatements,
    pub(super) identities: &'a AdmittedIdentities,
    pub(super) hash_to_scalar: AdmittedHashToScalar,
    pub(super) encoding: AdmittedEncoding,
    pub(super) chain_forms: AdmittedChainForms,
    pub(super) chain: ChainSelection,
    pub(super) kem: AdmittedKem,
    pub(super) key_agreement: AdmittedKeyAgreement,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_records: &'a AdmittedDeploymentRecords,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub(super) struct HashToScalarStage<'a, 'b, P> {
    pub(super) owner: &'b PairingConsumer<'a>,
    pub(super) pairing: &'b P,
    pub(super) pairing_declaration: PairingDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumePairingConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumePairingConsumerCasePayload<'a, D1: IDecoderAdapter, D2: IDecoderAdapter> {
    pub random: &'a dyn IRandomSourceAdapter,
    pub decoder: &'a D1,
    pub other_decoder: &'a D2,
}

#[cfg(any(test, feature = "mocks"))]
pub trait IPairingConsumerCaseConsumer {
    type Output;

    fn consume_pairing_consumer_case<D1: IDecoderAdapter, D2: IDecoderAdapter>(
        &self,
        params: ConsumePairingConsumerCaseParams,
        payload: ConsumePairingConsumerCasePayload<'_, D1, D2>,
    ) -> Self::Output;
}

#[cfg(any(test, feature = "mocks"))]
pub struct PairingConsumerCaseDeps<C: IPairingConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct PairingConsumerCaseParams {
    pub random_source: CreateRandomSourceParams,
    pub encoding: CreateEncodingParams,
    pub other_encoding: CreateEncodingParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct PairingConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct PairingConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug, PartialEq, Eq)]
pub enum PairingConsumerCaseErrorReturn {
    RandomSource(CreateRandomSourceErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    OtherEncoding(CreateEncodingErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type PairingConsumerCaseReturn<O> =
    Result<PairingConsumerCaseSuccessReturn<O>, PairingConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunPairingConsumerCaseFn<C> =
    fn(
        &PairingConsumerCaseDeps<C>,
        PairingConsumerCaseParams,
        PairingConsumerCasePayload,
    ) -> PairingConsumerCaseReturn<<C as IPairingConsumerCaseConsumer>::Output>;

pub struct PairingConsumerConstructorParams<'a> {
    pub random: &'a dyn IRandomSourceAdapter,
    pub statements: &'a AdmittedStatements,
    pub identities: &'a AdmittedIdentities,
    pub hash_to_scalar: AdmittedHashToScalar,
    pub encoding: AdmittedEncoding,
    pub chain_forms: AdmittedChainForms,
    pub chain: ChainSelection,
    pub kem: AdmittedKem,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_records: &'a AdmittedDeploymentRecords,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type PairingConsumerTryNewReturn<'a> = Result<PairingConsumer<'a>, Infallible>;

#[derive(Debug)]
pub enum PairingConsumerErrorReturn {
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    EncodingConsumer(EncodingConsumerErrorReturn),
}

pub type PairingConsumerReturn =
    Result<DeliveryProofConsumerSuccessReturn, PairingConsumerErrorReturn>;
