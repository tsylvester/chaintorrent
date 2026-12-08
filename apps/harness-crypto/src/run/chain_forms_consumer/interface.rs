use chain::{ChainSelection, CreateChainErrorReturn, IChainForms};
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::{CanonicalFieldValue, EncodingDeclaration, IEncoderAdapter};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingArithmetic, IPairingReference, PairingDeclaration};
use proof::{
    DeliveryContext, DeliveryProofConcrete, DeliveryStatementVersionIdentifier, MintPurpose,
    TransferPurpose,
};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedKem, AdmittedKeyAgreement, AdmittedStatements,
    AdmittedVerifier,
};
use crate::run::provides::{ChainConsumerErrorReturn, DeliveryProofConsumerSuccessReturn};

pub struct ChainFormsConsumer<'a, P: IPairingArithmetic + IPairingReference, E: IEncoderAdapter> {
    pub(super) pairing: &'a P,
    pub(super) hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub(super) encoder: &'a E,
    pub(super) random: &'a dyn IRandomSourceAdapter,
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) statements: &'a AdmittedStatements,
    pub(super) identities: &'a AdmittedIdentities,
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

pub struct ChainFormsConsumerConstructorParams<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub statements: &'a AdmittedStatements,
    pub identities: &'a AdmittedIdentities,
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

pub type ChainFormsConsumerTryNewReturn<'a, P, E> =
    Result<ChainFormsConsumer<'a, P, E>, Infallible>;

#[derive(Debug)]
pub enum ChainFormsConsumerErrorReturn {
    Chain(CreateChainErrorReturn),
    ChainConsumer(ChainConsumerErrorReturn),
}

pub type ChainFormsConsumerReturn =
    Result<DeliveryProofConsumerSuccessReturn, ChainFormsConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IChainFormsConsumerCaseConsumer {
    type Output;

    fn consume_chain_forms_consumer_case<P, E>(
        &self,
        params: ConsumeChainFormsConsumerCaseParams,
        payload: ConsumeChainFormsConsumerCasePayload<'_, P, E>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        E: IEncoderAdapter + IDecoderAdapter;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeChainFormsConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeChainFormsConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainFormsConsumerCaseDeps<C: IChainFormsConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainFormsConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainFormsConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct ChainFormsConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum ChainFormsConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type ChainFormsConsumerCaseReturn<O> =
    Result<ChainFormsConsumerCaseSuccessReturn<O>, ChainFormsConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunChainFormsConsumerCaseFn<C: IChainFormsConsumerCaseConsumer> =
    fn(
        &ChainFormsConsumerCaseDeps<C>,
        ChainFormsConsumerCaseParams,
        ChainFormsConsumerCasePayload,
    ) -> ChainFormsConsumerCaseReturn<<C as IChainFormsConsumerCaseConsumer>::Output>;

pub struct AdmitStatementContextsSuccessReturn<F: IChainForms> {
    pub mint: DeliveryContext<F, MintPurpose>,
    pub transfer: DeliveryContext<F, TransferPurpose>,
}

pub type AdmitStatementContextsReturn<F> =
    Result<AdmitStatementContextsSuccessReturn<F>, ChainFormsConsumerErrorReturn>;
