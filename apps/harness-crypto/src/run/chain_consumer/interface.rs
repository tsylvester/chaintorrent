use chain::{ChainIdentifierErrorReturn, EntitlementContractErrorReturn};
use chain_forms::ChainFormsDeclaration;
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{
    ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn, IChainForms,
};
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::{CanonicalFieldValue, EncodingDeclaration, IEncoderAdapter};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
use kem::CreateKemErrorReturn;
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingArithmetic, IPairingReference, PairingDeclaration};
use proof::{DeliveryProofConcrete, DeliveryStatementVersionIdentifier};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use crate::config::provides::{
    AdmittedGenerate, AdmittedIdentities, AdmittedKem, AdmittedKeyAgreement, AdmittedStatements,
    AdmittedVerifier,
};
use crate::run::provides::{
    AdmitContextsErrorReturn, DeliveryProofConsumerSuccessReturn, KemConsumerErrorReturn,
};

pub struct ChainConsumer<'a, P: IPairingArithmetic + IPairingReference, E: IEncoderAdapter> {
    pub(super) pairing: &'a P,
    pub(super) hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub(super) encoder: &'a E,
    pub(super) random: &'a dyn IRandomSourceAdapter,
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) chain_forms_declaration: ChainFormsDeclaration,
    pub(super) statements: &'a AdmittedStatements,
    pub(super) identities: &'a AdmittedIdentities,
    pub(super) kem: AdmittedKem,
    pub(super) key_agreement: AdmittedKeyAgreement,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_record: Option<CanonicalFieldValue>,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub struct ChainConsumerConstructorParams<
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
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub statements: &'a AdmittedStatements,
    pub identities: &'a AdmittedIdentities,
    pub kem: AdmittedKem,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_record: Option<CanonicalFieldValue>,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type ChainConsumerTryNewReturn<'a, P, E> = Result<ChainConsumer<'a, P, E>, Infallible>;

#[derive(Debug)]
pub enum ChainConsumerErrorReturn {
    ChainIdentifier(ChainIdentifierErrorReturn),
    EntitlementContract(EntitlementContractErrorReturn),
    MintContext(AdmitContextsErrorReturn),
    TransferContext(AdmitContextsErrorReturn),
    Kem(CreateKemErrorReturn),
    KemConsumer(KemConsumerErrorReturn),
}

pub type ChainConsumerReturn = Result<DeliveryProofConsumerSuccessReturn, ChainConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IChainConsumerCaseConsumer {
    type Output;

    fn consume_chain_consumer_case<P, E, F>(
        &self,
        params: ConsumeChainConsumerCaseParams,
        payload: ConsumeChainConsumerCasePayload<'_, P, E, F>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        E: IEncoderAdapter + IDecoderAdapter,
        F: IChainForms;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeChainConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeChainConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    E: IEncoderAdapter + IDecoderAdapter,
    F: IChainForms,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub forms: &'a F,
    pub pairing_declaration: PairingDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerCaseDeps<C: IChainConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: ChainConsumerChainFormsCaseParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct ChainConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum ChainConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type ChainConsumerCaseReturn<O> =
    Result<ChainConsumerCaseSuccessReturn<O>, ChainConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunChainConsumerCaseFn<C: IChainConsumerCaseConsumer> =
    fn(
        &ChainConsumerCaseDeps<C>,
        ChainConsumerCaseParams,
        ChainConsumerCasePayload,
    ) -> ChainConsumerCaseReturn<<C as IChainConsumerCaseConsumer>::Output>;
