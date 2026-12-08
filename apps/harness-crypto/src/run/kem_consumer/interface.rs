use chain::{ChainDeclaration, IChainAdapter, IEntitlementStateAdapter};
#[cfg(any(test, feature = "mocks"))]
use chain::{CreateChainErrorReturn, CreateChainParams};
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn};
use chain_forms::{ChainFormsDeclaration, IChainForms};
use core::convert::Infallible;
use core::num::NonZeroU32;
use encoding::{CanonicalFieldValue, EncodingDeclaration, IEncoderAdapter};
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter};
use envelope::CreateKeyAgreementErrorReturn;
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
use kem::KemConcrete;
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
    AdmittedGenerate, AdmittedIdentities, AdmittedKeyAgreement, AdmittedVerifier,
};
use crate::delivery::provides::AdmittedKemIdentity;
use crate::run::provides::{DeliveryProofConsumerSuccessReturn, KeyAgreementConsumerErrorReturn};

pub struct KemConsumer<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    E: IEncoderAdapter,
    F: IChainForms,
> where
    C: IEntitlementStateAdapter<Forms = F>,
{
    pub(super) pairing: &'a P,
    pub(super) chain: &'a C,
    pub(super) hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub(super) encoder: &'a E,
    pub(super) random: &'a dyn IRandomSourceAdapter,
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) chain_declaration: ChainDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) chain_forms_declaration: ChainFormsDeclaration,
    pub(super) kem_concrete: KemConcrete,
    pub(super) mint: DeliveryContext<F, MintPurpose>,
    pub(super) transfer: DeliveryContext<F, TransferPurpose>,
    pub(super) identities: &'a AdmittedIdentities,
    pub(super) key_agreement: AdmittedKeyAgreement,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_record: Option<CanonicalFieldValue>,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub struct PairedIdentities<'a> {
    pub proof_identity: AdmittedKemIdentity<'a>,
    pub identities: Vec<AdmittedKemIdentity<'a>>,
}

pub struct KemConsumerConstructorParams<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    E: IEncoderAdapter,
    F: IChainForms,
> where
    C: IEntitlementStateAdapter<Forms = F>,
{
    pub pairing: &'a P,
    pub chain: &'a C,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub pairing_declaration: PairingDeclaration,
    pub chain_declaration: ChainDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_concrete: KemConcrete,
    pub mint: DeliveryContext<F, MintPurpose>,
    pub transfer: DeliveryContext<F, TransferPurpose>,
    pub identities: &'a AdmittedIdentities,
    pub key_agreement: AdmittedKeyAgreement,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_record: Option<CanonicalFieldValue>,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type KemConsumerTryNewReturn<'a, P, C, E, F> = Result<KemConsumer<'a, P, C, E, F>, Infallible>;

#[derive(Debug)]
pub enum KemConsumerErrorReturn {
    KeyAgreement(CreateKeyAgreementErrorReturn),
    KeyAgreementConsumer(KeyAgreementConsumerErrorReturn),
}

pub type KemConsumerReturn = Result<DeliveryProofConsumerSuccessReturn, KemConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IKemConsumerCaseConsumer {
    type Output;

    fn consume_kem_consumer_case<P, C, E>(
        &self,
        params: ConsumeKemConsumerCaseParams,
        payload: ConsumeKemConsumerCasePayload<'_, P, C, E>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        C: IChainAdapter,
        E: IEncoderAdapter + IDecoderAdapter;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeKemConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeKemConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    E: IEncoderAdapter + IDecoderAdapter,
> {
    pub pairing: &'a P,
    pub chain: &'a C,
    pub hash_to_scalar: &'a dyn IHashToScalarAdapter<P::Scalar>,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub random: &'a dyn IRandomSourceAdapter,
    pub pairing_declaration: PairingDeclaration,
    pub chain_declaration: ChainDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerCaseDeps<C: IKemConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: KemConsumerChainFormsCaseParams,
    pub chain: CreateChainParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerCasePayload;

#[cfg(any(test, feature = "mocks"))]
pub struct KemConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum KemConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Chain(CreateChainErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type KemConsumerCaseReturn<O> =
    Result<KemConsumerCaseSuccessReturn<O>, KemConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunKemConsumerCaseFn<C: IKemConsumerCaseConsumer> =
    fn(
        &KemConsumerCaseDeps<C>,
        KemConsumerCaseParams,
        KemConsumerCasePayload,
    ) -> KemConsumerCaseReturn<<C as IKemConsumerCaseConsumer>::Output>;
