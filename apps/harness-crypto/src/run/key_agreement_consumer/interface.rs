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
use envelope::{ILookupEnvelopeDeclarationAdapter, KeyAgreementConcrete};
use hash_to_scalar::IHashToScalarAdapter;
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{CreateHashToScalarErrorReturn, CreateHashToScalarParams};
#[cfg(any(test, feature = "mocks"))]
use hashing::Root;
#[cfg(any(test, feature = "mocks"))]
use kem::{CreateKemErrorReturn, CreateKemParams};
use kem::{ICredentialKemAdapter, KemConcrete};
#[cfg(any(test, feature = "mocks"))]
use pairing::{CreatePairingErrorReturn, CreatePairingParams};
use pairing::{IPairingArithmetic, IPairingReference, PairingDeclaration};
use proof::{
    CreateDeliveryProofErrorReturn, DeliveryContext, DeliveryProofConcrete,
    DeliveryStatementVersionIdentifier, ICreateDeliveryProofAdapter, MintPurpose, TransferPurpose,
};
use random::IRandomSourceAdapter;
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};

use crate::config::provides::{AdmittedGenerate, AdmittedVerifier};
use crate::delivery::provides::{AdmittedKemIdentity, IMintAdapter, ITransferAdapter};
use crate::generate::provides::{
    IAdmitGenerateCompositionAdapter, ICreateGenerateAdapter, ILookupGenerateDeclarationAdapter,
};
use crate::measure::provides::IMeasureAdapter;
use crate::run::provides::{DeliveryProofConsumerErrorReturn, DeliveryProofConsumerSuccessReturn};
use crate::verifier::provides::{IAdmitVerifierCompositionAdapter, ICreateVerifierAdapter};

pub struct KeyAgreementConsumer<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    Le: ILookupEnvelopeDeclarationAdapter,
    Cd: ICreateDeliveryProofAdapter,
    F: IChainForms,
> where
    C: IEntitlementStateAdapter<Forms = F>,
{
    pub(super) pairing: &'a P,
    pub(super) chain: &'a C,
    pub(super) hash_to_scalar: &'a H,
    pub(super) encoder: &'a E,
    pub(super) random: &'a R,
    pub(super) kem: &'a K,
    pub(super) mint_adapter: &'a M,
    pub(super) transfer_adapter: &'a T,
    pub(super) measure: &'a Me,
    pub(super) lookup_generate_declaration: &'a Lg,
    pub(super) admit_verifier_composition: &'a Av,
    pub(super) admit_generate_composition: &'a Ag,
    pub(super) create_generate: &'a Cg,
    pub(super) create_verifier: &'a Cv,
    pub(super) lookup_envelope_declaration: &'a Le,
    pub(super) create_delivery_proof: &'a Cd,
    pub(super) pairing_declaration: PairingDeclaration,
    pub(super) chain_declaration: ChainDeclaration,
    pub(super) encoding_declaration: EncodingDeclaration,
    pub(super) chain_forms_declaration: ChainFormsDeclaration,
    pub(super) kem_concrete: KemConcrete,
    pub(super) key_agreement_concrete: KeyAgreementConcrete,
    pub(super) mint: DeliveryContext<F, MintPurpose>,
    pub(super) transfer: DeliveryContext<F, TransferPurpose>,
    pub(super) identities: Vec<AdmittedKemIdentity<'a>>,
    pub(super) proof_identity: AdmittedKemIdentity<'a>,
    pub(super) delivery_proof: DeliveryProofConcrete,
    pub(super) generate: AdmittedGenerate,
    pub(super) verifier: AdmittedVerifier,
    pub(super) deployment_record: Option<CanonicalFieldValue>,
    pub(super) statement_version: DeliveryStatementVersionIdentifier,
    pub(super) iterations: NonZeroU32,
}

pub struct KeyAgreementConsumerConstructorParams<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
    Lg: ILookupGenerateDeclarationAdapter,
    Av: IAdmitVerifierCompositionAdapter,
    Ag: IAdmitGenerateCompositionAdapter,
    Cg: ICreateGenerateAdapter,
    Cv: ICreateVerifierAdapter,
    Le: ILookupEnvelopeDeclarationAdapter,
    Cd: ICreateDeliveryProofAdapter,
    F: IChainForms,
> where
    C: IEntitlementStateAdapter<Forms = F>,
{
    pub pairing: &'a P,
    pub chain: &'a C,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub random: &'a R,
    pub kem: &'a K,
    pub mint_adapter: &'a M,
    pub transfer_adapter: &'a T,
    pub measure: &'a Me,
    pub lookup_generate_declaration: &'a Lg,
    pub admit_verifier_composition: &'a Av,
    pub admit_generate_composition: &'a Ag,
    pub create_generate: &'a Cg,
    pub create_verifier: &'a Cv,
    pub lookup_envelope_declaration: &'a Le,
    pub create_delivery_proof: &'a Cd,
    pub pairing_declaration: PairingDeclaration,
    pub chain_declaration: ChainDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_concrete: KemConcrete,
    pub key_agreement_concrete: KeyAgreementConcrete,
    pub mint: DeliveryContext<F, MintPurpose>,
    pub transfer: DeliveryContext<F, TransferPurpose>,
    pub identities: Vec<AdmittedKemIdentity<'a>>,
    pub proof_identity: AdmittedKemIdentity<'a>,
    pub delivery_proof: DeliveryProofConcrete,
    pub generate: AdmittedGenerate,
    pub verifier: AdmittedVerifier,
    pub deployment_record: Option<CanonicalFieldValue>,
    pub statement_version: DeliveryStatementVersionIdentifier,
    pub iterations: NonZeroU32,
}

pub type KeyAgreementConsumerTryNewReturn<
    'a,
    P,
    C,
    H,
    E,
    R,
    K,
    M,
    T,
    Me,
    Lg,
    Av,
    Ag,
    Cg,
    Cv,
    Le,
    Cd,
    F,
> = Result<
    KeyAgreementConsumer<'a, P, C, H, E, R, K, M, T, Me, Lg, Av, Ag, Cg, Cv, Le, Cd, F>,
    Infallible,
>;

#[derive(Debug)]
pub enum KeyAgreementConsumerErrorReturn {
    DeliveryProof(CreateDeliveryProofErrorReturn),
    DeliveryProofConsumer(DeliveryProofConsumerErrorReturn),
}

pub type KeyAgreementConsumerReturn =
    Result<DeliveryProofConsumerSuccessReturn, KeyAgreementConsumerErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub trait IKeyAgreementConsumerCaseConsumer {
    type Output;

    fn consume_key_agreement_consumer_case<P, C, H, E, R, K>(
        &self,
        params: ConsumeKeyAgreementConsumerCaseParams,
        payload: ConsumeKeyAgreementConsumerCasePayload<'_, P, C, H, E, R, K>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        C: IChainAdapter,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter + IDecoderAdapter,
        R: IRandomSourceAdapter,
        K: ICredentialKemAdapter<Pairing = P>;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeKeyAgreementConsumerCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeKeyAgreementConsumerCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    R: IRandomSourceAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
> {
    pub pairing: &'a P,
    pub chain: &'a C,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub decoder: &'a E,
    pub random: &'a R,
    pub kem: &'a K,
    pub pairing_declaration: PairingDeclaration,
    pub chain_declaration: ChainDeclaration,
    pub encoding_declaration: EncodingDeclaration,
    pub chain_forms_declaration: ChainFormsDeclaration,
    pub kem_concrete: KemConcrete,
    pub identities: Vec<AdmittedKemIdentity<'a>>,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KeyAgreementConsumerChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KeyAgreementConsumerCaseDeps<C: IKeyAgreementConsumerCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KeyAgreementConsumerCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: KeyAgreementConsumerChainFormsCaseParams,
    pub chain: CreateChainParams,
    pub kem: CreateKemParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct KeyAgreementConsumerCasePayload<'a> {
    pub canonicals: &'a [&'a [u8]],
    pub roots: &'a [&'a Root],
}

#[cfg(any(test, feature = "mocks"))]
pub struct KeyAgreementConsumerCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum KeyAgreementConsumerCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Chain(CreateChainErrorReturn),
    Kem(CreateKemErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type KeyAgreementConsumerCaseReturn<O> =
    Result<KeyAgreementConsumerCaseSuccessReturn<O>, KeyAgreementConsumerCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunKeyAgreementConsumerCaseFn<C> =
    fn(
        &KeyAgreementConsumerCaseDeps<C>,
        KeyAgreementConsumerCaseParams,
        KeyAgreementConsumerCasePayload<'_>,
    ) -> KeyAgreementConsumerCaseReturn<<C as IKeyAgreementConsumerCaseConsumer>::Output>;
