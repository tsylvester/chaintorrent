#[cfg(any(test, feature = "mocks"))]
use chain::{CreateChainErrorReturn, CreateChainParams, IChainAdapter};
use chain_forms::IChainForms;
#[cfg(any(test, feature = "mocks"))]
use chain_forms::{ChainFormsConcrete, ChainFormsIdentifier, CreateChainFormsErrorReturn};
use core::num::NonZeroU32;
use core::time::Duration;
#[cfg(any(test, feature = "mocks"))]
use encoding::{CreateEncodingErrorReturn, CreateEncodingParams, IDecoderAdapter, IEncoderAdapter};
use envelope::IKeyAgreementAdapter;
#[cfg(any(test, feature = "mocks"))]
use envelope::{CreateKeyAgreementErrorReturn, CreateKeyAgreementParams};
#[cfg(any(test, feature = "mocks"))]
use hash_to_scalar::{
    CreateHashToScalarErrorReturn, CreateHashToScalarParams, IHashToScalarAdapter,
};
#[cfg(any(test, feature = "mocks"))]
use hashing::Root;
#[cfg(any(test, feature = "mocks"))]
use kem::{CreateKemErrorReturn, CreateKemParams};
use kem::{EncapsulateErrorReturn, ICredentialKemAdapter};
use pairing::IPairingAdapter;
#[cfg(any(test, feature = "mocks"))]
use pairing::{
    CreatePairingErrorReturn, CreatePairingParams, IPairingArithmetic, IPairingReference,
    PairingDeclaration,
};
#[cfg(any(test, feature = "mocks"))]
use proof::{CreateDeliveryProofErrorReturn, CreateDeliveryProofParams};
use proof::{
    DeliveryContext, DeliveryRelation, IDeliveryProofAdapter, MintPurpose, ProveMintErrorReturn,
    ProveTransferErrorReturn, TransferPurpose, VerifyErrorReturn,
};
#[cfg(any(test, feature = "mocks"))]
use random::{CreateRandomSourceErrorReturn, CreateRandomSourceParams};
use random::{FillBytesErrorReturn, IRandomSourceAdapter};

use crate::delivery::provides::{
    AdmittedKemIdentity, IMintAdapter, ITransferAdapter, MintErrorReturn, TransferErrorReturn,
};
#[cfg(any(test, feature = "mocks"))]
use crate::generate::provides::GenerateDeclaration;
#[cfg(any(test, feature = "mocks"))]
use crate::verifier::provides::{CreateVerifierErrorReturn, CreateVerifierParams};
use crate::verifier::provides::{IVerifierAdapter, VerifyCost, VerifyOnChainErrorReturn};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryOperationTimings {
    pub prove_mint: Duration,
    pub prove_transfer: Duration,
    pub verify_mint: Duration,
    pub verify_transfer: Duration,
    pub decapsulate: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliverySizes {
    pub capsule: usize,
    pub envelope: usize,
    pub mint_proof: usize,
    pub transfer_proof: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryCosts {
    pub mint: VerifyCost,
    pub transfer: VerifyCost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryMeasurement {
    pub iterations: NonZeroU32,
    pub timings: DeliveryOperationTimings,
    pub sizes: DeliverySizes,
    pub costs: DeliveryCosts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectedDelivery {
    Rejected,
}

pub struct MeasureDeps<
    'a,
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    V: IVerifierAdapter<DeliveryProof = D>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
> {
    pub pairing: &'a P,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub verifier: &'a V,
    pub random: &'a R,
    pub mint: &'a M,
    pub transfer: &'a T,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeasureParams {
    pub iterations: NonZeroU32,
}

pub struct MeasurePayload<'a, F: IChainForms> {
    pub mint: &'a DeliveryContext<F, MintPurpose>,
    pub transfer: &'a DeliveryContext<F, TransferPurpose>,
    pub identity: AdmittedKemIdentity<'a>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasureSuccessReturn {
    pub measurement: DeliveryMeasurement,
}

#[derive(Debug)]
pub enum MeasureErrorReturn {
    RandomSource(FillBytesErrorReturn),
    Mint(MintErrorReturn),
    Transfer(TransferErrorReturn),
    Kem(EncapsulateErrorReturn),
    MintProof(ProveMintErrorReturn),
    TransferProof(ProveTransferErrorReturn),
    Verification {
        relation: DeliveryRelation,
        error: VerifyErrorReturn,
    },
    Verifier {
        relation: DeliveryRelation,
        error: VerifyOnChainErrorReturn,
    },
    NotAccepted {
        relation: DeliveryRelation,
        verdict: RejectedDelivery,
    },
}

pub type MeasureReturn = Result<MeasureSuccessReturn, MeasureErrorReturn>;

pub type MeasureFn<'a, P, K, A, D, V, R, M, T> = fn(
    &MeasureDeps<'a, P, K, A, D, V, R, M, T>,
    MeasureParams,
    MeasurePayload<'_, <D as IDeliveryProofAdapter>::Forms>,
) -> MeasureReturn;

pub struct MeasureAdapterPayload<
    'a,
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    V: IVerifierAdapter<DeliveryProof = D>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
> {
    pub pairing: &'a P,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub verifier: &'a V,
    pub random: &'a R,
    pub mint_adapter: &'a M,
    pub transfer_adapter: &'a T,
    pub mint: &'a DeliveryContext<D::Forms, MintPurpose>,
    pub transfer: &'a DeliveryContext<D::Forms, TransferPurpose>,
    pub identity: AdmittedKemIdentity<'a>,
}

pub trait IMeasureAdapter {
    fn measure_delivery<P, K, A, D, V, R, M, T>(
        &self,
        params: MeasureParams,
        payload: MeasureAdapterPayload<'_, P, K, A, D, V, R, M, T>,
    ) -> MeasureReturn
    where
        P: IPairingAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P>,
        V: IVerifierAdapter<DeliveryProof = D>,
        R: IRandomSourceAdapter,
        M: IMintAdapter,
        T: ITransferAdapter;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeasureAdapter;

#[cfg(any(test, feature = "mocks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockIMeasureAdapterFailureMode {
    NoFailure,
    RandomSourceRefused,
    VerifierRpcRefused,
}

#[cfg(any(test, feature = "mocks"))]
pub trait IMeasureCaseConsumer {
    type Output;

    fn consume_measure_case<P, H, E, C, K, A, D, V, R, I>(
        &self,
        params: ConsumeMeasureCaseParams,
        payload: ConsumeMeasureCasePayload<'_, P, H, E, C, K, A, D, V, R, I>,
    ) -> Self::Output
    where
        P: IPairingArithmetic + IPairingReference,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter + IDecoderAdapter,
        C: IChainAdapter,
        K: ICredentialKemAdapter<Pairing = P>,
        A: IKeyAgreementAdapter<Pairing = P>,
        D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
        V: IVerifierAdapter<DeliveryProof = D>,
        R: IRandomSourceAdapter,
        I: IRandomSourceAdapter;
}

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeMeasureCaseParams;

#[cfg(any(test, feature = "mocks"))]
pub struct ConsumeMeasureCasePayload<
    'a,
    P: IPairingArithmetic + IPairingReference,
    H: IHashToScalarAdapter<P::Scalar>,
    E: IEncoderAdapter + IDecoderAdapter,
    C: IChainAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P, Forms = C::Forms>,
    V: IVerifierAdapter<DeliveryProof = D>,
    R: IRandomSourceAdapter,
    I: IRandomSourceAdapter,
> {
    pub pairing: &'a P,
    pub hash_to_scalar: &'a H,
    pub encoder: &'a E,
    pub chain: &'a C,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub verifier: &'a V,
    pub random: &'a R,
    pub independent: &'a I,
    pub identity: AdmittedKemIdentity<'a>,
    pub pairing_declaration: PairingDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct MeasureCaseDeps<C: IMeasureCaseConsumer> {
    pub consumer: C,
}

#[cfg(any(test, feature = "mocks"))]
pub struct MeasureCaseParams {
    pub pairing: CreatePairingParams,
    pub hash_to_scalar: CreateHashToScalarParams,
    pub encoding: CreateEncodingParams,
    pub chain_forms: MeasureChainFormsCaseParams,
    pub chain: CreateChainParams,
    pub kem: CreateKemParams,
    pub key_agreement: CreateKeyAgreementParams,
    pub delivery_proof: CreateDeliveryProofParams,
    pub verifier: CreateVerifierParams,
    pub random_source: CreateRandomSourceParams,
}

#[cfg(any(test, feature = "mocks"))]
pub struct MeasureChainFormsCaseParams {
    pub concrete: ChainFormsConcrete,
    pub identifier: ChainFormsIdentifier,
}

#[cfg(any(test, feature = "mocks"))]
pub struct MeasureCasePayload<'a> {
    pub canonical: &'a [u8],
    pub root: &'a Root,
    pub generate: &'a GenerateDeclaration,
}

#[cfg(any(test, feature = "mocks"))]
pub struct MeasureCaseSuccessReturn<O> {
    pub output: O,
}

#[cfg(any(test, feature = "mocks"))]
#[derive(Debug)]
pub enum MeasureCaseErrorReturn {
    Pairing(CreatePairingErrorReturn),
    HashToScalar(CreateHashToScalarErrorReturn),
    Encoding(CreateEncodingErrorReturn),
    ChainForms(CreateChainFormsErrorReturn),
    Chain(CreateChainErrorReturn),
    Kem(CreateKemErrorReturn),
    KeyAgreement(CreateKeyAgreementErrorReturn),
    DeliveryProof(CreateDeliveryProofErrorReturn),
    Verifier(CreateVerifierErrorReturn),
    RandomSource(CreateRandomSourceErrorReturn),
}

#[cfg(any(test, feature = "mocks"))]
pub type MeasureCaseReturn<O> = Result<MeasureCaseSuccessReturn<O>, MeasureCaseErrorReturn>;

#[cfg(any(test, feature = "mocks"))]
pub type RunMeasureCaseFn<C> = fn(
    &MeasureCaseDeps<C>,
    MeasureCaseParams,
    MeasureCasePayload<'_>,
) -> MeasureCaseReturn<<C as IMeasureCaseConsumer>::Output>;
