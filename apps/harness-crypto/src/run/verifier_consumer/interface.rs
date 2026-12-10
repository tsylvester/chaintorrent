use core::convert::Infallible;
use core::num::NonZeroU32;
use envelope::IKeyAgreementAdapter;
use kem::ICredentialKemAdapter;
use pairing::IPairingAdapter;
use proof::{DeliveryContext, IDeliveryProofAdapter, MintPurpose, TransferPurpose};
use random::IRandomSourceAdapter;

use crate::delivery::provides::{AdmittedKemIdentity, IMintAdapter, ITransferAdapter};
use crate::measure::provides::{IMeasureAdapter, MeasureReturn};

pub struct VerifierConsumer<
    'a,
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
> {
    pub(super) pairing: &'a P,
    pub(super) kem: &'a K,
    pub(super) key_agreement: &'a A,
    pub(super) delivery_proof: &'a D,
    pub(super) random: &'a R,
    pub(super) mint_adapter: &'a M,
    pub(super) transfer_adapter: &'a T,
    pub(super) measure: &'a Me,
    pub(super) mint: DeliveryContext<D::Forms, MintPurpose>,
    pub(super) transfer: DeliveryContext<D::Forms, TransferPurpose>,
    pub(super) identity: AdmittedKemIdentity<'a>,
    pub(super) iterations: NonZeroU32,
}

pub struct VerifierConsumerConstructorParams<
    'a,
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
> {
    pub pairing: &'a P,
    pub kem: &'a K,
    pub key_agreement: &'a A,
    pub delivery_proof: &'a D,
    pub random: &'a R,
    pub mint_adapter: &'a M,
    pub transfer_adapter: &'a T,
    pub measure: &'a Me,
    pub mint: DeliveryContext<D::Forms, MintPurpose>,
    pub transfer: DeliveryContext<D::Forms, TransferPurpose>,
    pub identity: AdmittedKemIdentity<'a>,
    pub iterations: NonZeroU32,
}

pub type VerifierConsumerTryNewReturn<'a, P, K, A, D, R, M, T, Me> =
    Result<VerifierConsumer<'a, P, K, A, D, R, M, T, Me>, Infallible>;

pub type VerifierConsumerReturn = MeasureReturn;
