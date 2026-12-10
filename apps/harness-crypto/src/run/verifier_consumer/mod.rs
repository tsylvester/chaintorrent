#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_error;

use envelope::IKeyAgreementAdapter;
use kem::ICredentialKemAdapter;
use pairing::IPairingAdapter;
use proof::IDeliveryProofAdapter;
use random::IRandomSourceAdapter;

use crate::delivery::provides::{IMintAdapter, ITransferAdapter};
use crate::measure::provides::{IMeasureAdapter, MeasureAdapterPayload, MeasureParams};
use crate::verifier::provides::{
    ConsumeVerifierParams, ConsumeVerifierPayload, IVerifierAdapter, IVerifierConsumer,
};
use interface::{
    VerifierConsumer, VerifierConsumerConstructorParams, VerifierConsumerReturn,
    VerifierConsumerTryNewReturn,
};

impl<'a, P, K, A, D, R, M, T, Me> VerifierConsumer<'a, P, K, A, D, R, M, T, Me>
where
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
{
    pub fn try_new(
        params: VerifierConsumerConstructorParams<'a, P, K, A, D, R, M, T, Me>,
    ) -> VerifierConsumerTryNewReturn<'a, P, K, A, D, R, M, T, Me> {
        Ok(VerifierConsumer {
            pairing: params.pairing,
            kem: params.kem,
            key_agreement: params.key_agreement,
            delivery_proof: params.delivery_proof,
            random: params.random,
            mint_adapter: params.mint_adapter,
            transfer_adapter: params.transfer_adapter,
            measure: params.measure,
            mint: params.mint,
            transfer: params.transfer,
            identity: params.identity,
            iterations: params.iterations,
        })
    }
}

impl<'a, P, K, A, D, R, M, T, Me> IVerifierConsumer<D>
    for VerifierConsumer<'a, P, K, A, D, R, M, T, Me>
where
    P: IPairingAdapter,
    K: ICredentialKemAdapter<Pairing = P>,
    A: IKeyAgreementAdapter<Pairing = P>,
    D: IDeliveryProofAdapter<Pairing = P>,
    R: IRandomSourceAdapter,
    M: IMintAdapter,
    T: ITransferAdapter,
    Me: IMeasureAdapter,
{
    type Output = VerifierConsumerReturn;

    fn consume_verifier<V: IVerifierAdapter<DeliveryProof = D>>(
        &self,
        _params: ConsumeVerifierParams,
        payload: ConsumeVerifierPayload<V>,
    ) -> Self::Output {
        self.measure.measure_delivery(
            MeasureParams {
                iterations: self.iterations,
            },
            MeasureAdapterPayload {
                pairing: self.pairing,
                kem: self.kem,
                key_agreement: self.key_agreement,
                delivery_proof: self.delivery_proof,
                verifier: &payload.adapter,
                random: self.random,
                mint_adapter: self.mint_adapter,
                transfer_adapter: self.transfer_adapter,
                mint: &self.mint,
                transfer: &self.transfer,
                identity: self.identity,
            },
        )
    }
}
