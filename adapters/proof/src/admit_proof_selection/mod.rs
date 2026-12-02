#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use crate::factory::provides::DeliveryProofConcrete;
use interface::{
    AdmitProofSelectionDeps, AdmitProofSelectionErrorReturn, AdmitProofSelectionParams,
    AdmitProofSelectionPayload, AdmitProofSelectionReturn, AdmitProofSelectionSuccessReturn,
};
use serde_json::Value;

pub fn admit_proof_selection(
    _deps: &AdmitProofSelectionDeps,
    params: AdmitProofSelectionParams,
    payload: Value,
) -> AdmitProofSelectionReturn {
    match params.identifier {
        DeliveryProofConcrete::SchnorrFs => match AdmitProofSelectionPayload::try_from(payload) {
            Ok(AdmitProofSelectionPayload) => Ok(AdmitProofSelectionSuccessReturn {
                selection: DeliveryProofConcrete::SchnorrFs,
            }),
            Err(error) => Err(AdmitProofSelectionErrorReturn::Payload {
                identifier: DeliveryProofConcrete::SchnorrFs,
                error,
            }),
        },
        #[cfg(any(test, feature = "mocks"))]
        DeliveryProofConcrete::Mock(failure_mode) => {
            match AdmitProofSelectionPayload::try_from(payload) {
                Ok(AdmitProofSelectionPayload) => Ok(AdmitProofSelectionSuccessReturn {
                    selection: DeliveryProofConcrete::Mock(failure_mode),
                }),
                Err(error) => Err(AdmitProofSelectionErrorReturn::Payload {
                    identifier: DeliveryProofConcrete::Mock(failure_mode),
                    error,
                }),
            }
        }
    }
}
