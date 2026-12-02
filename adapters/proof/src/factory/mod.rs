#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use chain_forms::IChainForms;
use encoding::IEncoderAdapter;
use pairing::IPairingArithmetic;

use self::interface::{
    ConsumeDeliveryProofParams, ConsumeDeliveryProofPayload, CreateDeliveryProofDeps,
    CreateDeliveryProofErrorReturn, CreateDeliveryProofParams, CreateDeliveryProofPayload,
    CreateDeliveryProofReturn, CreateDeliveryProofSuccessReturn, DeliveryProofConcrete,
    IDeliveryProofConsumer,
};
#[cfg(any(test, feature = "mocks"))]
use self::mock::{MockIDeliveryProofAdapter, MockIDeliveryProofAdapterConstructorParams};
use crate::admit_proof_composition::provides::{
    AdmitProofCompositionParams, AdmitProofCompositionPayload,
};
use crate::lookup_proof_declaration::provides::{
    LookupProofDeclarationDeps, LookupProofDeclarationParams, LookupProofDeclarationPayload,
};
use crate::schnorr_fs::provides::{
    SchnorrFsDeliveryProof, SchnorrFsDeliveryProofConstructorParams,
};

pub fn create_delivery_proof<
    'a,
    P: IPairingArithmetic,
    E: IEncoderAdapter,
    F: IChainForms,
    C: IDeliveryProofConsumer<P, F>,
>(
    deps: &CreateDeliveryProofDeps<'a, P, E, C>,
    params: CreateDeliveryProofParams,
    payload: CreateDeliveryProofPayload,
) -> CreateDeliveryProofReturn<C::Output> {
    let verifier_form = payload.pairing_declaration.verifier_group_arithmetic;
    if let Err(error) = (deps.admit_proof_composition)(
        &deps.admit_proof_composition_deps,
        AdmitProofCompositionParams {
            identifier: params.concrete,
            statement_version: params.statement_version,
        },
        AdmitProofCompositionPayload {
            envelope_declaration: payload.envelope_declaration,
            pairing_declaration: payload.pairing_declaration,
        },
    ) {
        return Err(CreateDeliveryProofErrorReturn::Composition(error));
    }
    let Ok(looked_up) = (deps.lookup_proof_declaration)(
        &LookupProofDeclarationDeps,
        LookupProofDeclarationParams {
            identifier: params.concrete,
        },
        LookupProofDeclarationPayload,
    );
    let declaration = looked_up.declaration;
    match params.concrete {
        DeliveryProofConcrete::SchnorrFs => {
            let adapter = match SchnorrFsDeliveryProof::<'a, P, E, F>::try_new(
                SchnorrFsDeliveryProofConstructorParams {
                    pairing: deps.pairing,
                    hash_to_scalar: deps.hash_to_scalar,
                    encoder: deps.encoder,
                    random: deps.random,
                    verifier_form,
                },
            ) {
                Ok(adapter) => adapter,
                Err(error) => return Err(CreateDeliveryProofErrorReturn::SchnorrFs(error)),
            };
            let output = deps.consumer.consume_delivery_proof(
                ConsumeDeliveryProofParams,
                ConsumeDeliveryProofPayload {
                    adapter,
                    declaration,
                },
            );
            Ok(CreateDeliveryProofSuccessReturn { output })
        }
        #[cfg(any(test, feature = "mocks"))]
        DeliveryProofConcrete::Mock(failure_mode) => {
            let Ok(adapter) = MockIDeliveryProofAdapter::<'a, P, F>::try_new(
                MockIDeliveryProofAdapterConstructorParams {
                    pairing: deps.pairing,
                    verifier_form,
                    failure_mode,
                },
            );
            let output = deps.consumer.consume_delivery_proof(
                ConsumeDeliveryProofParams,
                ConsumeDeliveryProofPayload {
                    adapter,
                    declaration,
                },
            );
            Ok(CreateDeliveryProofSuccessReturn { output })
        }
    }
}
