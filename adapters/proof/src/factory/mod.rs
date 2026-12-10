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
use hash_to_scalar::IHashToScalarAdapter;
use pairing::IPairingArithmetic;
use random::IRandomSourceAdapter;

use self::interface::{
    ConsumeDeliveryProofParams, ConsumeDeliveryProofPayload, CreateDeliveryProofAdapter,
    CreateDeliveryProofAdapterPayload, CreateDeliveryProofDeps, CreateDeliveryProofErrorReturn,
    CreateDeliveryProofParams, CreateDeliveryProofPayload, CreateDeliveryProofReturn,
    CreateDeliveryProofSuccessReturn, DeliveryProofConcrete, ICreateDeliveryProofAdapter,
    IDeliveryProofConsumer,
};
#[cfg(any(test, feature = "mocks"))]
use self::mock::{MockIDeliveryProofAdapter, MockIDeliveryProofAdapterConstructorParams};
use crate::admit_proof_composition::provides::{
    AdmitProofCompositionDeps, AdmitProofCompositionParams, AdmitProofCompositionPayload,
    admit_proof_composition,
};
use crate::lookup_proof_declaration::provides::{
    LookupProofDeclarationDeps, LookupProofDeclarationParams, LookupProofDeclarationPayload,
    lookup_proof_declaration,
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

impl ICreateDeliveryProofAdapter for CreateDeliveryProofAdapter {
    fn create_delivery_proof_adapter<P, H, E, R, F, C>(
        &self,
        params: CreateDeliveryProofParams,
        payload: CreateDeliveryProofAdapterPayload<'_, P, H, E, R, F, C>,
    ) -> CreateDeliveryProofReturn<C::Output>
    where
        P: IPairingArithmetic,
        H: IHashToScalarAdapter<P::Scalar>,
        E: IEncoderAdapter,
        R: IRandomSourceAdapter,
        F: IChainForms,
        C: IDeliveryProofConsumer<P, F>,
    {
        create_delivery_proof(
            &CreateDeliveryProofDeps {
                pairing: payload.pairing,
                hash_to_scalar: payload.hash_to_scalar,
                encoder: payload.encoder,
                random: payload.random,
                lookup_proof_declaration,
                admit_proof_composition,
                admit_proof_composition_deps: AdmitProofCompositionDeps {
                    lookup: lookup_proof_declaration,
                },
                consumer: payload.consumer,
            },
            params,
            CreateDeliveryProofPayload {
                envelope_declaration: payload.envelope_declaration,
                pairing_declaration: payload.pairing_declaration,
            },
        )
    }
}
