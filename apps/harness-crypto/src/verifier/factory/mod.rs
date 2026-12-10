#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use chain::{IChainAdapter, IEntitlementStateAdapter};
use pairing::IPairingAdapter;
use proof::IDeliveryProofAdapter;

use super::admit_verifier_composition::provides::{
    AdmitVerifierCompositionDeps, AdmitVerifierCompositionParams, AdmitVerifierCompositionPayload,
    admit_verifier_composition,
};
use super::evm::provides::{EvmVerifier, EvmVerifierConstructorParams};
use super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload, lookup_verifier_declaration,
};

use self::interface::{
    ConsumeVerifierParams, ConsumeVerifierPayload, CreateVerifierAdapter,
    CreateVerifierAdapterPayload, CreateVerifierDeps, CreateVerifierErrorReturn,
    CreateVerifierParams, CreateVerifierPayload, CreateVerifierReturn, CreateVerifierSuccessReturn,
    ICreateVerifierAdapter, IVerifierConsumer, VerifierConcrete, VerifierConcreteKind,
};
#[cfg(any(test, feature = "mocks"))]
use self::mock::{MockIVerifierAdapter, MockIVerifierAdapterConstructorParams};

pub fn create_verifier<
    'a,
    P: IPairingAdapter,
    C: IChainAdapter,
    D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
    K: IVerifierConsumer<D>,
>(
    deps: &CreateVerifierDeps<'a, P, C, D, K>,
    params: CreateVerifierParams,
    _payload: CreateVerifierPayload,
) -> CreateVerifierReturn<K::Output> {
    let identifier = match &params.concrete {
        VerifierConcrete::Evm => VerifierConcreteKind::Evm,
        #[cfg(any(test, feature = "mocks"))]
        VerifierConcrete::Mock(_) => VerifierConcreteKind::Mock,
    };
    if let Err(error) = (deps.admit_verifier_composition)(
        deps.admit_verifier_composition_deps,
        AdmitVerifierCompositionParams { identifier },
        AdmitVerifierCompositionPayload {
            chain_forms: deps.chain_forms,
            chain: deps.chain_declaration,
            encoder: deps.encoder,
            pairing: deps.pairing_declaration,
            generate: deps.generate,
        },
    ) {
        return Err(CreateVerifierErrorReturn::Composition(error));
    }
    let Ok(looked_up) = (deps.lookup_verifier_declaration)(
        &LookupVerifierDeclarationDeps,
        LookupVerifierDeclarationParams { identifier },
        LookupVerifierDeclarationPayload,
    );
    let declaration = looked_up.declaration;
    if !declaration
        .statement_versions
        .contains(&params.statement_version)
    {
        return Err(CreateVerifierErrorReturn::UnsupportedStatementVersion {
            version: params.statement_version,
        });
    }
    match params.concrete {
        VerifierConcrete::Evm => {
            let adapter = EvmVerifier::try_new(EvmVerifierConstructorParams {
                pairing: deps.pairing,
                chain: deps.chain,
                delivery_proof: deps.delivery_proof,
                verifier_address: params.verifier_address,
            })
            .map_err(CreateVerifierErrorReturn::Evm)?;
            let output = deps.consumer.consume_verifier(
                ConsumeVerifierParams,
                ConsumeVerifierPayload {
                    adapter,
                    declaration,
                },
            );
            Ok(CreateVerifierSuccessReturn { output })
        }
        #[cfg(any(test, feature = "mocks"))]
        VerifierConcrete::Mock(failure_mode) => {
            let Ok(adapter) =
                MockIVerifierAdapter::try_new(MockIVerifierAdapterConstructorParams {
                    failure_mode,
                    delivery_proof: deps.delivery_proof,
                });
            let output = deps.consumer.consume_verifier(
                ConsumeVerifierParams,
                ConsumeVerifierPayload {
                    adapter,
                    declaration,
                },
            );
            Ok(CreateVerifierSuccessReturn { output })
        }
    }
}

impl ICreateVerifierAdapter for CreateVerifierAdapter {
    fn create_verifier_adapter<P, C, D, K>(
        &self,
        params: CreateVerifierParams,
        payload: CreateVerifierAdapterPayload<'_, P, C, D, K>,
    ) -> CreateVerifierReturn<K::Output>
    where
        P: IPairingAdapter,
        C: IChainAdapter,
        D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>,
        K: IVerifierConsumer<D>,
    {
        let admit_verifier_composition_deps = AdmitVerifierCompositionDeps {
            lookup_verifier_declaration,
        };
        create_verifier(
            &CreateVerifierDeps {
                pairing: payload.pairing,
                chain: payload.chain,
                delivery_proof: payload.delivery_proof,
                chain_forms: payload.chain_forms,
                chain_declaration: payload.chain_declaration,
                pairing_declaration: payload.pairing_declaration,
                encoder: payload.encoder,
                generate: payload.generate,
                admit_verifier_composition,
                admit_verifier_composition_deps: &admit_verifier_composition_deps,
                lookup_verifier_declaration,
                consumer: payload.consumer,
            },
            params,
            CreateVerifierPayload,
        )
    }
}
