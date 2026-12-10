#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use crate::admit_chain_composition::provides::{
    AdmitChainCompositionDeps, AdmitChainCompositionParams, AdmitChainCompositionPayload,
    admit_chain_composition,
};
use crate::base::provides::{BaseChain, BaseChainConstructorParams};
use crate::lookup_chain_declaration::provides::{
    LookupChainDeclarationDeps, LookupChainDeclarationParams, LookupChainDeclarationPayload,
    lookup_chain_declaration,
};
use interface::{
    AuthorizationResult, ChainMemberIdentifier, ChainMemberIdentifierConstructorParams,
    ChainMemberIdentifierTryNewErrorReturn, ChainMemberIdentifierTryNewReturn, ChainSelection,
    ChainSettingIdentifier, ConsumeChainParams, ConsumeChainPayload, CreateChainAdapter,
    CreateChainAdapterPayload, CreateChainDeps, CreateChainErrorReturn, CreateChainParams,
    CreateChainPayload, CreateChainReturn, CreateChainSuccessReturn, DECLARED_CHAIN_MEMBERS,
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentTryNewErrorReturn, HandshakeKeyCommitmentTryNewReturn, IChainConsumer,
    IChainForms, ICreateChainAdapter, SettlementTier,
};
#[cfg(any(test, feature = "mocks"))]
use mock::{MockIChainAdapterOverrides, build_mock_i_chain_adapter};

impl ChainMemberIdentifier {
    pub fn name(&self) -> &'static str {
        match self {
            ChainMemberIdentifier::Base => "base",
            #[cfg(any(test, feature = "mocks"))]
            ChainMemberIdentifier::Mock => "mock",
        }
    }

    pub fn try_new(
        params: ChainMemberIdentifierConstructorParams,
    ) -> ChainMemberIdentifierTryNewReturn {
        for member in DECLARED_CHAIN_MEMBERS {
            if member.name() == params.text {
                return Ok(*member);
            }
        }
        Err(ChainMemberIdentifierTryNewErrorReturn::Unknown { text: params.text })
    }
}

impl SettlementTier {
    pub fn name(&self) -> &'static str {
        match self {
            SettlementTier::Included => "included",
            SettlementTier::Soft => "soft",
            SettlementTier::Hard => "hard",
            SettlementTier::Settled => "settled",
        }
    }

    pub fn wire_code(&self) -> u8 {
        match self {
            SettlementTier::Included => 0,
            SettlementTier::Soft => 1,
            SettlementTier::Hard => 2,
            SettlementTier::Settled => 3,
        }
    }
}

impl AuthorizationResult {
    pub fn name(&self) -> &'static str {
        match self {
            AuthorizationResult::Authorized => "authorized",
            AuthorizationResult::PendingSettlement => "pending_settlement",
            AuthorizationResult::Denied => "denied",
        }
    }

    pub fn wire_code(&self) -> u8 {
        match self {
            AuthorizationResult::Authorized => 0,
            AuthorizationResult::PendingSettlement => 1,
            AuthorizationResult::Denied => 2,
        }
    }
}

impl HandshakeKeyCommitment {
    pub fn try_new(
        params: HandshakeKeyCommitmentConstructorParams,
    ) -> HandshakeKeyCommitmentTryNewReturn {
        if params.bytes == [0; 32] {
            return Err(HandshakeKeyCommitmentTryNewErrorReturn::AllZero);
        }
        Ok(HandshakeKeyCommitment {
            bytes: params.bytes,
            scheme: params.scheme,
        })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn scheme(&self) -> signature::SignatureSchemeIdentifier {
        self.scheme
    }
}

impl ChainSettingIdentifier {
    pub fn name(&self) -> &'static str {
        match self {
            ChainSettingIdentifier::Endpoint => "endpoint",
            ChainSettingIdentifier::SettlementEndpoint => "settlement_endpoint",
            ChainSettingIdentifier::ChainIdentifier => "chain_identifier",
            ChainSettingIdentifier::Registry => "registry",
            ChainSettingIdentifier::EntitlementContract => "entitlement_contract",
            ChainSettingIdentifier::AnchorStateRegistry => "anchor_state_registry",
            ChainSettingIdentifier::BatchPageLimit => "batch_page_limit",
        }
    }
}

pub fn create_chain<F: IChainForms, C: IChainConsumer>(
    deps: &CreateChainDeps<C>,
    params: CreateChainParams,
    payload: CreateChainPayload<'_>,
) -> CreateChainReturn<C::Output> {
    let identifier = match &params.selection {
        ChainSelection::Base { .. } => ChainMemberIdentifier::Base,
        #[cfg(any(test, feature = "mocks"))]
        ChainSelection::Mock { .. } => ChainMemberIdentifier::Mock,
    };
    if let Err(error) = (deps.admit_chain_composition)(
        &AdmitChainCompositionDeps {
            lookup_chain_declaration: deps.lookup_chain_declaration,
        },
        AdmitChainCompositionParams { identifier },
        AdmitChainCompositionPayload {
            forms: payload.forms,
        },
    ) {
        return Err(CreateChainErrorReturn::Composition(error));
    }
    let Ok(looked_up) = (deps.lookup_chain_declaration)(
        &LookupChainDeclarationDeps,
        LookupChainDeclarationParams { identifier },
        LookupChainDeclarationPayload,
    );
    match params.selection {
        ChainSelection::Base { settings } => {
            let adapter = match BaseChain::<F>::try_new(BaseChainConstructorParams {
                settings: &settings,
            }) {
                Err(error) => return Err(CreateChainErrorReturn::Base(error)),
                Ok(adapter) => adapter,
            };
            Ok(CreateChainSuccessReturn {
                output: deps.consumer.consume_chain(
                    ConsumeChainParams,
                    ConsumeChainPayload {
                        adapter,
                        declaration: looked_up.declaration,
                    },
                ),
            })
        }
        #[cfg(any(test, feature = "mocks"))]
        ChainSelection::Mock { failure_mode } => {
            let adapter = build_mock_i_chain_adapter::<F>(MockIChainAdapterOverrides {
                failure_mode: Some(failure_mode),
            });
            Ok(CreateChainSuccessReturn {
                output: deps.consumer.consume_chain(
                    ConsumeChainParams,
                    ConsumeChainPayload {
                        adapter,
                        declaration: looked_up.declaration,
                    },
                ),
            })
        }
    }
}

impl ICreateChainAdapter for CreateChainAdapter {
    fn create_chain<F: IChainForms, C: IChainConsumer>(
        &self,
        params: CreateChainParams,
        payload: CreateChainAdapterPayload<'_, C>,
    ) -> CreateChainReturn<C::Output> {
        create_chain::<F, C>(
            &CreateChainDeps {
                admit_chain_composition,
                lookup_chain_declaration,
                consumer: payload.consumer,
            },
            params,
            CreateChainPayload {
                forms: payload.forms,
            },
        )
    }
}
