#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use self::interface::{
    CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS, ChainFormsConcrete,
    ChainFormsConcreteConstructorParams, ChainFormsConcreteTryNewErrorReturn,
    ChainFormsConcreteTryNewReturn, ChainFormsDeclaration, ChainFormsIdentifier,
    ChainFormsIdentifierConstructorParams, ChainFormsIdentifierTryNewErrorReturn,
    ChainFormsIdentifierTryNewReturn, ConsumeChainFormsParams, ConsumeChainFormsPayload,
    CreateChainFormsAdapter, CreateChainFormsAdapterPayload, CreateChainFormsDeps,
    CreateChainFormsErrorReturn, CreateChainFormsParams, CreateChainFormsPayload,
    CreateChainFormsReturn, CreateChainFormsSuccessReturn, IChainFormsConsumer,
    ICreateChainFormsAdapter,
};
#[cfg(test)]
use self::mock::create_chain_forms_case;
#[cfg(any(test, feature = "mocks"))]
use self::mock::{MockIChainFormsOverrides, build_mock_i_chain_forms};
use crate::admit_chain_forms_composition::provides::{
    ADMIT_CHAIN_FORMS_COMPOSITION_DEPS, AdmitChainFormsCompositionParams,
    AdmitChainFormsCompositionPayload, admit_chain_forms_composition,
};
use crate::evm::provides::{EvmForms, EvmFormsConstructorParams};
use crate::lookup_chain_forms_declaration::provides::{
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, lookup_chain_forms_declaration,
};
use encoding::IEncoderAdapter;

pub fn create_chain_forms<C: IChainFormsConsumer, E: IEncoderAdapter>(
    deps: &CreateChainFormsDeps<'_, C, E>,
    params: CreateChainFormsParams,
    _payload: CreateChainFormsPayload,
) -> CreateChainFormsReturn<C::Output> {
    (deps.admit_chain_forms_composition)(
        &deps.admit_chain_forms_composition_deps,
        AdmitChainFormsCompositionParams {
            concrete: params.concrete,
            required_forms: params.identifier,
            encoder: params.encoder,
        },
        AdmitChainFormsCompositionPayload,
    )
    .map_err(CreateChainFormsErrorReturn::Composition)?;
    let Ok(looked_up) = (deps.lookup_chain_forms_declaration)(
        &LookupChainFormsDeclarationDeps,
        LookupChainFormsDeclarationParams {
            concrete: params.concrete,
        },
        LookupChainFormsDeclarationPayload,
    );
    let declaration: ChainFormsDeclaration = looked_up.declaration;
    match params.concrete {
        ChainFormsConcrete::Evm => {
            let Ok(forms) = EvmForms::try_new(EvmFormsConstructorParams {
                encoder: deps.encoder,
            });
            Ok(CreateChainFormsSuccessReturn {
                output: deps.consumer.consume_chain_forms(
                    ConsumeChainFormsParams,
                    ConsumeChainFormsPayload { forms, declaration },
                ),
            })
        }
        #[cfg(any(test, feature = "mocks"))]
        ChainFormsConcrete::Mock => {
            let forms = build_mock_i_chain_forms(MockIChainFormsOverrides);
            Ok(CreateChainFormsSuccessReturn {
                output: deps.consumer.consume_chain_forms(
                    ConsumeChainFormsParams,
                    ConsumeChainFormsPayload { forms, declaration },
                ),
            })
        }
    }
}

impl ChainFormsConcrete {
    pub const fn name(self) -> &'static str {
        match self {
            ChainFormsConcrete::Evm => "evm",
            #[cfg(any(test, feature = "mocks"))]
            ChainFormsConcrete::Mock => "mock",
        }
    }

    pub fn try_new(params: ChainFormsConcreteConstructorParams) -> ChainFormsConcreteTryNewReturn {
        for member in CHAIN_FORMS_CONCRETES {
            if member.name() == params.text {
                return Ok(*member);
            }
        }
        Err(ChainFormsConcreteTryNewErrorReturn::Unknown { text: params.text })
    }
}

impl ChainFormsIdentifier {
    pub const fn name(self) -> &'static str {
        match self {
            ChainFormsIdentifier::EvmV1 => "evm_v1",
        }
    }

    pub const fn wire_code(self) -> u8 {
        match self {
            ChainFormsIdentifier::EvmV1 => 1,
        }
    }

    pub fn try_new(
        params: ChainFormsIdentifierConstructorParams,
    ) -> ChainFormsIdentifierTryNewReturn {
        for member in CHAIN_FORMS_IDENTIFIERS {
            if member.name() == params.text {
                return Ok(*member);
            }
        }
        Err(ChainFormsIdentifierTryNewErrorReturn::Unknown { text: params.text })
    }
}

impl ICreateChainFormsAdapter for CreateChainFormsAdapter {
    fn create_chain_forms<C: IChainFormsConsumer, E: IEncoderAdapter>(
        &self,
        params: CreateChainFormsParams,
        payload: CreateChainFormsAdapterPayload<'_, C, E>,
    ) -> CreateChainFormsReturn<C::Output> {
        create_chain_forms(
            &CreateChainFormsDeps {
                consumer: payload.consumer,
                encoder: payload.encoder,
                lookup_chain_forms_declaration,
                admit_chain_forms_composition,
                admit_chain_forms_composition_deps: ADMIT_CHAIN_FORMS_COMPOSITION_DEPS,
            },
            params,
            CreateChainFormsPayload,
        )
    }
}
