//! Reusable `test-support` `Option`-override builders and standalone function mock [`mock_accept_chain_forms`] for [`super`].

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclaration, ChainFormsDeclarationOverrides,
    ChainFormsIdentifier, ChainFormsOperationInputForms, ChainFormsOperationOutputForms,
    ChainFormsPlanParams, ChainFormsPlanParamsOverrides, ChainIdentityInputForms,
    ChainIntentTranscriptConstructorParamsOverrides, ChainPopTranscriptFormDescriptor,
    ChainStatementInputForms, ChainStatementTranscriptConstructorParamsOverrides,
    ChainStatementTranscriptFormDescriptor, EvmIdentityInputFormsOverrides,
    build_chain_forms_declaration, build_chain_forms_plan_params,
    build_chain_intent_transcript_product, build_chain_statement_transcript_product,
    build_evm_identity_input_forms,
};

use super::interface::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsAcceptanceReturn, ChainFormsSingleUseInspection,
};

/// Fieldless optional-override struct for [`build_chain_forms_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsAcceptanceDepsOverrides;

/// Builds valid [`ChainFormsAcceptanceDeps`].
pub fn build_chain_forms_acceptance_deps(
    _overrides: ChainFormsAcceptanceDepsOverrides,
) -> ChainFormsAcceptanceDeps {
    ChainFormsAcceptanceDeps
}

/// Optional field overrides for [`build_chain_forms_acceptance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsAcceptanceParamsOverrides {
    /// Optional override for `params.declaration`.
    pub declaration: Option<ChainFormsDeclaration>,
    /// Optional override for `params.plan_params`.
    pub plan_params: Option<ChainFormsPlanParams>,
}

/// Builds valid [`ChainFormsAcceptanceParams`], aligning whichever field is omitted with the supplied member identifier.
pub fn build_chain_forms_acceptance_params(
    overrides: ChainFormsAcceptanceParamsOverrides,
) -> ChainFormsAcceptanceParams {
    match (overrides.declaration, overrides.plan_params) {
        (Some(declaration), Some(plan_params)) => ChainFormsAcceptanceParams {
            declaration,
            plan_params,
        },
        (Some(declaration), None) => {
            let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
                expected_chain_forms: Some(declaration.identifier),
                ..ChainFormsPlanParamsOverrides::default()
            });
            ChainFormsAcceptanceParams {
                declaration,
                plan_params,
            }
        }
        (None, Some(plan_params)) => {
            let declaration = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
                identifier: Some(plan_params.expected_chain_forms),
                ..ChainFormsDeclarationOverrides::default()
            });
            ChainFormsAcceptanceParams {
                declaration,
                plan_params,
            }
        }
        (None, None) => ChainFormsAcceptanceParams {
            declaration: build_chain_forms_declaration(ChainFormsDeclarationOverrides::default()),
            plan_params: build_chain_forms_plan_params(ChainFormsPlanParamsOverrides::default()),
        },
    }
}

/// Optional field overrides for [`build_chain_forms_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFormsAcceptancePayloadOverrides {
    /// Optional override for `payload.input_forms`.
    pub input_forms: Option<ChainFormsOperationInputForms>,
    /// Optional override for `payload.single_use_inspection`.
    pub single_use_inspection: Option<ChainFormsSingleUseInspection>,
}

/// Builds valid [`ChainFormsAcceptancePayload`] defaulting to Stage-1 `Evm` `DerivePrincipal` under `FoldDeclarationOnly`.
pub fn build_chain_forms_acceptance_payload(
    overrides: ChainFormsAcceptancePayloadOverrides,
) -> ChainFormsAcceptancePayload {
    ChainFormsAcceptancePayload {
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            ChainFormsOperationInputForms::DerivePrincipal(ChainIdentityInputForms::EvmBytes20(
                build_evm_identity_input_forms(EvmIdentityInputFormsOverrides::default()),
            ))
        }),
        single_use_inspection: overrides
            .single_use_inspection
            .unwrap_or(ChainFormsSingleUseInspection::FoldDeclarationOnly),
    }
}

/// Standalone function mock matching [`super::AcceptChainFormsFn`] with zero extra parameters or hidden call-recording state.
pub fn mock_accept_chain_forms(
    _deps: &ChainFormsAcceptanceDeps,
    params: ChainFormsAcceptanceParams,
    payload: ChainFormsAcceptancePayload,
) -> ChainFormsAcceptanceReturn {
    let id = params.declaration.identifier;
    let output_forms = match payload.input_forms {
        ChainFormsOperationInputForms::DerivePrincipal(_) => {
            ChainFormsOperationOutputForms::DerivedPrincipal {
                principal_form: id.principal_form(),
                word_layout: id.word_layout(),
            }
        }
        ChainFormsOperationInputForms::EncodeStatementTranscript(statement_inputs) => {
            let target_form = match statement_inputs {
                ChainStatementInputForms::DeliveryStatement(delivery) => {
                    match ChainDeliveryTranscriptFormDescriptor::resolve(
                        id,
                        delivery.statement_form,
                    ) {
                        Ok(resolved) => ChainStatementTranscriptFormDescriptor::Delivery(resolved),
                        Err(_) => {
                            let fallback = match id {
                                ChainFormsIdentifier::Evm => {
                                    ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22
                                }
                                ChainFormsIdentifier::Pq => {
                                    ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22
                                }
                            };
                            ChainStatementTranscriptFormDescriptor::Delivery(fallback)
                        }
                    }
                }
                ChainStatementInputForms::RecipientPopRegistration(pop) => {
                    match ChainPopTranscriptFormDescriptor::resolve(id, pop.pop_form) {
                        Ok(resolved) => {
                            ChainStatementTranscriptFormDescriptor::RecipientPop(resolved)
                        }
                        Err(_) => {
                            let fallback = match id {
                                ChainFormsIdentifier::Evm => {
                                    ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
                                }
                                ChainFormsIdentifier::Pq => {
                                    ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey
                                }
                            };
                            ChainStatementTranscriptFormDescriptor::RecipientPop(fallback)
                        }
                    }
                }
            };
            let built_statement = build_chain_statement_transcript_product(
                ChainStatementTranscriptConstructorParamsOverrides {
                    form_descriptor: Some(target_form),
                    ..ChainStatementTranscriptConstructorParamsOverrides::default()
                },
            );
            ChainFormsOperationOutputForms::StatementTranscript(built_statement.form_descriptor())
        }
        ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(_) => {
            let built_intent = build_chain_intent_transcript_product(
                ChainIntentTranscriptConstructorParamsOverrides {
                    form_descriptor: Some(id.intent_transcript_form()),
                    ..ChainIntentTranscriptConstructorParamsOverrides::default()
                },
            );
            ChainFormsOperationOutputForms::UnsignedIntentTranscript(built_intent.form_descriptor())
        }
        ChainFormsOperationInputForms::AssembleSignedIntent(_) => {
            ChainFormsOperationOutputForms::AssembledSignedIntent(id.signed_intent_form())
        }
        ChainFormsOperationInputForms::ExtractSignedIntentTranscript(_) => {
            let built_intent = build_chain_intent_transcript_product(
                ChainIntentTranscriptConstructorParamsOverrides {
                    form_descriptor: Some(id.intent_transcript_form()),
                    ..ChainIntentTranscriptConstructorParamsOverrides::default()
                },
            );
            ChainFormsOperationOutputForms::ExtractedIntentTranscript(
                built_intent.form_descriptor(),
            )
        }
    };
    Ok(output_forms)
}
